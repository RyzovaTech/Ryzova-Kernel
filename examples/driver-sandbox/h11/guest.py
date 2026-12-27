# SPDX-License-Identifier: GPL-3.0-only
"""Ephemeral USB mass storage and HID on the same H11 broker."""
import re
import struct
import time


BUILD = "mk -f ../h11/mkfile h11usb"
HASHES = "sha1sum -2 256 h11usb h11worker"
DRIVER = "storage.capacity.v1"
SIZES = (16 * 1024**2, 33 * 1024**2)


class Disks:
    buses = ("h2usb.0", "h2usb.0")

    def __init__(self, work, output):
        self.work = work
        self.output = output

    def attach(self, request, qmp):
        for index, size in enumerate(SIZES):
            name = f"disk{index}"
            path = self.work / (name+".raw")
            with path.open("xb") as stream:
                stream.truncate(size)
            request(qmp, "blockdev-add", driver="raw", file={"driver": "file", "filename": str(path)},
                    **{"read-only": True, "node-name": name})
            request(qmp, "device_add", driver="usb-storage", id=name+"dev", drive=name,
                    bus=self.buses[index], port=str(3+index), pcap=str((self.output/(name+".pcap")).resolve()))
            time.sleep(2)
        print(request(qmp, "human-monitor-command", **{"command-line": "info usb"}), flush=True)


def commands():
    denied = ["H11_DENIED driver or device", "H11_REJECTED"]
    result = [("sleep 3; cat /dev/usb/ctl", [], "h11-attach")]
    for address in (5, 6):
        result.append((f"./h11usb scan {address}", ["H11_BULK in=1 out=2 lun=0 metadata-only=yes",
                                                     f"H11_MATCH driver={DRIVER} auto-bind=no"]))
    result += [
        ("./h11usb scan 4", ["H11_MATCH driver=hid.report.v1 auto-bind=no"]),
        ("! ./h11usb run 5 hid.report.v1 @class5@ && echo H11_REJECTED", denied),
        (f"! ./h11usb run 6 {DRIVER} @class5@ && echo H11_REJECTED", denied),
        (f"! ./h11usb run 4 {DRIVER} @class4@ && echo H11_REJECTED", denied),
        (f"! ./h11usb run 5 {DRIVER} @class5@ extra && echo H11_BAD_ARGS",
         ["H11_DENIED class request", "H11_BAD_ARGS"])]
    for address in (5, 6, 5):
        result.append((f"./h11usb run {address} {DRIVER} @class{address}@",
                       [f"H11_CAPACITY block=512 bytes={SIZES[address-5]}", "H3 NATIVE PASS workers=0 auto-bind=no"]))
    sample = "./h11usb run 4 hid.report.v1 @class4@ @binding4@ motion.1.pointer.any ../h5/modules/rotate.rzmod "
    result += [
        ("! "+sample+"01020403020406 && echo H11_MODULE_DENIED", ["H11_MODULE_DENIED"]),
        (sample+"01020403020405", ["H8_READY workers=1 protocol=report",
                                  "H8_POINTER interface=0 buttons=0 dx=6 dy=-8"], "h11-motion"),
        ("cat /dev/usb/ctl; ps | grep 'h[78]|h11'", [])]
    return result


def audit(path, size, successes):
    """Check QEMU's USB Linux mmap capture, including every bulk OUT request."""
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1" or int.from_bytes(data[20:24], "little") != 220:
        raise ValueError("unexpected USB capture format")
    bulk = []
    off = 24
    while off < len(data):
        length, original = struct.unpack_from("<II", data, off+8)
        off += 16
        if length != original or length < 64 or off+length > len(data):
            raise ValueError("truncated USB record")
        record = data[off:off+length]
        off += length
        if record[9] == 3:
            bulk.append((record[8:11], record[64:]))
    if not bulk or len(bulk) % 6:
        raise ValueError("incomplete bulk transfer")
    passed = retry = 0
    for offset in range(0, len(bulk), 6):
        group = bulk[offset:offset+6]
        if [entry[0] for entry in group] != [b"S\x03\x02", b"C\x03\x02",
                                             b"S\x03\x81", b"C\x03\x81", b"S\x03\x81", b"C\x03\x81"]:
            raise ValueError("unexpected endpoint or direction")
        command, ack, setup, capacity, get, status = [entry[1] for entry in group]
        tag = command[4:8]
        expected = b"USBC" + tag + struct.pack("<I", 8) + bytes([128, 0, 10, 0x25]) + bytes(15)
        if command != expected or ack or setup or get or len(capacity) != 8:
            raise ValueError("unexpected USB command or reply size")
        if status == b"USBS"+tag+bytes(5):
            if struct.unpack(">II", capacity) != (size//512-1, 512):
                raise ValueError("incorrect reported device size")
            passed += 1
        elif status == b"USBS"+tag+bytes([8, 0, 0, 0, 1]) and offset == 0:
            retry += 1
        else:
            raise ValueError("unexpected command status")
    if passed != successes:
        raise ValueError(("unexpected capacity command count", passed, successes))
    print("H11 trace", path.name, "capacity-only successes", passed, "initial retries", retry, flush=True)
    return retry


def run(session, disk, output, work, setup, packages, file_hash, normal):
    stages = commands()
    sections = session(disk, output, "classes",
                       [("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3; cat /dev/usb/ctl", []),
                        *setup, *[packages[i] for i in (0, 5, 7)],
                        (BUILD+" && echo H11_BUILT; "+HASHES, ["H11_BUILT"]), *stages],
                       storage=Disks(work, output))
    built = sections[-len(stages)-1]
    result = {}
    for name in ("h11usb", "h11worker"):
        digest = file_hash(built, name)
        if digest != file_hash(normal, name):
            raise ValueError("H11 binaries differ across boots")
        result["usb_"+name] = digest
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections+[normal]):
        raise ValueError("H11 guest warning or crash")
    checks = sections[-len(stages):]
    if any(b"H11_CAPACITY" in s or b"H8_READY" in s or b"H8_POINTER" in s for s in checks[1:8]+[checks[-3]]):
        raise ValueError("input before approval")
    idle = checks[-1]
    for address, count in ((4, 2), (5, 3), (6, 3)):
        if len(re.findall(rb"^ep%d\.\d+ enabled .* idle$" % address, idle, re.M)) != count:
            raise ValueError("H11 endpoint still active")
    if re.search(rb"\bh(?:7|8|11)(?:worker|usb)\b", idle):
        raise ValueError("H11 leftover process")
    retries = [audit(output/f"disk{i}.pcap", size, 2-i) for i, size in enumerate(SIZES)]
    result.update(h11_capacities=list(SIZES), h11_retries=retries, h11_class_stages=len(stages))
    print("H11 PASS restricted capacity and approved HID, eight endpoints idle", flush=True)
    return result
