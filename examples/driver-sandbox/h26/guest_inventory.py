#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check H26 inventory and control traffic on two disposable pc64 topologies."""
from pathlib import Path
import re
import shutil
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h25"))
import guest_containment as previous
from guest_containment import q, profiles, guest

BUILD = "mk -f ../h26/mkfile h26usb"
HASHES = "sha1sum -2 256 h26usb h7worker h11worker"
READS = ["8006000100001300", "8006000200006e00", "8008000000000100"]


def control(path, inspections=2):
    """Each inspection reads the device, configuration and active ID twice."""
    data = path.read_bytes()
    if data[:4] != bytes.fromhex("d4c3b2a1") or int.from_bytes(data[20:24], "little") != 220:
        raise ValueError("expected USB capture")
    pos = 24
    requests = []
    pending = None
    while pos < len(data):
        length, full = struct.unpack_from("<II", data, pos+8)
        pos += 16
        record = data[pos:pos+length]
        pos += length
        if len(record) != length or length != full or length < 64 or record[9] != 2:
            raise ValueError(("unexpected data endpoint or truncated packet", path))
        if record[8:9] == b"S" and pending is None:
            pending = record[:8]
            requests.append(record[40:48].hex())
        elif record[8:9] == b"C" and pending == record[:8]:
            pending = None
        else:
            raise ValueError(("control pairing", path))
    expected = READS*(2*inspections)
    if pending is not None or requests[-len(expected):] != expected or requests.count(READS[0]) != 2*inspections:
        raise ValueError(("inspection control requests", path, requests))
    return len(requests)


class Adapter(profiles.Profiles):
    def controllers(self):
        return super().controllers()+["-chardev", "null,id=testserial"]

    def attach(self, request, qmp):
        request(qmp, "device_add", driver="usb-kbd", id="usb-kbd", bus=self.buses[1], port="1",
                pcap=str(self.output/"usb-kbd.pcap"))
        time.sleep(2)
        request(qmp, "device_add", driver="usb-serial", id="adapter", bus=self.buses[0],
                port="2", chardev="testserial", pcap=str(self.output/"adapter.pcap"),
                **{"always-plugged": True})
        time.sleep(2)
        guest.Disks.attach(self, request, qmp)


class Mixed(previous.Containment):
    def exercise(self, *args):
        # Save only traffic through the two inspections, before any grants.
        dest = self.output/"before"
        dest.mkdir()
        for name in ("disk0", "disk1", "usb-kbd", "usb-mouse"):
            shutil.copyfile(self.output/(name+".pcap"), dest/(name+".pcap"))
        super().exercise(*args)


def rows(label):
    expected = []
    ports = [(1, 1), (1, 4), (3, 2), (3, 3)] if label == "auto2" else [(1, 2), (2, 3), (3, 1), (4, 4)]
    for slot, (hub, port) in enumerate(ports, 1):
        group = 2 if label == "auto2" and slot > 2 else 1
        if port >= 3:
            candidate, cls = "storage.capacity.v1", "storage class=8 subclass=6 protocol=80 in=1 out=1 bulk=2 interrupt=0"
        elif port == 2 and label == "auto2":
            candidate, cls = "none", "vendor class=255 subclass=255 protocol=255 in=1 out=1 bulk=2 interrupt=0"
        else:
            candidate, cls = "hid.report.v1", f"hid class=3 subclass=1 protocol={port} in=1 out=0 bulk=0 interrupt=1"
        expected.extend([f"H26_DEVICE slot={slot} group={group} hub={hub} port={port} interfaces=1 candidate={candidate}",
                         f"H26_INTERFACE slot={slot} interface=0 family={cls} iso=0"])
    return expected+[f"H26_END ports=4 groups={group} auto-bind=no"]


def replay(raw, output, work, setup, normal, label):
    path = (output/label).resolve()
    path.mkdir()
    mixed = label == "auto3"
    plan = f"H19_PLAN ports=4 groups={1 if mixed else 2} auto-bind=no"
    fixture = (Mixed if mixed else Adapter)(work, path, q.move, label)
    pkgs = q.h4tests()
    commands = [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[pkgs[i] for i in (0, 5, 7)],
        (BUILD+" && echo H26_BUILT; "+HASHES, ["H26_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h26usb scan", [plan]),
        ("./h26usb inspect", [rows(label)[-1], "H3 NATIVE PASS workers=0 auto-bind=no"]),
        ("./h26usb inspect", [rows(label)[-1], "H3 NATIVE PASS workers=0 auto-bind=no"]),
    ]
    index = len(commands)
    if mixed:
        commands.append(("./h26usb guard", [plan, "H18[0] STOP ports=4 ok=1"], "h25-guard"))
    commands.append(("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H26_UNLOCKED",
                     ["H26_UNLOCKED"]))
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, commands, storage=fixture)
    built, _, scan, first, second = stages[index-5:index]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h26usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    if b"H26_" in scan or scan.count(b"H19_SLOT ") != 4:
        raise ValueError("scan semantics changed")
    for response in (first, second):
        found = [line for line in response.decode().splitlines() if line.startswith("H26_")]
        if found != rows(label) or re.search(rb"ticket=|approval=|H20_|H16_|START slot=", response):
            raise ValueError(("inventory", found))
    folder = path/"before" if mixed else path
    counts = {p.name: control(p) for p in sorted(folder.glob("*.pcap"))}
    if len(counts) != 4:
        raise ValueError("missing capture")
    idle = stages[-1]
    eps = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if len(eps) != (10 if mixed else 11) or not all(ep.endswith(b" idle") for ep in eps) or re.search(
            rb"\bh(?:7worker|11worker|26usb)\b", idle):
        raise ValueError(("guest cleanup", eps))
    result = dict(h26usb=q.file_hash(built, "h26usb"), control=counts)
    if mixed:
        live = stages[-2]
        for token, count in ((b"H2_USB_TIMEOUT", 2), (b"H25_ISOLATED ", 1), (b"H24_RESUMED ", 1),
                             (b"H16_SIZE ", 2), (b"H16_POINTER ", 1), (b"EXIT slot=", 4)):
            if live.count(token) != count:
                raise ValueError((token, count))
        result["retries"] = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
        result["samples"] = {name: [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
                             for name in ("usb-kbd", "usb-mouse", "replacement")}
        if result["samples"] != {"usb-kbd": [], "usb-mouse": [], "replacement": ["0005fe00"]}:
            raise ValueError("unexpected HID traffic")
    print(label, "PASS two inspections, control reads only, matching candidates and cleanup", flush=True)
    return result


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup,
        (BUILD+" && echo H26_BUILT; "+HASHES, ["H26_BUILT"]),
        ("! ./h26usb inspect && ! ./h26usb scan && ! ./h26usb guard && echo H26_DENIED_ALL", ["H26_DENIED_ALL"])])
    if re.search(rb"H19_SLOT|H26_DEVICE|H26_END", normal[-1]) or normal[-1].count(b"H19_DENIED") != 3:
        raise ValueError("ordinary guest must refuse all three modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result[label] = replay(raw, output, work, setup, normal[-2], label)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h26=True)
    print("PASS H26 USB 2 serial adapter and mixed-speed guard after inspection")
