# SPDX-License-Identifier: GPL-3.0-only
"""Check kernel inventory against the independent QEMU PCI and USB views."""
import json
import re
import time

import guest as classes
from blocktrace import bulk

BUILD = "mk -f ../h15/mkfile h15hw"
HASHES = "sha1sum -2 256 h15hw"
PCI = re.compile(rb"^H15_PCI bdf=(\d+\.\d+\.\d+) class=([a-f0-9]{2})\.([a-f0-9]{2})\.[a-f0-9]{2} "
                 rb"vidpid=([a-f0-9]{4}:[a-f0-9]{4}) role=([a-z-]+) inventory-only=yes$", re.M)


class Disks(classes.Disks):
    def step(self, action, request, qmp):
        if action == "h15-audit":
            self.pci = request(qmp, "query-pci")
            (self.output/"pci.json").write_text(json.dumps(self.pci, indent=2)+"\n")
        elif action == "h15-preflight":
            for i in (0, 1):
                path = self.output/f"disk{i}.pcap"
                if list(bulk(path)):
                    raise ValueError("bulk traffic before explicit run")
            print("H15 preflight no bulk records on either disk", flush=True)
        elif action == "h15-detach":
            request(qmp, "device_del", id="disk0dev")
            time.sleep(2)
        else:
            raise ValueError(action)


def check_pci(buses, section):
    expected = {}
    for bus in buses:
        for d in bus["devices"]:
            address = f'{d["bus"]}.{d["slot"]}.{d["function"]}'
            ids = f'{d["id"]["vendor"]:04x}:{d["id"]["device"]:04x}'
            expected[address] = (d["class_info"]["class"], ids)
    rows = PCI.findall(section)
    observed = {bdf.decode(): (int(base+sub, 16), ids.decode()) for bdf, base, sub, ids, _ in rows}
    if not expected or len(rows) != len(expected) or observed != expected:
        raise ValueError(("PCI inventory differs from QMP", observed, expected))
    roles = {row[-1] for row in rows}
    if not {b"usb-controller", b"network", b"display", b"storage-controller"} <= roles:
        raise ValueError(("missing PCI role", roles))
    return len(rows)


def exercise(session, disk, output, work, setup, file_hash, normal, label, hub):
    path = output/label
    path.mkdir()
    folder = work/label
    folder.mkdir()
    disks = Disks(folder, path)
    ready = "H3 NATIVE PASS workers=0 auto-bind=no"
    driver = classes.DRIVER
    stages = [
        ("./h15hw list", [ready], "h15-audit"),
        ("./h15hw find network", ["H15_END pci=1 usb-interfaces=0 unresolved=0 auto-bind=no"]),
        ("./h15hw find disk", ["H15_END pci=0 usb-interfaces=2 unresolved=0 auto-bind=no"]),
        ("./h15hw select mouse", ["H15_NEXT ./h15hw scan 4"]),
        ("./h15hw select keyboard", ["H15_NEXT ./h15hw scan 3"]),
        ("! ./h15hw select disk && echo H15_AMBIGUOUS",
         ["H15_DENIED matches=2 unresolved=0", "H15_AMBIGUOUS"]),
        (f"./h15hw select disk {hub} 3", [f"H15_NEXT ./h15hw watch {hub} 3"]),
        ("! ./h15hw run 6 storage.capacity.v1 @disk@ && echo H15_WRONG_DEVICE",
         ["H11_DENIED driver or device", "H15_WRONG_DEVICE"]),
        ("sleep 2; ./h15hw find disk", ["H15_END pci=0 usb-interfaces=1 unresolved=0 auto-bind=no"], "h15-detach"),
        ("./h15hw select disk", [f"H15_SELECTED id=6 hub={hub} port=4 role=disk driver={driver} auto-bind=no"]),
        (f"./h15hw run 6 {driver} @disk@", [f"H11_CAPACITY block=512 bytes={classes.SIZES[1]}", ready], "h15-preflight"),
        ("cat /dev/usb/ctl; ps | grep 'h11|h15'", []),
    ]
    sections = session(disk, output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, (BUILD+" && echo H15_BUILT; "+HASHES, ["H15_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"), *stages], storage=disks)
    digest = file_hash(sections[-len(stages)-2], "h15hw")
    if digest != file_hash(normal, "h15hw"):
        raise ValueError("H15 binaries differ across boots")
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections+[normal]):
        raise ValueError("guest warning or crash")
    checks = sections[-len(stages):]
    count = check_pci(disks.pci, checks[0])
    rows = re.findall(rb"^H15_USB id=(\d+) hub=(\d+) port=(\d+) interface=0 vidpid=[0-9a-f:]+ "
                      rb"role=(\w+) candidate=([a-z.0-9]+)$", checks[0], re.M)
    want = [(3, 1, 1, "keyboard", "hid.report.v1"), (4, 1, 2, "mouse", "hid.report.v1"),
            (5, hub, 3, "disk", driver), (6, hub, 4, "disk", driver)]
    if rows != [tuple(str(x).encode() for x in row) for row in want]:
        raise ValueError(("USB inventory mismatch", rows))
    if f"H15_END pci={count} usb-interfaces=4 unresolved=0 auto-bind=no".encode() not in checks[0].splitlines():
        raise ValueError("unexpected USB inventory size")
    if any(b"H15_TOKEN " in checks[i] for i in (0, 1, 2, 5, 7, 8)) or b"H15_USB id=5 " in checks[8]:
        raise ValueError("unexpected token or stale device")
    if any(re.search(rb"^H(?:11_CAPACITY|8_READY|12_DATA|13_CONTENT)", s, re.M) for s in checks[:-2]):
        raise ValueError("I/O before explicit approval")
    if list(bulk(path/"disk0.pcap")):
        raise ValueError("discovery touched a bulk endpoint")
    retries = classes.audit(path/"disk1.pcap", classes.SIZES[1], 1)
    idle = checks[-1]
    speed = b"high maxpkt 512" if hub == 1 else b"super maxpkt 1024"
    if b"enabled bulk r speed "+speed not in idle or re.search(rb"\bh(?:11worker|15hw)\b", idle):
        raise ValueError("wrong speed or leftover worker")
    for address, n in ((3, 2), (4, 2), (5, 0), (6, 3)):
        if len(re.findall(rb"^ep%d\.\d+ enabled .* idle$" % address, idle, re.M)) != n:
            raise ValueError(("unexpected idle endpoint count", address))
    print("H15 PASS", label, "PCI functions", count, "USB roles", len(rows), "no bulk before approval", flush=True)
    return {"usb_h15hw": digest, "h15_"+label: {"pci": count, "usb": len(rows),
            "removed_disk_bulk_records": 0, "capacity": classes.SIZES[1], "initial_retries": retries}}


def run(session, overlay, raw, output, work, setup, file_hash, normal):
    results = {}
    for label, hub in (("inventory3", 2), ("inventory2", 1)):
        disk = overlay(work/(label+".qcow2"), raw, "raw")
        results.update(exercise(session, disk, output, work, setup, file_hash, normal, label, hub))
    return results
