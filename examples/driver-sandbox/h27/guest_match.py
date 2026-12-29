#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run the H27 advisory matcher on USB 2 and mixed USB 2/3 pc64 guests."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h26"))
import guest_inventory as inventory
from guest_inventory import q, profiles, guest

BUILD = "mk -f ../h27/mkfile h27usb"
HASHES = "sha1sum -2 256 h27usb h7worker h11worker"
REFUSE = ("! ./h27usb match && echo H27_REFUSED", ["H27_DENIED registry missing, busy or invalid", "H27_REFUSED"])


def expected(mixed, state):
    ports = [(1, 2), (2, 3), (3, 1), (4, 4)] if mixed else [(1, 1), (1, 4), (3, 2), (3, 3)]
    rows = []
    count = 0
    for slot, (hub, port) in enumerate(ports, 1):
        group = 2 if not mixed and slot > 2 else 1
        fields = f"slot={slot} group={group} hub={hub} port={port} interface=0"
        skip = None
        if port >= 3:
            result = "capacity.v1 package=builtin capability=read-capacity basis=builtin"
        elif port == 2 and not mixed:
            skip = "no-driver"
        elif state == "empty":
            skip = "no-package"
        elif port == 1:
            result = "keyboard.v1 package=keys capability=key-counts basis=class-protocol"
        elif state == "missing":
            skip = "module-unavailable"
        elif state == "exact":
            result = "pointer.v1 package=qmouse capability=pointer-events basis=device-id"
        else:
            result = "pointer.v1 package=motion capability=pointer-events basis=class-protocol"
        if skip:
            rows.append(f"H27_SKIP {fields} reason={skip}")
        else:
            rows.append(f"H27_MATCH {fields} profile={result}")
            count += 1
    return rows+[f"H27_END ports=4 groups={group} interfaces=4 candidates={count} auto-bind=no"]


def replay(raw, output, work, setup, normal, label):
    path = (output/label).resolve()
    path.mkdir()
    mixed = label == "auto3"
    fixture = (inventory.Mixed if mixed else inventory.Adapter)(work, path, q.move, label)
    pkgs = q.h4tests()
    commands = [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, (BUILD+" && echo H27_BUILT; "+HASHES, ["H27_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h27usb inspect", [inventory.rows(label)[-1]]), REFUSE, pkgs[0],
    ]
    build = len(commands)-5
    checks = {}

    def match(state):
        checks[len(commands)] = state
        commands.append(("./h27usb match", [expected(mixed, state)[-1], "H3 NATIVE PASS workers=0 auto-bind=no"]))

    match("empty")
    commands.extend([pkgs[5], pkgs[7]])
    match("class")
    commands.append(pkgs[11])
    match("exact")
    commands.append(pkgs[14])
    match("class")
    commands.extend([pkgs[16], REFUSE, pkgs[18]])
    if mixed:
        commands.append(("mv ../h20/pointer.rzmod ../h20/hidden && echo H27_HIDDEN", ["H27_HIDDEN"]))
        match("missing")
        commands.extend([("mv ../h20/hidden ../h20/pointer.rzmod && echo H27_RESTORED", ["H27_RESTORED"]), pkgs[11]])
        match("exact")
        commands.append(("./h27usb guard", ["H19_PLAN ports=4 groups=1 auto-bind=no", "H18[0] STOP ports=4 ok=1"],
                         "h25-guard"))
    commands.append(("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H27_UNLOCKED",
                     ["H27_UNLOCKED"]))
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, commands, storage=fixture)
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h27usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(stages[build], binary):
            raise ValueError(("different builds", binary))
    for i, state in checks.items():
        found = [s for s in stages[i].decode().splitlines() if s.startswith("H27_")]
        if found != expected(mixed, state) or re.search(rb"ticket=|approval=|H20_|H16_|START slot=", stages[i]):
            raise ValueError(("unexpected match", state, found))
    for i, command in enumerate(commands):
        if command == REFUSE and re.search(rb"H27_MATCH|H27_SKIP|H27_END", stages[i]):
            raise ValueError("partial results from invalid registry")
    folder = path/"before" if mixed else path
    counts = {p.name: inventory.control(p, len(checks)+1) for p in sorted(folder.glob("*.pcap"))}
    if len(counts) != 4:
        raise ValueError("incomplete captures")
    idle = stages[-1]
    ep = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if len(ep) != (10 if mixed else 11) or not all(e.endswith(b" idle") for e in ep) or re.search(
            rb"\bh(?:7worker|11worker|27usb)\b", idle):
        raise ValueError("guest cleanup")
    result = dict(h27usb=q.file_hash(stages[build], "h27usb"), control=counts, states=list(checks.values()))
    if mixed:
        live = stages[-2]
        for marker, count in ((b"H25_ISOLATED ", 1), (b"H2_USB_TIMEOUT", 2), (b"H24_RESUMED ", 1),
                              (b"H16_SIZE ", 2), (b"H16_POINTER ", 1), (b"EXIT slot=", 4)):
            if live.count(marker) != count:
                raise ValueError((marker, count))
        for row in (b"H20_CAP slot=1 profile=pointer.v1 interface=0 package=qmouse.1.pointer.0627-0001",
                    b"H20_CAP slot=3 profile=keyboard.v1 interface=0 package=keys.1.keyboard.any"):
            if row not in live:
                raise ValueError("guard chose a different package")
        result["retries"] = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
        result["samples"] = {name: [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
                             for name in ("usb-kbd", "usb-mouse", "replacement")}
        if result["samples"] != {"usb-kbd": [], "usb-mouse": [], "replacement": ["0005fe00"]}:
            raise ValueError("unexpected input")
    print(label, "PASS advisory matches, control traffic, release and cleanup", flush=True)
    return result


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup, (BUILD+" && echo H27_BUILT; "+HASHES, ["H27_BUILT"]),
        ("! ./h27usb match && ! ./h27usb inspect && ! ./h27usb scan && ! ./h27usb guard && echo H27_DENIED_ALL",
         ["H27_DENIED_ALL"])])
    if re.search(rb"H19_SLOT|H26_DEVICE|H27_MATCH|H27_END", normal[-1]) or normal[-1].count(b"H19_DENIED") != 4:
        raise ValueError("ordinary guest must refuse all modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result[label] = replay(raw, output, work, setup, normal[-2], label)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h27=True)
    print("PASS H27 package selection and mixed-speed guard agreement")
