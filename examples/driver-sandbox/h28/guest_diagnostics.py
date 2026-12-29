#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check hardware-only and installed diagnoses against H26 and H27 on native pc64."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h27"))
from guest_match import q, profiles, guest, inventory, expected

BUILD = "mk -f ../h28/mkfile h28usb"
HASHES = "sha1sum -2 256 h28usb h7worker h11worker"
REFUSE = ("! ./h28usb diagnose && echo H28_REFUSED",
          ["H28_DENIED registry missing, busy or invalid. Use diagnose hardware for descriptors only.", "H28_REFUSED"])
INIT = ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", [])
ATTACH = ("sleep 3; cat /dev/usb/ctl", [], "h11-attach")


def output_rows(label, state):
    hardware = state == "hardware"
    inv = inventory.rows(label)
    matches = expected(label == "auto3", state)
    rows = []
    for slot, match in enumerate(matches[:-1]):
        device, interface = inv[2*slot:2*slot+2]
        coords = device.split(" ", 1)[1].split(" interfaces=")[0]
        fields = interface.split(" interface=")[1]
        if "candidate=none" in device:
            info = "vendor-protocol capability=unknown"
        else:
            cap = ("read-capacity" if "family=storage" in fields else
                   "key-counts" if "protocol=1 " in fields else "pointer-events")
            if hardware:
                info = "hardware-only capability="+cap
            elif " reason=" in match:
                info = match.split(" reason=")[1]+" capability="+cap
            else:
                info = match.split(" basis=")[1]+" capability="+cap+" package="+match.split(" package=")[1].split()[0]
        rows.append(f"H28_DIAG {coords} interface={fields} reason={info}")
    mode = "hardware" if hardware else "installed"
    count = 0 if hardware else sum(" package=" in row for row in rows)
    groups = 2 if label == "auto2" else 1
    return rows+[f"H28_END mode={mode} ports=4 groups={groups} interfaces=4 candidates={count} auto-bind=no"]


def check(block, want):
    lines = [s for s in block.decode().splitlines() if s.startswith("H28_")]
    if (lines[::2] != want or len(lines) != 2*len(want)-1 or
            any(not s.startswith("H28_HELP ") or len(s) < 30 for s in lines[1::2]) or
            re.search(rb"ticket=|approval=|H20_|H16_|START slot=|0627-0001|cafe-1008", block)):
        raise ValueError(("unexpected diagnosis", lines))


def replay(raw, output, work, setup, normal, label):
    path = (output/label).resolve()
    path.mkdir()
    mixed = label == "auto3"
    fixture = (inventory.Mixed if mixed else inventory.Adapter)(work, path, q.move, label)
    pkgs = q.h4tests()
    commands = [INIT, *setup]
    build = len(commands)
    commands.extend([(BUILD+" && echo H28_BUILT; "+HASHES, ["H28_BUILT"]), ATTACH,
                     ("./h28usb inspect", [inventory.rows(label)[-1]]), REFUSE])
    checks = {}

    def diagnose(state):
        checks[len(commands)] = state
        cmd = "./h28usb diagnose"+(" hardware" if state == "hardware" else "")
        commands.append((cmd, [output_rows(label, state)[-1], "H3 NATIVE PASS workers=0 auto-bind=no"]))

    diagnose("hardware")
    commands.append(pkgs[0])
    diagnose("empty")
    commands.extend([pkgs[5], pkgs[7]])
    diagnose("class")
    commands.append(pkgs[11])
    diagnose("exact")
    compare = len(commands)
    commands.append(("./h28usb match", [expected(mixed, "exact")[-1]]))
    commands.extend([pkgs[16], REFUSE])
    diagnose("hardware")
    # The exact pointer package stays installed for the subsequent guard.
    commands.append(("rm h4-registry/.pending && ./h4pkg list", ["installed=3 auto-bind=no"]))
    if mixed:
        commands.append(("mv ../h20/pointer.rzmod ../h20/hidden && echo H28_HIDDEN", ["H28_HIDDEN"]))
        diagnose("missing")
        commands.append(("mv ../h20/hidden ../h20/pointer.rzmod && echo H28_RESTORED", ["H28_RESTORED"]))
        diagnose("exact")
        commands.append(("./h28usb guard", ["H19_PLAN ports=4 groups=1 auto-bind=no", "H18[0] STOP ports=4 ok=1"],
                         "h25-guard"))
    commands.append(("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H28_UNLOCKED",
                     ["H28_UNLOCKED"]))
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, commands, storage=fixture)
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h28usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(stages[build], binary):
            raise ValueError(("different builds", binary))
    for i, state in checks.items():
        check(stages[i], output_rows(label, state))
    if [s for s in stages[compare].decode().splitlines() if s.startswith("H27_")] != expected(mixed, "exact"):
        raise ValueError("H27 mismatch")
    for i, command in enumerate(commands):
        if command == REFUSE and re.search(rb"H28_DIAG|H28_HELP|H28_END", stages[i]):
            raise ValueError("partial diagnosis from invalid registry")
    folder = path/"before" if mixed else path
    counts = {p.name: inventory.control(p, len(checks)+2) for p in sorted(folder.glob("*.pcap"))}
    if len(counts) != 4:
        raise ValueError("incomplete captures")
    idle = stages[-1]
    ep = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if len(ep) != (10 if mixed else 11) or not all(e.endswith(b" idle") for e in ep) or re.search(
            rb"\bh(?:7worker|11worker|28usb)\b", idle):
        raise ValueError("guest cleanup")
    result = dict(h28usb=q.file_hash(stages[build], "h28usb"), control=counts, states=list(checks.values()))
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
    print(label, "PASS diagnostics, control traffic, release and cleanup", flush=True)
    return result


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    modes = ("diagnose", "diagnose hardware", "match", "inspect", "scan", "guard")
    refuse = " && ".join("! ./h28usb "+name for name in modes)
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup, (BUILD+" && echo H28_BUILT; "+HASHES, ["H28_BUILT"]),
        (refuse+" && echo H28_DENIED_ALL", ["H28_DENIED_ALL"])])
    if re.search(rb"H19_SLOT|H26_DEVICE|H27_MATCH|H28_DIAG|H28_END", normal[-1]) or normal[-1].count(b"H19_DENIED") != 6:
        raise ValueError("ordinary guest must refuse all modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result[label] = replay(raw, output, work, setup, normal[-2], label)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h28=True)
    print("PASS H28 hardware and installed diagnostics, match and mixed-speed guard agreement")
