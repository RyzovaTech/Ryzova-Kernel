#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check per-interface precedence on the H26 changing composite fixture."""
import re
from guest_match import q, profiles, BUILD, HASHES
from guest_composite import Bus


def verify(image, output, work, url, hashes):
    _, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    pkgs = q.h4tests()
    bus = Bus()
    end = "H27_END ports=1 groups=1 interfaces=3 candidates=2 auto-bind=no"
    match = ("./h27usb match", [end, "H3 NATIVE PASS workers=0 auto-bind=no"])
    exact = "direct.1.pointer.cafe-1008"
    commands = [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        q.IDENTITY, *setup, pkgs[0], pkgs[5], pkgs[7],
        (BUILD+" && echo H27_BUILT; "+HASHES, ["H27_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        match,
        ("! ./h27usb match && echo H27_CHANGE_REFUSED",
         ["H27_DENIED incomplete or changing inventory", "H27_CHANGE_REFUSED"]),
        ("sed 's/name motion/name direct/;s/match any/match cafe-1008/' ../h4/packages/motion.rzdrv "
         ">/tmp/direct.rzdrv && ./h4pkg install /tmp/direct.rzdrv "+exact, ["installed "+exact]),
        match,
        ("./h4pkg remove "+exact, ["removed "+exact]),
        match,
        ("cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list", ["installed=2 auto-bind=no"]),
    ]
    try:
        stages = q.session(q.overlay(work/"roles.qcow2", raw, "raw"), output, "auto3", commands, storage=bus)
    finally:
        if hasattr(bus, "device"):
            bus.device.close()
    built, _, first, denied, _, selected, _, last, idle = stages[-9:]
    if re.search(rb"H27_MATCH|H27_SKIP|H27_END", denied):
        raise ValueError("changed configuration published a partial match")
    for block, name, rule in [(first, "motion", "class-protocol"), (selected, "direct", "device-id"),
                              (last, "motion", "class-protocol")]:
        prefix = "slot=1 group=1 hub=1 port=1"
        rows = [s for s in block.decode().splitlines() if s.startswith("H27_")]
        if rows != [f"H27_SKIP {prefix} interface=0 reason=no-report",
                    f"H27_MATCH {prefix} interface=1 profile=keyboard.v1 package=keys capability=key-counts basis=class-protocol",
                    f"H27_MATCH {prefix} interface=2 profile=pointer.v1 package={name} capability=pointer-events basis={rule}",
                    end]:
            raise ValueError(("composite selection", rows))
    device = bus.device
    if device.reads != 8 or device.starts or device.switches or device.active or device.pending:
        raise ValueError(("unexpected USB traffic", device.reads, device.starts, device.switches))
    ep = re.findall(rb"^ep\d+\.[123] enabled interrupt r .*", idle, re.M)
    if len(ep) != 3 or any(not e.endswith(b" idle") for e in ep) or re.search(rb"\bh(?:7worker|11worker|27usb)\b", idle):
        raise ValueError("composite cleanup")
    return dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1],
                h27usb=q.file_hash(built, "h27usb"), reads=device.reads, starts=device.starts, switches=device.switches)


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h27=True)
    print("PASS H27 three interfaces, changed configuration, exact pointer and fallback without input")
