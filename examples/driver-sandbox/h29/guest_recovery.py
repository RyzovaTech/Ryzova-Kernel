#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Change a descriptor and then the installed driver set while pc64 is watching."""
import re
from guest_watch import q, profiles, BUILD, INIT
from guest_diagnostics import ATTACH
from guest_composite import Bus
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from h28.guest_roles import rows


def check(block, mode, changes):
    lines = [s for s in block.decode().splitlines() if s.startswith(("H28_", "H29_"))]
    expected = [f"H29_WATCH mode={mode} auto-bind=no commands=status,quit"]
    for kind, event, state in changes:
        if kind == "pause":
            expected.append("H29_PAUSED reason=descriptors retry=auto")
            continue
        diag = rows(state)[:-1]
        hits = sum(" package=" in s for s in diag)
        expected.extend([f"H29_BEGIN kind={kind} ports=1", f"H29_PORT event={event} hub=1 port=1"])
        expected.extend(diag)
        expected.append(f"H29_END events=1 candidates={hits} auto-bind=no")
    expected.append("H29_STOP quit")
    if ([s for s in lines if not s.startswith("H28_HELP ")] != expected or
            sum(s.startswith("H28_HELP ") for s in lines) != sum(s.startswith("H28_DIAG ") for s in expected)):
        raise ValueError(("unexpected sequence", lines))
    if re.search(rb"ticket=|approval=|H20_|H16_|START slot=|0627-0001|cafe-1008", block):
        raise ValueError("unexpected authority")


def verify(image, output, work, url, hashes):
    _, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    pkgs = q.h4tests()
    bus = Bus()
    # The rc input producer installs a reviewed fixture outside the monitor.
    # Only quit reaches the watcher. Both transitions must be automatic.
    install = pkgs[7][0].split(" && ")[0]
    commands = [INIT, q.IDENTITY, *setup, (BUILD, ["H29_BUILT"]), ATTACH,
                ("{sleep 5; echo quit} | ./h29usb watch hardware",
                 ["H29_STOP quit", "H3 NATIVE PASS workers=0 auto-bind=no"]),
                pkgs[0], pkgs[5],
                ("{sleep 3; "+install+" >/tmp/pkg.log; sleep 3; echo quit} | ./h29usb watch",
                 ["H29_STOP quit", "H3 NATIVE PASS workers=0 auto-bind=no"]),
                ("cat /tmp/pkg.log; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list",
                 ["installed motion.1.pointer.any", "installed=2 auto-bind=no"])]
    try:
        stages = q.session(q.overlay(work/"recovery.qcow2", raw, "raw"), output, "auto3", commands, storage=bus)
    finally:
        if hasattr(bus, "device"):
            bus.device.close()
    check(stages[-5], "hardware", [("initial", "present", "hardware"),
                                   ("pause", None, None), ("reset", "present", "hardware")])
    check(stages[-2], "installed", [("initial", "present", "empty"),
                                    ("change", "compatibility", "generic")])
    dev = bus.device
    if dev.reads < 10 or dev.reads % 2 or dev.starts or dev.switches or dev.active or dev.pending:
        raise ValueError(("unexpected USB traffic", dev.reads, dev.starts, dev.switches))
    ep = re.findall(rb"^ep\d+\.[123] enabled interrupt r .*", stages[-1], re.M)
    if (len(ep) != 3 or any(not e.endswith(b" idle") for e in ep)
            or re.search(rb"\bh(?:7worker|11worker|29usb)\b", stages[-1])
            or any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages)):
        raise ValueError("guest cleanup or build")
    return dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1],
                h29usb=q.file_hash(stages[-7], "h29usb"), reads=dev.reads, starts=dev.starts, switches=dev.switches)


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h29=True)
    print("PASS H29 composite descriptor gap, automatic recovery and live package installation")
