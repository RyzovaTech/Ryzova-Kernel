#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Distinguish a missing role, a different product and a generic package on one composite device."""
import re
from guest_diagnostics import q, profiles, BUILD, HASHES, INIT, ATTACH, check
from guest_composite import Bus


def rows(state):
    mode = "hardware" if state == "hardware" else "installed"
    key = "hardware-only capability=key-counts" if mode == "hardware" else "class-protocol capability=key-counts package=keys"
    ptr = {"hardware": "hardware-only", "empty": "no-package", "other": "different-id", "generic": "class-protocol"}[state]
    ptr += " capability=pointer-events"+(" package=motion" if state == "generic" else "")
    out = []
    for i, (family, cls, sub, proto, result) in enumerate([
            ("vendor", 255, 0, 0, "no-report capability=unknown"), ("hid", 3, 1, 1, key), ("hid", 3, 1, 2, ptr)]):
        out.append(f"H28_DIAG slot=1 group=1 hub=1 port=1 interface={i} family={family} class={cls} subclass={sub} "
                   f"protocol={proto} in=1 out=0 bulk=0 interrupt=1 iso=0 reason={result}")
    count = sum(" package=" in s for s in out)
    return out+[f"H28_END mode={mode} ports=1 groups=1 interfaces=3 candidates={count} auto-bind=no"]


def verify(image, output, work, url, hashes):
    _, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    pkgs = q.h4tests()
    bus = Bus()
    commands = [INIT, q.IDENTITY, *setup, pkgs[0], pkgs[5]]
    build = len(commands)
    commands.extend([(BUILD+" && echo H28_BUILT; "+HASHES, ["H28_BUILT"]), ATTACH])
    checks = {}

    def diagnose(state):
        checks[len(commands)] = state
        cmd = "./h28usb diagnose"+(" hardware" if state == "hardware" else "")
        commands.append((cmd, [rows(state)[-1], "H3 NATIVE PASS workers=0 auto-bind=no"]))

    diagnose("empty")
    changed = len(commands)
    commands.append(("! ./h28usb diagnose && echo H28_CHANGE_REFUSED",
                     ["H28_DENIED incomplete or changing inventory. Check connections and retry.",
                      "H28_CHANGE_REFUSED"]))
    commands.append(pkgs[11])
    diagnose("other")
    commands.append(pkgs[7])
    diagnose("generic")
    diagnose("hardware")
    commands.append(("cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list", ["installed=3 auto-bind=no"]))
    try:
        stages = q.session(q.overlay(work/"roles.qcow2", raw, "raw"), output, "auto3", commands, storage=bus)
    finally:
        if hasattr(bus, "device"):
            bus.device.close()
    if re.search(rb"H28_DIAG|H28_HELP|H28_END", stages[changed]):
        raise ValueError("changed configuration published a partial diagnosis")
    for index, state in checks.items():
        check(stages[index], rows(state))
    device = bus.device
    if device.reads != 10 or device.starts or device.switches or device.active or device.pending:
        raise ValueError(("unexpected USB traffic", device.reads, device.starts, device.switches))
    idle = stages[-1]
    ep = re.findall(rb"^ep\d+\.[123] enabled interrupt r .*", idle, re.M)
    if len(ep) != 3 or any(not e.endswith(b" idle") for e in ep) or re.search(rb"\bh(?:7worker|11worker|28usb)\b", idle):
        raise ValueError("composite cleanup")
    return dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1],
                h28usb=q.file_hash(stages[build], "h28usb"), reads=device.reads, starts=device.starts, switches=device.switches)


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h28=True)
    print("PASS H28 composite change refusal, role and ID gaps, generic fallback and hardware-only mode")
