#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check automatic USB reliability warnings in the dedicated pc64 lab."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h30"))
from guest_history import q, profiles, inventory, INIT, ATTACH, DEVICES, Recording, STOP, journal

BUILD = ("mk -f ../h31/mkfile h31usb && echo H31_BUILT; sha1sum -2 256 h31usb h7worker h11worker", ["H31_BUILT"])


class Alerts(Recording):
    def finish(self, stdin):
        stdin.write(b"alerts\r")
        time.sleep(.2)
        super().finish(stdin)

    def attach(self, request, qmp):
        request(qmp, "device_add", driver="usb-mouse", id="drivercheck", bus="h2usb.0", port="2",
                pcap=str(self.output/"driver.pcap"))


def warnings(block, kind, coords, expected):
    lines = block.decode().splitlines()
    rows = [line for line in lines if line.startswith(("H31_ALERT ", "H31_ACTIVE "))]
    ends = [line for line in lines if line.startswith("H31_END ")]
    if (len(rows) != 2 or len(ends) != len(expected) or
            sum(line.startswith("H31_HELP ") for line in lines) != 2 or
            re.search(rb"ticket=|approval=|H20_|H16_|START slot=|0627-0001|cafe-1008|H31_LIMIT", block)):
        raise ValueError(("warning count or privacy", rows, ends))
    for row, tag in zip(rows, ["ALERT", "ACTIVE"]):
        match = re.fullmatch(f"H31_{tag} type={kind} {coords} span_ms="+r"(\d+)", row)
        if not match or not 0 < int(match[1]) < 60000:
            raise ValueError(("invalid time or location", row))
        if not lines[lines.index(row)+1].startswith("H31_HELP "):
            raise ValueError("missing guidance")
    for line, active in zip(ends, expected):
        if line != (f"H31_END query=alerts active={active} issued=1 skipped=0 "
                    "clock_resets=0 saturated=0 threshold=3 window_ms=60000"):
            raise ValueError(("query result", line))
    return lines[:lines.index(rows[0])]


def verify(image, output, work, url, hashes):
    # Only the separate rc producer changes files in the disposable guest.
    pause = ("echo test >h4-registry/.pending; {sleep 5; echo alerts; sleep 1; rm h4-registry/.pending; "
             "sleep 3; echo alerts; echo health; echo quit} | ./h31usb watch")
    modules = ("{sleep 2; for(i in 1 2 3){mv ../h20/pointer.rzmod ../h20/hidden; sleep 2; "
               "mv ../h20/hidden ../h20/pointer.rzmod; sleep 2}; echo alerts 1 2; echo health; "
               "echo quit} | ./h31usb watch")
    return exercise(image, output, work, url, hashes, BUILD, "h31usb", Alerts, pause, modules)[0]


def exercise(image, output, work, url, hashes, build, monitor, storage, pause, modules):
    """Replay the same H31 capture and admission checks for a later watch target."""
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        q.IDENTITY, *setup, build,
        (f"! ./{monitor} watch && ! ./{monitor} watch hardware && echo H31_REFUSED", ["H31_REFUSED"])])
    if normal[-1].count(b"H29_DENIED") != 2 or b"H31_READY" in normal[-1]:
        raise ValueError("ordinary boot accepted watch")
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/"alerts.qcow2", raw, "raw"), output, "auto3", [
        INIT, q.IDENTITY, *setup, pkgs[0], pkgs[5], pkgs[7], pkgs[11], build,
        (f"./{monitor} watch", STOP, "h29-watch"), (pause, STOP), ATTACH, (modules, STOP),
        ("cat /dev/usb/ctl; ps | grep 'h[1237]'; ./h4pkg list", ["installed=3 auto-bind=no"])
    ], storage=storage(output), timeout=320)
    built, hot, gap, _, driver, idle = stages[-6:]
    before = warnings(hot, "disconnects", "hub=1 port=1", [1])
    if before.count("H29_PORT event=detached hub=1 port=1") != 3 or not before[-1].startswith("H29_END "):
        raise ValueError("expected warning just after third complete removal frame")
    cycle = [("attached", 1, 1, "occupied"), ("detached", 1, 1, "vacant")]
    journal(hot, [("initial", 0, 0, "start")]+cycle*4, "attached=4 detached=4 changed=0 compatibility=0 pauses=0 resets=0")
    warnings(gap, "registry", "hub=0 port=0", [1, 0])
    if gap.count(b"H29_PAUSED") != 1 or b"kind=reset ports=0" not in gap or b"pauses=1 resets=1" not in gap:
        raise ValueError("missing registry recovery")
    before = warnings(driver, "driver", "hub=1 port=2", [1])
    if (sum("reason=module-unavailable" in line for line in before) != 3 or
            not before[-1].startswith("H29_END ") or b"compatibility=6 pauses=0" not in driver):
        raise ValueError("module loss or restoration missing")
    if (re.search(rb"\bh(?:7worker|11worker|31usb|32usb|33usb)\b", idle) or
            any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+normal)):
        raise ValueError("guest warning or lingering process")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for binary in (monitor, "h7worker", "h11worker"):
        result[binary] = q.file_hash(built, binary)
        if q.file_hash(normal[-2], binary) != result[binary]:
            raise ValueError(("different builds", binary))
    result["control"] = {}
    for name in [*DEVICES, "driver"]:
        path = output/(name+".pcap")
        count = path.read_bytes().count(bytes.fromhex(inventory.READS[0]))//2
        if count < (7 if name == "driver" else 2):
            raise ValueError("insufficient control observations")
        result["control"][name] = inventory.control(path, count)
    return result, hot, gap, driver


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h31=True)
    print("PASS H31 disconnects, registry recovery, module instability, control-only traffic and boot refusal")
