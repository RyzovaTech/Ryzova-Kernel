#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check H30 event ordering, USB captures, failed reads and candidate changes on native pc64."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h29"))
from guest_watch import q, profiles, inventory, INIT, DEVICES, Hotplug
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from h29.guest_recovery import ATTACH, Bus, check

BUILD = ("mk -f ../h30/mkfile h30usb && echo H30_BUILT; sha1sum -2 256 h30usb h7worker h11worker", ["H30_BUILT"])
STOP = ["H29_STOP quit", "H3 NATIVE PASS workers=0 auto-bind=no"]


class Recording(Hotplug):
    def finish(self, stdin):
        for part in (b"history\r", b"health\r", b"quit\r"):
            stdin.write(part)
            time.sleep(.2)


def journal(block, expected, totals):
    text = block.decode()
    rows = re.findall(r"^H30_EVENT seq=(\d+) ms=(\d+) event=(\S+) hub=(\d+) port=(\d+) reason=(\S+)", text, re.M)
    if [(ev, int(h), int(p), why) for _, _, ev, h, p, why in rows] != expected:
        raise ValueError(("event sequence", rows))
    times = [int(row[1]) for row in rows]
    if ([int(row[0]) for row in rows] != list(range(1, len(expected)+1))
            or times != sorted(times) or times[-1] <= times[0]):
        raise ValueError(("event order or elapsed time", rows))
    if (totals not in text or text.count("H30_END ") != 2 or
            f"H30_END query=history shown={len(rows)} retained={len(rows)} overwritten=0 saturated=0" not in text
            or "H30_END query=health shown=2" not in text
            or re.search(r"ticket=|approval=|H20_|H16_|START slot=|0627-0001|cafe-1008", text)):
        raise ValueError("incomplete history, totals or unexpected authority")
    return [s for s in text.splitlines() if s.startswith("H30_IF ")]


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        q.IDENTITY, *setup, BUILD,
        ("! ./h30usb watch && ! ./h30usb watch hardware && echo H30_REFUSED", ["H30_REFUSED"])])
    if normal[-1].count(b"H29_DENIED") != 2 or b"H30_READY" in normal[-1]:
        raise ValueError("ordinary guest did not refuse both modes")
    pkgs = q.h4tests()
    hot = q.session(q.overlay(work/"hotplug.qcow2", raw, "raw"), output, "auto3", [
        INIT, q.IDENTITY, *setup, pkgs[0], pkgs[5], pkgs[7], pkgs[11], BUILD,
        ("./h30usb watch", STOP, "h29-watch"),
        ("cat /dev/usb/ctl; ps | grep 'h[1237]'; ./h4pkg list", ["installed=3 auto-bind=no"])
    ], storage=Recording(output), timeout=260)
    start = ("initial", 0, 0, "start")
    present = ("present", 1, 1, "baseline")
    cycle = [("attached", 1, 1, "occupied"), ("detached", 1, 1, "vacant")]
    rows = journal(hot[-2], [start]+cycle*4, "attached=4 detached=4 changed=0 compatibility=0 pauses=0 resets=0")
    expected = []
    for i, reason in enumerate(DEVICES.values(), 1):
        role = reason.split()[0]
        package = reason.split(" package=")[1] if " package=" in reason else "-"
        changed = int(package != "-")
        expected += [f"H30_IF seq={i*2} interface=0 before=- previous=- after={role} package={package} selection_changed={changed}",
                     f"H30_IF seq={i*2+1} interface=0 before={role} previous={package} after=- package=- selection_changed={changed}"]
    if rows != expected:
        raise ValueError(("stale interface records", rows))

    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    result["control"] = {}
    for name in DEVICES:
        path = output/(name+".pcap")
        result["control"][name] = inventory.control(path, 2)

    folder = output/"recovery"
    folder.mkdir()
    bus = Bus()
    install = pkgs[7][0].split(" && ")[0]
    query = "echo history; echo health; echo quit"
    try:
        live = q.session(q.overlay(work/"roles.qcow2", raw, "raw"), folder, "auto3", [
            INIT, q.IDENTITY, *setup, BUILD, ATTACH,
            ("{sleep 5; "+query+"} | ./h30usb watch hardware", STOP),
            pkgs[0], pkgs[5],
            ("{sleep 3; "+install+" >/tmp/pkg.log; sleep 3; "+query+"} | ./h30usb watch", STOP),
            ("cat /tmp/pkg.log; cat /dev/usb/ctl; ps | grep 'h[1237]'; ./h4pkg list",
             ["installed motion.1.pointer.any", "installed=2 auto-bind=no"])], storage=bus, timeout=260)
    finally:
        if hasattr(bus, "device"):
            bus.device.close()
    check(live[-5], "hardware", [("initial", "present", "hardware"),
                                  ("pause", None, None), ("reset", "present", "hardware")])
    check(live[-2], "installed", [("initial", "present", "empty"), ("change", "compatibility", "generic")])
    hw = journal(live[-5], [start, present, ("paused", 0, 0, "descriptors"), ("reset", 0, 0, "recovered"), present],
                 "failures=1 streak=0 longest=1 inventory=0 roots=0 descriptors=1 registry=0")
    roles = journal(live[-2], [start, present, ("compatibility", 1, 1, "driver")],
                    "attached=0 detached=0 changed=0 compatibility=1 pauses=0 resets=0")
    if (len(hw) != 6 or any("package=- selection_changed=0" not in row for row in hw)
            or len(roles) != 6 or not roles[-1].endswith("before=no-package previous=- after=class-protocol package=motion selection_changed=1")):
        raise ValueError(("wrong retained composite records", hw, roles))
    dev = bus.device
    if dev.reads < 10 or dev.reads % 2 or dev.starts or dev.switches or dev.active or dev.pending:
        raise ValueError("unexpected composite activity")
    result["composite_reads"] = dev.reads
    ep = re.findall(rb"^ep\d+\.[123] enabled interrupt r .*", live[-1], re.M)
    if (len(ep) != 3 or any(not e.endswith(b" idle") for e in ep)
            or any(re.search(rb"\bh(?:7worker|11worker|30usb)\b", s) for s in (hot[-1], live[-1]))
            or any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in normal+hot+live)):
        raise ValueError("guest build or cleanup")
    for binary in ("h30usb", "h7worker", "h11worker"):
        result[binary] = q.file_hash(hot[-3], binary)
        if any(q.file_hash(stage, binary) != result[binary] for stage in (normal[-2], live[-7])):
            raise ValueError(("different builds", binary))
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h30=True)
    print("PASS H30 automatic hotplug history, elapsed time, descriptor gap, live package change and boot refusal")
