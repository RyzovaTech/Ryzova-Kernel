#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise a single read-only foreground monitor across four native pc64 hotplugs."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h28"))
from guest_diagnostics import q, profiles, inventory, INIT

BUILD = "mk -f ../h29/mkfile h29usb && echo H29_BUILT; sha1sum -2 256 h29usb h7worker h11worker"
DEVICES = {
    "usb-kbd": "class-protocol capability=key-counts package=keys",
    "usb-serial": "vendor-protocol capability=unknown",
    "usb-tablet": "hid-protocol capability=unknown",
    "usb-mouse": "device-id capability=pointer-events package=qmouse",
}


class Hotplug:
    def __init__(self, output):
        self.output = output.resolve()

    def controllers(self):
        return ["-chardev", "null,id=unusedserial"]

    def exercise(self, request, qmp, wait, data, stdin, start, marker):
        def frame(kind, ports, event=None, reason=None):
            nonlocal start
            stop = wait(rb"^(?:H29_END|H29_PAUSED|H29_STOP|"+marker+rb")[^\n]*\n", start)
            lines = [line for line in data[start:stop].decode().splitlines() if line.startswith(("H29_", "H28_"))]
            start = stop
            if kind == "initial":
                if lines.pop(0) != "H29_WATCH mode=installed auto-bind=no commands=status,quit":
                    raise ValueError("wrong mode")
            expected = [f"H29_BEGIN kind={kind} ports={ports}"]
            if event:
                expected.append(f"H29_PORT event={event} hub=1 port=1")
            if reason:
                if (len(lines) != 5 or not lines[2].startswith("H28_DIAG slot=1 group=1 hub=1 port=1 interface=0 ")
                        or not lines[2].endswith(" reason="+reason) or not lines[3].startswith("H28_HELP ")):
                    raise ValueError(("wrong port or diagnosis", lines))
                del lines[2:4]
            hits = int(" package=" in (reason or ""))
            expected.append(f"H29_END events={int(bool(event))} candidates={hits} auto-bind=no")
            if lines != expected:
                raise ValueError((expected, lines))

        frame("initial", 0)
        for name, reason in DEVICES.items():
            print("QMP attach", name, "h2usb.0 port 1", flush=True)
            extra = {"chardev": "unusedserial", "always-plugged": True} if name == "usb-serial" else {}
            request(qmp, "device_add", driver=name, id=name, bus="h2usb.0", port="1",
                    pcap=str(self.output/(name+".pcap")), **extra)
            frame("change", 1, "attached", reason)
            stdin.write(b"status\r")
            frame("status", 1, "present", reason)
            print("QMP detach", name, flush=True)
            request(qmp, "device_del", id=name)
            frame("change", 0, "detached")
        self.finish(stdin)

    def finish(self, stdin):
        stdin.write(b"quit\r")


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    build = (BUILD, ["H29_BUILT"])
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        q.IDENTITY, *setup, build,
        ("! ./h29usb watch && ! ./h29usb watch hardware && echo H29_REFUSED", ["H29_REFUSED"])])
    if normal[-1].count(b"H29_DENIED") != 2 or b"H29_WATCH" in normal[-1]:
        raise ValueError("ordinary guest must refuse both modes")
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/"hotplug.qcow2", raw, "raw"), output, "auto3", [
        INIT, q.IDENTITY, *setup, pkgs[0], pkgs[5], pkgs[7], pkgs[11], build,
        ("./h29usb watch", ["H29_STOP quit", "H3 NATIVE PASS workers=0 auto-bind=no"], "h29-watch"),
        ("cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list", ["installed=3 auto-bind=no"])
    ], storage=Hotplug(output), timeout=260)
    if any(re.search(rb"^warning:|^.*: suicide:", block, re.M) for block in stages+normal):
        raise ValueError("guest warning or crash")
    if (re.search(rb"ticket=|approval=|H20_|H16_|START slot=|0627-0001|cafe-1008", stages[-2])
            or re.search(rb"\bh(?:7worker|11worker|29usb)\b", stages[-1])):
        raise ValueError("unexpected authority or process")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for binary in ("h29usb", "h7worker", "h11worker"):
        result[binary] = q.file_hash(stages[-3], binary)
        if q.file_hash(normal[-2], binary) != result[binary]:
            raise ValueError(("different builds", binary))
    result["control"] = {}
    for name in DEVICES:
        path = output/(name+".pcap")
        observations = path.read_bytes().count(bytes.fromhex(inventory.READS[0]))//2
        if observations < 2:
            raise ValueError(("missing paired reads", name))
        result["control"][name] = inventory.control(path, observations)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h29=True)
    print("PASS H29 four automatic attachments, status, removals, control traffic and normal-boot refusal")
