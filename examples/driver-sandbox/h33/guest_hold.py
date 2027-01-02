#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the guard with two disks, two HIDs and two different slot orders."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h24"))
from guest_isolation import q, profiles, guest, bulk, STALE

BUILD = "mk -f ../h33/mkfile h33usb"
HASHES = "sha1sum -2 256 h33usb h7worker h11worker"


class Guard(profiles.Profiles):
    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        def send(text):
            offset = len(data)
            line = text.encode()+b"\r"
            for i in range(0, len(line), 8):
                terminal.write(line[i:i+8])
                time.sleep(.03)
            return offset

        def expect(offset, slot, pattern):
            row = rb"H18\[%d\] " % slot + pattern.encode()
            end = wait(rb"^(?:"+row+b"|"+marker+rb")\r?\n", offset)
            match = re.search(b"^"+row+b"$", bytes(data[offset:end]).replace(b"\r", b""), re.M)
            if not match:
                raise ValueError(("guard ended early", pattern))
            return match

        def ticket(offset, slot, state="ready"):
            hub, port = ordered[slot-1]
            row = f"H16_STATE slot={slot} hub={hub} port={port} .* state={state} ticket=([0-9-]+)"
            return expect(offset, slot, row)[1].decode()

        def grant(slot, token):
            a = send(f"grant {slot} {token} capacity.v1")
            result = ticket(a, slot, "granted")
            expect(a, 0, f"DONE slot={slot}")
            return result

        def run(slot, token, pattern):
            a = send(f"run {slot} {token}")
            expect(a, slot, pattern)
            expect(a, 0, f"DONE slot={slot}")

        ordered = sorted((hub, port) for _, hub, port in self.ports)
        slots = {p: i for i, (_, p) in enumerate(ordered, 1)}
        tokens = {i: ticket(start, i) for i in range(1, 5)}
        local, peer = slots[3], slots[4]
        hub, port = ordered[local-1]
        expect(send("hold 127 127"), 0, "DENIED hold port outside this guard plan")
        blocked = grant(local, tokens[local])
        other = grant(peer, tokens[peer])
        a = send(f"hold {hub} {port}")
        expect(a, 0, f"H24_ISOLATED slot={local} pending=0")
        expect(a, 0, f"H33_HOLD hub={hub} port={port} slot={local}")
        expect(a, 0, f"H33_HELP Check health {local} and history {local}.*")
        expect(send(f"run {local} {blocked}"), 0, f"DENIED slot={local} isolated")
        run(peer, other, f"H16_SIZE slot={peer} block=512 bytes=34603008")
        if list(bulk(self.output/"disk0.pcap")):
            raise ValueError("held disk received bulk traffic")
        a = send(f"resume {local}")
        expect(a, 0, f"H24_CHECK slot={local}")
        fresh = ticket(a, local)
        expect(a, 0, f"H24_RESUMED slot={local} fresh-grant-required")
        expect(a, 0, f"DONE slot={local}")
        run(local, blocked, STALE)
        if list(bulk(self.output/"disk0.pcap")):
            raise ValueError("old grant reached disk after review")
        run(local, grant(local, fresh), f"H16_SIZE slot={local} block=512 bytes=16777216")
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        q.IDENTITY, *setup,
        (BUILD+" && ! ./h33usb guard && echo H33_DENIED; "+HASHES, ["H33_DENIED"])])
    if b"H19_DENIED" not in normal[-1] or b"START slot=" in normal[-1]:
        raise ValueError("ordinary boot accepted guard")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for binary in ("h33usb", "h7worker", "h11worker"):
        result[binary] = q.file_hash(normal[-1], binary)
    for label in ("auto2", "auto3"):
        path = output/label
        path.mkdir()
        fixture = Guard(work, path, q.move, label)
        groups = 2 if fixture.reverse else 1
        accepted = [f"H19_PLAN ports=4 groups={groups} auto-bind=no", "H3 NATIVE PASS workers=0 auto-bind=no"]
        pkgs = q.h4tests()
        stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
            ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
            q.IDENTITY, *setup, *[pkgs[i] for i in (0, 5, 7)],
            (BUILD+" && echo H33_BUILT; "+HASHES, ["H33_BUILT"]),
            ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
            ("./h33usb guard", accepted, "h24-guard"),
            ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[1237]'; ./h4pkg list && echo H33_UNLOCKED", ["H33_UNLOCKED"])
        ], storage=fixture)
        built, _, live, idle = stages[-4:]
        for binary in ("h33usb", "h7worker", "h11worker"):
            if q.file_hash(built, binary) != result[binary]:
                raise ValueError(("different builds", binary))
        if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+normal):
            raise ValueError("guest warning or crash")
        for token, count in ((b"H33_HOLD ", 1), (b"H24_ISOLATED ", 1), (b"H24_RESUMED ", 1),
                             (b"H16_SIZE ", 2), (b"START slot=", 4), (b"EXIT slot=", 4),
                             (b"OFFLINE ", 0), (b"RECOVERY begin", 0), (STALE.encode(), 1)):
            if live.count(token) != count:
                raise ValueError((token, live.count(token)))
        endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
        if (re.search(rb"\bh(?:7worker|11worker|33usb)\b", idle) or len(endpoints) != 10 or
                not all(ep.endswith(b" idle") for ep in endpoints)):
            raise ValueError("leftover process or endpoint")
        for name in ("usb-kbd", "usb-mouse"):
            if list(profiles.interrupts(path/(name+".pcap"))):
                raise ValueError("unexpected HID traffic")
        retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
        result[label] = dict(groups=groups, retries=retries)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h33=True)
    print("PASS H33 hold, peer progress, stale grant rejection, fresh review and cleanup on two layouts")
