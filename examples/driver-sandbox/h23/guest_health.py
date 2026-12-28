#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check H23 session diagnostics during real USB timeouts and hotplug in pc64."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h22"))
import guest_replacement as previous
from guest_replacement import q, profiles, guest, bulk, READY, STALE

BUILD = "mk -f ../h23/mkfile h23usb"
HASHES = "sha1sum -2 256 h23usb h7worker h11worker"


class Health(profiles.Profiles):
    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        def send(text):
            offset = len(data)
            line = text.encode()+b"\r"
            for i in range(0, len(line), 8):
                terminal.write(line[i:i+8])
                time.sleep(0.03)
            return offset

        def expect(offset, slot, pattern):
            row = rb"H18\[%d\] " % slot + pattern.encode()
            end = wait(rb"^(?:"+row+b"|"+marker+rb")\r?\n", offset)
            match = re.search(b"^"+row+b"$", bytes(data[offset:end]).replace(b"\r", b""), re.M)
            if not match:
                raise ValueError(("session ended early", pattern))
            return match

        def ticket(offset, slot, state="ready"):
            row = f"H16_STATE slot={slot} .* state={state} ticket=([0-9-]+)"
            return expect(offset, slot, row)[1].decode()

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def grant(slot, token, profile):
            a = send(f"grant {slot} {token} {profile}.v1")
            t = ticket(a, slot, "granted")
            done(a, slot)
            return t

        def snapshot(verb, slot=0):
            a = send(verb+(f" {slot}" if slot else ""))
            expect(a, 0, f"H23_END query={verb} slot={slot} retained=[0-9]+ overwritten=0 saturated=0")
            rows = [line[7:] for line in bytes(data[a:]).decode().splitlines()
                    if line.startswith("H18[0] H23_")]
            if any(re.search(r"ticket=|profile=|approval=|keys=|dx=|dy=", row) for row in rows):
                raise ValueError("private operation data in diagnostics")
            return rows

        def check_port(slot, pattern):
            rows = snapshot("health", slot)
            if len(rows) != 3 or not re.fullmatch(f"H23_PORT slot={slot} .*"+pattern, rows[0]):
                raise ValueError(("unexpected port snapshot", rows))

        def history(expected):
            rows = snapshot("history", mouse)
            if [row.split("event=")[-1] for row in rows[:-1]] != expected:
                raise ValueError(("unexpected history", rows))
            if any(f"group={group} " not in row for row in rows[:-1]):
                raise ValueError(("wrong group", rows))

        ordered = sorted((hub, port) for _, hub, port in self.ports)
        slots = {port: i for i, (_, port) in enumerate(ordered, 1)}
        mouse, local, peer = [slots[p] for p in (2, 3, 4)]
        group = 2 if self.reverse else 1
        tokens = {i: ticket(start, i) for i in range(1, 5)}
        if len(snapshot("health")) != 5+group:
            raise ValueError("missing port or group")
        history(["attach"])
        for dev in ("usb-mouse", "usb-kbd"):
            if list(profiles.interrupts(self.output/(dev+".pcap"))):
                raise ValueError("diagnostics started input")
        if any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0, 1)):
            raise ValueError("diagnostics started disk I/O")
        local_grant = grant(local, tokens[local], "capacity")
        peer_grant = grant(peer, tokens[peer], "capacity")
        old = grant(mouse, tokens[mouse], "pointer")
        a = send(f"run {mouse} {old}")
        expect(a, mouse, READY)
        check_port(mouse, "broker=busy binding=attached .*timeouts=0 aborts=0 .*")
        b = send(f"run {peer} {peer_grant}")
        expect(b, peer, "H16_SIZE slot=%d block=512 bytes=34603008" % peer)
        done(b, peer)
        if b"H2_USB_TIMEOUT" in data[a:]:
            raise ValueError("peer did not finish during pending input")
        # Leave the emulated mouse untouched until the actual 5 s deadline.
        expect(a, mouse, "H2_USB_TIMEOUT")
        expect(a, mouse, f"H16_ABORT slot={mouse}")
        fresh = ticket(a, mouse)
        done(a, mouse)
        expected = ["attach", "usb-timeout", "abort", "review", "restored"]
        history(expected)
        check_port(mouse, "broker=idle binding=attached .*timeouts=1 aborts=1 reviews=1 restored=1 blocks=0 successes=0 .*")
        b = send(f"run {mouse} {old}")
        expect(b, mouse, STALE)
        done(b, mouse)
        a = len(data)
        request(qmp, "device_del", id="usb-mouse")
        expect(a, 0, f"RECOVERY complete group={group}")
        check_port(mouse, "binding=waiting .*disconnects=1 losses=0 replacements=0")
        expected += ["detach", "automatic", "complete"]
        history(expected)
        b = send(f"run {local} {local_grant}")
        expect(b, local, STALE)
        done(b, local)
        new = grant(local, ticket(a, local), "capacity")
        if list(bulk(self.output/"disk0.pcap")):
            raise ValueError("stale grant performed a disk transfer")
        b = send(f"run {local} {new}")
        expect(b, local, "H16_SIZE slot=%d block=512 bytes=16777216" % local)
        done(b, local)
        a = len(data)
        request(qmp, "device_add", driver="usb-mouse", id="newmouse", bus=self.buses[0], port="2",
                pcap=str((self.output/"replacement.pcap").resolve()))
        attached = ticket(a, mouse)
        if attached == fresh:
            raise ValueError("ticket reused on reattachment")
        new = grant(mouse, attached, "pointer")
        history(expected+["attach"])
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        a = send(f"run {mouse} {new}")
        expect(a, mouse, READY)
        self.move(qmp, 5, -2)
        expect(a, mouse, f"H16_POINTER slot={mouse} interface=0 buttons=0 dx=5 dy=-2")
        done(a, mouse)
        check_port(mouse, "binding=attached attaches=2 .*timeouts=1 aborts=1 reviews=1 restored=1 "
                   "blocks=0 successes=1 disconnects=1 losses=0 replacements=0")
        history(expected+["attach"])
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def replay(raw, output, work, setup, normal, label):
    path = output/label
    path.mkdir()
    fixture = Health(work, path, q.move, label)
    groups = 2 if fixture.reverse else 1
    accepted = [f"H19_PLAN ports=4 groups={groups} auto-bind=no", "H3 NATIVE PASS workers=0 auto-bind=no"]
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[pkgs[i] for i in (0, 5, 7)],
        (BUILD+" && echo H23_BUILT; "+HASHES, ["H23_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h23usb guard", accepted, "h23-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H23_UNLOCKED", ["H23_UNLOCKED"])
    ], storage=fixture)
    built, _, live, idle = stages[-4:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h23usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    for token, count in ((b"H2_USB_TIMEOUT", 1), (b"H16_ABORT ", 1), (b"H21_REVIEW ", 1),
                         (b"RECOVERY complete ", 1), (b"START slot=", 4), (b"EXIT slot=", 4),
                         (b"H16_POINTER ", 1), (b"H16_SIZE ", 2), (b"H23_END ", 10),
                         (b"H8_READY ", 2), (STALE.encode(), 2), (b"OFFLINE ", 0), (b"H21_AUTO", 1)):
        if live.count(token) != count:
            raise ValueError((token, count, live.count(token)))
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|23usb)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    samples = {name: [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
               for name in ("usb-kbd", "usb-mouse", "replacement")}
    if samples != {"usb-kbd": [], "usb-mouse": [], "replacement": ["0005fe00"]}:
        raise ValueError(("unexpected input", samples))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    print(label, "H23 PASS health during input, deadline, peer I/O, detach, recovery and cleanup", flush=True)
    return dict(groups=groups, retries=retries, samples=samples, h23usb=q.file_hash(built, "h23usb"))


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup,
        (previous.BUILD+" && echo H22_BUILT; "+previous.HASHES, ["H22_BUILT"]),
        (BUILD+" && ! ./h23usb scan && echo H23_SCAN_DENIED; ! ./h23usb guard && echo H23_GUARD_DENIED; "
         + HASHES, ["H23_SCAN_DENIED", "H23_GUARD_DENIED"])])
    if b"H19_SLOT" in normal[-1] or normal[-1].count(b"H19_DENIED") != 2:
        raise ValueError("ordinary guest must refuse both modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result["h23_"+label] = replay(raw, output, work, setup, normal[-1], label)
    for path in (output/"h22", work/"h22"):
        path.mkdir()
    result["h22_auto3"] = previous.replay(raw, output/"h22", work/"h22", setup, normal[-2], "auto3")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h23=True)
    print("PASS H23 on two topologies and H22 mixed-speed regression")
