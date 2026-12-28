#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise automatic H25 holds with two real read deadlines per pc64 layout."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h24"))
import guest_isolation as previous
from guest_isolation import q, profiles, guest, bulk, READY, STALE

BUILD = "mk -f ../h25/mkfile h25usb"
HASHES = "sha1sum -2 256 h25usb h7worker h11worker"


class Containment(profiles.Profiles):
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

        def resume(slot, ready=True):
            a = send(f"resume {slot}")
            expect(a, 0, f"H24_CHECK slot={slot}")
            if not ready:
                expect(a, 0, f"H24_HELD slot={slot}")
                done(a, slot)
                return
            t = ticket(a, slot)
            expect(a, 0, f"H24_RESUMED slot={slot} fresh-grant-required")
            done(a, slot)
            return t

        def stale(slot, token):
            a = send(f"run {slot} {token}")
            expect(a, slot, STALE)
            done(a, slot)

        local_grant = grant(local, tokens[local], "capacity")
        peer_grant = grant(peer, tokens[peer], "capacity")
        old = grant(mouse, tokens[mouse], "pointer")
        a = send(f"run {mouse} {old}")
        expect(a, mouse, READY)
        b = send(f"run {peer} {peer_grant}")
        expect(b, peer, f"H16_SIZE slot={peer} block=512 bytes=34603008")
        done(b, peer)
        if b"H2_USB_TIMEOUT" in data[a:]:
            raise ValueError("peer did not finish before the first deadline")
        expect(a, mouse, "H2_USB_TIMEOUT")
        restored = ticket(a, mouse)
        done(a, mouse)
        events = ["attach", "usb-timeout", "abort", "review", "restored"]
        check_port(mouse, "timeouts=1 aborts=1 .*isolation=clear .*reason=none data_streak=1 "
                   "probe_streak=0 data_holds=0 probe_holds=0")
        history(events)

        def reconnect():
            a = len(data)
            request(qmp, "device_del", id="usb-mouse")
            expect(a, 0, f"RECOVERY complete group={group}")
            disk_ticket = ticket(a, local)
            a = len(data)
            request(qmp, "device_add", driver="usb-mouse", id="newmouse", bus=self.buses[0], port="2",
                    pcap=str((self.output/"replacement.pcap").resolve()))
            attached = ticket(a, mouse)
            if attached == restored:
                raise ValueError("attachment did not rotate the ticket")
            events.extend(["detach", "automatic", "complete", "attach"])
            return attached, disk_ticket

        # On USB 2 use up the same attachment's restart budget. On the
        # mixed layout carry the first strike across physical replacement.
        if not self.reverse:
            restored, disk_ticket = reconnect()
        second = grant(mouse, restored, "pointer")
        a = send(f"run {mouse} {second}")
        expect(a, mouse, READY)
        expect(a, mouse, "H2_USB_TIMEOUT")
        expect(a, 0, f"H25_ISOLATED slot={mouse} reason=data failures=2")
        done(a, mouse)
        events.extend(["usb-timeout", "abort", "data-hold"])
        expect(send(f"run {mouse} {second}"), 0, f"DENIED slot={mouse} isolated")
        if self.reverse:
            ticket(a, mouse, "blocked")
            resume(mouse, ready=False)
            events.extend(["blocked", "resume-refused"])
            attached, disk_ticket = reconnect()
        else:
            attached = ticket(a, mouse)
            events.extend(["review", "restored"])
        expect(send(f"grant {mouse} {attached} pointer.v1"), 0, f"DENIED slot={mouse} isolated")
        history(events)
        check_port(mouse, "binding=attached attaches=2 .*timeouts=2 aborts=2 .*isolation=held .*"
                   "reason=data data_streak=2 probe_streak=0 data_holds=1 probe_holds=0")

        # The group reopened, but its stale disk grant remains invalid.
        stale(local, local_grant)
        new = grant(local, disk_ticket, "capacity")
        if list(bulk(self.output/"disk0.pcap")):
            raise ValueError("stale grant sent data")
        b = send(f"run {local} {new}")
        expect(b, local, f"H16_SIZE slot={local} block=512 bytes=16777216")
        done(b, local)
        token = resume(mouse)
        if token in (attached, restored, old, second):
            raise ValueError("resume reused a previous ticket")
        stale(mouse, second)
        if any(k == b"C" for k, _ in profiles.interrupts(self.output/"replacement.pcap")):
            raise ValueError("mouse produced input before fresh grant")
        new = grant(mouse, token, "pointer")
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        a = send(f"run {mouse} {new}")
        expect(a, mouse, READY)
        self.move(qmp, 5, -2)
        expect(a, mouse, f"H16_POINTER slot={mouse} interface=0 buttons=0 dx=5 dy=-2")
        done(a, mouse)
        check_port(mouse, "successes=1 disconnects=1 .*isolation=clear .*reason=none data_streak=0 "
                   "probe_streak=0 data_holds=1 probe_holds=0")
        history(events+["resume"])
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def replay(raw, output, work, setup, normal, label):
    path = output/label
    path.mkdir()
    fixture = Containment(work, path, q.move, label)
    groups = 2 if fixture.reverse else 1
    accepted = [f"H19_PLAN ports=4 groups={groups} auto-bind=no", "H3 NATIVE PASS workers=0 auto-bind=no"]
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[pkgs[i] for i in (0, 5, 7)],
        (BUILD+" && echo H25_BUILT; "+HASHES, ["H25_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h25usb guard", accepted, "h25-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H25_UNLOCKED", ["H25_UNLOCKED"])
    ], storage=fixture)
    built, _, live, idle = stages[-4:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h25usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    for token, count in ((b"H2_USB_TIMEOUT", 2), (b"H16_ABORT ", 2), (b"H21_REVIEW ", 1 if groups == 2 else 2),
                         (b"RECOVERY complete ", 1), (b"START slot=", 4), (b"EXIT slot=", 4),
                         (b"H16_POINTER ", 1), (b"H16_SIZE ", 2), (b"H23_END ", 8),
                         (b"H8_READY ", 3), (STALE.encode(), 2), (b"OFFLINE ", 0), (b"H21_AUTO", 1),
                         (b"H24_CHECK ", groups), (b"H24_RESUMED ", 1), (b"H24_HELD ", groups-1),
                         (b"H24_ISOLATED ", 0), (b"H25_ISOLATED ", 1), (b" isolated", 2)):
        if live.count(token) != count:
            raise ValueError((token, count, live.count(token)))
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|25usb)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    samples = {name: [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
               for name in ("usb-kbd", "usb-mouse", "replacement")}
    if samples != {"usb-kbd": [], "usb-mouse": [], "replacement": ["0005fe00"]}:
        raise ValueError(("unexpected input", samples))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    print(label, "H25 PASS two deadlines, one automatic hold, peer progress, fresh grant and cleanup", flush=True)
    return dict(groups=groups, retries=retries, samples=samples, h25usb=q.file_hash(built, "h25usb"))


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup,
        (previous.BUILD+" && echo H24_BUILT; "+previous.HASHES, ["H24_BUILT"]),
        (BUILD+" && ! ./h25usb scan && echo H25_SCAN_DENIED; ! ./h25usb guard && echo H25_GUARD_DENIED; "
         + HASHES, ["H25_SCAN_DENIED", "H25_GUARD_DENIED"])])
    if b"H19_SLOT" in normal[-1] or normal[-1].count(b"H19_DENIED") != 2:
        raise ValueError("ordinary guest must refuse both modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result["h25_"+label] = replay(raw, output, work, setup, normal[-1], label)
    for path in (output/"h24", work/"h24"):
        path.mkdir()
    result["h24_auto3"] = previous.replay(raw, output/"h24", work/"h24", setup, normal[-2], "auto3")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h25=True)
    print("PASS H25 on two topologies and H24 mixed-speed regression")
