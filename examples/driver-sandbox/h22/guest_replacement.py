#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build pc64 and exercise replacement after a real broker exit on two USB layouts."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h21"))
import guest_recovery as previous
from guest_recovery import q, profiles, guest, bulk, READY, STALE

BUILD = "mk -f ../h22/mkfile h22usb h22fault"
HASHES = "sha1sum -2 256 h22usb h22fault h7worker h11worker"


class Replacement(profiles.Profiles):
    trial = 0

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

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def ticket(offset, slot, state="ready", prefix=""):
            hub, port = ordered[slot-1]
            row = (f"H16_STATE slot={slot} hub={hub} port={port} id=[0-9]+ driver=[^ ]+ op=[^ ]+ "
                   f"state={state} ticket=({prefix}[0-9-]+)")
            return expect(offset, slot, row)[1].decode()

        def grant(slot, current, prefix=""):
            role = {1: "keyboard", 2: "pointer"}.get(ordered[slot-1][1], "capacity")
            a = send(f"grant {slot} {current} {role}.v1")
            result = ticket(a, slot, "granted", prefix)
            done(a, slot)
            return result

        def stale(slot, old):
            a = send(f"run {slot} {old}")
            expect(a, slot, STALE)
            done(a, slot)

        def capacity(slot, token, index):
            a = send(f"run {slot} {token}")
            expect(a, slot, f"H16_SIZE slot={slot} block=512 bytes={guest.SIZES[index]}")
            done(a, slot)

        ordered = sorted((hub, port) for _, hub, port in self.ports)
        slots = {port: i for i, (_, port) in enumerate(ordered, 1)}
        keys, mouse, local, peer = [slots[p] for p in range(1, 5)]
        group = 2 if self.reverse else 1
        tokens = {i: ticket(start, i) for i in range(1, 5)}
        self.trial += 1
        if self.trial == 1:
            # Standard lab build. Live slots must never be replaceable.
            expect(send(f"replace {mouse}"), 0, f"DENIED replacement slot={mouse} unavailable")
            token = grant(mouse, tokens[mouse])
            a = send(f"revoke {mouse} {token}")
            ticket(a, mouse)
            done(a, mouse)
            expect(send("quit"), 0, "STOP ports=4 ok=1")
            return

        # The separate fault target exits the original port-2 process
        # after its first ACK. No reset or direct call into the supervisor.
        granted = {i: grant(i, tokens[i]) for i in (local, keys, peer, mouse)}
        pid = expect(start, 0, f"START slot={mouse} hub=[0-9]+ port=2 pid=([0-9]+)")[1].decode()
        expect(start, 0, f"H22_REAP slot={mouse} pid={pid} idle=1")
        expect(send(f"run {local} {granted[local]}"), 0, f"DENIED group={group} state=lost")
        expect(send(f"recover {group}"), 0, f"DENIED recovery group={group} unavailable")
        expect(send(f"replace {mouse}"), 0, f"DENIED replacement slot={mouse} check-vacancy")
        if self.reverse:
            capacity(peer, granted[peer], 1)
        else:
            expect(send(f"run {peer} {granted[peer]}"), 0, "DENIED group=1 state=lost")
        request(qmp, "device_del", id="usb-mouse")
        # Give usbd time to remove the old endpoint-zero entry. A slow
        # enumeration may refuse a request, never skip the vacancy check.
        for _ in range(8):
            time.sleep(0.5)
            a = send(f"replace {mouse}")
            m = expect(a, 0, f"(?:START slot={mouse} hub=[0-9]+ port=2 pid=([0-9]+)|"
                       f"DENIED replacement slot={mouse} check-vacancy)")
            if m[1]:
                break
        else:
            raise ValueError("no stable empty port")
        if m[1].decode() == pid:
            raise ValueError("expected different process in this run")
        expect(a, 0, f"H22_REPLACE slot={mouse} pid="+m[1].decode())
        expect(a, mouse, f"H16_WAIT slot={mouse} hub=[0-9]+ port=2")
        expect(a, 0, f"RECOVERY complete group={group}")
        for slot in ([local] if self.reverse else [local, peer, keys]):
            fresh = ticket(a, slot)
            stale(slot, granted[slot])
            granted[slot] = grant(slot, fresh)
        if list(bulk(self.output/"disk0.pcap")) or (not self.reverse and list(bulk(self.output/"disk1.pcap"))):
            raise ValueError("stale grant performed USB I/O")
        if not self.reverse:
            capacity(peer, granted[peer], 1)
        capacity(local, granted[local], 0)
        a = send(f"run {keys} {granted[keys]}")
        expect(a, keys, READY)
        request(qmp, "send-key", keys=[{"type": "qcode", "data": "a"}])
        expect(a, keys, f"H16_KEYBOARD slot={keys} interface=0 keys=1 modifiers=0 released=yes")
        done(a, keys)
        a = len(data)
        request(qmp, "device_add", driver="usb-mouse", id="newmouse", bus=self.buses[0], port="2",
                pcap=str((self.output/"replacement.pcap").resolve()))
        fresh = ticket(a, mouse, prefix="r-")
        token = grant(mouse, fresh, "r-")
        stale(mouse, granted[mouse])
        if list(profiles.interrupts(self.output/"replacement.pcap")):
            raise ValueError("old mouse grant opened input")
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        a = send(f"run {mouse} {token}")
        expect(a, mouse, READY)
        self.move(qmp, 5, -2)
        expect(a, mouse, f"H16_POINTER slot={mouse} interface=0 buttons=0 dx=5 dy=-2")
        ticket(a, mouse, prefix="r-")
        done(a, mouse)
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def replay(raw, output, work, setup, normal, label):
    path = output/label
    path.mkdir()
    fixture = Replacement(work, path, q.move, label)
    groups = 2 if fixture.reverse else 1
    accepted = [f"H19_PLAN ports=4 groups={groups} auto-bind=no", "H3 NATIVE PASS workers=0 auto-bind=no"]
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[pkgs[i] for i in (0, 5, 7)],
        (BUILD+" && echo H22_BUILT; "+HASHES, ["H22_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h22usb guard", accepted, "h22-guard"),
        ("./h22fault guard", accepted, "h22-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H22_UNLOCKED", ["H22_UNLOCKED"])
    ], storage=fixture)
    built, _, live, fault, idle = stages[-5:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h22usb", "h22fault", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    if re.search(rb"H22_TEST|OFFLINE|H22_REPLACE|H8_READY|H16_SIZE", live):
        raise ValueError("unexpected live replacement or I/O")
    for token, count in ((b"H22_TEST ", 1), (b"OFFLINE ", 1), (b"H22_REAP ", 1), (b"H22_REPLACE ", 1),
                         (b"RECOVERY complete ", 1), (b"START slot=", 5), (b"EXIT slot=", 4),
                         (b"H16_POINTER ", 1), (b"H16_KEYBOARD ", 1), (b"H16_SIZE ", 2),
                         (b"H8_READY ", 2), (STALE.encode(), 2 if groups == 2 else 4),
                         (b"H16_ABORT", 0), (b"H21_AUTO", 0)):
        if fault.count(token) != count:
            raise ValueError((token, count, fault.count(token)))
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|22usb|22fault)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    samples = {name: [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
               for name in ("usb-kbd", "usb-mouse", "replacement")}
    if samples != {"usb-kbd": ["0000040000000000", "0000000000000000"],
                   "usb-mouse": [], "replacement": ["0005fe00"]}:
        raise ValueError(("unexpected input", samples))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    print(label, "H22 PASS broker replacement, isolated grants, reattach and cleanup", flush=True)
    return dict(groups=groups, retries=retries, samples=samples, h22usb=q.file_hash(built, "h22usb"),
                h22fault=q.file_hash(built, "h22fault"))


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup,
        (previous.BUILD+" && echo H21_BUILT; "+previous.HASHES, ["H21_BUILT"]),
        (BUILD+" && ! ./h22usb scan && echo H22_SCAN_DENIED; ! ./h22usb guard && echo H22_GUARD_DENIED; "
         + HASHES, ["H22_SCAN_DENIED", "H22_GUARD_DENIED"])])
    if b"H19_SLOT" in normal[-1] or normal[-1].count(b"H19_DENIED") != 2:
        raise ValueError("ordinary guest must refuse both modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result["h22_"+label] = replay(raw, output, work, setup, normal[-1], label)
    for path in (output/"h21", work/"h21"):
        path.mkdir()
    result["h21_auto3"] = previous.replay(raw, output/"h21", work/"h21", setup, normal[-2], "auto3")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h22=True)
    print("PASS H22 replacement on two topologies and H21 mixed-speed regression")
