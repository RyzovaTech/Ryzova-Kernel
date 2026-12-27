#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run H21 abort, unplug and reattachment checks on two pc64 USB layouts."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h20"))
import guest_profiles as profiles
import guest
import qemu_guest as q
from blocktrace import bulk
from scheduling import READY, STALE

BUILD = "mk -f ../h21/mkfile h21usb h21fault"
HASHES = "sha1sum -2 256 h21usb h21fault h7worker h11worker"


class Recovery(profiles.Profiles):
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
                raise ValueError(("H21 session ended early", pattern))
            return match

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def ready(offset, slot, state="ready"):
            hub, port = ordered[slot-1]
            driver = "hid.report.v1 op=sample" if port <= 2 else "storage.capacity.v1 op=size"
            return expect(offset, slot, f"H16_STATE slot={slot} hub={hub} port={port} id=[0-9]+ "
                          + "driver="+re.escape(driver)+f" state={state} ticket=([0-9-]+)")[1].decode()

        def grant(slot, ticket):
            role = {1: "keyboard", 2: "pointer"}.get(ordered[slot-1][1], "capacity")
            offset = send(f"grant {slot} {ticket} {role}.v1")
            token = ready(offset, slot, "granted")
            done(offset, slot)
            return token

        def stale(slot, ticket):
            offset = send(f"run {slot} {ticket}")
            expect(offset, slot, STALE)
            done(offset, slot)

        def no_bulk():
            if any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0, 1)):
                raise ValueError("unexpected disk traffic before fresh dispatch")

        def move(ticket, dx, dy, fault=False):
            offset = send(f"run {mouse} {ticket}")
            expect(offset, mouse, READY)
            self.move(qmp, dx, dy)
            if fault:
                expect(offset, mouse, f"H16_ABORT slot={mouse}")
                expect(offset, mouse, f"H21_REVIEW slot={mouse} reason=abort remaining=0")
            else:
                expect(offset, mouse, f"H16_POINTER slot={mouse} interface=0 buttons=0 dx={dx} dy={dy}")
            new = ready(offset, mouse)
            done(offset, mouse)
            if new == ticket or (fault and b"H16_POINTER" in data[offset:]):
                raise ValueError("stale approval or uncommitted output")
            return new

        ordered = sorted((hub, port) for _, hub, port in self.ports)
        slots = {port: i for i, (_, port) in enumerate(ordered, 1)}
        keys, mouse, local, peer = [slots[p] for p in range(1, 5)]
        tokens = {i: ready(start, i) for i in range(1, 5)}
        self.trial += 1
        if self.trial == 1:
            # Only the fault target asks the first HID worker to exit.
            other = grant(local, tokens[local])
            permit = grant(mouse, tokens[mouse])
            fresh = move(permit, 8, 3, fault=True)
            stale(mouse, permit)
            if len(list(profiles.interrupts(self.output/"usb-mouse.pcap"))) == 0:
                raise ValueError("expected a real emulated input transfer")
            offset = send(f"revoke {local} {other}")
            ready(offset, local)
            done(offset, local)
            no_bulk()
            move(grant(mouse, fresh), -4, 3)
            expect(send("quit"), 0, "STOP ports=4 ok=1")
            return

        # Ordinary binary. Approve every port, then remove an idle device.
        # The guard must progress without any manual recover command.
        tickets = {i: grant(i, token) for i, token in tokens.items()}
        no_bulk()
        group = 2 if self.reverse else 1
        offset = len(data)
        request(qmp, "device_del", id="usb-mouse")
        expect(offset, 0, f"GROUP hold group={group} slot={mouse}")
        expect(offset, 0, f"H21_AUTO group={group} attempt=1")
        expect(offset, 0, f"RECOVERY complete group={group}")
        expect(offset, mouse, f"H16_DETACHED slot={mouse} id=[0-9]+")
        for slot in ([local] if self.reverse else [local, peer, keys]):
            fresh = ready(offset, slot)
            stale(slot, tickets[slot])
            tickets[slot] = grant(slot, fresh)
        no_bulk()
        for slot, index in ((peer, 1), (local, 0)):
            a = send(f"run {slot} {tickets[slot]}")
            expect(a, slot, f"H16_SIZE slot={slot} block=512 bytes={guest.SIZES[index]}")
            done(a, slot)
        a = send(f"run {keys} {tickets[keys]}")
        expect(a, keys, READY)
        request(qmp, "send-key", keys=[{"type": "qcode", "data": "a"}])
        expect(a, keys, f"H16_KEYBOARD slot={keys} interface=0 keys=1 modifiers=0 released=yes")
        done(a, keys)
        a = len(data)
        request(qmp, "device_add", driver="usb-mouse", id="newmouse", bus=self.buses[0], port="2",
                pcap=str((self.output/"replacement.pcap").resolve()))
        fresh = ready(a, mouse)
        stale(mouse, tickets[mouse])
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        move(grant(mouse, fresh), 5, -2)
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def replay(raw, output, work, setup, normal, label):
    path = output/label
    path.mkdir()
    fixture = Recovery(work, path, q.move, label)
    groups = 2 if fixture.reverse else 1
    plan = f"H19_PLAN ports=4 groups={groups} auto-bind=no"
    accepted = [plan, "H3 NATIVE PASS workers=0 auto-bind=no"]
    pkgs = q.h4tests()
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[pkgs[i] for i in (0, 5, 7)],
        (BUILD+" && echo H21_BUILT; "+HASHES, ["H21_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h21fault guard", accepted, "h21-guard"),
        ("./h21usb guard", accepted, "h21-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H21_UNLOCKED", ["H21_UNLOCKED"])
    ], storage=fixture)
    built, _, fault, live, idle = stages[-5:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    for binary in ("h21usb", "h21fault", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    for section, expected in (
            (fault, (1, 1, 1, 0, 0, 0, 1)), (live, (0, 0, 0, 1, 1, 2, 2 if groups == 2 else 4))):
        markers = (b"H16_TEST ", b"H16_ABORT ", b"H21_REVIEW ", b"H21_AUTO ", b"H16_KEYBOARD ",
                   b"H16_SIZE ", STALE.encode())
        if tuple(section.count(m) for m in markers) != expected:
            raise ValueError(("unexpected H21 events", expected))
        for token, count in ((b"H16_POINTER ", 1), (b"H8_READY ", 2), (b"EXIT slot=", 4),
                             (b"H21_MANUAL", 0), (b"OFFLINE", 0), (b"state=blocked", 0)):
            if section.count(token) != count:
                raise ValueError((token, section.count(token), count))
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|21usb|21fault)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    samples = {}
    for name in ("usb-kbd", "usb-mouse", "replacement"):
        samples[name] = [d.hex() for kind, d in profiles.interrupts(path/(name+".pcap")) if kind == b"C"]
    if samples != {"usb-kbd": ["0000040000000000", "0000000000000000"],
                   "usb-mouse": ["00080300", "00fc0300"], "replacement": ["0005fe00"]}:
        raise ValueError(("unexpected input", samples))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    print(label, "H21 PASS worker exit, automatic review, detach, replacement and cleanup", flush=True)
    return dict(groups=groups, retries=retries, samples=samples, h21usb=q.file_hash(built, "h21usb"),
                h21fault=q.file_hash(built, "h21fault"))


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup,
        (profiles.BUILD+" && echo H20_BUILT; "+profiles.HASHES, ["H20_BUILT"]),
        (BUILD+" && ! ./h21usb scan && echo H21_SCAN_DENIED; ! ./h21usb guard && echo H21_GUARD_DENIED; "
         + HASHES, ["H21_SCAN_DENIED", "H21_GUARD_DENIED"])])
    if b"H19_SLOT" in normal[-1] or normal[-1].count(b"H19_DENIED") != 2:
        raise ValueError("ordinary guest must refuse both modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for label in ("auto2", "auto3"):
        result["h21_"+label] = replay(raw, output, work, setup, normal[-1], label)
    previous = output/"h20"
    previous.mkdir()
    old = work/"h20"
    old.mkdir()
    result["h20_auto3"] = profiles.replay(raw, previous, old, setup, normal[-2], "auto3")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h21=True)
    print("PASS H21 recovery on two topologies and H20 mixed-speed regression")
