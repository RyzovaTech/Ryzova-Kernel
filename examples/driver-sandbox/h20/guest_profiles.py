#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Focused pc64 replay of H20 profiles and the previous H19 guard."""
import argparse
import functools
import http.server
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import threading
import time

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB/f"h{i}") for i in range(19, 1, -1)]
import discovery
import domains
import guest
import qemu_guest as q
from blocktrace import bulk
from scheduling import READY, STALE

BUILD = "mk -f ../h20/mkfile h20usb"
HASHES = "sha1sum -2 256 h20usb h7worker h11worker"


def interrupts(path):
    """Read USB interrupt submissions and completions, including empty reads."""
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1" or int.from_bytes(data[20:24], "little") != 220:
        raise ValueError("invalid USB trace")
    pos = 24
    while pos < len(data):
        length, full = struct.unpack_from("<II", data, pos+8)
        pos += 16
        packet = data[pos:pos+length]
        if length < 64 or len(packet) != length or full != length:
            raise ValueError("short USB packet")
        if packet[9] == 1:
            status, size = struct.unpack_from("<iI", packet, 28)
            if packet[10] != 0x81 or status or size != length-64:
                raise ValueError("unexpected interrupt")
            yield packet[8:9], packet[64:]
        elif packet[9] != 2:
            raise ValueError("unexpected HID transfer type")
        pos += length


class Profiles(domains.Controllers):
    def controllers(self):
        # Plug inputs in after boot so firmware polling cannot contaminate
        # a capture used to prove that review and grant do no data I/O.
        return ["-device", "qemu-xhci,id=peer"+(",p3=1" if self.reverse else "")]

    def attach(self, request, qmp):
        for driver, bus, port in (("usb-kbd", self.buses[1], "1"), ("usb-mouse", self.buses[0], "2")):
            request(qmp, "device_add", driver=driver, id=driver, bus=bus, port=port,
                    pcap=str((self.output/(driver+".pcap")).resolve()))
            time.sleep(2)
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        super().attach(request, qmp)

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
                raise ValueError(("H20 session ended early", pattern))
            return match

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def state(offset, slot, name="ready"):
            hub, port = ordered[slot-1]
            driver = "hid.report.v1 op=sample" if port <= 2 else "storage.capacity.v1 op=size"
            return expect(offset, slot, f"H16_STATE slot={slot} hub={hub} port={port} id=[0-9]+ "
                          + "driver="+re.escape(driver)+f" state={name} ticket=([0-9-]+)")[1].decode()

        ordered = sorted((hub, port) for _, hub, port in self.ports)
        slots = {port: i for i, (_, port) in enumerate(ordered, 1)}
        roles = {1: ("keyboard.v1", "keys.1.keyboard.any", "private", "010104020d0c"),
                 2: ("pointer.v1", "motion.1.pointer.any", "pointer", "0102010101"),
                 3: ("capacity.v1", "builtin", "builtin", "lun0")}
        # The serial console echoes typed characters. Collect every initial
        # state before sending a command so its echo cannot split a peer row.
        ready = {slot: state(start, slot) for slot in slots.values()}
        tickets = {}
        for port, slot in slots.items():
            role, package, module, approval = roles[min(port, 3)]
            expected = (f"H20_CAP slot={slot} profile={role} interface=0 package={package} "
                        f"module={module} approval={approval}")
            expect(start, slot, re.escape(expected))
            token = ready[slot]
            wrong = "capacity.v1" if port <= 2 else "size"
            offset = send(f"grant {slot} {token} {wrong}")
            expect(offset, slot, "H16_DENIED command or permission")
            done(offset, slot)
            offset = send(f"grant {slot} {token} {role}")
            expect(offset, slot, re.escape(expected.replace("H20_CAP", "H20_GRANT")))
            tickets[slot] = state(offset, slot, "granted")
            done(offset, slot)
        if (b"H8_READY" in data[start:] or
                any(list(interrupts(self.output/(dev+".pcap"))) for dev in ("usb-kbd", "usb-mouse")) or
                any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0, 1))):
            raise ValueError("data traffic before run")
        print("H20 no interrupt or bulk traffic through all four grants", flush=True)

        for port, slot in slots.items():
            command = f"run {slot} {tickets[slot]}"
            offset = send(command)
            if port == 1:
                expect(offset, slot, READY)
                request(qmp, "send-key", keys=[{"type": "qcode", "data": "a"}])
                expect(offset, slot, f"H16_KEYBOARD slot={slot} interface=0 keys=1 modifiers=0 released=yes")
            elif port == 2:
                expect(offset, slot, READY)
                self.move(qmp, -4, 3)
                expect(offset, slot, f"H16_POINTER slot={slot} interface=0 buttons=0 dx=-4 dy=3")
            else:
                expect(offset, slot, f"H16_SIZE slot={slot} block=512 bytes={guest.SIZES[port-3]}")
            state(offset, slot)
            done(offset, slot)
            replay = send(command)
            expect(replay, slot, STALE)
            done(replay, slot)
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def replay(raw, output, work, setup, normal, label):
    path = output/label
    path.mkdir()
    fixture = Profiles(work, path, q.move, label)
    groups = 2 if fixture.reverse else 1
    plan = f"H19_PLAN ports=4 groups={groups} auto-bind=no"
    stages = q.session(q.overlay(work/(label+".qcow2"), raw, "raw"), output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[q.h4tests()[i] for i in (0, 5, 7)],
        (BUILD+" && echo H20_BUILT; "+HASHES, ["H20_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h20usb scan", [plan, "H3 NATIVE PASS workers=0 auto-bind=no"]),
        ("./h20usb guard", [plan, "H3 NATIVE PASS workers=0 auto-bind=no"], "h20-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[127]'; ./h4pkg list && echo H20_UNLOCKED", ["H20_UNLOCKED"])
    ], storage=fixture)
    built, _, scan, live, idle = stages[-5:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    if b"H18[" in scan or b"H20_CAP" in scan:
        raise ValueError("scan started brokers")
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|20usb)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    for token, count in ((b"H16_SIZE ", 2), (b"H16_POINTER", 1), (b"H16_KEYBOARD", 1),
                         (b"H20_CAP ", 8), (b"H20_GRANT ", 4), (b"H8_READY", 2), (b"EXIT slot=", 4), (b"H16_ABORT", 0),
                         (b"H16_DENIED command or permission", 4), (STALE.encode(), 4)):
        if live.count(token) != count:
            raise ValueError(("unexpected H20 count", token, live.count(token)))
    for binary in ("h20usb", "h7worker", "h11worker"):
        if q.file_hash(normal, binary) != q.file_hash(built, binary):
            raise ValueError(("different builds", binary))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    samples = {}
    for device in ("usb-kbd", "usb-mouse"):
        samples[device] = [data.hex() for kind, data in interrupts(path/(device+".pcap")) if kind == b"C"]
    if samples != {"usb-kbd": ["0000040000000000", "0000000000000000"], "usb-mouse": ["00fc0300"]}:
        raise ValueError(("unexpected injected samples", samples))
    print(label, "H20 PASS one-use profiles, HID samples, capacity and cleanup", flush=True)
    return dict(groups=groups, retries=retries, samples=samples, h20usb=q.file_hash(built, "h20usb"))


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    setup = [q.IDENTITY, *setup]
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        *setup, discovery.ordinary(),
        (BUILD+" && ! ./h20usb scan && echo H20_SCAN_DENIED; ! ./h20usb guard && echo H20_GUARD_DENIED; "
         + HASHES, ["H20_SCAN_DENIED", "H20_GUARD_DENIED"])])
    if b"H19_SLOT" in normal[-1] or normal[-1].count(b"H19_DENIED") != 2:
        raise ValueError("ordinary guest must refuse both modes")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    previous = output/"h19"
    previous.mkdir()
    old = work/"h19"
    old.mkdir()
    for label in ("auto2", "auto3"):
        result["h20_"+label] = replay(raw, output, work, setup, normal[-1], label)
        result.update(discovery.run(q.session, q.overlay(old/(label+".qcow2"), raw, "raw"), previous,
                                    old, setup, q.h4tests(), q.file_hash, normal[-2], q.move, label))
    return result


def run_cli(check, description, **features):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("image", type=Path, help="pinned 9front-11952.amd64.qcow2.gz")
    parser.add_argument("output", type=Path, help="fresh evidence directory")
    args = parser.parse_args()
    if q.sha(args.image) != q.PIN:
        parser.error("unexpected bootstrap image digest")
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="h20-") as folder:
        work = Path(folder)
        web = work/"web"
        web.mkdir()
        hashes = q.prepare(web, **features)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(web))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                result = check(args.image, args.output, work, f"http://10.0.2.2:{server.server_port}", hashes)
            finally:
                server.shutdown()
    (args.output/"summary.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    run_cli(verify, __doc__, h20=True)
    print("PASS H20 profiles and H19 recovery on two emulated topologies")
