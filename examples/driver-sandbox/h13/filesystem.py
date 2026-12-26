# SPDX-License-Identifier: GPL-3.0-only
"""Native FAT16 exercise with independent mtools and USB trace checks."""
import re
import struct
import threading
import time

from media import Medium
from blocktrace import bulk
from volume import make, BINARY, OTHER

BUILD = "mk -f ../h13/mkfile h13usb"
HASHES = "sha1sum -2 256 h13usb h13worker"


def trace(path, old, source, pending):
    records = iter(bulk(path))
    groups = []
    blocks = len(source)//512
    held = False
    for head in records:
        if head[:2] != (b"S\x03\x02", 31) or held:
            raise ValueError("unexpected bulk message")
        cmd = head[2]
        tag = cmd[4:8]
        if cmd[15] == 0x25:
            groups.append([])
            n = 8
            cdb = bytes([0x25])+bytes(9)
            expected = struct.pack(">II", blocks-1, 512)
        else:
            n = 512
            lba = int.from_bytes(cmd[17:21], "big")
            if lba >= blocks:
                raise ValueError("read outside disk")
            if not groups:
                raise ValueError("read without capacity")
            groups[-1].append(lba)
            cdb = struct.pack(">BBIBHB", 0x28, 0, lba, 0, 1, 0)
            expected = source[lba*512:lba*512+256]
        if cmd != b"USBC"+tag+struct.pack("<IBBB", n, 128, 0, 10)+cdb+bytes(6):
            raise ValueError("unapproved storage command")
        if next(records, None) != (b"C\x03\x02", 0, b"") or next(records, None) != (b"S\x03\x81", 0, b""):
            raise ValueError("command acknowledgement or IN setup missing")
        if old and n == 512 and lba == pending:
            held = True
            continue
        data, setup, status = (next(records, None) for _ in range(3))
        initial = n == 8 and len(groups) == 1
        if not data or data[:2] != (b"C\x03\x81", n) or setup != (b"S\x03\x81", 0, b""):
            raise ValueError("invalid read completion")
        if not initial and data[2] != expected:
            raise ValueError("disk bytes disagree")
        csw = b"USBS"+tag+(bytes([8, 0, 0, 0, 1]) if initial else bytes(5))
        if status != (b"C\x03\x81", 13, csw):
            raise ValueError("incorrect storage status")
    if held != old:
        raise ValueError("missing interrupted read")
    print("Audited", path.name, "sector reads per probe", [len(g) for g in groups], flush=True)
    return groups


class Fixture:
    held = 20000
    results = 6

    def audit(self, old, source):
        groups = trace(self.capture("old" if old else "new"), old, source, self.held)
        reads = [lba for group in groups for lba in group]
        if not reads or (old and (reads[-1] != self.held or 19000 not in reads)):
            raise ValueError("missing fragmented or interrupted read")
        if len(groups) != (8 if old else 2):
            raise ValueError(("unexpected capacity count", len(groups)))
        return len(reads)

    def __init__(self, data, other, label, output):
        self.backend = Medium(data, self.held)
        self.other = other
        self.label = label
        self.output = output

    def capture(self, name):
        return self.output/(self.label+"-"+name+".pcap")

    def before(self, send, expect, run, ticket):
        send(f"cat {ticket} /../X")
        expect(rb"H13_DENIED path")
        root = run(f"ls {ticket} /")
        if any(line not in root.splitlines() for line in [b"H13_LIST entries=4", b"H13_DIR DOCS",
               b"H13_FILE EMPTY.TXT bytes=0", b"H13_FILE DEMO.BIN bytes=1027", b"H13_FILE DROP.BIN bytes=1024"]):
            raise ValueError(root[-500:])
        if b"H13_FILE NOTE.TXT bytes=26" not in run(f"ls {ticket} /docs").splitlines():
            raise ValueError("missing nested file")
        if rb"H13_TEXT Ryzova TOS\x0aSafe\x1b[2J\x5ctest\x00\xff" not in run(f"cat {ticket} /docs/note.txt").splitlines():
            raise ValueError("escaped text mismatch")
        if b"H13_CONTENT bytes=0" not in run(f"cat {ticket} /empty.txt").splitlines():
            raise ValueError("expected empty file")
        rows = re.findall(rb"^H13_HEX ([0-9a-f]+)$", run(f"hex {ticket} /demo.bin"), re.M)
        if bytes.fromhex(b"".join(rows).decode()) != BINARY:
            raise ValueError("fragmented binary mismatch")
        send(f"cat {ticket} /missing")
        expect(rb"H13_DENIED filesystem or entry")
        send(f"hex {ticket} /drop.bin")

    def after(self, send, expect, run, ticket, fresh):
        send(f"cat {ticket} /DOCS/NOTE.TXT")
        expect(rb"H12_DENIED stale or missing attachment")
        note = run(f"cat {fresh} /DOCS/NOTE.TXT", 2)
        if b"H13_TEXT "+OTHER[:-1]+rb"\x0a" not in note.splitlines():
            raise ValueError(note[-240:])

    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        pos = start

        def expect(pattern):
            nonlocal pos
            end = wait(rb"^(?:" + pattern + b"|" + marker + rb")\r?\n", pos)
            block = bytes(data[pos:end]).replace(b"\r", b"")
            pos = end
            match = re.search(rb"^" + pattern + rb"$", block, re.M)
            if not match:
                raise ValueError(("H13 ended early", block[-300:]))
            return match, block

        def send(line):
            raw = line.encode()+b"\r"
            for i in range(0, len(raw), 8):
                terminal.write(raw[i:i+8])
                time.sleep(0.025)

        def attached(gen):
            m, _ = expect(rb"H12_ATTACHED id=(\d+) generation=%d ticket=([0-9-]+)" % gen)
            return int(m[1]), m[2].decode()

        def run(cmd, gen=1):
            send(cmd)
            m, text = expect(rb"H13_END generation=%d|H12_ABORTED .*|H1[34]_DENIED .*" % gen)
            if not m[0].startswith(b"H13_END"):
                raise ValueError(text[-240:])
            return text

        expect(rb"H12_WATCH hub=\d+ port=3 auto-bind=no")
        self.backend.attach(request, qmp, self.capture("old"))
        first, ticket = attached(1)
        self.before(send, expect, run, ticket)
        if not self.backend.pending.wait(7):
            raise RuntimeError(("no outstanding fragment read", self.backend.error))
        print("Removing disk while second fragment is pending", flush=True)
        timer = threading.Timer(0.5, self.backend.resume.set)
        timer.start()
        try:
            request(qmp, "device_del", id="old")
        finally:
            timer.join()
        _, failed = expect(rb"H12_ABORTED generation=1")
        if re.search(rb"^H1[34]_", failed, re.M):
            raise ValueError("partial output for interrupted file")
        expect(rb"H12_DETACHED generation=1")
        time.sleep(1)
        request(qmp, "blockdev-add", driver="raw", file={"driver": "file", "filename": str(self.other)},
                **{"node-name": "second", "read-only": True})
        request(qmp, "device_add", driver="usb-storage", id="new", drive="second", bus="h2usb.0",
                port="3", pcap=str(self.capture("new").resolve()))
        self.last, fresh = attached(2)
        if self.last != first or fresh == ticket:
            raise ValueError("expected same address and different ticket")
        self.after(send, expect, run, ticket, fresh)
        send("quit")
        expect(rb"H12_STOP generations=2")


def run(session, overlay, raw, output, work, setup, file_hash, normal):
    return exercise_disks(session, overlay, raw, output, work, setup, file_hash, normal,
                          prefix="files", suite="h13", make_disk=make, case=Fixture)


def exercise_disks(session, overlay, raw, output, work, setup, file_hash, normal, *, prefix, suite, make_disk, case):
    folder = work/prefix
    folder.mkdir()
    data, other = make_disk(folder).read_bytes(), make_disk(folder, True)
    result = {}
    for label, hub in [(prefix+"3", 2), (prefix+"2", 1)]:
        fixture = case(data, other, label, output)
        try:
            sections = session(overlay(work/(label+".qcow2"), raw, "raw"), output, label,
                               [("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
                                *setup, (BUILD+" && echo H13_BUILT; "+HASHES, ["H13_BUILT"]),
                                (f"./h13usb watch {hub} 3", ["H12_STOP generations=2",
                                 "H3 NATIVE PASS workers=0 auto-bind=no"], "h13-watch"),
                                ("cat /dev/usb/ctl; ps | grep 'h11|h12|h13'", [])], storage=fixture)
        finally:
            fixture.backend.resume.set()
            fixture.backend.listener.close()
        fixture.backend.thread.join(5)
        if fixture.backend.thread.is_alive() or fixture.backend.error:
            raise RuntimeError(("backend failure", fixture.backend.error))
        for name in ("h13usb", "h13worker"):
            digest = file_hash(sections[-3], name)
            if digest != file_hash(normal, name):
                raise ValueError("H13 binaries differ across boots")
            result["usb_"+name] = digest
        if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections+[normal]):
            raise ValueError("H13 guest warning or crash")
        idle = sections[-1]
        speed = b"high maxpkt 512" if hub == 1 else b"super maxpkt 1024"
        if len(re.findall(rb"^ep%d\.\d+ enabled .* idle$" % fixture.last, idle, re.M)) != 3 or b"enabled bulk r speed "+speed not in idle:
            raise ValueError("wrong speed or endpoint still active")
        if re.search(rb"\bh(?:11|12|13)(?:worker|usb)\b", idle) or sections[-2].count(b"\nH13_END ") != fixture.results:
            raise ValueError("leftover process or extra result")
        result[suite+"_"+label] = [fixture.audit(True, data), fixture.audit(False, other.read_bytes())]
        print(suite.upper(), "PASS", label, "directories, escaped text, fragmentation and replacement", flush=True)
    return result
