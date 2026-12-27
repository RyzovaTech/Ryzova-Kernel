# SPDX-License-Identifier: GPL-3.0-only
"""Read real FAT16 sectors, unplug under load, then attach 4 KiB media."""
import hashlib
import re
import time
import threading

from blocktrace import audit
from media import HELD, SIZE, Medium, volume

BUILD = "mk -f ../h12/mkfile h12usb"
HASHES = "sha1sum -2 256 h12usb h12worker"


class Fixture:
    def __init__(self, label, work, output, data, first):
        self.label = label
        self.work = work
        self.output = output
        self.first = first
        self.backend = Medium(data)
        self.other = bytes(reversed(range(256)))*(SIZE//256)
        self.reads = []
        self.sectors = {1: {}, 2: {}}

    def capture(self, name):
        return self.output / (self.label+"-"+name+".pcap")

    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        offset = start

        def expect(pattern):
            nonlocal offset
            end = wait(rb"^(?:" + pattern + b"|" + marker + rb")\r?\n", offset)
            block = bytes(data[offset:end]).replace(b"\r", b"")
            offset = end
            match = re.search(rb"^" + pattern + rb"$", block, re.M)
            if not match:
                raise ValueError(("H12 ended early", block[-300:]))
            return match, block

        def command(line):
            raw = line.encode()+b"\r"
            for i in range(0, len(raw), 8):
                terminal.write(raw[i:i+8])
                time.sleep(0.03)

        def attached(generation):
            m, _ = expect(rb"H12_ATTACHED id=(\d+) generation=%d ticket=([0-9-]+)" % generation)
            return int(m[1]), m[2].decode()

        def read(ticket, lba, count, generation):
            block, source = (512, self.backend.data) if generation == 1 else (4096, self.other)
            command(f"read {ticket} {lba} {count}")
            _, text = expect(rb"H12_END generation=%d|H12_ABORTED generation=\d+" % generation)
            expected = source[lba*block:(lba+count)*block]
            rows = re.findall(rb"^H12_HEX ([0-9a-f]{128})$", text, re.M)
            header = f"H12_DATA generation={generation} lba={lba} count={count} bytes={len(expected)}"
            if header.encode() not in text.splitlines() or bytes.fromhex(b"".join(rows).decode()) != expected:
                raise ValueError(("sector mismatch", lba, count, text[-240:]))
            self.sectors[generation][lba] = expected
            self.reads.append([lba, count, len(expected), hashlib.sha256(expected).hexdigest()])
            print("H12 matched", self.label, *self.reads[-1], flush=True)

        expect(rb"H12_WATCH hub=\d+ port=3 auto-bind=no")
        self.backend.attach(request, qmp, self.capture("old"))
        old_id, first = attached(1)
        command("size "+first)
        expect(rb"H12_SIZE block=512 bytes=16777216")
        read(first, 0, 1, 1)
        read(first, self.first, 8, 1)
        read(first, SIZE//512-1, 1, 1)
        command(f"read {first} {SIZE//512-1} 2")
        expect(rb"H12_DENIED range or sector size")
        command(f"read {first} {HELD} 1")
        if not self.backend.pending.wait(5):
            raise RuntimeError(("missing outstanding read", self.backend.error))
        print("H12 outstanding read", HELD, "bytes=512, unplugging", flush=True)
        # QEMU can drain the backend before acknowledging device_del.
        # Let that drain complete independently, before the guest timeout.
        timer = threading.Timer(0.5, self.backend.resume.set)
        timer.start()
        try:
            request(qmp, "device_del", id="old")
        finally:
            timer.join()
        _, failed = expect(rb"H12_ABORTED generation=1")
        if b"H12_DATA" in failed or b"H12_HEX" in failed or b"H12_END " in failed:
            raise ValueError("data published on abort")
        expect(rb"H12_DETACHED generation=1")
        time.sleep(1)
        command(f"read {first} 0 1")
        expect(rb"H12_DENIED stale or missing attachment")
        path = self.work/(self.label+".raw")
        path.write_bytes(self.other)
        request(qmp, "blockdev-add", driver="raw", file={"driver": "file", "filename": str(path)},
                **{"node-name": "second", "read-only": True})
        request(qmp, "device_add", driver="usb-storage", id="new", drive="second", bus="h2usb.0",
                port="3", pcap=str(self.capture("new").resolve()),
                logical_block_size=4096, physical_block_size=4096)
        new_id, second = attached(2)
        if first == second or new_id != old_id:
            raise ValueError("expected fresh ticket at reused address")
        command(f"read {first} 0 1")
        expect(rb"H12_DENIED stale or missing attachment")
        command("size "+second)
        expect(rb"H12_SIZE block=4096 bytes=16777216")
        command(f"read {second} 0 2")
        expect(rb"H12_DENIED range or sector size")
        read(second, SIZE//4096-1, 1, 2)
        command("quit")
        expect(rb"H12_STOP generations=2")
        self.last = new_id


def run(session, overlay, raw, output, work, setup, file_hash, normal):
    data, first = volume(work)
    result = {"h12_file_lba": first}
    for label, hub in [("blocks3", 2), ("blocks2", 1)]:
        fixture = Fixture(label, work, output, data, first)
        try:
            sections = session(overlay(work/(label+".qcow2"), raw, "raw"), output, label,
                               [("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
                                *setup, (BUILD+" && echo H12_BUILT; "+HASHES, ["H12_BUILT"]),
                                (f"./h12usb watch {hub} 3", ["H12_STOP generations=2",
                                 "H3 NATIVE PASS workers=0 auto-bind=no"], "h12-watch"),
                                ("cat /dev/usb/ctl; ps | grep 'h11|h12'", [])], storage=fixture)
        finally:
            fixture.backend.resume.set()
            fixture.backend.listener.close()
        fixture.backend.thread.join(5)
        if fixture.backend.thread.is_alive() or fixture.backend.error:
            raise RuntimeError(("backend failure", fixture.backend.error))
        for name in ("h12usb", "h12worker"):
            digest = file_hash(sections[-3], name)
            if digest != file_hash(normal, name):
                raise ValueError("H12 binaries differ across boots")
            result["usb_"+name] = digest
        if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections+[normal]):
            raise ValueError("H12 guest warning or crash")
        idle = sections[-1]
        if len(re.findall(rb"^ep%d\.\d+ enabled .* idle$" % fixture.last, idle, re.M)) != 3:
            raise ValueError("H12 endpoint still active")
        if re.search(rb"\bh(?:11|12)(?:worker|usb)\b", idle):
            raise ValueError("H12 leftover process")
        expected = b"high maxpkt 512" if hub == 1 else b"super maxpkt 1024"
        if b"enabled bulk r speed "+expected not in idle:
            raise ValueError("unexpected disk speed")
        if sections[-2].count(b"\nH12_END generation=") != 4 or sections[-2].count(b"\nH12_DATA ") != 4:
            raise ValueError("unexpected read output")
        for index, name in enumerate(("old", "new"), 1):
            audit(fixture.capture(name), SIZE, first, index == 1, fixture.sectors[index])
        result["h12_"+label] = fixture.reads
        print("H12 PASS", label, "FAT16, interrupted read, fresh approval and 4K recovery", flush=True)
    return result
