# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the real broker, IPC and worker with a disposable FAT16 image."""
import contextlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from volume import BINARY, make

LIST = "ls ok-1 /"
NOTE = "cat ok-1 /DOCS/NOTE.TXT"
DEMO = "hex ok-1 /DEMO.BIN"


def word(n):
    return struct.pack("<H", n)


def size(n):
    return struct.pack("<I", n)


class Files(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.disk = make(tmp.name)
        cls.original = cls.disk.read_bytes()
        b = cls.original
        cls.fats = [512, (1+int.from_bytes(b[22:24], "little"))*512]
        cls.root = 2*cls.fats[1]-cls.fats[0]
        cls.data = cls.root+32*512
        cls.demo = b.index(b"DEMO    BIN", cls.root, cls.data)
        cls.start = int.from_bytes(b[cls.demo+26:cls.demo+28], "little")
        cls.folder = b.index(b"DOCS       ", cls.root, cls.data)
        cls.note = b.index(b"NOTE    TXT", cls.data)

    @contextlib.contextmanager
    def change(self, changes):
        with self.disk.open("r+b") as image:
            try:
                for at, raw in changes:
                    image.seek(at)
                    image.write(raw)
                image.flush()
                yield
            finally:
                for at, raw in changes:
                    image.seek(at)
                    image.write(self.original[at:at+len(raw)])

    def command(self, lines, case="", fail=False):
        env = dict(os.environ, H12_CASE=case, H13_DISK=str(self.disk))
        r = subprocess.run([env["H13TEST"], "watch", "2", "3"], capture_output=True, text=True,
                           input=lines+"\nquit\n", env=env, timeout=8)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.returncode, int(fail), r.stdout[-320:])
        if not fail:
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", r.stdout)
        return r.stdout

    def denied(self, text):
        self.assertNotRegex(text, r"H13_(?:DIR|LIST|FILE|CONTENT|TEXT|HEX|END)")

    def invalid(self, changes, cmd=DEMO):
        with self.change(changes):
            text = self.command(cmd)
            self.assertIn("H13_DENIED filesystem or entry", text)
            self.denied(text)

    def test_ordinary_boot(self):
        self.assertIn("H12_DENIED", self.command(LIST, "normal", True))

    def test_root(self):
        text = self.command(LIST)
        self.assertIn("H13_LIST entries=4", text)
        for item in ("DIR DOCS", "FILE DEMO.BIN bytes=1027", "FILE DROP.BIN bytes=1024", "FILE EMPTY.TXT bytes=0"):
            self.assertIn("H13_"+item, text)
        self.assertNotIn("RYZOVAFS", text)

    def test_case_and_nested_listing(self):
        text = self.command("ls ok-1 /dOcS", "split")
        self.assertIn("H13_LIST entries=1\nH13_FILE NOTE.TXT bytes=26", text)
        self.assertNotIn("H13_DIR .", text)

    def test_escaped_text(self):
        text = self.command(NOTE.lower())
        self.assertIn(r"H13_TEXT Ryzova TOS\x0aSafe\x1b[2J\x5ctest\x00\xff", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\0", text)

    def test_fragmented_binary(self):
        text = self.command(DEMO)
        rows = re.findall("^H13_HEX ([a-f0-9]+)$", text, re.M)
        self.assertEqual(bytes.fromhex("".join(rows)), BINARY)
        self.assertIn("TEST READ lba=19000 count=1", text)
        self.assertEqual(text.count("H13_END generation=1"), 1)

    def test_empty(self):
        text = self.command("hex ok-1 /EMPTY.TXT")
        self.assertIn("H13_CONTENT bytes=0\nH13_END generation=1", text)
        self.assertNotIn("H13_HEX", text)

    def test_path_checks_before_io(self):
        for name in ("../A", "/..", "/.", "/DOCS/../NOTE.TXT", "//X", "/DOCS/", "/A//B",
                     "/B.T.X", "/A.", "/123456789", "/A.1234", "/A/B/C/D/E", "/A\\B", "/A;B", "/A*"):
            with self.subTest(name=name):
                text = self.command("ls ok-1 "+name)
                self.assertIn("H13_DENIED path", text)
                self.assertIn("sizes=0 reads=0", text)
                self.denied(text)

    def test_command_and_ticket(self):
        for line in ("ls", "cat ok-1", "ls ok-1 / extra", "put ok-1 /X", "ls ok-1 /\x00", "ls ok-1 /"+"Z"*150):
            text = self.command(line)
            self.assertIn("H12_DENIED", text)
            self.assertIn("sizes=0 reads=0", text)
        text = self.command("rescan\n"+LIST+"\nls ok-2 /")
        self.assertIn("H12_DENIED stale", text)
        self.assertEqual(text.count("H13_END"), 1)
        self.assertIn("H13_END generation=2", text)

    def test_wrong_type_or_missing(self):
        for line in ("ls ok-1 /DEMO.BIN", "cat ok-1 /", "hex ok-1 /docs", "cat ok-1 /MISSING",
                     "ls ok-1 /DEMO.BIN/X"):
            self.invalid([], line)

    def test_sector_size(self):
        text = self.command(LIST, "4k")
        self.assertIn("H13_DENIED sector size", text)
        self.assertIn("sizes=1 reads=0", text)

    def test_geometry(self):
        for at, data in [(0,b"X"), (11,word(4096)), (13,b"\0"), (13,b"\3"), (13,b"\x10"), (14,word(0)),
                         (16,b"\1"), (17,word(513)), (19,word(4000)), (19,word(32769)), (21,b"\1"),
                         (22,word(1)), (22,word(65535)), (28,size(1)), (32,size(1)), (510,b"\0")]:
            with self.subTest(at=at, data=data):
                self.invalid([(at,data)])

    def test_fat_mirrors(self):
        self.invalid([(self.fats[1]+2*self.start,word(0))])
        self.invalid([(off+2,word(0)) for off in self.fats])
        second = 20000-self.data//512+2
        self.invalid([(self.fats[1]+2*second,word(1))], "hex ok-1 /DROP.BIN")

    def test_chain_errors(self):
        for value in (0, 1, 2, self.start, 0xfff0, 0xfff7, 0xffff):
            with self.subTest(link=value):
                self.invalid([(at+2*self.start,word(value)) for at in self.fats])
        for length in (0, 512, 2048, 4097, 0xffffffff):
            self.invalid([(self.demo+28,size(length))])

    def test_corrupt_directory(self):
        for pos, data in [(self.demo, b"\x1b"), (self.demo, b"A B"), (self.demo,b"DROP    BIN"),
                          (self.demo+11,b"\x80"), (self.demo+20,word(1)), (self.demo+26,word(1)),
                          (self.demo+26,word(2)), (self.folder+28,size(1))]:
            self.invalid([(pos, data)], LIST)
        for pos in (self.data, self.data+32, self.data+26, self.data+58):
            self.invalid([(pos,b"X")], NOTE)

    def test_ignore_deleted_and_lfn(self):
        for pos, value in [(self.demo, b"\xe5"), (self.demo+11, b"\x0f")]:
            with self.change([(pos,value)]):
                text = self.command(LIST)
                self.assertNotIn("DEMO.BIN", text)
                self.assertIn("entries=3", text)

    def test_directory_limit(self):
        entries = b"".join(f"F{i:07d}TXT".encode()+bytes(21) for i in range(65))
        self.invalid([(self.root,entries)], LIST)
        with self.change([(self.root, entries[:64*32]+bytes(32))]):
            self.assertIn("entries=64", self.command(LIST))

    def test_directory_cycle_and_budget(self):
        deleted = b"\xe5"+bytes(31)
        changes = [(self.data+64, deleted*14)]
        self.invalid(changes+[(at+4,word(2)) for at in self.fats], "ls ok-1 /DOCS")
        for i in range(2, 26):
            changes.extend((at+2*i,word(i+1)) for at in self.fats)
            if i > 2:
                changes.append((self.data+(i-2)*512, deleted*16))
        with self.change(changes):
            text = self.command("ls ok-1 /DOCS")
            self.denied(text)
            self.assertIn("H12_ABORTED",text)
            self.assertEqual(text.count("TEST READ"),64)

    def test_reject_worker_faults(self):
        for case in ("outside", "oversize", "fakefile", "exit", "corrupt"):
            with self.subTest(case=case):
                text = self.command(LIST, case)
                self.assertIn("H12_ABORTED", text)
                self.denied(text)

    def test_transport_faults(self):
        for case in ("changed","openout","capacity","send","short","shortstatus","signature",
                     "tag","residue","failure","phase","closein","closeout","final","moved"):
            with self.subTest(case=case):
                text = self.command(NOTE, case)
                self.denied(text)
                self.assertIn("H12_ABORTED", text)

    def test_disconnect_mid_file(self):
        text = self.command("hex ok-1 /drop.bin\n"+NOTE+"\ncat ok-2 /DOCS/NOTE.TXT", "fragment")
        self.assertIn("TEST READ lba=20000 count=1", text)
        self.denied(text.split("H12_ABORTED")[0])
        self.assertIn("H12_DENIED stale", text)
        self.assertIn("H13_END generation=2", text)

    def test_repeated_requests(self):
        text = self.command("\n".join([LIST, NOTE]*8))
        self.assertEqual(text.count("H13_END generation=1"), 16)


if __name__ == "__main__":
    unittest.main(verbosity=2)
