# SPDX-License-Identifier: GPL-3.0-only
"""Drive the production parser and broker through the Linux H2 process adapter."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

lab = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(lab/"h12"), str(lab/"h13")]
from partmedia import BINARY, BLOCKS, FRAGMENT, HIGH, N16, N32, P16, P32, mixed
from partguest import check_groups

MBR = "parts ok-1"
LIST = "ls ok-1 2 /"
NOTE = "cat ok-1 2 /docs/note.txt"
DEMO = "hex ok-1 2 /demo.bin"
BPB = P32*512


def u32(n):
    return struct.pack("<I", n)


def reads(text):
    return [int(n) for n in re.findall(r"TEST READ lba=(\d+) count=1", text)]


class Partitions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.disk = mixed(tmp.name)
        b = cls.disk.read_bytes()
        cls.table = b[446:510]
        fat = struct.unpack_from("<H", b, BPB+14)[0]*512
        length = struct.unpack_from("<I", b, BPB+36)[0]*512
        cls.fats = [BPB+fat, BPB+fat+length]
        cls.root = cls.fats[1]+length
        cls.demo = b.index(b"DEMO    BIN", cls.root, cls.root+512)
        cls.first = struct.unpack_from("<H", b, cls.demo+26)[0]
        cls.note = b.index(b"NOTE    TXT", cls.root+512, cls.root+1024)

    @contextmanager
    def change(self, changes):
        with self.disk.open("r+b") as image:
            undo = []
            try:
                for pos, raw in changes:
                    image.seek(pos)
                    undo.append((pos, image.read(len(raw))))
                    image.seek(pos)
                    image.write(raw)
                image.flush()
                yield
            finally:
                for pos, raw in reversed(undo):
                    image.seek(pos)
                    image.write(raw)

    def command(self, line, case="", image=None):
        result = subprocess.run([os.environ["H13TEST"], "watch", "2", "3"], input=line+"\nquit\n",
                                capture_output=True, text=True, timeout=10,
                                env=dict(os.environ, H12_CASE=case, H13_DISK=str(image or self.disk)))
        self.assertEqual(result.returncode, 0, result.stderr+result.stdout[-400:])
        self.assertEqual(result.stderr, "")
        self.assertIn("H3 HOST PASS workers=0 auto-bind=no", result.stdout)
        return result.stdout

    def denied(self, text):
        self.assertNotRegex(text, r"H13_(?:DIR|LIST|FILE|CONTENT|TEXT|HEX|END)|H14_(?:PART|END)")

    def invalid(self, changes, command=DEMO):
        with self.change(changes):
            text = self.command(command)
        self.denied(text)
        self.assertIn("H13_DENIED filesystem or entry", text)
        self.assertEqual(reads(text)[-1], 0)

    def test_map_only(self):
        text = self.command(MBR)
        self.assertEqual(reads(text), [0])
        self.assertIn("H14_PART 1 type=0e start=2048 blocks=32768 format=FAT16", text)
        self.assertIn("H14_PART 2 type=0c start=36864 blocks=81920 format=FAT32", text)
        self.assertIn("H14_END generation=1", text)

    def test_explicit_selection(self):
        for slot, base, length, value in [(1, P16, N16, "Ryzova TOS"), (2, P32, N32, "Partition two")]:
            text = self.command(f"cat ok-1 {slot} /Docs/Note.Txt", "split")
            self.assertIn("H13_TEXT "+value+r"\x0aSafe\x1b[2J\x5ctest\x00\xff", text)
            lbas = reads(text)
            self.assertEqual(lbas[:2], [0, base])
            self.assertEqual(lbas[-1], 0)
            self.assertTrue(all(base <= n < base+length for n in lbas[1:-1]))
            if slot == 2:
                self.assertIn(HIGH, lbas)
        whole = self.command("ls ok-1 /")
        self.assertIn("H13_DENIED", whole)
        self.assertEqual(reads(whole), [0])

    def test_fat32_fragment(self):
        text = self.command(DEMO)
        self.assertIn(FRAGMENT, reads(text))
        rows = re.findall("^H13_HEX ([0-9a-f]+)$", text, re.M)
        self.assertEqual(bytes.fromhex("".join(rows)), BINARY)

    def test_fat32_directories_and_empty_file(self):
        text = self.command(LIST+"\nls ok-1 2 /docs\ncat ok-1 2 /empty.txt")
        self.assertIn("H13_LIST entries=4", text)
        self.assertIn("H13_DIR DOCS", text)
        self.assertIn("H13_FILE NOTE.TXT", text)
        self.assertIn("H13_CONTENT bytes=0\nH13_END generation=1", text)
        self.assertEqual(text.count("H13_END"), 3)

    def test_whole_fat32_large_clusters(self):
        # Sparse backing file, 4 KiB clusters, no partition table.
        path = self.disk.parent/"whole.img"
        with path.open("xb") as disk:
            disk.truncate(320*1024*1024)
        subprocess.run(["mformat", "-i", path, "-F", "-c", "8", "-N", "46", "::"], check=True)
        payload = bytes(range(256))*16
        subprocess.run(["mcopy", "-i", path, "-", "::LIMIT.BIN"], input=payload, check=True)
        text = self.command("hex ok-1 /limit.bin", image=path)
        self.assertEqual(bytes.fromhex("".join(re.findall("^H13_HEX ([0-9a-f]+)$", text, re.M))), payload)
        self.assertIn("H13_END generation=1", text)

    def test_repeated_partition_switching(self):
        # Exercise repeated sector tags beyond one byte and re-read the
        # partition table on every command, with no retained worker state.
        lines = ["cat ok-1 1 /docs/note.txt", NOTE]*10
        text = self.command("\n".join(lines))
        self.assertEqual(text.count("H13_END generation=1"), len(lines))
        self.assertEqual(reads(text).count(0), 2*len(lines))
        self.assertGreater(len(reads(text)), 255)
        self.assertEqual(re.findall("^H13_TEXT (\\w+)", text, re.M), ["Ryzova", "Partition"]*10)

    def test_partition_sector_size(self):
        for cmd in [MBR, LIST]:
            text = self.command(cmd, "4k")
            self.assertIn("H13_DENIED sector size", text)
            self.assertEqual(reads(text), [])
            self.denied(text)

    def test_invalid_commands_before_io(self):
        for cmd in ["parts", "parts ok-1 1", "parts ok-2", "ls ok-1 1 /..", "cat ok-2 1 /x",
                    "ls ok-1 5 /", "ls ok-1 01 /", "ls ok-1 +1 /", "ls ok-1 0 /", "ls ok-1 11 /"]:
            with self.subTest(cmd=cmd):
                text = self.command(cmd)
                self.assertIn("DENIED", text)
                self.assertIn("sizes=0 reads=0", text)
                self.denied(text)

    def test_map_validation(self):
        for at, raw in [(510, b"X"), (446, b"\x01"), (450, b"\0"), (454, u32(0)), (458, u32(0)),
                        (470, u32(P16+N16-1)), (470, u32(BLOCKS)), (474, u32(N32+1)),
                        (474, u32(0xffffffff)), (470, u32(0xfffffff0)), (446, bytes(64)),
                        (478, b"\x80"), (478, self.table[:16])]:
            with self.subTest(offset=at, value=raw), self.change([(at, raw)]):
                text = self.command(LIST)
                self.assertIn("H14_DENIED partition table", text)
                self.assertEqual(reads(text), [0])
                self.denied(text)

    def test_ambiguous_maps(self):
        for typ in (0x05, 0x0f, 0x85, 0xee):
            with self.change([(450, bytes([typ]))]):
                self.assertIn("H14_DENIED partition table", self.command(LIST))
        with self.change([(446, b"\x80"), (462, b"\x80")]):
            self.assertIn("H14_DENIED partition table", self.command(MBR))

    def test_empty_and_other_types(self):
        with self.change([(450, b"\x83")]):
            self.assertIn("format=unsupported", self.command(MBR))
            for slot in (1, 3, 4):
                text = self.command(f"ls ok-1 {slot} /")
                self.assertIn("H14_DENIED empty or unsupported", text)
                self.assertEqual(reads(text), [0])
            self.assertIn("H13_END", self.command(NOTE))

    def test_fourth_slot(self):
        with self.change([(462, bytes(16)), (494, self.table[16:32]), (498, b"\x0b"), (494, b"\x80")]):
            self.assertIn("H14_PART 4 type=0b", self.command(MBR))
            self.assertIn("H13_TEXT Partition two", self.command("cat ok-1 4 /docs/note.txt"))

    def test_wrong_partition_layout(self):
        for changes in [[(466, b"\x06")], [(474, u32(N32-1))], [(BPB+28, u32(0))],
                        [(BPB+28, u32(P32+1))]]:
            self.invalid(changes)
        self.invalid([(450, b"\x0c")], "ls ok-1 1 /")
        self.invalid([(458, u32(N16-1))], "ls ok-1 1 /")

    def test_fat32_bpb(self):
        for field, raw in [(13, b"\x03"), (16, b"\x01"), (17, b"\x10"), (19, b"\x01"), (22, b"\x01"),
                           (32, u32(65525)), (32, u32(0xffffffff)), (36, u32(0)), (36, u32(1)),
                           (36, u32(0x80000002)), (40, b"\x80"), (42, b"\x01"),
                           (44, u32(0)), (44, u32(1)), (44, u32(N32)), (44, u32(0x10000002))]:
            with self.subTest(field=field, value=raw):
                self.invalid([(BPB+field, raw)])

    def test_fat32_mirrors_and_links(self):
        self.invalid([(self.fats[1]+4*self.first, u32(0))])
        for value in (0, 1, 2, self.first, 0x0ffffff0, 0x0ffffff7, 0xffffffff):
            self.invalid([(f+4*self.first, u32(value)) for f in self.fats])
        for i in (0, 4, 8):
            self.invalid([(f+i, u32(0)) for f in self.fats])
        self.invalid([(self.note+20, b"\xff\xff")], NOTE)
        self.invalid([(self.root+512+58, b"\x02")], NOTE)

    def test_fat32_root_chain(self):
        # Move the last entries into a noncontiguous second root cluster.
        with self.disk.open("rb") as image:
            image.seek(self.root)
            orig = image.read(512)
        changes = [(self.root+64, (b"\xe5"+bytes(31))*14), (self.root+31*512, orig[64:]+bytes(64))]
        for f in self.fats:
            changes.extend([(f+8, u32(0xf0000021)), (f+4*33, u32(0xfffffff8))])
        with self.change(changes):
            self.assertIn("H13_LIST entries=4", self.command(LIST))
            self.assertIn("H13_END", self.command(DEMO))
        self.invalid(changes+[(f+8, u32(2)) for f in self.fats], LIST)

    def test_worker_cannot_cross_partition(self):
        text = self.command("ls ok-1 1 /", "outside")
        self.assertIn("H12_ABORTED", text)
        self.assertEqual(reads(text), [0])
        self.denied(text)

    def test_changed_map_discards_completed_data(self):
        text = self.command(NOTE+"\n"+MBR+"\nparts ok-2", "remap")
        failed, later = text.split("H12_ABORTED generation=1")
        self.denied(failed)
        self.assertEqual(reads(failed)[-2:], [HIGH, 0])
        self.assertIn("H12_DENIED stale", later)
        self.assertIn("H14_END generation=2", later)

    def test_mbr_io_errors(self):
        for case in ("send", "short", "tag", "failure", "closein", "final", "moved"):
            with self.subTest(case=case):
                text = self.command(MBR, case)
                self.denied(text)
                self.assertIn("H12_ABORTED", text)

    def test_trace_bounds(self):
        groups = [[], [0], [0, P32, HIGH, 0]]
        check_groups(groups, False)
        for bad in ([0, P16, HIGH, 0], [0, P32, P16, HIGH, 0], [0, P32, HIGH],
                    [0, P32, BLOCKS, HIGH, 0], [0, P32]+[HIGH]*64+[0]):
            with self.assertRaises(ValueError):
                check_groups([[], [0], bad], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
