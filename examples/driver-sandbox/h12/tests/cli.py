# SPDX-License-Identifier: GPL-3.0-only
"""Check the native state machines against synthetic USB and real workers."""
import os
import re
import subprocess
import unittest

BIN = os.environ["H12TEST"]
WATCH = ("watch", "2", "3")
READ = "read ok-1 17 1"


class Blocks(unittest.TestCase):
    def run_case(self, text="", case="", args=WATCH, fail=False):
        r = subprocess.run([BIN, *args], input=text, capture_output=True, text=True,
                           env=dict(os.environ, H12_CASE=case), timeout=7)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.returncode, int(fail), r.stdout[-400:])
        if not fail:
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", r.stdout)
        return r.stdout

    def cmd(self, text, case=""):
        return self.run_case(text+"\nquit\n", case)

    def no_data(self, text):
        for token in ("H12_HEX", "H12_DATA", "H12_END"):
            self.assertNotIn(token, text)

    def payload(self, text, lba, count, sector, gen=1):
        self.assertIn(f"H12_DATA generation={gen} lba={lba} count={count} bytes={sector*count}", text)
        self.assertEqual(text.count("H12_END generation="), 1)
        data = bytes.fromhex("".join(re.findall(r"^H12_HEX ([0-9a-f]{128})$", text, re.M)))
        self.assertEqual(data, bytes((i+lba) & 255 for i in range(sector*count)))

    def test_dedicated_only(self):
        self.assertIn("H12_DENIED", self.run_case(case="normal", fail=True))

    def test_arguments(self):
        for args in [("watch",), ("watch", "2"), ("watch", "0", "1"), (*WATCH, "write"),
                     ("watch", "02", "3"), ("watch", "1", "128")]:
            self.assertIn("H12_DENIED", self.run_case(args=args, fail=True))

    def test_unavailable(self):
        for case in ("empty", "busy", "unsupported"):
            text = self.cmd(READ, case)
            self.assertNotIn("H12_ATTACHED", text)
            self.assertNotIn("TEST READ", text)
            self.no_data(text)
        for case in ("input", "ambiguous"):
            self.no_data(self.run_case(case=case, fail=True))

    def test_no_implicit_reads(self):
        self.assertIn("sizes=0 reads=0", self.cmd("status"))
        self.assertIn("sizes=0 reads=0", self.run_case(READ))  # partial line and EOF

    def test_size(self):
        text = self.cmd("size ok-1")
        self.assertIn("H12_SIZE block=512 bytes=16777216", text)
        self.assertIn("sizes=1 reads=0", text)
        self.no_data(text)

    def test_grammar(self):
        for line in ("read", "size", "write ok-1 1 1", "read  ok-1 0 1", "read ok-1 0 1 ",
                     "read ok-1 +2 1", "read ok-1 00 1", "read ok-1 -1 1", "read ok-1 1 0",
                     "read ok-1 1 9", "read ok-1 1 01", "read ok-1 0 1 0", "read ok-1 0x20 1",
                     "read ok-1 4294967296 1", "read ok-1 1 4294967297", "read ok-1 /dev/zero 1"):
            with self.subTest(line=line):
                text = self.cmd(line)
                self.assertIn("H12_DENIED command", text)
                self.assertIn("sizes=0 reads=0", text)

    def test_line_boundaries(self):
        for line in (READ+"\x00x", READ+"\r", "x"*256+READ, "\t"+READ, READ+"\x1b"):
            text = self.cmd(line+"\n"+READ)
            self.assertEqual(text.count("H12_DENIED line"), 1)
            self.assertIn("sizes=1 reads=1", text)
            self.payload(text, 17, 1, 512)
        self.payload(self.cmd(READ, "split"), 17, 1, 512)

    def test_status_bits_and_lengths(self):
        self.assertIn("TEST lengths=65536 bits=104", self.cmd("status", "bits"))

    def test_all_counts(self):
        for count in range(1, 9):
            self.payload(self.cmd(f"read ok-1 0 {count}"), 0, count, 512)

    def test_end_of_media(self):
        self.payload(self.cmd("read ok-1 32760 8"), 32760, 8, 512)
        self.payload(self.cmd("read ok-1 32767 1"), 32767, 1, 512)
        for args in ("32761 8", "32768 1", "4294967295 1"):
            text = self.cmd("read ok-1 "+args)
            self.assertIn("H12_DENIED range", text)
            self.assertIn("sizes=1 reads=0", text)

    def test_largest_supported_lba(self):
        self.payload(self.cmd("read ok-1 4294967294 1", "max"), 4294967294, 1, 512)
        self.assertIn("sizes=1 reads=0", self.cmd("read ok-1 4294967294 2", "max"))

    def test_sector_sizes(self):
        self.payload(self.cmd(READ, "4k"), 17, 1, 4096)
        for line, case in [("read ok-1 1 2", "4k"), (READ, "2k")]:
            text = self.cmd(line, case)
            self.assertIn("H12_DENIED range", text)
            self.assertIn("sizes=1 reads=0", text)

    def test_stale_ticket(self):
        text = self.cmd("read ok-2 0 1\nsize ok-10\nread OK-1 0 1")
        self.assertIn("sizes=0 reads=0", text)
        self.assertEqual(text.count("H12_DENIED stale"), 3)

    def test_rescan(self):
        text = self.cmd("rescan\n"+READ+"\nread ok-2 17 1")
        self.assertIn("H12_DENIED stale", text)
        self.payload(text, 17, 1, 512, 2)

    def test_preflight_failure(self):
        for case in ("changed", "capacity", "openin", "openout"):
            with self.subTest(case=case):
                text = self.cmd(READ, case)
                self.no_data(text)
                self.assertIn("H12_ABORTED generation=1", text)
                self.assertNotIn("TEST READ", text)

    def test_fail_closed(self):
        for case in ("send", "short", "shortstatus", "phase", "failure", "residue", "signature",
                     "tag", "closein", "closeout", "moved", "final", "corrupt", "exit"):
            with self.subTest(case=case):
                text = self.cmd(READ+"\n"+READ, case)
                self.no_data(text)
                self.assertIn("H12_ABORTED generation=1", text)
                self.assertEqual(text.count("TEST READ"), 1)
                self.assertIn("H12_DENIED stale", text)

    def test_disconnect_recovery(self):
        text = self.cmd(READ+"\n"+READ+"\nread ok-2 8 2", "disconnect")
        self.assertIn("H12_ABORTED generation=1", text)
        self.no_data(text.split("H12_DETACHED generation=1")[0])
        self.assertIn("H12_DENIED stale", text)
        self.assertIn("sizes=2 reads=2", text)
        self.payload(text, 8, 2, 512, 2)

    def test_repeated_reads(self):
        text = self.cmd("\n".join([READ]*32))
        self.assertEqual(text.count("H12_END generation=1"), 32)
        self.assertIn("sizes=32 reads=32", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
