# SPDX-License-Identifier: GPL-3.0-only
"""Follow live warnings using real foreground processes and the H4 registry."""
import time
import unittest
from matching import ONE, PackageFixture
from plan import ROOT, SECOND, DISK, MOUSE
import reliability


class Follow(PackageFixture):
    watch = reliability.Reliability.watch
    next_frame = reliability.Reliability.next_frame
    finish = reliability.Reliability.finish
    cycle = reliability.Reliability.cycle
    lose_module = reliability.Reliability.lose_module

    def query(self, active, closed=0, coords="", retained=None, overwritten=0):
        start = len(self.log)
        self.proc.stdin.write(("follow"+coords+"\n").encode())
        self.expect(f"H32_END query=follow active={active} closed={closed} "
                    f"retained={closed if retained is None else retained} overwritten={overwritten} saturated=0\n", start)
        lines = self.log[start:].decode().splitlines()
        rows = [s for s in lines if s.startswith(("H32_CURRENT ", "H32_PAST "))]
        self.assertEqual(len(rows), active+closed)
        for i, s in enumerate(lines):
            if s in rows:
                self.assertTrue(lines[i+1].startswith("H32_HELP "))
        return "\n".join(rows)

    def test_vacant_return_and_repeat(self):
        self.bus([ROOT])
        self.watch("hardware")
        self.cycle(3)
        self.assertIn("state=vacant", self.query(1))
        self.bus(ONE)
        for _ in range(8):
            self.next_frame()
        self.assertIn("state=settling", self.query(1))
        self.bus([ROOT])
        self.next_frame()
        self.assertIn("state=vacant", self.query(1))
        self.finish()
        self.assertEqual(self.log.count(b"H31_ALERT "), 1)
        self.assertEqual(self.log.count(b"H32_UPDATE "), 3)

    def test_stable_automatic_samples(self):
        self.bus([ROOT])
        self.watch("hardware")
        self.cycle(3)
        self.bus(ONE)
        self.next_frame()
        self.expect("H32_UPDATE type=disconnects hub=1 port=1 state=settling")
        time.sleep(2)  # Leave scheduling margin within the six-second expect timeout.
        self.expect("H32_UPDATE type=disconnects hub=1 port=1 state=steady")
        self.assertIn("state=steady", self.query(1))
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.next_frame()
        self.assertIn("state=settling", self.query(1))
        self.finish()

    def test_multi_port_filter_and_global_scan_gap(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(3, [ROOT, MOUSE, DISK])
        self.assertIn("port=2 state=vacant", self.query(1, coords=" 1 2"))
        self.query(0, coords=" 2 2")
        self.query(2)
        self.bus([])
        for _ in range(3):
            self.next_frame("H29_PAUSED")
        self.assertEqual(self.query(1, 2).count("reason=scan-gap"), 2)
        self.assertIn("type=roots hub=0 port=0 state=retrying", self.query(1, 1, " 1 2", 2))
        self.bus(ONE)
        self.next_frame()
        self.assertIn("reason=scan-ok", self.query(0, 1, " 2 2", 3))
        self.finish()

    def test_driver_missing_candidate_and_removed_package(self):
        self.watch()
        self.lose_module(3)
        self.assertIn("state=candidate", self.query(1))
        self.pointer.unlink()
        self.next_frame()
        self.assertIn("state=missing", self.query(1))
        (self.registry/"motion.1.pointer.any").unlink()
        self.next_frame()
        self.assertIn("state=unmatched", self.query(1))
        self.bus([ROOT])
        self.next_frame()
        self.assertIn("last=unmatched reason=detached", self.query(0, 1))
        self.finish()
        self.assertEqual(self.log.count(b"H31_ALERT "), 1)

    def test_composite_requires_both_candidates(self):
        self.watch()
        key = self.work.parent/"h5/modules/private.rzmod"
        saved = key.read_bytes()
        key.unlink()
        self.next_frame()
        self.lose_module(3)
        self.assertIn("state=missing", self.query(1))
        (self.registry/"keys.1.keyboard.any").unlink()
        self.next_frame()
        self.assertIn("state=unmatched", self.query(1))
        key.write_bytes(saved)
        self.install("keys", "keyboard", "any")
        self.next_frame()
        self.assertIn("state=candidate", self.query(1))
        self.finish()

    def test_attachment_change_is_not_driver_recovery(self):
        self.watch()
        self.lose_module(3)
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.next_frame()
        self.assertIn("reason=changed", self.query(0, 1))
        self.finish()

    def test_two_kinds_same_port_and_root_boundary(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(3)
        for addr in range(1, 6):
            self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", f"addr {addr} ".encode()))])
            self.next_frame()
        self.assertIn("type=changes", self.query(2))
        self.bus([ROOT, SECOND])
        self.next_frame()
        self.assertEqual(self.query(0, 2).count("reason=roots"), 2)
        self.finish()

    def test_scan_failure_changes_reason(self):
        self.bus([])
        self.watch(until="H29_PAUSED")
        for _ in range(2):
            self.next_frame("H29_PAUSED")
        self.assertIn("state=retrying", self.query(1))
        self.bus(ONE, [ROOT])
        self.next_frame("H29_PAUSED")
        self.assertIn("reason=cause-changed", self.query(0, 1))
        self.bus(ONE)
        self.next_frame()
        self.finish()
        self.assertNotIn(b"reason=scan-ok", self.log)

    def test_registry_churn_bounded_history(self):
        marker = self.registry/".pending"
        self.watch()
        for _ in range(18):
            marker.touch()
            for _ in range(3):
                self.next_frame("H29_PAUSED")
            marker.unlink()
            self.next_frame()
        self.assertEqual(self.query(0, 16, " 127 127", overwritten=2).count("reason=scan-ok"), 16)
        self.finish()
        self.assertEqual(self.log.count(b"H32_CLOSE "), 18)
        self.assertEqual(self.log.count(b"H32_UPDATE "), 18)

    def test_invalid_commands_and_fragmentation(self):
        self.watch()
        invalid = [b"follow ", b"follow 1", b"follow 1 2 3", b"follow -1 1", b"follow 0 1",
                   b"follow 01 1", b"follow 1 128", b"follow 128 1", b"follow  1 2", b"follow\t1 2",
                   b"follow\r", b"follow\0", b"follow clear", b"follow"+b"1"*100]
        self.proc.stdin.write(b"\n".join(invalid)+b"\nfol")
        self.expect("H29_DENIED")
        self.proc.stdin.write(b"low 127 127\n")
        self.expect("H32_END query=follow")
        self.finish()
        self.assertEqual(self.log.count(b"H29_DENIED"), len(invalid))
        self.assertEqual(self.log.count(b"H32_END "), 1)

    def test_memory_only_and_no_replay(self):
        self.supply(reported=7, reads=(3,))
        self.watch()
        for _ in range(5):
            self.query(0)
        self.next_frame("H29_PAUSED reason=descriptors")
        self.finish(eof=True)
        self.assertEqual(self.log.count(b"TEST pin="), 2)
        self.assertNotRegex(self.log, rb"H32_UPDATE|H32_CLOSE|H32_HELP")


if __name__ == "__main__":
    unittest.main(verbosity=2)
