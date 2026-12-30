# SPDX-License-Identifier: GPL-3.0-only
"""Real foreground sessions with synthetic directory changes and H4 packages."""
import re
import unittest

from inventory import CONFIG, change
from matching import ONE, PackageFixture
from plan import DISK, MOUSE, ROOT, SECOND
import watch as observer


class Reliability(PackageFixture):
    watch = observer.Watch.watch
    next_frame = observer.Watch.next_frame
    finish = observer.Watch.finish

    def ask(self, query="alerts", active=0, issued=0):
        start = len(self.log)
        self.proc.stdin.write(query.encode()+b"\n")
        self.expect("window_ms=60000\n", start)
        out = self.log[start:].decode()
        self.assertIn(f"H31_END query=alerts active={active} issued={issued} skipped=0 "
                      "clock_resets=0 saturated=0 threshold=3 window_ms=60000\n", out)
        self.assertEqual(out.count("H31_ACTIVE "), active)
        self.assertNotRegex(out, "H29_BEGIN|H28_DIAG|H30_EVENT|H29_DENIED")
        return out

    def cycle(self, count, occupied=ONE, vacant=(ROOT,)):
        for _ in range(count):
            self.bus(occupied)
            self.next_frame()
            self.bus(vacant)
            self.next_frame()

    def lose_module(self, count):
        saved = self.pointer.read_bytes()
        for _ in range(count):
            self.pointer.write_bytes(b"bad\n")
            self.next_frame()
            self.pointer.write_bytes(saved)
            self.next_frame()

    def test_threshold_quiet_fourth_filter_and_order(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(2)
        self.ask()
        self.cycle(1)
        self.expect("H31_ALERT type=disconnects")
        self.cycle(1)
        self.assertIn("type=disconnects hub=1 port=1", self.ask("alerts 1 1", 1, 1))
        self.ask("alerts 1 2", 0, 1)
        self.ask("alerts 2 1", 0, 1)
        self.finish()
        self.assertEqual(self.log.count(b"H31_ALERT "), 1)
        self.assertEqual(self.log.split(b"H31_ALERT")[0].count(b"event=detached"), 3)
        self.assertRegex(self.log, rb"H29_END events=1 candidates=0 auto-bind=no\nH31_ALERT .*?\nH31_HELP Devices keep")

    def test_history_eviction_does_not_erase_or_reissue_alert(self):
        self.bus([ROOT])
        self.watch("hardware")
        self.cycle(18)
        self.ask(active=1, issued=1)
        self.proc.stdin.write(b"history\n")
        self.expect("retained=32 overwritten=5")
        self.finish()
        self.assertEqual(self.log.count(b"H31_ALERT "), 1)

    def test_separate_ports_and_simultaneous_thresholds(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(1)
        self.cycle(1, [ROOT, DISK])
        self.cycle(1, [ROOT, MOUSE, DISK])
        self.ask()
        self.cycle(1, [ROOT, MOUSE, DISK])
        both = self.ask(active=2, issued=2)
        self.assertEqual(re.findall("H31_ACTIVE type=disconnects hub=1 port=(.)", both), ["1", "2"])
        self.ask("alerts 1 2", 1, 2)
        self.finish()

    def test_paired_descriptor_and_address_changes(self):
        self.supply(change(CONFIG, len(CONFIG)-1, 7), reads=(3, 4))
        self.watch("hardware")
        self.next_frame()
        self.next_frame()
        self.ask()
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.next_frame()
        self.assertIn("type=changes hub=1 port=1", self.ask(active=1, issued=1))
        self.bus([ROOT])
        self.next_frame()
        self.ask(issued=1)
        self.finish()

    def test_gap_and_root_change_invalidate_evidence(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(2)
        self.bus([])
        self.next_frame("H29_PAUSED reason=roots")
        self.bus([ROOT])
        self.next_frame()
        self.cycle(2)
        self.ask()
        self.cycle(1)
        self.ask(active=1, issued=1)
        self.bus([ROOT, SECOND])
        self.next_frame()
        self.ask(issued=1)
        self.finish()

    def test_module_loss_and_repair(self):
        self.watch()
        self.lose_module(2)
        self.ask()
        self.lose_module(2)
        self.assertIn("type=driver hub=1 port=1", self.ask(active=1, issued=1))
        self.assertEqual(self.log.count(b"H31_ALERT "), 1)
        self.assertEqual(self.log.split(b"H31_ALERT")[0].count(b"reason=module-unavailable"), 3)
        self.bus([ROOT])
        self.next_frame()
        self.ask(issued=1)
        self.finish()

    def test_continuing_module_failure_is_quiet(self):
        self.pointer.unlink()
        self.watch()
        for _ in range(5):
            self.next_frame()
        self.ask()
        self.finish()

    def test_candidate_switches_do_not_imply_module_errors(self):
        self.watch()
        for _ in range(4):
            pkg = self.install("specific")
            self.next_frame()
            pkg.unlink()
            self.next_frame()
        self.ask()
        self.finish()
        self.assertEqual(self.log.count(b"event=compatibility"), 8)

    def test_change_breaks_module_continuity(self):
        self.watch()
        self.lose_module(2)
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.next_frame()
        self.lose_module(2)
        self.ask()
        self.finish()

    def test_hardware_mode_has_no_module_or_registry_warnings(self):
        (self.registry/".pending").touch()
        self.watch("hardware")
        self.lose_module(4)
        self.ask()
        self.finish()

    def test_automatic_retries_warn_once_and_rearm(self):
        marker = self.registry/".pending"
        marker.touch()
        self.watch(until="H29_PAUSED")
        self.expect("H31_ALERT type=registry hub=0 port=0")
        self.next_frame("H29_PAUSED")
        self.assertIn("type=registry hub=0 port=0", self.ask("alerts 1 1", 1, 1))
        marker.unlink()
        self.next_frame()
        self.ask(issued=1)
        marker.touch()
        for _ in range(3):
            self.next_frame("H29_PAUSED")
        self.ask(active=1, issued=2)
        self.finish()
        self.assertEqual(self.log.count(b"H31_ALERT "), 2)
        self.assertNotIn(b"event=detached", self.log)

    def test_pause_reason_switch_and_incomplete_walk(self):
        self.watch()
        self.bus([])
        for _ in range(2):
            self.next_frame("H29_PAUSED reason=roots")
        self.bus(ONE, [ROOT])
        for _ in range(2):
            self.next_frame("H29_PAUSED reason=inventory")
        self.ask()
        self.next_frame("H29_PAUSED reason=inventory")
        self.assertIn("type=inventory hub=0 port=0", self.ask(active=1, issued=1))
        self.bus([])
        self.next_frame("H29_PAUSED reason=roots")
        self.ask(issued=1)
        self.finish()

    def test_descriptor_failures_are_global_and_recover(self):
        self.supply(reported=7, reads=(3, 4, 5))
        self.watch()
        for _ in range(3):
            self.next_frame("H29_PAUSED reason=descriptors")
        self.assertIn("type=descriptors hub=0 port=0", self.ask(active=1, issued=1))
        self.next_frame()
        self.ask(issued=1)
        self.finish()

    def test_alert_queries_do_not_read_descriptors(self):
        self.supply(reported=7, reads=(3,))
        self.watch()
        for _ in range(5):
            self.ask("alerts 127 127")
        self.next_frame("H29_PAUSED reason=descriptors")
        self.finish()
        self.assertEqual(self.log.count(b"TEST pin="), 2)

    def test_exact_command_fragmentation_and_invalid_bytes(self):
        self.watch()
        invalid = [b"alerts ", b"alerts 1", b"alerts  1 1", b"alerts +1 1", b"alerts 0 1", b"alerts 1 01",
                   b"alerts 128 2", b"alerts 1 128", b"alerts 1 2 3", b"alerts\r", b"alerts\0", b"alert",
                   b"alerts"+b"x"*300, b"alerts clear", b"alerts\t1 1", b"guard"]
        self.proc.stdin.write(b"\n".join(invalid)+b"\nale")
        self.expect("H29_DENIED")
        self.proc.stdin.write(b"rts\n")
        self.expect("H31_END query=alerts")
        self.finish()
        self.assertEqual(self.log.count(b"H29_DENIED"), len(invalid))
        self.assertEqual(self.log.count(b"H31_END "), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
