# SPDX-License-Identifier: GPL-3.0-only
"""Exercise foreground guidance and guard holds with real supervisor processes."""
import unittest
import isolation
import recovery
import reliability
import health
from cli import STALE
from matching import ONE, PackageFixture
from plan import ROOT, SECOND, MOUSE, DISK, FOUR

BAD = [" ", " 0 1", " 1", " 01 2", " 1 01", " 128 1", " 1 128", " -1 1",
       "  1 1", " 1 1 ", " 1 1 2", "\t1 2", " 1 +2", " 1 1\r", " 1 1\0", "x 1 1"]


class Guidance(PackageFixture):
    watch = reliability.Reliability.watch
    next_frame = reliability.Reliability.next_frame
    finish = reliability.Reliability.finish
    cycle = reliability.Reliability.cycle
    lose_module = reliability.Reliability.lose_module

    def guide(self, shown, coords="", total=None, paused=0, hardware=0):
        offset = len(self.log)
        self.proc.stdin.write(("guide"+coords+"\n").encode())
        self.expect(f"H33_END query=guide shown={shown} total={shown if total is None else total} "
                    f"paused={paused} skipped=0 hardware={hardware}\n", offset)
        rows = [s for s in self.log[offset:].decode().splitlines() if s.startswith("H33_")]
        text = "\n".join(rows)
        self.assertEqual(text.count("H33_PORT "), shown)
        self.assertIn("H33_HELP ", text)
        self.assertNotRegex(text, "slot=|ticket=|approval=|profile=|cafe-1008|H33_HOLD")
        return text

    def test_one_missing_module_before_any_warning(self):
        self.watch()
        self.guide(0)
        saved = self.pointer.read_bytes()
        self.pointer.unlink()
        self.next_frame()
        row = self.guide(1, " 1 1")
        self.assertIn("driver=missing next=module", row)
        self.assertIn("enter hold 1 1 in guard", row)
        self.assertNotIn("enter hold", self.guide(0, " 1 2", total=1))
        self.pointer.write_bytes(saved)
        self.next_frame()
        self.guide(0)
        self.finish()
        self.assertNotIn(b"H31_ALERT ", self.log)

    def test_unsupported_or_absent_package_alone_is_quiet(self):
        for f in self.registry.iterdir():
            f.unlink()
        self.watch()
        self.guide(0)
        self.finish()

    def test_watch_hardware_skips_registry(self):
        (self.registry/".pending").touch()
        self.pointer.unlink()
        self.watch("hardware")
        self.guide(0, hardware=1)
        self.finish()

    def test_candidate_and_unmatched(self):
        self.watch()
        self.lose_module(3)
        row = self.guide(1)
        self.assertIn("driver=candidate next=review", row)
        self.assertNotIn("enter hold", row)
        (self.registry/"motion.1.pointer.any").unlink()
        self.next_frame()
        self.assertIn("driver=unmatched next=package", self.guide(1))
        self.finish()

    def test_paused_scan_cannot_reuse_an_old_target(self):
        self.pointer.unlink()
        self.watch()
        self.guide(1)
        self.bus([])
        self.next_frame("H29_PAUSED")
        row = self.guide(0, " 1 1", paused=1)
        self.assertIn("H33_PAUSED reason=roots", row)
        self.assertNotIn("enter hold", row)
        self.bus([ROOT])
        self.next_frame()
        self.guide(0)
        self.finish()

    def test_filtered_view_counts_peers_before_filter(self):
        self.bus([ROOT, SECOND])
        self.watch()
        self.cycle(3, FOUR, [ROOT, SECOND])
        vacant = self.guide(4)
        self.assertEqual(vacant.count("next=vacant"), 4)
        self.assertNotIn("enter hold", vacant)
        self.bus(FOUR)
        self.next_frame()
        row = self.guide(1, " 2 4", total=4)
        self.assertIn("hub=2 port=4 group=2 peers=1 flagged_peers=1", row)
        self.assertIn("next=wait", row)
        self.assertIn("enter hold 2 4 in guard", row)
        self.assertIn("shared connections", row)
        self.assertNotIn("enter hold 1", row)
        self.finish()

    def test_vacant_coordinate_has_no_group(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(3)
        self.bus([ROOT, DISK])
        self.next_frame()
        self.assertIn("hub=1 port=1 group=0 peers=0 flagged_peers=0", self.guide(1))
        self.bus([ROOT, MOUSE, DISK])
        self.next_frame()
        self.assertIn("hub=1 port=1 group=1 peers=1 flagged_peers=0", self.guide(1))
        self.finish()

    def test_merge_link_and_driver_and_clear_at_root_change(self):
        self.bus([ROOT])
        self.watch()
        self.cycle(3)
        self.bus(ONE)
        self.pointer.unlink()
        self.next_frame()
        for addr in range(2, 5):
            self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", f"addr {addr} ".encode()))])
            self.next_frame()
        row = self.guide(1)
        self.assertIn("disconnects=1 changes=1 link=settling driver=missing next=wait", row)
        self.bus([ROOT, SECOND])
        self.next_frame()
        self.guide(0)
        self.finish()

    def test_no_extra_reads_even_under_repeated_queries(self):
        self.supply(reported=7, reads=(3,))
        self.watch()
        for _ in range(12):
            self.guide(0)
        self.next_frame("H29_PAUSED reason=descriptors")
        self.assertIn("reason=descriptors", self.guide(0, paused=1))
        self.finish()
        self.assertEqual(self.log.count(b"TEST pin="), 2)

    def test_strict_grammar_and_guard_separation(self):
        self.watch()
        bad = ["guide"+s for s in BAD]+["hold 1 1", "guide"+"x"*100]
        self.proc.stdin.write(("\n".join(bad)+"\ngui").encode())
        self.expect("H29_DENIED")
        self.proc.stdin.write(b"de 127 127\n")
        self.expect("H33_END query=guide")
        self.finish()
        self.assertEqual(self.log.count(b"H29_DENIED"), len(bad))
        self.assertEqual(self.log.count(b"H33_END "), 1)
        self.assertNotRegex(self.log, rb"H33_HOLD|H24_ISOLATED")


class Holds(PackageFixture):
    query = health.Health.query
    events = health.Health.events
    resume = isolation.Isolation.resume
    held = isolation.Isolation.held
    flag = recovery.Recovery.flag

    def hold(self, hub, port, slot, pending=0):
        offset = self.send(f"hold {hub} {port}")
        self.expect(f"H24_ISOLATED slot={slot} pending={pending}\n", offset)
        self.expect(f"H33_HOLD hub={hub} port={port} slot={slot}\n", offset)
        self.expect(f"request resume {slot} for fresh review.", offset)

    def test_peer_progress_and_stale_grant(self):
        self.supervise(FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.hold(1, 1, 1)
        self.held("run 1 t1-2")
        self.cmd("run 2 t2-2", "H16_SIZE")
        self.resume(ready="t1-3")
        self.cmd("run 1 t1-2", STALE)
        self.assertEqual(self.events(1), ["attach", "isolate", "resume"])
        self.assertEqual(self.events(2), ["attach"])
        self.assertEqual(self.stop().count(b"TEST worker="), 1)

    def test_match_current_coordinates_after_slot_shift(self):
        self.supervise([ROOT, DISK])
        self.hold(1, 2, 1)
        self.held("status 1")
        self.hold(1, 2, 1)
        self.assertEqual(self.events(1), ["attach", "isolate"])
        self.stop()

    def test_invalid_or_absent_does_not_hold_any_port(self):
        self.supervise(FOUR)
        for suffix in [""]+BAD:
            marker = "DENIED line" if "\r" in suffix or "\0" in suffix or "\t" in suffix else "DENIED use hold"
            self.expect(marker, self.send("hold"+suffix))
        for coords in ("1 4", "2 2", "127 127"):
            self.expect("DENIED hold port outside", self.send("hold "+coords))
        self.expect("DENIED command", self.send("guide 1 1"))
        self.assertEqual([row["isolation"] for row in self.query("health")[:4]], ["clear"]*4)
        self.assertNotRegex(self.stop(), rb"H24_ISOLATED|H33_HOLD|TEST worker")

    def test_inflight_and_peer(self):
        self.supervise(FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        gate = self.flag("input.1")
        offset = self.send("run 1 t1-2")
        self.expect("H8_READY", offset)
        self.hold(1, 1, 1, pending=1)
        self.held("status 1")
        self.state("grant 3 t3-1 capacity.v1", "granted", 2)
        self.cmd("run 3 t3-2", "H16_SIZE")
        gate.unlink()
        self.expect("DONE slot=1", offset)
        self.held("status 1")
        self.stop()

    def test_hold_during_resume_vetoes_reopening(self):
        self.supervise(ONE)
        self.hold(1, 1, 1)
        gate = self.flag("control.1")
        a = self.send("resume 1")
        self.expect("H24_CHECK slot=1", a)
        self.hold(1, 1, 1, pending=1)
        gate.unlink()
        self.expect("H24_HELD slot=1", a)
        self.held("status 1")
        self.stop()

    def test_partial_eof_and_fragmented_input(self):
        self.supervise(FOUR)
        self.proc.stdin.write(b"ho")
        self.proc.stdin.write(b"ld 2 4\nhold 1")
        self.expect("H33_HOLD hub=2 port=4 slot=4")
        self.assertEqual(self.stop(eof=True).count(b"H24_ISOLATED "), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
