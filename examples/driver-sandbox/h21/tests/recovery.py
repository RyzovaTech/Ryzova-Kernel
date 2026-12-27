# SPDX-License-Identifier: GPL-3.0-only
"""Drive the H21 supervisor and its real child processes on synthetic USB."""
import os
import re
import shutil
import signal
import unittest

import plan
from cli import DENIED, LAB, PortFixture, STALE
from profiles import ONE, POINTER


class Recovery(PortFixture):
    tag = "H18"
    bus = plan.Planning.bus
    call = plan.Planning.call
    supervise = plan.Planning.supervise

    def setUp(self):
        super().setUp()
        for module in ("h20/pointer.rzmod", "h5/modules/private.rzmod"):
            dst = self.work.parent/module
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(LAB/module, dst)
        self.pointer = self.work.parent/"h20/pointer.rzmod"

    def flag(self, name):
        path = self.work/name
        path.touch()
        return path

    def unplug(self, slot, group):
        start = len(self.log)
        flag = self.flag(f"absent.{slot}")
        self.expect(f"GROUP hold group={group} slot={slot}", start)
        self.expect(f"H16_DETACHED slot={slot} ", start)
        return start, flag

    def test_opt_in_and_inventory_remain_passive(self):
        self.bus(plan.FOUR)
        self.call("guard", success=False, H16_ORDINARY="1")
        self.call("scan", success=False, H16_ORDINARY="1")
        self.assertNotIn(b"H21_", self.call("scan"))
        self.supervise(plan.FOUR)
        self.expect("GROUP slot=4 group=2 state=open", self.send("status"))
        self.assertNotRegex(self.stop(), rb"H21_|TEST worker|TEST input|TEST capacity")

    def test_killed_worker_requires_a_fresh_grant_and_preserves_peer(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        kill = self.flag("kill.1")
        self.state("run 1 t1-2", "ready", 3)
        self.assertIn(b"H21_REVIEW slot=1 reason=abort remaining=0", self.log)
        self.cmd("run 1 t1-2", STALE)
        self.cmd("run 1 t1-3", DENIED)
        self.assertEqual(self.log.count(b"TEST worker="), 1)
        self.assertNotRegex(self.log, rb"H16_POINTER|H21_AUTO|TEST capacity")
        self.cmd("run 2 t2-2", "H16_SIZE slot=2")
        kill.unlink()
        self.state("grant 1 t1-3 pointer.v1", "granted", 4)
        self.cmd("run 1 t1-4", POINTER)
        out = self.stop()
        self.assertEqual(out.count(b"H16_POINTER "), 1)
        self.assertEqual(out.count(b"TEST input="), 2)
        self.assertEqual(out.count(b"TEST SIGKILL"), 1)

    def test_second_failure_stays_blocked_through_group_review(self):
        self.supervise(plan.FOUR)
        self.flag("kill.1")
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("run 1 t1-2", "ready", 3)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.state("grant 1 t1-4 pointer.v1", "granted", 5)
        self.state("run 1 t1-5", "blocked", 6)
        self.cmd("restart 1 t1-6", DENIED)
        a, _ = self.unplug(2, 1)
        self.expect("RECOVERY complete group=1", a)
        self.cmd("status 1", "H16_STATE slot=1")
        self.assertIn(b"state=blocked ticket=t1-7", self.log[a:])
        self.cmd("grant 1 t1-7 pointer.v1", DENIED)
        out = self.stop()
        self.assertEqual(out.count(b"H21_REVIEW"), 1)
        self.assertNotIn(b"H16_POINTER", out)

    def test_bad_disk_tag_never_reissues_a_command(self):
        self.supervise(plan.FOUR)
        bad = self.flag("badtag.2")
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.state("run 2 t2-2", "ready", 3)
        self.cmd("run 2 t2-2", STALE)
        self.assertEqual(self.log.count(b"TEST capacity=4"), 1)
        self.assertNotIn(b"H16_SIZE", self.log)
        bad.unlink()
        self.state("grant 2 t2-3 capacity.v1", "granted", 4)
        self.cmd("run 2 t2-4", "H16_SIZE slot=2")
        self.assertEqual(self.stop().count(b"TEST capacity=4"), 2)

    def test_mutated_binding_is_quarantined(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 keyboard.v1", "granted", 2)
        self.flag("mutate.1")
        self.state("run 1 t1-2", "blocked", 3)
        self.cmd("grant 1 t1-3 pointer.v1", DENIED)
        self.assertNotRegex(self.stop(), rb"TEST worker|H8_READY|H16_KEYBOARD")

    def test_module_change_cannot_switch_the_approved_operation(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.pointer.write_bytes((LAB/"h5/modules/rotate.rzmod").read_bytes())
        self.state("run 1 t1-2", "blocked", 3)
        self.assertNotRegex(self.stop(), rb"TEST worker|H8_READY|H16_POINTER")

    def test_detach_burns_sibling_approval_only_in_affected_group(self):
        self.supervise(plan.FOUR)
        for i in (2, 3):
            self.state(f"grant {i} t{i}-1 capacity.v1", "granted", 2)
        a, removed = self.unplug(1, 1)
        self.expect("RECOVERY complete group=1", a)
        self.assertIn(b"H21_AUTO group=1 attempt=1", self.log[a:])
        self.cmd("run 2 t2-2", STALE)
        self.assertNotIn(b"TEST capacity=", self.log)
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        removed.unlink()
        self.expect("state=ready ticket=t1-2")
        self.cmd("grant 1 t1-1 pointer.v1", STALE)
        self.state("grant 2 t2-3 capacity.v1", "granted", 4)
        self.cmd("run 2 t2-4", "H16_SIZE slot=2")
        self.assertEqual(self.stop().count(b"RECOVERY begin"), 1)

    def test_busy_member_defers_review_and_other_group_runs(self):
        self.supervise(plan.FOUR)
        for i in (2, 3):
            self.state(f"grant {i} t{i}-1 capacity.v1", "granted", 2)
        gate = self.flag("storage.2")
        self.expect("TEST capacity=4", self.send("run 2 t2-2"))
        a, _ = self.unplug(1, 1)
        self.expect("DENIED group=1 state=held", self.send("status 1"))
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.assertNotIn(b"H21_AUTO", self.log[a:])
        gate.unlink()
        self.expect("RECOVERY complete group=1", a)
        self.assertLess(self.log.index(b"DONE slot=2", a), self.log.index(b"H21_AUTO", a))
        self.cmd("run 2 t2-2", STALE)
        self.stop()

    def test_second_group_does_not_wait_for_stalled_review(self):
        self.supervise(plan.FOUR)
        gate = self.flag("control.2")
        a, _ = self.unplug(1, 1)
        self.expect("H21_AUTO group=1 attempt=1", a)
        self.expect("DENIED group=1 state=checking", self.send("status 2"))
        b, _ = self.unplug(4, 2)
        self.expect("RECOVERY complete group=2", b)
        self.state("grant 3 t3-2 capacity.v1", "granted", 3)
        self.cmd("run 3 t3-3", "H16_SIZE slot=3")
        self.assertNotIn(b"RECOVERY complete group=1", self.log[a:])
        gate.unlink()
        self.expect("RECOVERY complete group=1", a)
        self.stop()

    def test_detach_after_ack_repeats_whole_group(self):
        self.supervise(plan.FOUR)
        gate = self.flag("control.2")
        a, removed = self.unplug(1, 1)
        self.expect("DONE slot=1", a)
        removed.unlink()
        self.expect("state=ready ticket=t1-2", a)
        b, _ = self.unplug(1, 1)
        gate.unlink()
        self.expect("RECOVERY repeat group=1", b)
        self.expect("H21_AUTO group=1 attempt=2", b)
        self.expect("RECOVERY complete group=1", b)
        self.assertEqual(self.log[a:].count(b"DONE slot=2"), 2)
        self.assertEqual(self.log[a:].count(b"RECOVERY complete group=1"), 1)
        self.stop()

    def test_flapping_requires_manual_review_and_resets_only_on_success(self):
        self.supervise(plan.FOUR)
        for i in (1, 2):
            a, removed = self.unplug(1, 1)
            self.expect("RECOVERY complete group=1", a)
            self.assertIn(f"H21_AUTO group=1 attempt={i}".encode(), self.log[a:])
            removed.unlink()
            self.expect(f"state=ready ticket=t1-{i+1}", a)
        a, removed = self.unplug(1, 1)
        self.expect("H21_MANUAL group=1 reason=limit", a)
        self.expect("DENIED group=1 state=manual", self.send("status 2"))
        self.expect("GROUP slot=1 group=1 state=manual", self.send("status"))
        self.state("grant 3 t3-1 capacity.v1", "granted", 2)
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.assertNotIn(b"RECOVERY begin", self.log[a:])
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        removed.unlink()
        self.expect("state=ready ticket=t1-4", a)
        b, _ = self.unplug(1, 1)
        self.expect("H21_AUTO group=1 attempt=1", b)
        self.expect("RECOVERY complete group=1", b)
        self.assertEqual(self.stop().count(b"H21_MANUAL"), 1)

    def test_interrupted_manual_review_does_not_rearm_automatic_attempts(self):
        self.supervise(plan.FOUR)
        for i in (1, 2):
            a, removed = self.unplug(1, 1)
            self.expect("RECOVERY complete group=1", a)
            removed.unlink()
            self.expect(f"state=ready ticket=t1-{i+1}", a)
        a, removed = self.unplug(1, 1)
        self.expect("H21_MANUAL group=1", a)
        removed.unlink()
        self.expect("state=ready ticket=t1-4", a)
        gate = self.flag("control.2")
        a = self.send("recover 1")
        self.expect("DONE slot=1", a)
        b, _ = self.unplug(1, 1)
        gate.unlink()
        self.expect("RECOVERY repeat group=1", b)
        self.expect("H21_MANUAL group=1", b)
        self.expect("DENIED group=1 state=manual", self.send("status 1"))
        self.assertNotIn(b"H21_AUTO", self.log[a:])
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.stop()

    def test_disconnect_during_input_discards_the_sample_and_recovers(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        gate = self.flag("input.1")
        offset = self.send("run 1 t1-2")
        self.expect("H8_READY", offset)
        removed = self.flag("absent.1")
        gate.unlink()
        self.expect("H16_DETACHED slot=1", offset)
        self.expect("RECOVERY complete group=1", offset)
        self.cmd("run 2 t2-2", STALE)
        self.assertNotRegex(self.log[offset:], rb"H16_POINTER|H21_REVIEW|TEST capacity")
        removed.unlink()
        self.expect("state=ready ticket=t1-3", offset)
        self.cmd("run 1 t1-2", STALE)
        self.state("grant 1 t1-3 pointer.v1", "granted", 4)
        self.cmd("run 1 t1-4", POINTER)
        self.assertEqual(self.stop().count(b"H16_POINTER"), 1)

    def test_lost_broker_never_restarted_or_trusted(self):
        self.supervise(plan.FOUR)
        pid = re.search(rb"START slot=1 .* pid=(\d+)", self.log)[1]
        os.kill(int(pid), signal.SIGKILL)
        self.expect("OFFLINE slot=1")
        self.expect("DENIED group=1 state=lost", self.send("status 2"))
        self.expect("DENIED recovery group=1 unavailable", self.send("recover 1"))
        self.state("grant 3 t3-1 capacity.v1", "granted", 2)
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.assertNotIn(b"H21_AUTO", self.stop(fail=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
