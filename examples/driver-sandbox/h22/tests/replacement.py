# SPDX-License-Identifier: GPL-3.0-only
"""Kill actual port processes and drive the foreground supervisor."""
import fcntl
import os
import re
import signal
import unittest

import plan
import recovery
from cli import DENIED, LAB, PortFixture, STALE
from profiles import ONE, POINTER


class Replacement(PortFixture):
    tag = "H18"
    bus = plan.Planning.bus
    call = plan.Planning.call
    supervise = plan.Planning.supervise
    flag = recovery.Recovery.flag
    unplug = recovery.Recovery.unplug

    def setUp(self):
        super().setUp()
        for module in ("h20/pointer.rzmod", "h5/modules/private.rzmod"):
            dst = self.work.parent/module
            dst.parent.mkdir(exist_ok=True, parents=True)
            dst.write_bytes((LAB/module).read_bytes())

    def kill(self, slot=1, idle=1):
        start = len(self.log)
        pid = int(re.findall(rb"START slot=%d .* pid=(\d+)" % slot, self.log)[-1])
        os.kill(pid, signal.SIGKILL)
        self.expect(f"OFFLINE slot={slot}", start)
        self.expect(f"H22_REAP slot={slot} pid={pid} idle={idle}", start)
        self.assertFalse(os.path.exists(f"/proc/{pid}"))

    def vacant(self, slot=1):
        path = self.flag(f"absent.{slot}")
        self.bus([row for row in plan.FOUR if row != plan.FOUR[slot+1]])
        return path

    def replace(self, slot=1, group=1):
        a = self.send(f"replace {slot}")
        self.expect(f"H22_REPLACE slot={slot} pid=", a)
        self.expect(f"RECOVERY complete group={group}", a)
        self.assertIn(f"H16_WAIT slot={slot} ".encode(), self.log[a:])
        return a

    def deny(self, slot=1, reason="unavailable"):
        a = self.send(f"replace {slot}")
        self.expect(f"DENIED replacement slot={slot} {reason}", a)
        self.assertNotIn(b"H22_REPLACE", self.log[a:])

    def failed_stop(self):
        self.send("quit")
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=6), 1)
        self.log += self.proc.stdout.read()
        self.assertEqual(self.proc.stderr.read(), b"")
        self.assertIn(f"STOP ports={self.n} ok=0".encode(), self.log)
        self.assertEqual(self.log.count(b"START slot="),
                         self.log.count(b"EXIT slot=")+self.log.count(b"H22_REAP slot="))

    def test_passive_scan_and_strict_slot_syntax(self):
        self.bus(plan.FOUR)
        self.call("guard", success=False, H16_ORDINARY="1")
        self.call("scan", success=False, H16_ORDINARY="1")
        self.assertNotIn(b"H22_", self.call("scan"))
        self.supervise(ONE)
        for arg in ("", "0", "01", "2", "1 ", "1 2", "+1", " 1", "-1"):
            self.expect("DENIED replacement slot\n", self.send("replace "+arg))
        self.deny()
        self.assertNotRegex(self.stop(), rb"TEST worker=|H22_REPLACE")

    def test_idle_loss_restores_only_the_affected_group(self):
        self.supervise(plan.FOUR)
        for i, role in ((1, "pointer"), (2, "capacity"), (3, "capacity")):
            self.state(f"grant {i} t{i}-1 {role}.v1", "granted", 2)
        self.kill()
        self.expect("DENIED group=1 state=lost", self.send("run 2 t2-2"))
        self.expect("DENIED recovery group=1 unavailable", self.send("recover 1"))
        self.deny(reason="check-vacancy")
        path = self.vacant()
        self.replace()
        self.cmd("run 2 t2-2", STALE)
        self.assertNotRegex(self.log, rb"TEST capacity|H8_READY")
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.state("grant 2 t2-3 capacity.v1", "granted", 4)
        self.cmd("run 2 t2-4", "H16_SIZE slot=2")
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        self.cmd("grant 1 t1-1 pointer.v1", STALE)
        self.cmd("grant 1 r-t1-1 pointer.v1", "H20_GRANT")
        self.cmd("run 1 t1-2", STALE)
        self.assertNotIn(b"H8_READY", self.log)
        self.cmd("run 1 r-t1-2", POINTER)
        out = self.stop()
        self.assertEqual(out.count(b"H16_POINTER"), 1)
        self.assertEqual(out.count(b"H22_REAP"), 1)
        self.assertEqual(out.count(b"START slot="), 5)

    def test_busy_occupied_missing_changed_and_unreadable_inventory(self):
        self.supervise(plan.FOUR)
        self.kill()
        absent = self.vacant()
        rows = [plan.ROOT, plan.SECOND, plan.DISK, plan.PEER, plan.KEYS]
        def busy(row):
            return row[0], row[1].replace(b" idle", b" busy")
        for changed in (rows+[busy(plan.MOUSE)], rows[1:], rows+[plan.DISK],
                        [plan.entry(1, count=5)]+rows[1:],
                        rows+[plan.entry(7, 1, 3, 4)], rows+[("ep7.0", b"bad\n")],
                        rows[:2]+[plan.entry(4, 1, 2, 4)]+rows[3:]):
            self.bus(changed)
            self.deny(reason="check-vacancy")
        self.bus(rows, plan.FOUR)
        self.deny(reason="check-vacancy")
        (self.work/"second").unlink()
        self.deny(reason="check-vacancy")
        self.bus(rows[:2]+[busy(r) for r in rows[2:]])
        self.replace()
        absent.unlink()
        self.expect("state=ready ticket=r-t1-1")
        self.stop()

    def test_sole_port_and_eof_after_replacement(self):
        self.supervise(ONE)
        self.kill()
        self.flag("absent.1")
        self.bus([plan.ROOT])
        self.replace()
        self.stop(eof=True)

    def test_waits_for_same_group_but_progresses_elsewhere(self):
        self.supervise(plan.FOUR)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        gate = self.flag("storage.2")
        a = self.send("run 2 t2-2")
        self.expect("TEST capacity=4", a)
        self.kill()
        self.vacant()
        self.deny()
        self.state("grant 3 t3-1 capacity.v1", "granted", 2)
        gate.unlink()
        self.expect("DONE slot=2", a)
        gate = self.flag("control.2")
        a = self.send("replace 1")
        self.expect("DONE slot=1", a)
        self.expect("DENIED group=1 state=checking", self.send("status 1"))
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.assertNotIn(b"RECOVERY complete group=1", self.log[a:])
        gate.unlink()
        self.expect("RECOVERY complete group=1", a)
        self.stop()

    def test_lost_active_broker_cannot_be_replaced(self):
        self.supervise(plan.FOUR)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.flag("control.2")
        self.expect("PORT slot=2 hub=1 port=2 state=busy", self.send("run 2 t2-2\nstatus"))
        self.kill(2, idle=0)
        self.vacant(2)
        self.deny(2)
        self.expect("DENIED group=1 state=lost", self.send("status 1"))
        self.assertNotIn(b"TEST capacity", self.log)
        self.failed_stop()

    def test_loss_during_barrier_stays_lost(self):
        self.supervise(plan.FOUR)
        gate = self.flag("control.2")
        a = self.send("recover 1")
        self.expect("DONE slot=1", a)
        self.kill()
        self.vacant()
        gate.unlink()
        self.expect("DONE slot=2", a)
        self.deny()
        self.failed_stop()

    def test_two_losses_in_one_group_are_terminal(self):
        self.supervise(plan.FOUR)
        self.kill()
        self.kill(2)
        self.vacant()
        self.deny()
        self.deny(2)
        self.state("grant 3 t3-1 capacity.v1", "granted", 2)
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.failed_stop()

    def test_replacement_cannot_be_replaced(self):
        self.supervise(plan.FOUR)
        self.kill()
        self.vacant()
        self.replace()
        self.kill()
        self.deny()
        self.assertEqual(self.log.count(b"H22_REPLACE"), 1)
        self.failed_stop()

    def test_two_groups_keep_separate_replacement_budgets(self):
        self.supervise(plan.FOUR)
        self.kill()
        self.kill(3)
        self.flag("absent.1")
        self.flag("absent.3")
        self.bus([plan.ROOT, plan.SECOND, plan.DISK, plan.KEYS])
        self.replace(3, 2)
        self.expect("DENIED group=1 state=lost", self.send("status 2"))
        self.replace()
        self.assertEqual(self.stop().count(b"H22_REAP"), 2)

    def test_registry_remains_locked_until_replacement_exits(self):
        self.supervise(ONE)
        fd = os.open(self.registry, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.kill()
        self.flag("absent.1")
        self.bus([plan.ROOT])
        with self.assertRaises(BlockingIOError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.replace()
        with self.assertRaises(BlockingIOError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.stop()
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_replacement_keeps_blocked_sibling_blocked(self):
        self.supervise(plan.FOUR)
        self.flag("badtag.2")
        for i, state in ((1, "ready"), (3, "blocked")):
            self.state(f"grant 2 t2-{i} capacity.v1", "granted", i+1)
            self.state(f"run 2 t2-{i+1}", state, i+2)
        self.kill()
        self.vacant()
        a = self.replace()
        self.assertIn(b"state=blocked ticket=t2-6", self.log[a:])
        self.cmd("grant 2 t2-6 capacity.v1", DENIED)
        self.assertEqual(self.stop().count(b"TEST capacity="), 2)

    def test_second_loss_during_replacement_prevents_reopening(self):
        self.supervise(plan.FOUR)
        self.kill()
        self.vacant()
        gate = self.flag("control.2")
        a = self.send("replace 1")
        self.expect("DONE slot=1", a)
        self.kill(2, idle=0)
        gate.unlink()
        self.expect("DENIED group=1 state=lost", self.send("status 1"))
        self.deny(2)
        self.assertNotIn(b"RECOVERY complete group=1", self.log[a:])
        self.failed_stop()

    def test_replacement_does_not_reset_automatic_review_limit(self):
        self.supervise(plan.FOUR)
        for seq in (2, 3):
            a, path = self.unplug(1, 1)
            self.expect("RECOVERY complete group=1", a)
            path.unlink()
            self.expect(f"state=ready ticket=t1-{seq}", a)
        self.kill()
        path = self.vacant()
        self.replace()
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        a, _ = self.unplug(1, 1)
        self.expect("H21_MANUAL group=1 reason=limit", a)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
