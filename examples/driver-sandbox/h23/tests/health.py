# SPDX-License-Identifier: GPL-3.0-only
"""Run the H22 regression cases and diagnostic queries on the H23 executable."""
import unittest

import plan
import replacement
from cli import DENIED, STALE
from profiles import ONE, POINTER


class Health(replacement.Replacement):
    def query(self, verb, slot=0):
        a = self.send(verb+(f" {slot}" if slot else ""))
        end = f"H18[0] H23_END query={verb} slot={slot} "
        self.expect(end, a)
        self.expect("\n", self.log.index(end.encode(), a))
        lines = [line[7:].decode() for line in self.log[a:].splitlines() if line.startswith(b"H18[0] H23_")]
        self.assertTrue(lines[-1].startswith("H23_END "))
        self.assertNotRegex(" ".join(lines), r"ticket=|approval=|keys=|buttons=|dx=|dy=|package=|module=|profile=|pid=")
        return [dict(field.split("=", 1) for field in row.split()[1:]) for row in lines]

    def check(self, row, **wanted):
        for k, v in wanted.items():
            self.assertEqual(row[k], str(v), (k, row))

    def events(self, slot=0):
        return [r["event"] for r in self.query("history", slot)[:-1]]

    def test_session_starts_empty_and_only_counts_real_transitions(self):
        self.supervise(plan.FOUR)
        snapshot = self.query("health")
        self.assertEqual(len(snapshot), 7)
        for i, row in enumerate(snapshot[:4], 1):
            self.check(row, slot=i, group=(i+1)//2, hub=(i+1)//2, port=i, broker="idle",
                       binding="attached", attaches=1, probes_failed=0, timeouts=0,
                       aborts=0, reviews=0, restored=0, blocks=0, successes=0,
                       disconnects=0, losses=0, replacements=0)
        self.check(snapshot[4], group=1, state="open", automatic=0, operator=0, completed=0)
        self.check(snapshot[5], group=2, state="open", automatic=0, operator=0, completed=0)
        self.check(snapshot[-1], retained=4, overwritten=0, saturated=0)
        for i in range(1, 5):
            self.cmd(f"status {i}", "H16_STATE")
            self.assertEqual(self.events(i), ["attach"])
        self.assertEqual(snapshot, self.query("health"))
        self.assertNotRegex(self.stop(), rb"TEST worker=|H8_READY|TEST capacity")

    def test_strict_read_only_grammar_and_ticket_scope(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        for verb in ("health", "history"):
            for arg in (" ", " 0", " 2", " 01", " 1 ", " +1", " -1", " 1 2", "  1", "reset", " 1 run 1 t1-2"):
                self.expect(f"DENIED use {verb} [SLOT]", self.send(verb+arg))
            self.query(verb, 1)
        self.expect("DENIED line", self.send("health\x00 1"))
        self.expect("DENIED line", self.send("history "+"1"*680))
        self.assertNotIn(b"H8_READY", self.log)
        self.cmd("run 1 t1-2", POINTER)
        self.cmd("run 1 t1-2", STALE)
        self.check(self.query("health", 1)[0], successes=1, aborts=0, timeouts=0)
        self.assertEqual(self.events(), ["attach"])
        self.assertEqual(self.stop().count(b"TEST worker="), 1)

    def test_queries_while_busy_leave_both_grants_intact(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        gate = self.flag("input.1")
        a = self.send("run 1 t1-2")
        self.expect("H8_READY", a)
        self.check(self.query("health", 1)[0], broker="busy", successes=0)
        self.assertEqual(self.events(1), ["attach"])
        self.cmd("run 2 t2-2", "H16_SIZE")
        self.assertNotIn(b"DONE slot=1", self.log[a:])
        self.check(self.query("health", 2)[0], successes=1)
        gate.unlink()
        self.expect("DONE slot=1", a)
        self.check(self.query("health", 1)[0], broker="idle", successes=1)
        self.stop()

    def test_timeout_review_then_quarantine_is_counted_once(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        for i, state in ((1, "ready"), (3, "blocked")):
            self.state(f"grant 1 t1-{i} pointer.v1", "granted", i+1)
            self.state(f"run 1 t1-{i+1}", state, i+2)
        self.cmd("run 1 t1-4", STALE)
        self.cmd("grant 1 t1-5 pointer.v1", DENIED)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        row, group, _ = self.query("health", 1)
        self.check(row, binding="blocked", timeouts=2, aborts=2, reviews=1, restored=1,
                   blocks=1, disconnects=0, successes=0)
        self.check(group, completed=1, operator=1, automatic=0)
        self.assertEqual(self.events(), ["attach", "usb-timeout", "abort", "review", "restored",
                                        "usb-timeout", "abort", "blocked", "operator", "complete"])
        self.assertNotIn(b"H16_POINTER", self.stop())

    def test_worker_and_disk_errors_are_not_usb_deadlines(self):
        self.supervise(plan.FOUR)
        self.flag("kill.1")
        self.flag("badtag.2")
        for i, profile in ((1, "pointer"), (2, "capacity")):
            self.state(f"grant {i} t{i}-1 {profile}.v1", "granted", 2)
            self.state(f"run {i} t{i}-2", "ready", 3)
            self.check(self.query("health", i)[0], aborts=1, reviews=1, restored=1, timeouts=0)
            self.assertEqual(self.events(i), ["attach", "abort", "review", "restored"])
        self.check(self.query("health", 3)[0], timeouts=0, aborts=0)
        self.assertNotRegex(self.stop(), rb"H16_POINTER|H16_SIZE")

    def test_changed_binding_counts_block_without_worker_success(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 keyboard.v1", "granted", 2)
        self.flag("mutate.1")
        self.state("run 1 t1-2", "blocked", 3)
        self.check(self.query("health", 1)[0], blocks=1, binding="blocked", successes=0)
        # HID report bytes are checked during execution and again in
        # automatic review, after the device identity check passed.
        self.assertEqual(self.events(), ["attach", "abort", "review", "blocked"])
        self.check(self.query("health", 1)[0], reviews=1, restored=0, aborts=1)
        self.assertNotRegex(self.stop(), rb"TEST worker|H16_KEYBOARD")

    def test_changed_device_is_blocked_before_execution(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.flag("other.1")
        self.state("run 1 t1-2", "blocked", 3)
        self.check(self.query("health", 1)[0], blocks=1, reviews=0, aborts=0, successes=0)
        self.assertEqual(self.events(), ["attach", "blocked"])
        self.stop()

    def test_probe_failures_and_recovery_of_waiting_port(self):
        self.bus(ONE)
        flag = self.flag("probe.1")
        self.start("", wait=False)
        self.n = 1
        self.expect("H17_PROBE_FAILED slot=1 id=3 attempt=3")
        self.check(self.query("health", 1)[0], binding="waiting", probes_failed=3, attaches=0)
        flag.unlink()
        a = self.send("recover 1")
        self.expect("RECOVERY complete group=1", a)
        self.expect("state=ready ticket=t1-1", a)
        self.check(self.query("health", 1)[0], binding="attached", probes_failed=3, attaches=1)
        self.assertEqual(self.events(), ["probe-failed"]*3+["operator", "complete", "attach"])
        self.stop()

    def test_disconnect_and_manual_limit_have_group_scope(self):
        self.supervise(plan.FOUR)
        for i in (1, 2, 3):
            a, path = self.unplug(1, 1)
            if i == 3:
                self.expect("H21_MANUAL group=1", a)
            else:
                self.expect("RECOVERY complete group=1", a)
                path.unlink()
                self.expect(f"state=ready ticket=t1-{i+1}", a)
        row, group, _ = self.query("health", 1)
        self.check(row, attaches=3, disconnects=3, binding="waiting")
        self.check(group, automatic=2, completed=2, operator=0, limits=1, state="manual")
        self.assertEqual(self.events(2), ["attach", "automatic", "complete", "automatic", "complete", "manual-limit"])
        self.assertEqual(self.events(3), ["attach"])
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.check(self.query("health", 2)[1], state="open", completed=3, operator=1, limits=1)
        self.stop()

    def test_interrupted_review_only_counts_final_completion(self):
        self.supervise(plan.FOUR)
        gate = self.flag("control.2")
        a, flag = self.unplug(1, 1)
        self.expect("DONE slot=1", a)
        flag.unlink()
        self.expect("state=ready ticket=t1-2", a)
        b, _ = self.unplug(1, 1)
        self.check(self.query("health", 1)[1], state="repeat", completed=0)
        gate.unlink()
        self.expect("RECOVERY complete group=1", b)
        self.check(self.query("health", 2)[1], repeats=1, automatic=2, completed=1)
        self.assertEqual(self.events(2), ["attach", "automatic", "repeat", "automatic", "complete"])
        self.stop()

    def test_history_survives_replacement_without_restoring_authority(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.kill()
        row, group, _ = self.query("health", 1)
        self.check(row, broker="offline", binding="unknown", losses=1, replacements=0)
        self.check(group, state="lost")
        self.deny(reason="check-vacancy")
        self.assertEqual(self.events(1), ["attach", "broker-lost"])
        path = self.vacant()
        self.replace()
        self.check(self.query("health", 1)[0], broker="idle", binding="waiting", replacements=1)
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        self.cmd("run 1 t1-2", STALE)
        self.check(self.query("health", 1)[0], attaches=2, losses=1, replacements=1, successes=0)
        self.assertEqual(self.events(1), ["attach", "broker-lost", "replacement", "complete", "attach"])
        self.assertEqual(self.events(3), ["attach"])
        self.stop()

    def test_history_wrap_keeps_latest_and_totals(self):
        self.supervise(ONE)
        for _ in range(20):
            self.expect("RECOVERY complete group=1", self.send("recover 1"))
        rows = self.query("history")
        self.check(rows[-1], retained=32, overwritten=9, saturated=0)
        self.assertEqual([int(row["seq"]) for row in rows[:-1]], list(range(10, 42)))
        self.assertEqual(self.events(1), ["operator", "complete"]*16)
        row, group, end = self.query("health", 1)
        self.check(group, completed=20, operator=20)
        self.check(row, attaches=1, successes=0)
        self.check(end, retained=32, overwritten=9)
        self.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
