# SPDX-License-Identifier: GPL-3.0-only
"""Drive H25 in real broker processes, including the revised H22/H23 failure paths."""
import unittest

import isolation
import plan
from cli import STALE
from profiles import ONE, POINTER


class Containment(isolation.Isolation):
    def pointer_run(self, first=1, state="ready"):
        self.state(f"grant 1 t1-{first} pointer.v1", "granted", first+1)
        self.state(f"run 1 t1-{first+1}", state, first+2)

    def test_timeout_review_then_quarantine_is_counted_once(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.pointer_run()
        self.check(self.query("health", 1)[0], timeouts=1, aborts=1, data_streak=1, isolation="clear")
        self.pointer_run(3, "blocked")
        self.held("run 1 t1-4")
        self.held("grant 1 t1-5 pointer.v1")
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.resume(ok=False)
        self.check(self.query("health", 1)[0], timeouts=2, aborts=2, reviews=1, restored=1, blocks=1,
                   data_streak=2, data_holds=1, isolation="held", reason="data", refused=1)
        self.assertEqual(self.events(), ["attach", "usb-timeout", "abort", "review", "restored",
                                        "usb-timeout", "abort", "data-hold", "blocked", "operator",
                                        "complete", "resume-refused"])
        self.assertEqual(self.log.count(b"H25_ISOLATED slot=1 reason=data failures=2"), 1)
        self.assertNotIn(b"H16_POINTER", self.stop())

    def test_probe_failures_and_recovery_of_waiting_port(self):
        self.bus(ONE)
        flag = self.flag("probe.1")
        self.start("", wait=False)
        self.n = 1
        self.expect("H25_ISOLATED slot=1 reason=probe failures=3")
        self.check(self.query("health", 1)[0], binding="waiting", probes_failed=3, probe_streak=3,
                   probe_holds=1, reason="probe", data_streak=0)
        self.resume(ok=False)
        flag.unlink()
        a = self.send("recover 1")
        self.expect("RECOVERY complete group=1", a)
        self.expect("state=ready ticket=t1-1", a)
        self.check(self.query("health", 1)[0], binding="attached", probe_streak=0, isolation="held")
        self.held("grant 1 t1-1 pointer.v1")
        self.resume(ready="t1-2")
        self.cmd("grant 1 t1-1 pointer.v1", STALE)
        self.assertEqual(self.events(), ["probe-failed"]*3+["probe-hold", "resume-refused", "operator",
                                                          "complete", "attach", "resume"])
        self.assertNotRegex(self.stop(), rb"TEST worker|TEST input")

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
        self.held("grant 2 t2-6 capacity.v1")
        self.check(self.query("health", 2)[0], reason="data", data_holds=1, timeouts=0)
        self.assertEqual(self.stop().count(b"TEST capacity="), 2)


    def reconnect(self, seq):
        a, gone = self.unplug(1, 1)
        self.expect("RECOVERY complete group=1", a)
        gone.unlink()
        self.expect(f"state=ready ticket=t1-{seq}\n", a)

    def test_two_attachments_one_hold_then_explicit_approval(self):
        self.supervise(plan.FOUR)
        timeout = self.flag("timeout.1")
        self.pointer_run()
        self.reconnect(4)
        self.state("grant 2 t2-2 capacity.v1", "granted", 3)
        self.pointer_run(4)
        self.check(self.query("health", 1)[0], attaches=2, aborts=2, timeouts=2, restored=2,
                   blocks=0, reason="data", data_streak=2, data_holds=1, isolation="held")
        self.held("grant 1 t1-6 pointer.v1")
        self.cmd("run 2 t2-3", "H16_SIZE")
        self.assertEqual(self.events(2), ["attach", "automatic", "complete"])
        timeout.unlink()
        self.resume(ready="t1-7")
        self.cmd("grant 1 t1-6 pointer.v1", STALE)
        self.cmd("run 1 t1-5", STALE)
        self.assertNotIn(b"H16_POINTER", self.log)
        self.state("grant 1 t1-7 pointer.v1", "granted", 8)
        self.cmd("run 1 t1-8", POINTER)
        self.check(self.query("health", 1)[0], isolation="clear", data_streak=0, data_holds=1, successes=1)
        self.stop()

    def test_success_resets_only_that_port_not_restart_budget(self):
        self.supervise(plan.FOUR)
        timeout = self.flag("timeout.1")
        self.pointer_run()
        self.flag("badtag.2")
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.state("run 2 t2-2", "ready", 3)
        timeout.unlink()
        self.pointer_run(3)
        self.check(self.query("health", 1)[0], data_streak=0, successes=1)
        self.check(self.query("health", 2)[0], data_streak=1, aborts=1)
        self.flag("timeout.1")
        self.pointer_run(5, "blocked")
        self.check(self.query("health", 1)[0], data_streak=1, isolation="clear", blocks=1, reviews=1)
        self.assertNotIn(b"H25_ISOLATED", self.stop())

    def test_denials_status_revoke_and_group_checks_are_neutral(self):
        self.supervise(ONE)
        self.flag("kill.1")
        self.pointer_run()
        self.cmd("run 1 t1-2", STALE)
        self.cmd("grant 1 t1-3 wrong.v1", "H16_DENIED")
        self.cmd("status 1", "H16_STATE")
        self.state("grant 1 t1-3 pointer.v1", "granted", 4)
        self.state("revoke 1 t1-4", "ready", 5)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.check(self.query("health", 1)[0], reason="none", data_streak=1, data_holds=0)
        self.pointer_run(6, "blocked")
        self.check(self.query("health", 1)[0], data_streak=2, timeouts=0, aborts=2, data_holds=1)
        self.assertEqual(self.stop().count(b"TEST SIGKILL"), 2)

    def test_unplug_during_run_counts_once_per_consumed_ticket(self):
        self.supervise(ONE)
        for n in (1, 3):
            self.state(f"grant 1 t1-{n} pointer.v1", "granted", n+1)
            gate = self.flag("input.1")
            a = self.send(f"run 1 t1-{n+1}")
            self.expect("H8_READY", a)
            gone = self.flag("absent.1")
            gate.unlink()
            self.expect("RECOVERY complete group=1", a)
            self.check(self.query("health", 1)[0], data_streak=(n+1)//2, successes=0, timeouts=0,
                       aborts=(n+1)//2, reviews=0, disconnects=(n+1)//2)
            gone.unlink()
            self.expect(f"state=ready ticket=t1-{n+2}", a)
        self.held("grant 1 t1-5 pointer.v1")
        self.assertEqual(self.events(), ["attach", "abort", "detach", "automatic", "complete", "attach",
                                        "abort", "data-hold", "detach", "automatic", "complete", "attach"])
        self.assertNotIn(b"H16_POINTER", self.stop())

    def test_one_deadline_plus_unplug_is_one_failure(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        gate = self.flag("input.1")
        a = self.send("run 1 t1-2")
        self.expect("H8_READY", a)
        self.flag("absent.1")
        gate.unlink()
        self.expect("RECOVERY complete group=1", a)
        self.check(self.query("health", 1)[0], data_streak=1, timeouts=1, aborts=1, disconnects=1, data_holds=0)
        self.assertNotIn(b"H25_ISOLATED", self.stop())

    def test_hold_survives_broker_replacement_and_history_eviction(self):
        self.supervise(plan.FOUR)
        self.flag("timeout.1")
        self.pointer_run()
        self.pointer_run(3, "blocked")
        self.kill()
        path = self.vacant()
        self.replace()
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        for _ in range(18):
            self.expect("RECOVERY complete group=2", self.send("recover 2"))
        self.assertEqual(self.events(1), [])
        self.held("grant 1 r-t1-1 pointer.v1")
        self.check(self.query("health", 1)[0], reason="data", data_holds=1, data_streak=2,
                   isolation="held", losses=1, replacements=1)
        self.resume(ready="r-t1-2")
        self.check(self.query("health", 1)[0], reason="none", data_streak=0, resumes=1)
        self.stop()

    def test_first_failure_survives_an_idle_broker_loss(self):
        self.supervise(plan.FOUR)
        self.flag("timeout.1")
        self.pointer_run()
        self.kill()
        path = self.vacant()
        self.replace()
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        self.check(self.query("health", 1)[0], data_streak=1, isolation="clear")
        self.cmd("grant 1 r-t1-1 pointer.v1", "H20_GRANT")
        self.cmd("run 1 r-t1-2", "H16_ABORT")
        self.check(self.query("health", 1)[0], data_streak=2, data_holds=1, reviews=2, blocks=0)
        self.held("grant 1 r-t1-3 pointer.v1")
        self.stop()

    def test_control_retry_budget_does_not_multiply_holds(self):
        self.bus(ONE)
        failure = self.flag("probe.1")
        self.start("", wait=False)
        self.n = 1
        self.expect("H25_ISOLATED slot=1 reason=probe failures=3")
        # The supervisor can emit the hold before forwarding the broker's
        # final probe row. Drain that row before marking the retry offset.
        third = "H17_PROBE_FAILED slot=1 id=3 attempt=3\n"
        self.expect(third)
        a = self.send("recover 1")
        self.expect("RECOVERY complete group=1", a)
        self.expect(third, a)
        self.assertEqual(self.log.count(third.encode()), 2)
        self.check(self.query("health", 1)[0], probe_streak=3, probes_failed=6, probe_holds=1, aborts=0)
        failure.unlink()
        a = self.send("recover 1")
        self.expect("state=ready ticket=t1-1", a)
        self.held("grant 1 t1-1 pointer.v1")
        self.resume(ready="t1-2")
        self.assertEqual(self.stop().count(b"H25_ISOLATED"), 1)

    def test_review_veto_preserves_automatic_reason_until_success(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.pointer_run()
        self.reconnect(4)
        self.pointer_run(4)
        gate = self.flag("control.1")
        a = self.send("resume 1")
        self.expect("H24_CHECK slot=1", a)
        self.check(self.query("health", 1)[0], isolation="checking", reason="data")
        self.isolate(pending=1)
        gate.unlink()
        self.expect("H24_HELD slot=1", a)
        self.expect("DONE slot=1", a)
        self.check(self.query("health", 1)[0], reason="data", refused=1, data_streak=2)
        self.held("grant 1 t1-7 pointer.v1")
        self.resume(ready="t1-8")
        self.check(self.query("health", 1)[0], reason="none", data_streak=0, data_holds=1)
        self.stop()

    def test_new_attachment_can_fail_again_after_explicit_resume(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.pointer_run()
        self.pointer_run(3, "blocked")
        self.reconnect(6)
        self.resume(ready="t1-7")
        self.pointer_run(7)
        self.check(self.query("health", 1)[0], data_holds=1, data_streak=1, isolation="clear")
        self.pointer_run(9, "blocked")
        self.check(self.query("health", 1)[0], data_holds=2, aborts=4, reviews=2, isolation="held")
        self.assertEqual(self.stop().count(b"H25_ISOLATED"), 2)

    def test_transient_probe_failure_clears_on_attachment(self):
        self.bus(ONE)
        fail = self.flag("probe.1")
        self.start("", wait=False)
        self.n = 1
        self.expect("H17_PROBE_FAILED slot=1 id=3 attempt=1")
        fail.unlink()
        self.expect("state=ready ticket=t1-1")
        port = self.query("health", 1)[0]
        self.assertIn(port["probes_failed"], ("1", "2"))
        self.check(port, probe_streak=0, probe_holds=0, isolation="clear", reason="none")
        self.stop()

    def test_operator_hold_wins_when_pending_read_fails(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.pointer_run()
        self.state("grant 1 t1-3 pointer.v1", "granted", 4)
        gate = self.flag("input.1")
        a = self.send("run 1 t1-4")
        self.expect("H8_READY", a)
        self.isolate(pending=1)
        gate.unlink()
        self.expect("DONE slot=1", a)
        self.check(self.query("health", 1)[0], data_streak=2, data_holds=0, isolation="held", reason="operator")
        self.assertNotIn(b"H25_ISOLATED", self.stop())


if __name__ == "__main__":
    unittest.main(verbosity=2)
