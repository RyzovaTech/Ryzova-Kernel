# SPDX-License-Identifier: GPL-3.0-only
"""H24 admission and fresh review with real port processes and H22/H23 regressions."""
from pathlib import Path
import unittest

import health
import plan
from cli import LAB, STALE
from profiles import ONE, POINTER


class Isolation(health.Health):
    def isolate(self, slot=1, pending=0):
        a = self.send(f"isolate {slot}")
        self.expect(f"H24_ISOLATED slot={slot} pending={pending}\n", a)

    def held(self, line):
        slot = line.split()[1]
        self.expect(f"DENIED slot={slot} isolated\n", self.send(line))

    def resume(self, slot=1, ready=None, ok=True):
        a = self.send(f"resume {slot}")
        self.expect(f"H24_CHECK slot={slot}\n", a)
        if ready:
            self.expect(f"state=ready ticket={ready}\n", a)
        result = "RESUMED" if ok else "HELD"
        self.expect(f"H24_{result} slot={slot}", a)
        self.expect(f"DONE slot={slot}\n", a)

    def test_exact_slot_and_verb_required(self):
        self.supervise(ONE)
        for verb in ("isolate", "resume"):
            for suffix in ("", " ", " 0", " 2", " 01", " +1", " -1", "  1", " 1 ", " 1 run", "d 1"):
                self.expect(f"DENIED use {verb} SLOT", self.send(verb+suffix))
        self.expect("DENIED line", self.send("isolate 1\x00"))
        self.expect("DENIED line", self.send("isolate 1"+"x"*660))
        self.expect("DENIED resume slot=1 unavailable", self.send("resume 1"))
        self.assertEqual(self.events(), ["attach"])
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.isolate()
        self.isolate()
        self.expect("H24_PORT slot=1 isolation=held", self.send("status"))
        for line in ("run 1 t1-2", "status 1", "revoke 1 t1-2", "restart 1 t1-2", "grant 1 t1-1 pointer.v1"):
            self.held(line)
        self.check(self.query("health", 1)[0], isolation="held", isolations=1, resumes=0, refused=0)
        self.assertEqual(self.events(), ["attach", "isolate"])
        self.assertNotRegex(self.stop(eof=True), rb"TEST worker|TEST input|H24_CHECK")

    def test_unused_grant_and_ready_tickets_expire_without_peer_reset(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.isolate()
        self.held("run 1 t1-2")
        self.resume(ready="t1-3")
        self.cmd("run 1 t1-2", STALE)
        self.cmd("grant 1 t1-1 pointer.v1", STALE)
        self.assertNotRegex(self.log, rb"TEST worker|TEST input|TEST capacity|RECOVERY begin")
        self.cmd("run 2 t2-2", "H16_SIZE")
        self.state("grant 1 t1-3 pointer.v1", "granted", 4)
        self.cmd("run 1 t1-4", POINTER)
        self.check(self.query("health", 1)[0], isolation="clear", isolations=1, resumes=1, successes=1)
        self.assertEqual(self.events(1), ["attach", "isolate", "resume"])
        self.assertEqual(self.events(2), ["attach"])
        self.assertEqual(self.stop().count(b"TEST worker="), 2)

    def test_inflight_command_finishes_without_followup(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        gate = self.flag("input.1")
        a = self.send("run 1 t1-2")
        self.expect("H8_READY", a)
        self.isolate(pending=1)
        self.expect("DENIED resume slot=1 unavailable", self.send("resume 1"))
        self.held("run 1 t1-2")
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        self.cmd("run 2 t2-2", "H16_SIZE")
        self.check(self.query("health", 1)[0], broker="busy", isolation="held")
        gate.unlink()
        self.expect("DONE slot=1", a)
        self.held("grant 1 t1-3 pointer.v1")
        self.check(self.query("health", 1)[0], broker="idle", isolation="held", successes=1)
        self.resume(ready="t1-4")
        self.assertEqual(self.stop().count(b"H16_POINTER "), 1)

    def test_isolate_vetoes_pending_resume(self):
        self.supervise(ONE)
        self.isolate()
        gate = self.flag("control.1")
        a = self.send("resume 1")
        self.expect("H24_CHECK slot=1", a)
        self.check(self.query("health", 1)[0], isolation="checking", broker="busy")
        self.held("grant 1 t1-1 pointer.v1")
        self.expect("DENIED resume slot=1 unavailable", self.send("resume 1"))
        self.isolate(pending=1)
        gate.unlink()
        self.expect("H24_HELD slot=1", a)
        self.expect("DONE slot=1", a)
        self.held("grant 1 t1-2 pointer.v1")
        self.assertNotIn(b"H24_RESUMED", self.log)
        self.check(self.query("health", 1)[0], isolation="held", isolations=2, resumes=0, refused=1)
        self.resume(ready="t1-3")
        self.cmd("grant 1 t1-2 pointer.v1", STALE)
        self.stop()

    def test_held_across_recovery_and_replug_until_ready(self):
        self.supervise(plan.FOUR)
        self.isolate()
        a, path = self.unplug(1, 1)
        self.expect("RECOVERY complete group=1", a)
        self.resume(ok=False)
        self.check(self.query("health", 1)[0], binding="waiting", isolation="held", refused=1)
        path.unlink()
        self.expect("state=ready ticket=t1-2", a)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.held("grant 1 t1-3 pointer.v1")
        self.resume(ready="t1-4")
        self.assertEqual(self.events(1), ["attach", "isolate", "detach", "automatic", "complete",
                                          "resume-refused", "attach", "operator", "complete", "resume"])
        self.assertNotIn(b"TEST worker", self.stop())

    def test_changed_binding_and_blocked_state_never_reopen(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.isolate()
        changed = self.flag("mutate.1")
        self.resume(ok=False)
        changed.unlink()
        self.resume(ok=False)
        self.held("run 1 t1-2")
        self.check(self.query("health", 1)[0], binding="blocked", isolation="held", refused=2, blocks=1)
        self.assertEqual(self.events(), ["attach", "isolate", "blocked", "resume-refused", "resume-refused"])
        self.assertNotRegex(self.stop(), rb"TEST worker|H24_RESUMED")

    def test_restart_budget_survives_resume(self):
        self.supervise(ONE)
        self.flag("timeout.1")
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("run 1 t1-2", "ready", 3)
        self.isolate()
        self.resume(ready="t1-4")
        self.state("grant 1 t1-4 pointer.v1", "granted", 5)
        self.state("run 1 t1-5", "blocked", 6)
        self.check(self.query("health", 1)[0], timeouts=2, reviews=1, blocks=1, resumes=1)
        self.stop()

    def test_sibling_detach_vetoes_active_review(self):
        self.supervise(plan.FOUR)
        self.isolate()
        gate = self.flag("control.1")
        a = self.send("resume 1")
        self.expect("H24_CHECK slot=1", a)
        b, _ = self.unplug(2, 1)
        self.check(self.query("health", 1)[1], state="held")
        gate.unlink()
        self.expect("H24_HELD slot=1", b)
        self.expect("RECOVERY complete group=1", b)
        self.assertNotIn(b"H24_RESUMED", self.log[a:])
        self.held("grant 1 t1-3 pointer.v1")
        self.resume(ready="t1-4")
        self.stop()

    def test_replacement_preserves_isolation(self):
        def channels():
            directory = Path(f"/proc/{self.proc.pid}/fd")
            targets = (str(fd.readlink()) for fd in directory.iterdir())
            return [name for name in targets if name.startswith("socket:[")]

        self.supervise(plan.FOUR)
        self.isolate()
        original = channels()
        self.assertEqual(len(original), 4)
        self.kill()
        surviving = channels()
        self.assertEqual(len(surviving), 3)
        self.assertTrue(set(surviving) < set(original))
        self.expect("DENIED resume slot=1 unavailable", self.send("resume 1"))
        path = self.vacant()
        self.replace()
        replaced = channels()
        self.assertEqual(len(replaced), 4)
        self.assertEqual(set(original) & set(replaced), set(surviving))
        path.unlink()
        self.expect("state=ready ticket=r-t1-1")
        self.held("grant 1 r-t1-1 pointer.v1")
        self.resume(ready="r-t1-2")
        self.cmd("grant 1 r-t1-1 pointer.v1", STALE)
        self.cmd("grant 1 r-t1-2 pointer.v1", "H20_GRANT")
        self.cmd("run 1 r-t1-3", POINTER)
        self.assertEqual(self.events(1), ["attach", "isolate", "broker-lost", "replacement", "complete",
                                          "attach", "resume"])
        self.stop()

    def test_loss_during_review_fails_closed(self):
        self.supervise(plan.FOUR)
        self.isolate()
        self.flag("control.1")
        self.expect("H24_CHECK slot=1", self.send("resume 1"))
        self.kill(idle=0)
        self.check(self.query("health", 1)[0], broker="offline", isolation="held", losses=1, refused=1)
        self.assertEqual(self.events(1), ["attach", "isolate", "resume-refused", "broker-lost"])
        self.deny()
        self.assertNotIn(b"H24_RESUMED", self.log)
        self.failed_stop()

    def test_different_installed_program_cannot_be_admitted(self):
        self.supervise(ONE)
        self.isolate()
        pointer = self.work.parent/"h20/pointer.rzmod"
        pointer.write_bytes((LAB/"h5/modules/rotate.rzmod").read_bytes())
        self.resume(ok=False)
        self.check(self.query("health", 1)[0], isolation="held", binding="blocked", refused=1)
        self.assertNotRegex(self.stop(), rb"TEST worker|H24_RESUMED")

    def test_resume_preserves_group_budget_and_obeys_manual_limit(self):
        self.supervise(plan.FOUR)
        for n in (1, 2):
            a, gone = self.unplug(2, 1)
            self.expect("RECOVERY complete group=1", a)
            gone.unlink()
            self.expect(f"state=ready ticket=t2-{n+1}", a)
            self.isolate()
            self.resume(ready=f"t1-{2*n+1}")
        a, _ = self.unplug(2, 1)
        self.expect("H21_MANUAL group=1", a)
        self.isolate()
        self.expect("DENIED group=1 state=manual", self.send("resume 1"))
        port, group, _ = self.query("health", 1)
        self.check(port, isolation="held", resumes=2, refused=0)
        self.check(group, automatic=2, limits=1, completed=2)
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.held("grant 1 t1-6 pointer.v1")
        self.resume(ready="t1-7")
        self.stop()

    def test_quit_drains_a_final_review_without_reopening(self):
        self.supervise(ONE)
        self.isolate()
        a = self.send("resume 1\nquit")
        out = self.stop(eof=True)[a:]
        self.assertIn(b"H24_CHECK slot=1", out)
        self.assertIn(b"state=ready ticket=t1-2", out)
        self.assertNotRegex(out, rb"H24_RESUMED|TEST worker")

    def test_many_cycles_keep_counts_and_slot_scope(self):
        self.supervise(plan.FOUR)
        for n in range(18):
            self.isolate(2)
            self.resume(2, f"t2-{n+2}")
        self.check(self.query("health", 2)[0], isolations=18, resumes=18, refused=0)
        self.check(self.query("history")[-1], retained=32, overwritten=8)
        self.assertEqual(self.events(2), ["isolate", "resume"]*16)
        self.assertEqual(self.events(1), [])
        self.assertNotRegex(self.stop(), rb"TEST capacity|TEST worker|RECOVERY begin")


if __name__ == "__main__":
    unittest.main(verbosity=2)
