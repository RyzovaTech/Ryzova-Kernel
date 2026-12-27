# SPDX-License-Identifier: GPL-3.0-only
"""Separate group recovery with real port processes and synthetic USB."""
import os
import re
import signal
import subprocess
import unittest

from cli import BIN, PortFixture, MOUSE, STALE, DENIED

# One mouse and disk on group 1, another disk and keyboard on group 2.
FOUR = "1 1 1 1 2 2 2 4 3 2 3 4"
ROOT = (b"enabled control rw speed high maxpkt 64 ntds 1 pollival 0 samplesz 0 hz 0 "
        b"uframes 0 hub 0 port 0 rootport 0 addr 0 busy\nroothub csp 0x000009 ports 4 xhci\n")


class Groups(PortFixture):
    tag = "H18"
    width = 3

    def review(self, group, members):
        start = self.send(f"recover {group}")
        self.expect(f"RECOVERY complete group={group}\n", start)
        self.assertCountEqual([int(n) for n in re.findall(rb"DONE slot=(\d+)", self.log[start:])], members)

    def kill_port(self, slot):
        pid = re.search(rb"START slot=%d .* pid=(\d+)" % slot, self.log)[1]
        os.kill(int(pid), signal.SIGKILL)
        self.expect(f"OFFLINE slot={slot}")

    def reject(self, ports, **env):
        p = subprocess.run([BIN, "guard", *ports.split()], input=b"", capture_output=True,
                           cwd=self.work, timeout=5, env=dict(os.environ, **env))
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn(b"DENIED use guard GROUP HUB PORT", p.stdout)
        self.assertNotIn(b"START", p.stdout)

    def test_startup_topology(self):
        self.reject(FOUR, H16_ORDINARY="1")
        for args in ("1 1 1", "1 1 1 2 1 2", "1 1 1 1 1 1", "2 1 1 2 1 2 3",
                     "0 1 1 1 2 2", "5 1 1 1 2 2", "01 1 1 1 2 2", "1 1 5 2 2 2",
                     "1 9 1 1 2 2", FOUR+" 3 4 3"):
            self.reject(args)

    def test_reject_truncated_or_non_root_ctl(self):
        for ctl in (b"", ROOT[:-1], ROOT+b"\n", ROOT+b"X"*512, ROOT.replace(b"busy", b"idle"),
                    ROOT.replace(b"hub 0 port 0", b"hub 1 port 1"), ROOT.replace(b"xhci", b"ehci"),
                    ROOT.replace(b"busy", b"busy\0"), ROOT.replace(b"ports 4", b"ports 04"),
                    ROOT.replace(b"enabled", b"detached"), ROOT.replace(b"roothub", b"hid roothub")):
            (self.work/"root.ctl").write_bytes(ctl)
            self.reject(FOUR)

    def test_recover_syntax_has_no_global_fallback(self):
        self.start(FOUR)
        for cmd in ("recover", "recover 0", "recover 3", "recover 01", "recover  1",
                    "recover 1 ", "recover -1", "recover 1 2", "recover 1\0", "recover 12"):
            self.expect("DENIED", self.send(cmd))
        self.assertNotIn(b"RECOVERY begin", self.stop())

    def test_detach_blocks_peer_but_keeps_other_grant(self):
        self.start(FOUR)
        for i in (2, 3):
            self.state(f"grant {i} t{i}-1 size", "granted", 2)
        removed = self.work/"absent.1"
        removed.touch()
        self.expect("GROUP hold group=1 slot=1")
        self.expect("H16_DETACHED slot=1")
        for cmd in ("status 1", "run 2 t2-2", "revoke 2 t2-2", "grant 1 t1-1 "+MOUSE):
            self.expect("DENIED group=1 state=held", self.send(cmd))
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        removed.unlink()
        self.expect("state=ready ticket=t1-2")
        self.expect("GROUP slot=2 group=1 state=held", self.send("status"))
        self.review(1, [1, 2])
        self.cmd("run 2 t2-2", STALE)
        self.assertNotIn(b"TEST capacity=4", self.log)
        self.state("grant 2 t2-3 size", "granted", 4)
        self.cmd("run 2 t2-4", "H16_SIZE slot=2")
        self.assertEqual(self.stop().count(b"H16_SIZE "), 2)

    def test_busy_other_group_does_not_join_review(self):
        self.start(FOUR)
        self.state("grant 3 t3-1 size", "granted", 2)
        gate = self.work/"storage.3"
        gate.touch()
        self.expect("TEST capacity=5", self.send("run 3 t3-2"))
        self.expect("DENIED recovery group=2 unavailable", self.send("recover 2"))
        self.review(1, [1, 2])
        self.assertNotIn(b"DONE slot=3", self.log.split(b"TEST capacity=5")[-1])
        gate.unlink()
        self.expect("H16_SIZE slot=3")
        self.stop()

    def test_concurrent_barriers(self):
        self.start(FOUR)
        gate = self.work/"control.1"
        gate.touch()
        a = self.send("recover 1")
        self.expect("DONE slot=2", a)
        self.expect("DENIED recovery group=1 unavailable", self.send("recover 1"))
        self.expect("DENIED group=1 state=checking", self.send("grant 2 t2-2 size"))
        self.review(2, [3, 4])
        self.state("grant 3 t3-2 size", "granted", 3)
        self.cmd("run 3 t3-3", "H16_SIZE slot=3")
        self.assertNotIn(b"RECOVERY complete group=1", self.log)
        gate.unlink()
        self.expect("RECOVERY complete group=1", a)
        self.stop()

    def test_detach_after_member_ack_requires_another_review(self):
        self.start(FOUR)
        gate = self.work/"control.2"
        gate.touch()
        a = self.send("recover 1")
        self.expect("DONE slot=1", a)
        (self.work/"absent.1").touch()
        self.expect("GROUP hold group=1 slot=1", a)
        gate.unlink()
        self.expect("RECOVERY repeat group=1", a)
        self.assertNotIn(b"RECOVERY complete group=1", self.log)
        self.expect("state=held", self.send("grant 2 t2-2 size"))
        self.review(1, [1, 2])
        self.state("grant 2 t2-3 size", "granted", 4)
        self.stop()

    def test_lost_broker_during_review(self):
        self.start(FOUR)
        (self.work/"control.1").touch()
        self.expect("DONE slot=2", self.send("recover 1"))
        self.kill_port(1)
        self.expect("DENIED group=1 state=lost", self.send("grant 2 t2-2 size"))
        self.expect("DENIED recovery group=1 unavailable", self.send("recover 1"))
        self.review(2, [3, 4])
        self.state("grant 3 t3-2 size", "granted", 3)
        self.cmd("run 3 t3-3", "H16_SIZE slot=3")
        self.assertNotIn(b"RECOVERY complete group=1", self.stop(fail=True))

    def test_lost_idle_broker(self):
        self.start(FOUR)
        self.state("grant 2 t2-1 size", "granted", 2)
        self.kill_port(1)
        self.expect("DENIED group=1 state=lost", self.send("run 2 t2-2"))
        self.review(2, [3, 4])
        self.assertNotIn(b"TEST capacity", self.stop(fail=True))

    def test_busy_member_must_finish_before_review(self):
        self.start(FOUR)
        gate = self.work/"storage.2"
        gate.touch()
        self.state("grant 2 t2-1 size", "granted", 2)
        a = self.send("run 2 t2-2")
        self.expect("TEST capacity=4", a)
        (self.work/"absent.1").touch()
        self.expect("GROUP hold group=1", a)
        self.expect("DENIED recovery group=1 unavailable", self.send("recover 1"))
        gate.unlink()
        self.expect("DONE slot=2", a)
        self.expect("DENIED group=1 state=held", self.send("status 2"))
        self.review(1, [1, 2])
        self.assertEqual(self.stop().count(b"H16_SIZE "), 1)

    def test_restart_limit_survives_multiple_reviews(self):
        self.start(FOUR)
        (self.work/"kill.1").touch()
        self.state("grant 1 t1-1 "+MOUSE, "granted", 2)
        self.state("run 1 t1-2", "failed", 3)
        self.review(1, [1, 2])
        self.state("restart 1 t1-4", "ready", 5)
        self.review(1, [1, 2])
        self.state("grant 1 t1-6 "+MOUSE, "granted", 7)
        self.state("run 1 t1-7", "blocked", 8)
        self.review(1, [1, 2])
        self.cmd("restart 1 t1-9", DENIED)
        self.assertNotIn(b"H16_POINTER", self.stop())

    def test_quit_during_review_never_reports_success(self):
        self.start(FOUR)
        self.send("recover 1\nquit")
        out = self.stop(eof=True, fail=True)
        self.assertIn(b"RECOVERY begin group=1", out)
        self.assertNotIn(b"RECOVERY complete", out)

    def test_repeated_group_recovery_only_rotates_target_tickets(self):
        self.start(FOUR)
        self.state("grant 3 t3-1 size", "granted", 2)
        for _ in range(10):
            self.review(1, [1, 2])
        self.state("grant 2 t2-11 size", "granted", 12)
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.cmd("run 2 t2-12", "H16_SIZE slot=2")
        self.assertEqual(self.stop().count(b"H16_SIZE "), 2)

    def test_non_contiguous_groups_and_same_root(self):
        self.start("4 1 1 2 2 2 4 1 3 2 3 4")
        self.review(4, [1, 3])
        self.review(2, [2, 4])
        self.stop(eof=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
