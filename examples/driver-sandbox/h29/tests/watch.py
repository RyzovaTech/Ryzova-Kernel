# SPDX-License-Identifier: GPL-3.0-only
"""Drive the actual foreground loop using independent bus walks and paired reads."""
import fcntl
import os
import re
import subprocess
import unittest

from cli import BIN
from inventory import CONFIG, SERIAL, change
from matching import PackageFixture, ONE
from plan import DISK, FOUR, MOUSE, ROOT, SECOND, dump, entry


class Watch(PackageFixture):
    def watch(self, *args, until="H29_END "):
        self.log = b""
        self.proc = subprocess.Popen([BIN, "watch", *args], cwd=self.work, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     bufsize=0, start_new_session=True)
        self.addCleanup(self.cleanup)
        self.expect(until)
        self.assertIn(b"H29_WATCH mode="+(b"hardware" if args else b"installed"), self.log)
        return self.log

    def next_frame(self, marker="H29_END ", auto=False):
        start = len(self.log)
        if not auto:
            self.proc.stdin.write(b"status\n")
        self.expect(marker, start)
        return self.log[start:]

    def finish(self, eof=False):
        if not eof:
            self.proc.stdin.write(b"quit\n")
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=6), 0, self.log[-600:])
        self.log += self.proc.stdout.read()
        self.assertEqual(self.proc.stderr.read(), b"")
        self.assertIn(b"H29_STOP "+(b"eof" if eof else b"quit"), self.log)
        self.assertNotRegex(self.log, rb"START slot|TEST worker|TEST input|TEST capacity|H8_READY|H16_|H20_|"
                                      rb"ticket=|approval=|\.pointer\.|\.keyboard\.|cafe-1008|0627-0001")
        self.assertEqual(re.findall(rb"TEST pin=(\d+)", self.log), re.findall(rb"TEST release=(\d+)", self.log))
        self.assertEqual(self.log.count(b"H29_BEGIN "), self.log.count(b"H29_END "))
        self.assertEqual(self.log.count(b"H28_DIAG "), self.log.count(b"H28_HELP "))

    def test_dedicated_and_grammar(self):
        for extra, env in [((), {"H16_ORDINARY": "1"}), (("hardware",), {"H16_ORDINARY": "1"}),
                           (("guard",), {}), (("hardware", "now"), {}), (("Hardware",), {})]:
            p = subprocess.run([BIN, "watch", *extra], cwd=self.work, input=b"", capture_output=True,
                               timeout=4, env=dict(os.environ, **env))
            self.assertEqual(p.returncode, 1)
            self.assertIn(b"H29_DENIED", p.stdout)
            self.assertNotRegex(p.stdout, rb"TEST pin|H29_WATCH|H28_")

    def test_auto_attach_detach_and_eof(self):
        self.bus([ROOT])
        self.assertIn(b"kind=initial ports=0", self.watch())
        self.bus(ONE)
        self.assertIn(b"event=attached hub=1 port=1", self.next_frame(auto=True))
        self.bus([ROOT])
        self.assertIn(b"event=detached hub=1 port=1", self.next_frame(auto=True))
        self.finish(eof=True)
        self.assertEqual(self.log.count(b"H29_BEGIN "), 3)
        self.assertNotIn(b"H29_PAUSED", self.log)

    def test_unchanged_poll_quiet_and_repeated_failure_deduplicated(self):
        # Reads 1-2 establish the baseline, 3-4 are identical. Two bad
        # pairs follow, then automatic recovery on reads 9-10.
        self.supply(SERIAL, reads=(6, 8))
        self.watch()
        self.assertIn(b"kind=reset ports=1", self.next_frame("kind=reset", auto=True))
        self.finish()
        self.assertGreaterEqual(self.log.count(b"TEST release=3"), 5)
        self.assertEqual(self.log.count(b"H29_PAUSED"), 1)
        self.assertEqual(self.log.count(b"H29_BEGIN "), 2)

    def test_renumbering_does_not_change_persistent_devices(self):
        self.bus(FOUR)
        self.assertIn(b"kind=initial ports=4", self.watch())
        self.bus([r for r in FOUR if r != MOUSE])
        block = self.next_frame(auto=True)
        self.assertIn(b"event=detached hub=1 port=1", block)
        self.assertNotIn(b"H28_DIAG", block)
        self.assertIn(b"events=1 candidates=4", block)
        block = self.next_frame()
        self.assertIn(b"kind=status ports=3", block)
        self.assertEqual(block.count(b"event=present"), 3)
        self.assertIn(b"slot=1 group=1 hub=1 port=2", block)
        self.finish()

    def test_port_swap_removal_precedes_insert(self):
        self.watch()
        self.bus([ROOT, DISK])
        log = self.next_frame()
        self.assertEqual(re.findall(rb"H29_PORT (.*)", log),
                         [b"event=detached hub=1 port=1", b"event=attached hub=1 port=2"])
        self.assertIn(b"reason=builtin", log)
        self.finish()

    def test_same_port_new_address(self):
        self.watch()
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.assertIn(b"event=changed", self.next_frame())
        self.finish()

    def test_same_shape_different_interval(self):
        self.supply(change(CONFIG, len(CONFIG)-1, 7), reads=(3, 4, 5, 6))
        self.watch()
        self.assertIn(b"event=changed", self.next_frame())
        self.assertIn(b"event=present", self.next_frame())
        self.finish()

    def test_hardware_ignores_invalid_registry(self):
        (self.registry/".pending").touch()
        self.supply(SERIAL, reads=(3, 4))
        self.assertIn(b"reason=hardware-only", self.watch("hardware"))
        log = self.next_frame()
        self.assertIn(b"event=changed", log)
        self.assertIn(b"reason=vendor-protocol", log)
        self.finish()
        self.assertNotRegex(self.log, rb" package=|H29_PAUSED|candidates=[1-9]")

    def test_automatic_candidate_changed_and_restored(self):
        self.assertIn(b"package=motion", self.watch())
        exact = self.install("premium")
        log = self.next_frame(auto=True)
        self.assertIn(b"event=compatibility", log)
        self.assertIn(b"package=premium", log)
        exact.unlink()
        self.assertIn(b"package=motion", self.next_frame())
        self.assertEqual(self.log.count(b"event=compatibility"), 2)
        self.finish()

    def test_only_package_version_changes(self):
        first = self.install("exact")
        self.watch()
        first.unlink()
        self.install("exact", version=2)
        self.assertIn(b"event=compatibility", self.next_frame())
        self.assertIn(b"event=present", self.next_frame())
        self.finish()

    def test_module_damage_and_repair(self):
        self.watch()
        data = self.pointer.read_bytes()
        self.pointer.write_bytes(b"invalid\n")
        self.assertIn(b"reason=module-unavailable", self.next_frame())
        self.pointer.write_bytes(data)
        self.assertIn(b"package=motion", self.next_frame())
        self.finish()
        self.assertEqual(self.log.count(b"event=compatibility"), 2)

    def test_reason_change_without_selected_driver(self):
        (self.registry/"motion.1.pointer.any").unlink()
        self.assertIn(b"reason=no-package", self.watch())
        self.install("elsewhere", ids="0627-0001")
        log = self.next_frame()
        self.assertIn(b"reason=different-id", log)
        self.assertIn(b"event=compatibility", log)
        self.finish()

    def test_unrelated_package_does_not_change_selection(self):
        self.watch()
        self.install("other", ids="0627-0001")
        self.assertIn(b"event=present", self.next_frame())
        self.finish()

    def test_lock_contention_never_silently_downgrades(self):
        self.watch()
        fd = os.open(self.registry, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            block = self.next_frame("H29_PAUSED reason=registry")
            self.assertNotRegex(block, rb"TEST pin|H29_PORT|H28_DIAG")
        finally:
            os.close(fd)
        self.assertIn(b"kind=reset ports=1", self.next_frame(auto=True))
        self.finish()

    def test_invalid_registry_recovery_without_restart(self):
        pending = self.registry/".pending"
        pending.touch()
        self.assertNotIn(b"TEST pin", self.watch(until="H29_PAUSED reason=registry"))
        self.assertIn(b"retry=auto", self.next_frame("H29_PAUSED reason=registry"))
        pending.unlink()
        self.assertIn(b"kind=reset ports=1", self.next_frame())
        self.finish()

    def test_gap_discards_baseline_and_partial_diagnosis(self):
        self.bus([*ONE, DISK])
        self.supply(address=4, reads=(4,))
        self.watch()
        gap = self.next_frame("H29_PAUSED reason=descriptors")
        self.assertNotRegex(gap, rb"H29_BEGIN|H29_PORT|H28_DIAG")
        self.bus([ROOT])
        self.assertIn(b"kind=reset ports=0", self.next_frame())
        self.finish()
        self.assertGreaterEqual(self.log.count(b"TEST release=4"), 2)
        self.assertNotIn(b"detached", self.log)

    def test_changed_trailing_walk_and_recovery(self):
        (self.work/"third").write_bytes(dump([ROOT]))
        self.assertNotIn(b"H28_DIAG", self.watch(until="H29_PAUSED reason=inventory"))
        self.bus(ONE)
        self.assertIn(b"kind=reset ports=1", self.next_frame())
        self.finish()

    def test_missing_roots_and_controller_change(self):
        self.watch()
        self.bus([])
        self.next_frame("H29_PAUSED reason=roots")
        self.bus([ROOT, SECOND])
        self.assertIn(b"kind=reset ports=0", self.next_frame())
        self.bus([entry(1, count=3), MOUSE])
        self.assertIn(b"kind=reset ports=1", self.next_frame())
        self.finish()
        self.assertNotRegex(self.log, rb"event=(attached|detached)")

    def test_first_walk_disagreement_never_reports_removal(self):
        self.watch()
        self.bus(ONE, [ROOT])
        self.next_frame("H29_PAUSED reason=inventory")
        self.bus(ONE)
        self.assertIn(b"kind=reset ports=1", self.next_frame())
        self.finish()
        self.assertNotRegex(self.log, rb"event=(attached|detached)")

    def test_fragmented_input_and_unknown_commands(self):
        self.watch()
        self.proc.stdin.write(b"guard\nstatus\r\nquit\0\n"+b"x"*300+b"\n status\nsta")
        self.expect("H29_DENIED")
        self.proc.stdin.write(b"tus\n")
        self.expect("kind=status")
        self.finish()
        self.assertEqual(self.log.count(b"H29_DENIED"), 5)
        self.assertEqual(self.log.count(b"kind=status"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
