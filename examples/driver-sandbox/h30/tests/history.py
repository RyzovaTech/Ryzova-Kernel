# SPDX-License-Identifier: GPL-3.0-only
"""Interrogate a live H30 observer without sending another control request."""
import re
import unittest

from inventory import CONFIG, SERIAL, change
from matching import ONE, PackageFixture
from plan import FOUR, MOUSE, ROOT, SECOND
import watch as observer


class History(PackageFixture):
    watch = observer.Watch.watch
    next_frame = observer.Watch.next_frame
    finish = observer.Watch.finish

    def query(self, command="history"):
        start = len(self.log)
        self.proc.stdin.write(command.encode()+b"\n")
        self.expect(" clock_adjusted=0\n", start)
        block = self.log[start:].decode()
        self.assertIn("H30_END query="+command.split()[0], block)
        self.assertNotRegex(block, r"H29_(BEGIN|PORT|END|PAUSED)|H28_|H30_DENIED")
        return block

    def events(self, cmd="history"):
        block = self.query(cmd)
        rows = re.findall(r"H30_EVENT seq=(\d+) ms=(\d+) event=(\S+) hub=(\d+) port=(\d+) reason=(\S+)", block)
        self.assertIn(f"shown={len(rows)} ", block)
        seq = [int(row[0]) for row in rows]
        times = [int(row[1]) for row in rows]
        self.assertEqual(seq, sorted(set(seq)))
        self.assertEqual(times, sorted(times))
        self.assertTrue(set(map(int, re.findall(r"H30_IF seq=(\d+)", block))).issubset(seq))
        return block, [row[2] for row in rows]

    def test_auto_timeline_idle_and_status_do_not_inflate_history(self):
        self.bus([ROOT])
        self.watch()
        self.bus(ONE)
        self.next_frame(auto=True)
        self.next_frame()
        self.bus([ROOT])
        self.next_frame(auto=True)
        block, names = self.events()
        self.assertEqual(names, ["initial", "attached", "detached"])
        times = [int(t) for t in re.findall(r" ms=(\d+)", block)]
        self.assertGreaterEqual(times[-1]-times[0], 1800)
        self.assertIn("seq=3 interface=2 before=class-protocol previous=motion after=- package=-", block)
        self.assertIn("attached=1 detached=1 changed=0 compatibility=0", self.query("health"))
        self.finish()

    def test_query_does_not_discover_again(self):
        self.supply(SERIAL, reads=(4,))
        self.watch()
        first = self.query()
        self.assertEqual(first, self.query("history 1 1"))
        self.assertIn("samples=1", self.query("health"))
        self.next_frame("H29_PAUSED reason=descriptors")
        self.assertIn("ports=-1 candidates=-1 samples=2", self.query("health"))
        self.finish()
        self.assertEqual(self.log.count(b"TEST pin=3"), 2)

    def test_same_name_upgrade_and_registry_reuse(self):
        path = self.install("alpha")
        self.watch()
        path.unlink()
        path = self.install("alpha", version=2)
        self.next_frame()
        path.unlink()
        self.install("beta")
        self.next_frame()
        for _ in range(4):
            self.next_frame()
        log, names = self.events()
        self.assertEqual(names, ["initial", "present", "compatibility", "compatibility"])
        self.assertIn("seq=3 interface=2 before=device-id previous=alpha after=device-id package=alpha selection_changed=1", log)
        self.assertIn("seq=4 interface=2 before=device-id previous=alpha after=device-id package=beta selection_changed=1", log)
        self.assertNotIn("alpha.2", log)
        self.finish()

    def test_module_failure_and_repair(self):
        self.watch()
        saved = self.pointer.read_bytes()
        self.pointer.write_bytes(b"broken")
        self.next_frame()
        self.pointer.write_bytes(saved)
        self.next_frame()
        log = self.query()
        self.assertIn("previous=motion after=module-unavailable package=-", log)
        self.assertIn("before=module-unavailable previous=- after=class-protocol package=motion", log)
        self.assertIn("compatibility=2", self.query("health"))
        self.finish()

    def test_no_package_to_wrong_id(self):
        (self.registry/"motion.1.pointer.any").unlink()
        self.watch()
        self.install("elsewhere", ids="0627-0001")
        self.next_frame()
        log = self.query()
        self.assertIn("before=no-package previous=- after=different-id package=- selection_changed=0", log)
        self.assertNotIn("elsewhere", log)
        self.finish()

    def test_hardware_only_isolation(self):
        (self.registry/".pending").touch()
        self.watch("hardware")
        self.assertIn("candidates=0", self.query("health"))
        block = self.query()
        self.assertIn("after=hardware-only package=-", block)
        self.assertNotRegex(block, r"keys|motion|builtin|device-id|selection_changed=1")
        self.finish()

    def test_unchanged_shape_descriptor_change(self):
        self.supply(change(CONFIG, len(CONFIG)-1, 7), reads=(3, 4))
        self.watch()
        self.next_frame()
        log = self.query()
        self.assertIn("event=changed hub=1 port=1 reason=descriptors", log)
        self.assertIn("changed=1 compatibility=0", self.query("health"))
        self.finish()

    def test_interface_disappearance_does_not_reuse_old_diagnoses(self):
        self.supply(SERIAL, reads=(3, 4))
        self.watch()
        self.next_frame()
        self.next_frame()
        log, names = self.events()
        self.assertEqual(names[-2:], ["changed", "changed"])
        self.assertIn("seq=3 interface=0 before=no-report previous=- after=vendor-protocol", log)
        self.assertIn("seq=3 interface=2 before=class-protocol previous=motion after=-", log)
        self.assertIn("seq=4 interface=2 before=- previous=- after=class-protocol package=motion", log)
        self.finish()

    def test_address_and_mapping_are_distinct(self):
        self.watch()
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 "))])
        self.next_frame()
        self.bus([ROOT, (MOUSE[0], MOUSE[1].replace(b"addr 1 ", b"addr 7 ").replace(b"rootport 2", b"rootport 4"))])
        self.next_frame()
        log = self.query()
        self.assertEqual(re.findall(r"event=changed hub=1 port=1 reason=(\w+)", log), ["address", "mapping"])
        self.assertNotIn("addr 7", log)
        self.finish()

    def test_session_health_counts_retries_and_deduplicates_pauses(self):
        self.watch()
        pending = self.registry/".pending"
        pending.touch()
        for _ in range(3):
            self.next_frame("H29_PAUSED reason=registry")
        self.assertIn("current=registry failures=3 streak=3 longest=3", self.query("health"))
        self.bus([])
        self.next_frame("H29_PAUSED reason=roots")
        pending.unlink()
        self.bus([ROOT])
        self.next_frame()
        log, names = self.events()
        self.assertEqual(names, ["initial", "present", "paused", "paused", "reset"])
        self.assertIn("reason=recovered", log)
        summary = self.query("health")
        self.assertIn("pauses=1 resets=1", summary)
        self.assertIn("current=- failures=4 streak=0 longest=4 inventory=0 roots=1 descriptors=0 registry=3", summary)
        self.finish()

    def test_initial_failure_and_disconnected_sessions(self):
        marker = self.registry/".pending"
        marker.touch()
        self.watch(until="H29_PAUSED")
        self.assertEqual(self.events()[1], ["paused"])
        marker.unlink()
        self.next_frame()
        self.assertEqual(self.events()[1], ["paused", "reset", "present"])
        self.finish()
        self.cleanup()
        self.bus([ROOT])
        self.watch()
        self.assertEqual(self.events()[1], ["initial"])
        self.assertIn("pauses=0 resets=0", self.query("health"))
        self.finish()

    def test_port_filter_follows_hub_even_when_slots_change(self):
        self.bus(FOUR)
        self.watch()
        self.bus([r for r in FOUR if r != MOUSE])
        self.next_frame()
        log, names = self.events("history 1 2")
        self.assertEqual(names, ["initial", "present"])
        self.assertIn("event=present hub=1 port=2", log)
        self.assertIn("after=builtin package=builtin", log)
        self.assertNotIn("port=1 ", log)
        self.assertEqual(self.events("history 1 1")[1], ["initial", "present", "detached"])
        self.assertEqual(self.events("history 2 1")[1], ["initial"])
        self.assertEqual(self.events("history 127 127")[1], ["initial"])
        self.finish()

    def test_incomplete_walk_and_root_change_keep_global_boundaries(self):
        self.watch()
        self.bus(ONE, [ROOT])
        self.next_frame("H29_PAUSED reason=inventory")
        self.bus([ROOT, SECOND])
        self.next_frame()
        self.bus(ONE)
        self.next_frame()
        log, names = self.events("history 2 3")
        self.assertEqual(names, ["initial", "paused", "reset", "reset"])
        self.assertIn("event=reset hub=0 port=0 reason=roots", log)
        self.assertIn("inventory=1 roots=0", self.query("health"))
        self.assertNotIn("detached", self.query())
        self.finish()

    def test_failed_last_pair_discards_whole_frame(self):
        self.bus(FOUR)
        self.supply(address=6, reads=(4,))
        self.watch()
        self.install("extra")
        self.next_frame("H29_PAUSED reason=descriptors")
        block, names = self.events()
        self.assertEqual(names, ["initial"]+["present"]*4+["paused"])
        self.assertNotIn("extra", block)
        self.next_frame()
        block, names = self.events()
        self.assertEqual(names[-5:], ["reset"]+["present"]*4)
        self.assertIn("package=extra", block)
        self.assertNotIn("compatibility", names)
        self.finish()

    def test_wrap_preserves_counts_and_detached_details(self):
        self.bus([ROOT])
        self.watch()
        for _ in range(20):
            self.bus(ONE)
            self.next_frame()
            self.bus([ROOT])
            self.next_frame()
        log, names = self.events()
        self.assertEqual(names, ["attached", "detached"]*16)
        self.assertEqual([int(i) for i in re.findall(r"H30_EVENT seq=(\d+)", log)], list(range(10, 42)))
        self.assertIn("shown=32 retained=32 overwritten=9", log)
        self.assertIn("attached=20 detached=20", self.query("health"))
        self.assertIn("shown=0 retained=32 overwritten=9", self.query("history 1 2"))
        self.finish()

    def test_strict_grammar_and_fragmented_queries(self):
        self.watch()
        bad = [b"history ", b"history 1", b"history  1 2", b"history 0 1", b"history 1 128", b"history 1 01",
               b"history +1 1", b"history 1 1 1", b"history\t1 1", b"health 1", b"health\r", b"history\0",
               b"history"+b"x"*400, b"clear", b"guard", b"grant 1"]
        self.proc.stdin.write(b"\n".join(bad)+b"\nhis")
        self.expect("H29_DENIED")
        self.proc.stdin.write(b"tory\nhealth\n")
        self.expect("H30_END query=health")
        self.finish()
        self.assertEqual(self.log.count(b"H29_DENIED"), len(bad))
        self.assertEqual(self.log.count(b"H30_END "), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
