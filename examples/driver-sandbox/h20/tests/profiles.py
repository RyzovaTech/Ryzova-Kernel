# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the H20 command path with supervised brokers and real workers."""
import shutil
import unittest

import plan
from cli import DENIED, LAB, MOUSE, PortFixture, STALE

ONE = [plan.ROOT, plan.MOUSE]
POINTER = "H16_POINTER slot=1 interface=2 buttons=5 dx=13 dy=-9"
CAP = "H20_CAP slot=1 profile=pointer.v1 interface=2 package=motion.1.pointer.any"


class Profiles(PortFixture):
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

    def quiet(self):
        self.assertNotRegex(self.log, rb"TEST worker|TEST input|TEST capacity|H8_READY|H16_ABORT")

    def test_inventory_and_status_do_not_start_workers(self):
        self.bus(plan.FOUR)
        self.assertNotIn(b"H20_", self.call("scan"))
        self.call("guard", success=False, H16_ORDINARY="1")
        self.supervise(plan.FOUR)
        self.assertEqual(self.log.count(b"H20_CAP "), 6)
        self.assertIn((CAP+" module=pointer approval=0102010101").encode(), self.log)
        self.assertIn(b"keyboard.v1 interface=1 package=keys.1.keyboard.any module=private approval=010104020d0c", self.log)
        self.assertIn(b"capacity.v1 interface=0 package=builtin module=builtin approval=lun0", self.log)
        self.assertNotIn(b"slot=1 profile=pointer.v1 interface=0", self.log)
        self.cmd("status 1", CAP)
        self.assertEqual(self.log.count(b"H20_CAP "), 8)
        self.stop()
        self.quiet()

    def test_one_shot_pointer_privacy_and_capacity(self):
        self.supervise(plan.FOUR)
        for slot, role in enumerate(("pointer", "capacity", "capacity", "keyboard"), 1):
            self.state(f"grant {slot} t{slot}-1 {role}.v1", "granted", 2)
        self.quiet()
        self.cmd("run 1 t1-2", POINTER)
        self.cmd("run 4 t4-2", "H16_KEYBOARD slot=4 interface=1 keys=0 modifiers=0 released=yes")
        self.cmd("run 2 t2-2", "H16_SIZE slot=2 block=512 bytes=16777216")
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        for slot in range(1, 5):
            self.cmd(f"run {slot} t{slot}-2", STALE)
        out = self.stop()
        self.assertEqual(out.count(b"TEST worker="), 4)
        self.assertEqual(out.count(b"H8_READY"), 2)
        self.assertEqual(out.count(b"TEST capacity="), 2)

    def test_keyboard_masks_counts_but_validates_unmasked_release(self):
        (self.work/"chord.1").touch()
        self.supervise(ONE)
        self.state("grant 1 t1-1 keyboard.v1", "granted", 2)
        self.cmd("run 1 t1-2", "H16_KEYBOARD slot=1 interface=1 keys=1 modifiers=0 released=yes")
        (self.work/"held.1").touch()
        self.state("grant 1 t1-3 keyboard.v1", "granted", 4)
        self.state("run 1 t1-4", "failed", 5)
        self.assertEqual(self.stop().count(b"H16_KEYBOARD "), 1)

    def test_reject_raw_commands_wrong_versions_and_interfaces(self):
        self.supervise(plan.FOUR)
        for attempt in (MOUSE, "size", "keyboard", "Keyboard.v1", "keyboard.v2", "pointer.v1 0",
                        "keyboard.v1 2", "pointer.v1 1", "pointer.v1 02", "pointer.v1 -1",
                        "pointer.v1 4", "pointer.v1 2 private", "capacity.v1", "../h20/pointer.rzmod"):
            self.cmd("grant 1 t1-1 "+attempt, DENIED)
        for attempt in ("pointer.v1", "size", "capacity.v1 1", "capacity.v1 0 1", "read.v1"):
            self.cmd("grant 2 t2-1 "+attempt, DENIED)
        self.cmd("grant 4 t1-1 keyboard.v1", STALE)
        self.state("grant 1 t1-1 pointer.v1 2", "granted", 2)
        self.cmd("status 1", CAP.replace("H20_CAP", "H20_GRANT"))
        self.assertEqual(self.log.count(b"H20_GRANT "), 2)
        self.assertNotIn(b"H20_GRANT slot=1 profile=keyboard", self.log)
        self.cmd("grant 1 t1-2 keyboard.v1", DENIED)
        self.state("revoke 1 t1-2", "ready", 3)
        self.cmd("run 1 t1-2", STALE)
        self.stop()
        self.quiet()

    def test_duplicate_roles_need_an_explicit_interface(self):
        (self.work/"twin.1").touch()
        self.supervise(ONE)
        self.assertEqual(self.log.count(b"profile=pointer.v1"), 2)
        self.cmd("grant 1 t1-1 pointer.v1", DENIED)
        self.quiet()
        self.state("grant 1 t1-1 pointer.v1 1", "granted", 2)
        self.cmd("run 1 t1-2", POINTER.replace("interface=2", "interface=1"))
        self.state("grant 1 t1-3 pointer.v1 2", "granted", 4)
        self.cmd("run 1 t1-4", POINTER)
        self.stop()

    def test_exact_filter_then_generic_fallback_on_different_ids(self):
        pkg = self.registry/"specific.1.pointer.cafe-1008"
        data = (LAB/"h4/packages/motion.rzdrv").read_text()
        pkg.write_text(data.replace("motion", "specific").replace("match any", "match cafe-1008"))
        pkg.chmod(0o600)
        (self.work/"other.4").touch()
        self.supervise(plan.FOUR)
        self.assertIn(CAP.replace("motion.1.pointer.any", pkg.name).encode(), self.log)
        self.assertIn(CAP.replace("slot=1", "slot=4").encode(), self.log)
        self.assertIn(b"slot=1 profile=keyboard.v1 interface=1 package=keys.", self.log)
        for slot in (1, 4):
            self.state(f"grant {slot} t{slot}-1 pointer.v1", "granted", 2)
            self.cmd(f"run {slot} t{slot}-2", POINTER.replace("slot=1", f"slot={slot}"))
        self.stop()

    def test_missing_package_does_not_disable_sibling(self):
        (self.registry/"keys.1.keyboard.any").unlink()
        self.supervise(ONE)
        self.assertNotIn(b"profile=keyboard", self.log)
        self.cmd("grant 1 t1-1 keyboard.v1", DENIED)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.cmd("run 1 t1-2", POINTER)
        self.stop()

    def test_no_usable_hid_candidates(self):
        (self.registry/"keys.1.keyboard.any").unlink()
        self.pointer.write_bytes((LAB/"h5/modules/rotate.rzmod").read_bytes())
        self.supervise(ONE)
        self.cmd("status 1", "H20_NONE slot=1")
        self.assertNotIn(b"H20_CAP", self.log)
        self.cmd("grant 1 t1-1 pointer.v1", DENIED)
        self.stop()
        self.quiet()

    def test_revalidate_module_at_grant_and_run(self):
        self.supervise(ONE)
        original = self.pointer.read_bytes()
        other = (LAB/"h5/modules/rotate.rzmod").read_bytes()
        self.pointer.write_bytes(other)
        self.cmd("grant 1 t1-1 pointer.v1", DENIED)
        self.pointer.write_bytes(original)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.pointer.write_bytes(other)
        self.state("run 1 t1-2", "failed", 3)
        self.cmd("run 1 t1-2", STALE)
        self.assertNotRegex(self.stop(), rb"TEST worker|H8_READY|H16_POINTER")

    def test_descriptor_change_and_failed_restart(self):
        self.supervise(ONE)
        self.state("grant 1 t1-1 keyboard.v1 1", "granted", 2)
        (self.work/"mutate.1").touch()
        self.state("run 1 t1-2", "failed", 3)
        self.state("restart 1 t1-3", "blocked", 4)
        self.assertNotRegex(self.stop(), rb"TEST worker|H8_READY|H16_KEYBOARD")

    def test_worker_rejects_unsupported_layout_before_data(self):
        (self.work/"malformed.1").touch()
        self.supervise(ONE)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.quiet()
        self.state("run 1 t1-2", "failed", 3)
        self.assertIn(b"TEST worker=", self.log)
        self.assertNotRegex(self.stop(), rb"TEST input|H8_READY|H16_POINTER")

    def test_detach_and_recovery_never_reuse_prior_grant(self):
        self.supervise(plan.FOUR)
        self.state("grant 1 t1-1 pointer.v1", "granted", 2)
        self.state("grant 2 t2-1 capacity.v1", "granted", 2)
        (self.work/"absent.1").touch()
        self.expect("GROUP hold group=1 slot=1")
        (self.work/"other.1").touch()
        (self.work/"absent.1").unlink()
        self.expect("state=ready ticket=t1-3")
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.cmd("run 1 t1-2", STALE)
        self.cmd("run 2 t2-2", STALE)
        self.quiet()
        self.state("grant 1 t1-4 pointer.v1", "granted", 5)
        self.cmd("run 1 t1-5", POINTER)
        self.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
