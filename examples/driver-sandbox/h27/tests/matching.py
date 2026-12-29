# SPDX-License-Identifier: GPL-3.0-only
"""Match with a real H4 directory and compare the guard's independent decision."""
import errno
import os
import re
import shutil
import subprocess
import time
import unittest

from cli import BIN, LAB, PortFixture
import inventory
import plan

ONE = [plan.ROOT, plan.MOUSE]


class PackageFixture(PortFixture):
    tag = "H18"
    bus = plan.Planning.bus
    supervise = plan.Planning.supervise
    supply = inventory.Inventory.supply

    def setUp(self):
        super().setUp()
        self.bus(ONE)
        for module in ("h20/pointer.rzmod", "h5/modules/private.rzmod"):
            dst = self.work.parent/module
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(LAB/module, dst)
        self.pointer = self.work.parent/"h20/pointer.rzmod"

    def install(self, name, profile="pointer", ids="cafe-1008", version=1):
        template = "motion" if profile == "pointer" else "keys"
        data = (LAB/f"h4/packages/{template}.rzdrv").read_text()
        path = self.registry/f"{name}.{version}.{profile}.{ids}"
        path.write_text(data.replace("name "+template, "name "+name).replace("match any", "match "+ids)
                        .replace("version 1", "version "+str(version)))
        path.chmod(0o600)
        return path

    def command(self, *args, ok=True, **flags):
        p = subprocess.run([BIN, *(args or ("match",))], cwd=self.work, input=b"", capture_output=True,
                           timeout=6, env=dict(os.environ, **flags))
        self.assertEqual(p.returncode, 0 if ok else 1, (p.stdout, p.stderr))
        self.assertFalse(p.stderr)
        log = p.stdout.decode()
        self.assertNotRegex(log, r"START slot|TEST worker|TEST input|TEST capacity|H8_READY|H16_|H20_|"
                                 r"ticket=|approval=|\.pointer\.|\.keyboard\.|cafe-1008|0627-0001")
        pins = re.findall("TEST pin=([0-9]+)", log)
        self.assertEqual(pins, re.findall("TEST release=([0-9]+)", log))
        if not ok:
            self.assertRegex(log, "H(19|27)_DENIED")
            self.assertNotRegex(log, "H27_MATCH|H27_SKIP|H27_END")
        elif not args:
            rows = log.count("H27_MATCH ")
            end, = re.findall(r"^H27_END ports=(\d+) groups=(\d+) interfaces=(\d+) candidates=(\d+) auto-bind=no$", log, re.M)
            self.assertEqual((len(pins), rows+log.count("H27_SKIP "), rows), tuple(map(int, (end[0], end[2], end[3]))))
        return log


class Matching(PackageFixture):
    def test_dedicated_and_exact_command(self):
        for args, env in [(("match",), {"H16_ORDINARY": "1"}), (("match", "1"), {}),
                          (("match", "pointer.v1"), {}), (("matchx",), {})]:
            self.assertNotIn("TEST pin", self.command(*args, ok=False, **env))

    def test_missing_registry_preserves_inspection(self):
        shutil.rmtree(self.registry)
        self.assertNotIn("TEST pin", self.command(ok=False))
        self.assertIn("H26_END ports=1", self.command("inspect"))
        self.assertNotIn("TEST pin", self.command("scan"))

    def test_empty_registry_still_reports_builtin_storage(self):
        for p in self.registry.iterdir():
            p.unlink()
        self.bus(plan.FOUR)
        log = self.command()
        self.assertEqual(log.count("reason=no-package"), 4)
        self.assertEqual(log.count("reason=no-report"), 2)
        self.assertEqual(log.count("profile=capacity.v1 package=builtin capability=read-capacity basis=builtin"), 2)
        self.assertIn("ports=4 groups=2 interfaces=8 candidates=2", log)

    def test_composite_generic_matches_are_separate(self):
        log = self.command()
        self.assertIn("interface=0 reason=no-report", log)
        self.assertIn("interface=1 profile=keyboard.v1 package=keys capability=key-counts basis=class-protocol", log)
        self.assertIn("interface=2 profile=pointer.v1 package=motion capability=pointer-events basis=class-protocol", log)
        self.assertIn("interfaces=3 candidates=2", log)

    def test_profile_filter_precedes_exact_match_and_removal_restores_fallback(self):
        exact = self.install("custom")
        log = self.command()
        self.assertIn("interface=1 profile=keyboard.v1 package=keys", log)
        self.assertIn("interface=2 profile=pointer.v1 package=custom capability=pointer-events basis=device-id", log)
        self.assertNotIn("package=motion", log)
        exact.unlink()
        self.assertIn("package=motion capability=pointer-events basis=class-protocol", self.command())

    def test_two_exact_profiles_and_guard_agree(self):
        self.install("mymouse")
        self.install("mykeys", "keyboard")
        log = self.command()
        self.assertEqual(log.count("basis=device-id"), 2)
        self.assertIn("package=mymouse", log)
        self.assertIn("package=mykeys", log)
        self.supervise(ONE)
        self.assertIn(b"profile=keyboard.v1 interface=1 package=mykeys.1.keyboard.cafe-1008", self.log)
        self.assertIn(b"profile=pointer.v1 interface=2 package=mymouse.1.pointer.cafe-1008", self.log)
        self.assertNotRegex(self.stop(), rb"TEST worker|TEST input")

    def test_changed_registry_is_not_an_authorization(self):
        self.install("before")
        self.assertIn("package=before", self.command())
        (self.registry/"before.1.pointer.cafe-1008").unlink()
        self.supervise(ONE)
        self.assertIn(b"package=motion.1.pointer.any", self.log)
        self.assertNotIn(b"package=before", self.stop())

    def test_wrong_id_does_not_override_or_create_a_role(self):
        self.install("custom", ids="0627-0001")
        self.assertIn("package=motion", self.command())
        (self.registry/"motion.1.pointer.any").unlink()
        log = self.command()
        self.assertIn("interface=2 reason=no-package", log)
        self.assertNotIn("package=custom", log)

    def test_missing_or_changed_module_suppresses_only_that_role(self):
        self.install("custom")
        data = self.pointer.read_bytes()
        self.pointer.unlink()
        for replacement in (None, b"not a program\n", (LAB/"h5/modules/rotate.rzmod").read_bytes()):
            if replacement is not None:
                self.pointer.write_bytes(replacement)
            log = self.command()
            self.assertIn("interface=2 reason=module-unavailable", log)
            self.assertNotIn("profile=pointer", log)
            self.assertIn("profile=keyboard.v1 package=keys", log)
        self.pointer.write_bytes(data)
        self.assertIn("package=custom", self.command())

    def test_unsupported_interface_cannot_use_an_exact_id(self):
        self.install("custom")
        self.supply()
        log = self.command()
        self.assertIn("interface=0 reason=no-driver", log)
        self.assertIn("interfaces=1 candidates=0", log)

    def test_all_registered_names_have_stable_results(self):
        for i in range(5):
            self.install("alt"+str(i), ids=f"1234-{i:04x}")
        name = "z"*20
        self.install(name, version=65535)
        first = self.command()
        self.assertIn("package="+name+" capability=pointer-events basis=device-id", first)
        self.assertEqual(first, self.command())

    def test_duplicate_or_invalid_registry_rejected_before_pinning(self):
        bad = self.install("second", ids="any")
        self.assertNotIn("TEST pin", self.command(ok=False))
        bad.unlink()
        bad = self.registry/".pending"
        bad.write_bytes(b"unfinished")
        self.assertNotIn("TEST pin", self.command(ok=False))
        bad.unlink()
        self.assertIn("candidates=2", self.command())

    def test_registry_held_while_reading_then_released(self):
        # Rendezvous at the first snapshot, after registry acquisition.
        # Polling the lock itself could take it before match starts.
        gate = self.work/"descriptor.3.1"
        os.mkfifo(gate)
        with subprocess.Popen([BIN, "match"], cwd=self.work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic()+4
                while True:
                    try:
                        fd = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as e:
                        self.assertEqual(e.errno, errno.ENXIO)
                    self.assertIsNone(proc.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.01)
                with os.fdopen(fd, "wb") as stream:
                    gate.unlink()
                    self.assertNotIn("TEST pin", self.command(ok=False))
                    stream.write(bytes([3, 1])+inventory.DEVICE+inventory.CONFIG)
                data, errors = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            self.assertEqual(proc.returncode, 0, errors)
            self.assertIn(b"candidates=2", data)
        self.assertIn("candidates=2", self.command())

    def test_changed_last_device_releases_all_and_publishes_nothing(self):
        self.bus([*ONE, plan.DISK])
        self.supply(address=4, reads=(2,))
        self.assertIn("TEST release=4", self.command(ok=False))
        (self.work/"descriptor.4.2").unlink()
        self.assertIn("candidates=3", self.command())

    def test_topology_change_invalidates_earlier_matches(self):
        (self.work/"third").write_bytes(plan.dump([*ONE, plan.DISK]))
        self.assertIn("H27_DENIED incomplete", self.command(ok=False))
        self.bus(ONE)
        self.assertIn("candidates=2", self.command())

    def test_empty_plan_is_a_complete_result(self):
        self.bus([plan.ROOT])
        self.assertIn("H27_END ports=0 groups=0 interfaces=0 candidates=0", self.command())


if __name__ == "__main__":
    unittest.main(verbosity=2)
