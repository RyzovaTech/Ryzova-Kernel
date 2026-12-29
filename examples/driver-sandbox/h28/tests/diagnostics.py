# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the H28 command with real H4 files and synthetic USB control snapshots."""
import fcntl
import os
import re
import shutil
import subprocess
import unittest

import matching
from cli import BIN
from inventory import CONFIG, DEVICE, DISK3, SERIAL, change, config
from plan import ROOT, FOUR, DISK, dump

STORAGE = SERIAL[:14]+bytes([8, 6, 80])+SERIAL[17:]
HID = config(change(CONFIG[25:50], 2, 0))


class Diagnostics(matching.PackageFixture):
    def run_command(self, *args, ok=True, **flags):
        p = subprocess.run([BIN, *(args or ("diagnose",))], cwd=self.work, input=b"", capture_output=True,
                           timeout=6, env=dict(os.environ, **flags))
        self.assertEqual(p.returncode, 0 if ok else 1, (p.stdout, p.stderr))
        self.assertFalse(p.stderr)
        log = p.stdout.decode()
        self.assertNotRegex(log, r"START slot|TEST worker|TEST input|TEST capacity|H8_READY|H16_|H20_|H27_|"
                                 r"ticket=|approval=|\.pointer\.|\.keyboard\.|cafe-1008|0627-0001")
        pins = re.findall(r"TEST pin=(\d+)", log)
        self.assertEqual(pins, re.findall(r"TEST release=(\d+)", log))
        if not ok:
            self.assertRegex(log, "H(19|28)_DENIED")
            self.assertNotRegex(log, "H28_DIAG|H28_HELP|H28_END")
            return log
        rows = [s for s in log.splitlines() if s.startswith("H28_")]
        end = rows.pop()
        mode = "hardware" if len(args) == 2 else "installed"
        match = re.fullmatch(rf"H28_END mode={mode} ports=(\d+) groups=(\d+) interfaces=(\d+) candidates=(\d+) auto-bind=no", end)
        self.assertIsNotNone(match, log)
        self.assertEqual(len(pins), int(match[1]))
        self.assertEqual(len(rows), int(match[3])*2)
        self.assertEqual(log.count(" package="), int(match[4]))
        self.assertTrue(all(s.startswith("H28_DIAG ") for s in rows[::2]))
        self.assertTrue(all(s.startswith("H28_HELP ") and s.endswith(".") for s in rows[1::2]))
        if mode == "hardware":
            self.assertNotRegex(log, r" package=|reason=(?:builtin|class-protocol|device-id|different-id|no-package|module-unavailable)")
        return log

    def hardware(self, **flags):
        return self.run_command("diagnose", "hardware", **flags)

    def test_explicit_command_and_dedicated_guest(self):
        for args in [("diagnose", "1"), ("diagnose", "hardware", "extra"), ("diagnose", "installed"),
                     ("diagnosex",), ("match", "hardware"), ("guard", "hardware"), ("hardware",)]:
            self.assertNotIn("TEST pin", self.run_command(*args, ok=False))
        for args in [("diagnose",), ("diagnose", "hardware")]:
            self.assertNotIn("TEST pin", self.run_command(*args, ok=False, H16_ORDINARY="1"))

    def test_missing_registry_requires_explicit_hardware_mode(self):
        shutil.rmtree(self.registry)
        log = self.run_command(ok=False)
        self.assertIn("Use diagnose hardware", log)
        self.assertNotIn("TEST pin", log)
        self.assertIn("reason=hardware-only capability=key-counts", self.hardware())
        self.assertFalse(self.registry.exists())
        self.assertIn("H27_DENIED", self.command(ok=False))

    def test_invalid_registry_cannot_downgrade(self):
        baseline = self.hardware()
        bad = self.registry/".pending"
        bad.write_bytes(b"incomplete")
        self.assertNotIn("TEST pin", self.run_command(ok=False))
        self.assertEqual(baseline, self.hardware())
        bad.unlink()
        self.assertIn("candidates=2", self.run_command())

    def test_hardware_ignores_packages_and_module(self):
        first = self.hardware()
        self.install("selected")
        self.pointer.unlink()
        self.assertIn("reason=module-unavailable", self.run_command())
        self.assertEqual(first, self.hardware())

    def test_composite_gaps_and_fallback(self):
        (self.registry/"motion.1.pointer.any").unlink()
        log = self.run_command()
        self.assertIn("reason=no-report capability=unknown", log)
        self.assertIn("reason=class-protocol capability=key-counts package=keys", log)
        self.assertIn("reason=no-package capability=pointer-events", log)
        other = self.install("elsewhere", ids="0627-0001")
        log = self.run_command()
        self.assertIn("reason=different-id capability=pointer-events", log)
        self.assertNotIn("elsewhere", log)
        self.install("generic", ids="any")
        self.assertIn("reason=class-protocol capability=pointer-events package=generic", self.run_command())
        exact = self.install("x"*20, version=65535)
        self.assertIn("reason=device-id capability=pointer-events package="+"x"*20, self.run_command())
        exact.unlink()
        other.unlink()
        self.assertIn("package=generic", self.run_command())

    def test_wrong_role_cannot_explain_an_id_gap(self):
        (self.registry/"keys.1.keyboard.any").unlink()
        self.install("direct")
        log = self.run_command()
        self.assertIn("reason=no-package capability=key-counts", log)
        self.assertNotIn("reason=different-id", log)
        self.assertIn("reason=device-id capability=pointer-events package=direct", log)

    def test_module_validation_and_repair(self):
        good = self.pointer.read_bytes()
        self.pointer.write_bytes(b"bad module\n")
        log = self.run_command()
        self.assertIn("reason=module-unavailable capability=pointer-events", log)
        self.assertNotIn("package=motion", log)
        self.assertIn("package=keys", log)
        self.pointer.write_bytes(good)
        self.assertIn("package=motion", self.run_command())

    def test_storage_and_mixed_speeds(self):
        for raw, device in [(STORAGE, DEVICE), (DISK3, change(change(DEVICE, 3, 3), 7, 9))]:
            self.supply(raw, device)
            self.assertIn("reason=builtin capability=read-capacity package=builtin", self.run_command())
            self.assertIn("reason=hardware-only capability=read-capacity", self.hardware())

    def test_storage_layout_gaps(self):
        extra = bytes([9, 4, 1, 0, 0, 255, 0, 0, 0])
        for raw, why in [(change(STORAGE, 16, 98), "protocol"), (change(STORAGE, 15, 1), "protocol"),
                         (change(STORAGE, 27, 130), "endpoints"), (change(STORAGE, 21, 3), "endpoints"),
                         (config(STORAGE[9:]+extra, 2), "composite"), (change(STORAGE, 27, 1), "layout")]:
            self.supply(raw)
            for log in [self.run_command(), self.hardware()]:
                self.assertIn(f"reason=storage-{why} capability=unknown", log)
                self.assertNotIn("read-capacity", log)

    def test_hid_layout_gaps(self):
        self.supply(HID)
        self.assertIn("capability=key-counts package=keys", self.run_command())
        for raw, why in [(change(HID, 15, 0), "protocol"), (change(HID, 16, 4), "protocol"),
                         (change(HID, 29, 2), "endpoints"), (change(HID, 30, 2), "endpoints"),
                         (change(HID, 25, 0), "layout"), (change(HID, 33, 0), "layout")]:
            self.supply(raw)
            for log in [self.run_command(), self.hardware()]:
                self.assertIn(f"reason=hid-{why} capability=unknown", log)
                self.assertNotIn("key-counts", log)

    def test_vendor_bulk_does_not_imply_storage_or_serial(self):
        self.install("custom")
        self.supply(SERIAL)
        log = self.run_command()
        self.assertIn("family=vendor class=255 subclass=255 protocol=255 in=1 out=1 bulk=2 interrupt=0 iso=0", log)
        self.assertIn("reason=vendor-protocol capability=unknown", log)
        self.assertNotRegex(log.lower(), r"serial|custom|read-capacity|pointer-events|key-counts")

    def test_unhandled_classes_and_isolation_of_device_text(self):
        fake = b"\nH28_DIAG package=forged\n"
        for code in (1, 2, 7, 10, 11, 14, 0, 254):
            self.supply(config(change(SERIAL[9:], 5, code)+bytes([2+len(fake), 36])+fake))
            log = self.run_command()
            self.assertIn("reason=unsupported-class capability=unknown", log)
            self.assertNotIn("forged", log)

    def test_all_ports_one_paired_snapshot_each(self):
        self.bus(FOUR)
        for log in [self.run_command(), self.hardware()]:
            self.assertEqual(re.findall(r"TEST pin=(\d+)", log), list("3456"))
            self.assertIn("ports=4 groups=2 interfaces=8", log)
        self.assertIn("candidates=6", self.run_command())

    def test_last_device_change_discards_earlier_rows(self):
        self.bus([*matching.ONE, DISK])
        self.supply(address=4, reads=(2,))
        for log in [self.run_command(ok=False), self.hardware(ok=False)]:
            self.assertIn("TEST release=4", log)
        (self.work/"descriptor.4.2").unlink()
        self.assertIn("candidates=3", self.run_command())

    def test_topology_change_discards_both_modes(self):
        for command in (self.run_command, self.hardware):
            # The transport moves the third walk into place on each invocation.
            self.bus(matching.ONE)
            (self.work/"third").write_bytes(dump([*matching.ONE, DISK]))
            self.assertIn("H28_DENIED incomplete", command(ok=False))
        self.bus(matching.ONE)
        self.assertIn("candidates=2", self.run_command())

    def test_busy_registry_preserves_only_hardware_mode(self):
        fd = os.open(self.registry, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertNotIn("TEST pin", self.run_command(ok=False))
            self.assertIn("candidates=0", self.hardware())
        finally:
            os.close(fd)
        self.assertIn("candidates=2", self.run_command())

    def test_malformed_layout_never_gets_a_diagnosis(self):
        for malformed in (change(SERIAL, 2, 12), change(SERIAL, 18, 0), change(SERIAL, 20, 0)):
            self.supply(malformed)
            self.run_command(ok=False)
            self.hardware(ok=False)
        self.supply(SERIAL)
        self.assertIn("reason=vendor-protocol", self.run_command())

    def test_empty_plan(self):
        self.bus([ROOT])
        for log in [self.run_command(), self.hardware()]:
            self.assertIn("ports=0 groups=0 interfaces=0 candidates=0", log)


if __name__ == "__main__":
    unittest.main(verbosity=2)
