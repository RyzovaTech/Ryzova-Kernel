# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the same framework as the native program with synthetic USB."""
import os
import re
import subprocess
import unittest

BIN = os.environ["H11TEST"]
DISK = "storage.capacity.v1"
HID = "hid.report.v1"


class Classes(unittest.TestCase):
    def request(self, *args, case="normal", fail=False):
        run = subprocess.run([BIN, *args], env=dict(os.environ, H11_CASE=case),
                             capture_output=True, text=True, timeout=6)
        self.assertEqual(run.stderr, "")
        self.assertEqual(run.returncode, int(fail), run.stdout)
        if fail:
            self.assertIn("H11_DENIED", run.stdout)
            self.assertNotIn("H11_CAPACITY", run.stdout)
            self.assertNotIn("H3 HOST PASS", run.stdout)
        else:
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", run.stdout)
        return run.stdout

    def scan(self, case="normal", driver=DISK):
        out = self.request("scan", "5", case=case)
        self.assertIn(f"H11_MATCH driver={driver} auto-bind=no", out)
        self.assertIn("writes=0 reads=0", out)
        return re.search(r"^H11_DEVICE ([0-9a-f]+)$", out, re.M)[1]

    def capacity(self, case="normal", fail=False, token=None):
        return self.request("run", "5", DISK, token or self.scan(), case=case, fail=fail)

    def test_dedicated_guest_only(self):
        self.assertNotIn("TEST probes", self.request("scan", "5", case="ordinary", fail=True))

    def test_command_shape(self):
        for args in ((), ("scan",), ("scan", "05"), ("run", "1"), ("scan", "0"),
                     ("scan", "128"), ("scan", "2", "extra"), ("auto", "5")):
            with self.subTest(args=args):
                self.assertNotIn("TEST probes", self.request(*args, fail=True))

    def test_grammar_and_status_sweep(self):
        self.assertIn("TEST 15872 descriptor variations", self.request("scan", "5", case="checks"))

    def test_model_independent(self):
        other = self.scan("vendor")
        self.assertNotEqual(self.scan(), other)
        self.assertIn("block=512 bytes=16777216", self.capacity("vendor", token=other))
        self.assertIn("writes=0 reads=0", self.capacity("vendor", fail=True))

    def test_hid_delegation(self):
        token = self.scan("hid", HID)
        out = self.request("run", "5", HID, token, "bind", "pkg", "module", "approval", case="hid")
        self.assertIn("TEST hid-routes=1", out)
        self.assertIn("writes=0 reads=0", out)
        self.assertNotIn("TEST hid-routes", self.request("run", "5", HID, token, case="hid", fail=True))

    def test_cross_class_confusion(self):
        for case, token, driver in [("normal", self.scan(), HID), ("hid", self.scan("hid", HID), DISK),
                                    ("normal", self.scan(), "storage.write"), ("normal", self.scan(), "auto")]:
            out = self.request("run", "5", driver, token, case=case, fail=True)
            self.assertIn("writes=0 reads=0", out)
            self.assertNotIn("TEST hid-routes", out)

    def test_no_raw_commands(self):
        for extra in ("0", "read", "2a000000000000000100", "write", "../h5/modules/rotate.rzmod"):
            out = self.request("run", "5", DISK, self.scan(), extra, fail=True)
            self.assertIn("writes=0 reads=0", out)

    def test_wrong_location_and_token(self):
        token = self.scan()
        for address, value in [("6", token), ("5", token[:-1]), ("5", token+"00"), ("5", token.upper())]:
            out = self.request("run", address, DISK, value, fail=True)
            self.assertIn("writes=0 reads=0", out)

    def test_unsupported_or_unavailable(self):
        for value in ("unsupported", "connect"):
            self.assertIn("writes=0 reads=0", self.request("scan", "5", case=value, fail=True))

    def test_single_command(self):
        out = self.capacity()
        self.assertIn("H11_CAPACITY block=512 bytes=16777216", out)
        self.assertIn("probes=4 writes=1 reads=2", out)

    def test_large_capacity(self):
        self.assertIn(f"block=4096 bytes={0xffffffff * 4096}", self.capacity("large"))

    def test_capacity_limits(self):
        for case in ("saturated", "zero", "sector"):
            self.assertIn("writes=1 reads=2", self.capacity(case, fail=True))

    def test_retry_once(self):
        self.assertIn("writes=2 reads=4", self.capacity("retry"))
        self.assertIn("writes=2 reads=4", self.capacity("retry-fail", fail=True))

    def test_status_fail_closed(self):
        for case in ("retry-tag", "phase", "tag", "signature", "residue", "failed"):
            with self.subTest(case=case):
                self.assertIn("writes=1 reads=2", self.capacity(case, fail=True))

    def test_transport_failures(self):
        for case, counts in (("openin", "0 reads=0"), ("openout", "0 reads=0"), ("write", "1 reads=0"),
                             ("short", "1 reads=1"), ("shortstatus", "1 reads=2"), ("unplug", "1 reads=2")):
            self.assertIn("writes="+counts, self.capacity(case, fail=True))

    def test_snapshot_changes(self):
        self.assertIn("writes=0 reads=0", self.capacity("changed", fail=True))
        for case in ("post", "final"):
            self.assertIn("writes=1 reads=2", self.capacity(case, fail=True))

    def test_cleanup_failures(self):
        for case in ("closein", "closeout"):
            self.assertIn("writes=1 reads=2", self.capacity(case, fail=True))

    def test_decoder_faults(self):
        for case in ("exit", "corrupt"):
            self.assertIn("writes=1 reads=2", self.capacity(case, fail=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
