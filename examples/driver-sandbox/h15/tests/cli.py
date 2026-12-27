# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the production inventory and selection paths with a synthetic bus."""
import os
import re
import subprocess
import unittest


class Discovery(unittest.TestCase):
    def invoke(self, command, case="normal", denied=False, prefix=""):
        result = subprocess.run([os.environ["H15TEST"], *command.split()],
                                env=dict(os.environ, H15_CASE=case, H15_PCI=prefix),
                                text=True, capture_output=True, timeout=8)
        out = result.stdout
        self.assertEqual(result.returncode, int(denied), (command, case, out, result.stderr))
        self.assertEqual(result.stderr, "")
        self.assertEqual(re.findall(r"TEST connect=(\d+)", out), re.findall(r"TEST release=(\d+)", out))
        self.assertNotRegex(out, r"injected|\x1b|fe000000")
        if denied or not command.startswith("select "):
            self.assertNotRegex(out, r"H15_(TOKEN|NEXT|SELECTED)")
        if not denied:
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", out)
        return out

    def test_names(self):
        self.assertIn("TEST PCI=65536 USB=127 malformed=22", self.invoke("list", "keys"))

    def test_order(self):
        out = self.invoke("list")
        self.assertEqual(re.findall(r"bdf=(\S+)", out),
                         ["0.0.0", "0.1.1", "0.2.0", "0.3.0", "0.4.0", "0.5.0", "255.31.7"])
        self.assertIn("bdf=255.31.7 class=ff.02.03 vidpid=0001:00ab role=other", out)
        self.assertEqual(re.findall(r"H15_USB id=(\d+) .*?interface=(\d+) .*?role=(\w+)", out),
                         [("3", "1", "keyboard"), ("3", "2", "mouse"), ("5", "0", "disk")])
        self.assertIn("H15_END pci=7 usb-interfaces=3 unresolved=0 auto-bind=no", out)

    def test_empty(self):
        self.assertIn("H15_END pci=0 usb-interfaces=0 unresolved=0", self.invoke("list", "empty"))
        self.assertIn("matches=0 unresolved=0", self.invoke("select disk", "empty", True))

    def test_pci_filters(self):
        for role in ("bridge", "display", "audio", "storage-controller", "usb-controller", "network", "other"):
            out = self.invoke("find "+role, "usb-error")
            self.assertNotIn("TEST walk=1", out)
            self.assertIn(f"role={role} inventory-only=yes", out)
            self.assertEqual(out.count("H15_PCI "), 1)

    def test_usb_filters(self):
        for role in ("keyboard", "mouse", "disk"):
            out = self.invoke("find "+role, "pci-error")
            self.assertNotIn("TEST walk=2", out)
            self.assertIn("role="+role+" candidate=", out)
            self.assertEqual(out.count("H15_USB "), 1)

    def test_no_implicit_access(self):
        for cmd in ("list", "find network", "select mouse"):
            out = self.invoke(cmd, "ordinary", True)
            self.assertIn("dedicated USB guest required", out)
            self.assertNotIn("TEST walk", out)

    def test_bad_requests(self):
        for cmd in ("list all", "find", "find all", "find DISK", "find mouse 1 1", "select",
                    "select network", "select disk 1", "select keyboard 0 1", "select disk 1 128",
                    "select disk 01 2", "select disk +1 2", "select mouse 1 ../1", "select disk 1 2 3"):
            out = self.invoke(cmd, denied=True)
            self.assertIn("H15_USAGE", out)
            self.assertNotIn("TEST walk", out)

    def test_malformed_pci(self):
        for prefix in ("", "01.02.03 ffff/0001", "0x.00.00 1234/5678", "06.00.00 1234:5678",
                       "01.02.03 abcd/12345", "02:00.00 1000/0000", "01.0x.03 1111/2222"):
            self.assertIn("incomplete inventory", self.invoke("list", "bad-pci", True, prefix))

    def test_incomplete_walk(self):
        for case in ("usb-error", "pci-error", "bad-state", "truncated", "dup-pci", "dup-port",
                     "dup-id", "usb-over", "pci-over"):
            out = self.invoke("list", case, True)
            self.assertIn("incomplete inventory", out)
            self.assertNotRegex(out, r"H15_(PCI|USB|END)|TEST connect")

    def test_bounds(self):
        self.assertEqual(self.invoke("list", "pci-limit").count("H15_PCI "), 64)
        self.assertEqual(self.invoke("list", "usb-limit").count("state=busy"), 32)

    def test_busy(self):
        out = self.invoke("list", "busy")
        self.assertIn("id=6 hub=2 port=4 state=busy", out)
        self.assertNotIn("connect=6", out)
        self.assertIn("unresolved=1", out)
        self.assertIn("matches=0 unresolved=1", self.invoke("select disk 2 4", "busy", True))

    def test_unresolved_peer(self):
        for case in ("busy", "unavailable"):
            self.assertIn("matches=1 unresolved=1", self.invoke("select disk", case, True))
            out = self.invoke("select disk 2 3", case)
            self.assertEqual(re.findall(r"connect=(\d+)", out), ["5", "5"])

    def test_no_role_at_port(self):
        for cmd in ("select disk 1 1", "select keyboard 2 3", "select mouse 3 3"):
            self.assertIn("matches=0 unresolved=0", self.invoke(cmd, denied=True))

    def test_duplicate_disks(self):
        self.assertIn("matches=2 unresolved=0", self.invoke("select disk", "second", True))
        for port, device in ((3, 5), (4, 6)):
            out = self.invoke(f"select disk 2 {port}", "second")
            self.assertIn(f"H15_SELECTED id={device} hub=2 port={port} role=disk driver=storage.capacity.v1", out)
            self.assertIn(f"H15_TOKEN 0{device}", out)
            self.assertIn(f"H15_NEXT ./h15hw watch 2 {port}", out)

    def test_matching_interfaces(self):
        for cmd in ("select mouse", "select mouse 1 1"):
            self.assertIn("matches=2 unresolved=0", self.invoke(cmd, "two-mice", True))

    def test_composite(self):
        for role in ("keyboard", "mouse"):
            out = self.invoke("select "+role)
            self.assertIn(f"role={role} driver=hid.report.v1", out)
            self.assertIn("H15_TOKEN 03", out)
            self.assertIn("H15_NEXT ./h15hw scan 3", out)

    def test_descriptor_match_independent_of_vendor(self):
        self.assertIn("vidpid=1234:1008 role=disk", self.invoke("find disk", "foreign"))
        self.assertIn("driver=storage.capacity.v1", self.invoke("select disk", "foreign"))

    def test_unsupported(self):
        for case in ("uas", "inactive", "duplicate-ep"):
            self.assertIn("id=5 hub=2 port=3 state=unsupported", self.invoke("list", case))
            self.assertIn("matches=0 unresolved=0", self.invoke("select disk", case, True))

    def test_unstable_probe(self):
        for case in ("changed", "oversize", "unplug", "address"):
            self.assertIn("id=5 hub=2 port=3 state=unavailable", self.invoke("list", case))
            self.assertIn("matches=0 unresolved=1", self.invoke("select disk", case, True))

    def test_reopen_fails_closed(self):
        for case in ("gone", "replaced", "moved"):
            self.assertIn("attachment changed", self.invoke("select disk", case, True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
