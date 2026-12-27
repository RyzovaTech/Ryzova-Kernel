# SPDX-License-Identifier: GPL-3.0-only
"""Drive the real broker with a synthetic bus and Linux worker processes."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[2]
MOUSE = "sample 2 motion.1.pointer.any rotate 01020403020405"
KEYS = "sample 1 keys.1.keyboard.any presence 010102010d"
STALE = "H16_DENIED stale or wrong slot"
DENIED = "H16_DENIED command or permission"
POINTER = "H16_POINTER slot=1 interface=2 buttons=5 dx=-18 dy=-13"
SIZE = "H16_SIZE slot=1 block=512 bytes=16777216"


class GuestFixtures(unittest.TestCase):
    def test_guard_and_h11_can_attach_in_one_guest_run(self):
        with patch.object(sys, "path", [str(LAB/d) for d in ("h16", "h11", "h12")] + sys.path):
            import supervisor
        with tempfile.TemporaryDirectory() as tmp, patch("guest.time.sleep"), patch("guest.print", create=True):
            work = Path(tmp)
            paths = []

            def request(qmp, command, **args):
                if command == "blockdev-add":
                    paths.append(Path(args["file"]["filename"]))
                return ""

            supervisor.Guard(work, work, None).attach(request, None)
            supervisor.classes.Disks(work, work).attach(request, None)
            self.assertEqual(len(set(paths)), 4)
            self.assertEqual([p.stat().st_size for p in paths], list(supervisor.classes.SIZES)*2)


class Guard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.work = root/"h2"
        self.work.mkdir()
        (self.work/"h4-registry").mkdir(mode=0o700)

    def fixtures(self):
        root = self.work.parent
        for module in ("h5/modules/rotate.rzmod", "h5/modules/private.rzmod", "h6/presence.rzmod"):
            (root/module).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(LAB/module, root/module)
        registry = self.work/"h4-registry"
        for pkg, name in (("keys", "keys.1.keyboard.any"), ("motion", "motion.1.pointer.any")):
            path = registry/name
            shutil.copyfile(LAB/"h4/packages"/(pkg+".rzdrv"), path)
            path.chmod(0o600)

    def invoke(self, lines, ports="1 1", fail=False, ordinary=False):
        self.fixtures()
        env = dict(os.environ)
        if ordinary:
            env["H16_ORDINARY"] = "1"
        r = subprocess.run([env["H16TEST"], "guard", *ports.split()], cwd=self.work,
                           input=lines, capture_output=True, text=True, env=env, timeout=15)
        out = r.stdout
        self.assertEqual(r.returncode, int(fail), (out, r.stderr))
        self.assertEqual(r.stderr, "")
        self.assertCountEqual(re.findall(r"TEST pin=(\d+)", out), re.findall(r"TEST release=(\d+)", out))
        if not fail:
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", out)
            self.assertIn("H16_STOP", out)
        return out

    def test_normal_boot(self):
        self.assertNotIn("TEST pin", self.invoke("", ordinary=True, fail=True))

    def test_reject_bad_topology_before_open(self):
        for ports in ("", "1", "1 0", "01 2", "1 128", "1 1 1 1", "1 2 1 1 1 2", "1 1 1 2 1 3 1 4 1 5"):
            self.assertNotIn("TEST pin", self.invoke("", ports, fail=True))

    def test_review_is_control_only(self):
        out = self.invoke("status\nquit\n", "1 1 1 2 1 3 1 4")
        self.assertEqual(out.count("TEST pin="), 4)
        self.assertIn("id=3 driver=hid.report.v1 op=sample state=ready ticket=t1", out)
        self.assertIn("id=4 driver=storage.capacity.v1 op=size state=ready ticket=t2", out)
        self.assertNotRegex(out, r"TEST (capacity|input)|H8_READY")

    def test_empty_port(self):
        out = self.invoke("status\ngrant 1 t1 size\n", "3 1")
        self.assertIn("H16_WAIT slot=1 hub=3 port=1", out)
        self.assertIn(STALE, out)

    def test_operation_and_interface_allowlist(self):
        for what in ("size", "read 0 1", "raw", MOUSE.replace("2 ", "0 "), MOUSE.replace("2 ", "1 "),
                     MOUSE.replace("2 ", "02 "), MOUSE.replace("rotate", "/dev/usb"),
                     MOUSE.replace("motion", "other"), MOUSE[:-1]+"6", MOUSE+" extra"):
            out = self.invoke(f"grant 1 t1 {what}\n")
            self.assertIn(DENIED, out)
            self.assertNotRegex(out, "state=granted|H8_READY|TEST input")
        for what in ("size 0", MOUSE, "read", "sample", "write"):
            self.assertIn(DENIED, self.invoke(f"grant 1 t1 {what}\n", "1 2"))

    def test_grant_alone_never_reads(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\ngrant 2 t2 size\nstatus\n", "1 1 1 2")
        self.assertEqual(out.count("state=granted"), 4)
        self.assertNotRegex(out, "TEST (input|capacity)|H8_READY")

    def test_single_use_and_no_parameter_substitution(self):
        out = self.invoke("grant 1 t1 size\nrun 1 t2 0\nrun 1 t2\nrun 1 t2\ngrant 1 t1 size\n", "1 2")
        self.assertIn(DENIED, out)
        self.assertEqual(out.count(STALE), 2)
        self.assertEqual(out.count("TEST capacity="), 1)
        self.assertEqual(out.count(SIZE), 1)

    def test_revoke_burns_both_tickets(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\nrevoke 1 t2\nrun 1 t2\ngrant 1 t1 {MOUSE}\n")
        self.assertIn("state=ready ticket=t3", out)
        self.assertEqual(out.count(STALE), 2)
        self.assertNotIn("TEST input", out)

    def test_wrong_slot_same_class(self):
        out = self.invoke("grant 1 t1 size\ngrant 2 t2 size\nrun 2 t3\nrevoke 1 t4\nrun 2 t4\nrun 1 t3\n", "1 2 1 3")
        self.assertEqual(out.count(STALE), 2)
        self.assertEqual(re.findall(r"TEST capacity=(\d+)", out), ["5","4"])
        self.assertIn("H16_SIZE slot=2 block=512 bytes=33554432", out)
        self.assertIn(SIZE, out)

    def test_two_hid_interfaces(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\nrun 1 t2\ngrant 1 t3 {KEYS}\nrun 1 t4\n")
        self.assertIn(POINTER, out)
        self.assertIn("H16_KEYBOARD slot=1 interface=1 keys=0 modifiers=1 released=yes", out)
        self.assertEqual(out.count("TEST input="), 3)

    def test_busy_grant_cannot_be_overwritten(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\ngrant 1 t2 {KEYS}\nrestart 1 t2\nrun 1 t2\n")
        self.assertEqual(out.count(DENIED), 2)
        self.assertIn(POINTER, out)
        self.assertNotIn("H16_KEYBOARD", out)

    def test_peer_survives_worker_exit_and_restart(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\ngrant 2 t2 size\n@exit\nrun 1 t3\n@ok\n"
                          f"run 2 t4\nrestart 1 t5\nrun 1 t3\ngrant 1 t7 {MOUSE}\nrun 1 t8\n", "1 1 1 2")
        self.assertIn("state=failed ticket=t5", out)
        self.assertIn(STALE, out)
        self.assertLess(out.index("H16_ABORT"), out.index("H16_SIZE slot=2"))
        self.assertLess(out.index("H16_SIZE slot=2"), out.index(POINTER))
        self.assertEqual(out.count(POINTER), 1)
        self.assertEqual(out.count("TEST input="), 2)

    def test_os_kill_mid_sample_requires_new_permission(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\n@kill\nrun 1 t2\nrestart 1 t3\nrun 1 t2\n"
                          f"grant 1 t4 {MOUSE}\nrun 1 t5\n")
        self.assertIn("TEST SIGKILL during HID sample", out)
        self.assertIn("state=failed ticket=t3", out)
        self.assertEqual(out.count(POINTER), 1)
        self.assertLess(out.index(STALE), out.index(POINTER))

    def test_capacity_decoder_failure_and_restart(self):
        for fault in ("@exit", "@badreply", "@status"):
            out = self.invoke(f"grant 1 t1 size\n{fault}\nrun 1 t2\n@ok\nrestart 1 t3\nrun 1 t2\n", "1 2")
            self.assertIn("state=failed ticket=t3", out)
            self.assertIn("state=ready ticket=t4", out)
            self.assertEqual(out.count("TEST capacity"), 1)
            self.assertNotIn("H16_SIZE", out)

    def test_one_restart_per_attachment(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\n@exit\nrun 1 t2\nrestart 1 t3\n"
                          f"grant 1 t4 {MOUSE}\nrun 1 t5\nrestart 1 t6\ngrant 1 t6 {MOUSE}\n")
        self.assertIn("state=blocked ticket=t6", out)
        self.assertEqual(out.count("H16_ABORT"), 2)
        self.assertEqual(out.count(DENIED), 2)
        self.assertNotIn("H16_POINTER", out)

    def test_restart_requires_unchanged_review(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\n@exit\nrun 1 t2\n@report\nrestart 1 t3\n")
        self.assertIn("state=blocked ticket=t4", out)
        self.assertNotIn("state=ready ticket=t4", out)

    def test_malformed_worker_replies(self):
        for fault in ("@short", "@badreply"):
            out = self.invoke(f"grant 1 t1 {MOUSE}\n{fault}\nrun 1 t2\n")
            self.assertIn("H16_ABORT slot=1", out)
            self.assertNotIn("H16_POINTER", out)

    def test_recheck_before_data(self):
        for change in ("@remove", "@module", "@report", "@device"):
            out = self.invoke(f"grant 1 t1 {MOUSE}\n{change}\nrun 1 t2\n")
            self.assertRegex(out, "state=(failed|blocked)")
            self.assertNotRegex(out, "H8_READY|TEST input|H16_POINTER")

    def test_fail_after_sample_hides_result(self):
        for action in ("@drop", "@move", "@close"):
            out = self.invoke(f"grant 1 t1 {MOUSE}\n{action}\nrun 1 t2\n")
            self.assertIn("TEST input=3", out)
            self.assertNotIn("H16_POINTER", out)

    def test_stale_grant_after_identical_replacement(self):
        out = self.invoke(f"grant 1 t1 {MOUSE}\n@gone\n@attach\n@tick\nrun 1 t2\n"
                          f"grant 1 t3 {MOUSE}\nrun 1 t4\n")
        self.assertIn("H16_DETACHED slot=1 id=3", out)
        self.assertIn(STALE, out)
        self.assertEqual(out.count("TEST pin=3"), 2)
        self.assertEqual(out.count(POINTER), 1)

    def test_inventory_error_releases_all(self):
        out = self.invoke("@broken\n", "1 1 1 2 2 1", fail=True)
        self.assertEqual(out.count("TEST release="), 2)

    def test_bad_lines_and_partial_eof(self):
        out = self.invoke(" grant 1 t1 size\ngrant  1 t1 size\n@binary\n"+"x"*800+
                          "\nrun 1 t1\ngrant 1 t1 size\nrun 1 t2", "1 2")
        self.assertEqual(out.count("H16_DENIED line"), 2)
        self.assertIn("state=granted", out)
        self.assertNotIn("TEST capacity", out)

    def test_repeated_independent_permissions(self):
        commands = []
        for n in range(50):
            commands.extend((f"grant 1 t{2*n+1} size", f"run 1 t{2*n+2}"))
        out = self.invoke("\n".join(commands)+"\n", "1 2")
        self.assertEqual(out.count(SIZE), 50)
        self.assertIn("state=ready ticket=t101", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
