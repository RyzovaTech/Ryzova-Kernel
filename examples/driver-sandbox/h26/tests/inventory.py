# SPDX-License-Identifier: GPL-3.0-only
"""Run the H26 planner against synthetic directory walks and control snapshots."""
import os
import re
import subprocess
import unittest

from cli import BIN, PortFixture
from peripheral import DEVICE, CONFIG
from plan import ROOT, MOUSE, DISK, FOUR, dump


SERIAL = bytes.fromhex("09022000010100a0320904000002ffffff000705810240000007050202400000")
DISK3 = bytes.fromhex("09022c00010106c0000904000002080650000705810200040006300f0000000705020200040006300f000000")
CLASSES = {1: "audio", 2: "communications", 3: "hid", 7: "printer", 8: "storage",
           10: "cdc-data", 11: "smart-card", 14: "video", 255: "vendor"}


def change(raw, offset, value):
    return raw[:offset]+bytes([value])+raw[offset+1:]


def config(body, interfaces=1):
    return bytes([9, 2, 9+len(body), 0, interfaces, 1, 0, 128, 50])+body


class Inventory(PortFixture):
    def setUp(self):
        super().setUp()
        self.directory([ROOT, MOUSE])

    def directory(self, rows):
        (self.work/"first").write_bytes(dump(rows))
        (self.work/"second").write_bytes(dump(reversed(rows)))

    def supply(self, raw=SERIAL, device=DEVICE, active=1, address=3, reported=None, reads=(1, 2)):
        for index in reads:
            head = bytes([address if reported is None else reported, active])
            (self.work/f"descriptor.{address}.{index}").write_bytes(head+device+raw)

    def call(self, *args, ok=True, **flags):
        p = subprocess.run([BIN, *(args or ("inspect",))], cwd=self.work, env=dict(os.environ, **flags),
                           input=b"", capture_output=True, timeout=5)
        log = p.stdout.decode()
        self.assertEqual(p.returncode, 0 if ok else 1, (log, p.stderr))
        self.assertFalse(p.stderr)
        self.assertNotRegex(log, r"START slot|H16_|H20_|H8_READY|TEST worker|TEST input|TEST capacity|ticket=|approval=")
        pins = re.findall(r"TEST pin=(\d+)", log)
        self.assertEqual(pins, re.findall(r"TEST release=(\d+)", log))
        if ok and (not args or args[0] == "inspect"):
            self.assertEqual(log.count("H26_END "), 1)
            self.assertEqual(log.count("H26_DEVICE "), len(pins))
            self.assertNotIn("H19_SLOT", log)
        if not ok:
            self.assertRegex(log, "H(19|26)_DENIED")
            self.assertNotRegex(log, "H26_DEVICE|H26_INTERFACE|H26_END")
        return log

    def test_ordinary_boot_and_arguments(self):
        for args, options in [(("inspect",), {"H16_ORDINARY": "1"}), (("inspect", "1"), {}),
                              (("inspect", "guard"), {}), (("inspectx",), {})]:
            self.assertNotIn("TEST pin", self.call(*args, ok=False, **options))

    def test_scan_has_no_descriptor_io(self):
        (self.work/"probe.0").touch()
        self.assertIn("H19_PLAN ports=1 groups=1 auto-bind=no", self.call("scan"))
        self.assertNotIn("TEST pin", self.call("scan"))
        self.assertIn("TEST release=3", self.call(ok=False))

    def test_empty_inventory(self):
        self.directory([ROOT])
        self.assertIn("H26_END ports=0 groups=0 auto-bind=no", self.call())

    def test_four_ports_two_groups_and_composite(self):
        self.directory(FOUR)
        log = self.call()
        self.assertEqual(re.findall(r"TEST pin=(\d+)", log), list("3456"))
        self.assertIn("slot=1 group=1 hub=1 port=1 interfaces=3 candidate=hid.report.v1", log)
        self.assertIn("slot=3 group=2 hub=2 port=3 interfaces=1 candidate=storage.capacity.v1", log)
        self.assertIn("slot=1 interface=0 family=vendor", log)
        self.assertIn("slot=1 interface=1 family=hid class=3 subclass=1 protocol=1", log)
        self.assertIn("slot=1 interface=2 family=hid class=3 subclass=1 protocol=2", log)
        self.assertEqual(log.count("H26_INTERFACE "), 8)
        self.assertIn("H26_END ports=4 groups=2 auto-bind=no", log)

    def test_class_numbers_do_not_authorize_a_driver(self):
        for code in range(256):
            with self.subTest(code=code):
                self.supply(change(SERIAL, 14, code))
                log = self.call()
                self.assertIn("candidate=none", log)
                self.assertIn(f"family={CLASSES.get(code, 'other')} class={code} subclass=255 protocol=255", log)
                self.assertIn("in=1 out=1 bulk=2 interrupt=0 iso=0", log)

    def test_super_speed_storage_and_other_protocol(self):
        dev = change(change(DEVICE, 3, 3), 7, 9)
        self.supply(DISK3, dev)
        self.assertIn("candidate=storage.capacity.v1", self.call())
        self.supply(change(DISK3, 16, 98), dev)
        log = self.call()
        self.assertIn("candidate=none", log)
        self.assertIn("family=storage class=8 subclass=6 protocol=98", log)

    def test_opposite_directions_opaque_extensions_and_no_strings(self):
        text = b"\nH26_DEVICE fake\n"
        extra = bytes([2+len(text), 36])+text
        self.supply(config(change(SERIAL[9:], 18, 1)+extra))
        log = self.call()
        self.assertIn("in=1 out=1 bulk=2", log)
        self.assertNotIn("fake", log)
        self.assertNotIn("feca", log)

    def test_sorted_interfaces_and_transfer_types(self):
        audio = bytes([9, 4, 1, 0, 1, 1, 2, 0, 0, 7, 5, 129, 1, 16, 0, 1])
        control = bytes([9, 4, 0, 0, 0, 2, 0, 0, 0])
        self.supply(config(audio+control, 2))
        log = self.call()
        self.assertLess(log.index("interface=0 family=communications"), log.index("interface=1 family=audio"))
        self.assertIn("in=1 out=0 bulk=0 interrupt=0 iso=1", log)

    def test_every_short_prefix_and_record_boundary(self):
        for end in range(len(SERIAL)):
            with self.subTest(end=end):
                raw = SERIAL[:end]
                self.supply(change(raw, 2, end) if end >= 9 else raw)
                self.call(ok=False)
        for tail in (b"\x01", b"\x02", b"\x00\x24", b"\x01\x21", b"\x03\x24", b"\x02\x02"):
            self.supply(config(SERIAL[9:]+tail))
            self.call(ok=False)

    def test_bounded_descriptor_size(self):
        self.supply(config(SERIAL[9:]+bytes([77, 36])+bytes(75)))
        self.assertIn("candidate=none", self.call())
        self.supply(config(SERIAL[9:]+bytes([78, 36])+bytes(76)))
        self.call(ok=False)

    def test_structural_rejections(self):
        for offset, value in [(0, 8), (1, 1), (2, 9), (3, 1), (4, 0), (4, 2), (4, 5),
                              (5, 0), (5, 2), (7, 0), (9, 0), (10, 5), (11, 1), (12, 1),
                              (13, 1), (13, 3), (18, 6), (20, 128), (20, 145), (21, 0),
                              (22, 0), (23, 5), (27, 129)]:
            with self.subTest(offset=offset, value=value):
                self.supply(change(SERIAL, offset, value))
                self.call(ok=False)
        self.supply(change(CONFIG, 27, 0))
        self.call(ok=False)
        for offset, value in [(0, 17), (1, 0), (3, 0), (3, 4), (7, 9), (17, 2)]:
            self.supply(device=change(DEVICE, offset, value))
            self.call(ok=False)

    def test_changed_second_read_discards_all_rows(self):
        self.directory([ROOT, MOUSE, DISK])
        for delta in (dict(device=change(DEVICE, 15, 1)), dict(raw=change(SERIAL, 14, 1)),
                      dict(active=2), dict(reported=3), dict(raw=SERIAL[:-1])):
            self.supply(address=4)
            self.supply(address=4, reads=(2,), **delta)
            log = self.call(ok=False)
            self.assertIn("H26_DENIED slot=2", log)
            self.assertIn("TEST release=4", log)

    def test_unstable_before_inspection(self):
        (self.work/"second").write_bytes(dump([ROOT]))
        self.assertNotIn("TEST pin", self.call(ok=False))

    def test_new_device_after_last_control_read(self):
        (self.work/"third").write_bytes(dump([ROOT, MOUSE, DISK]))
        log = self.call(ok=False)
        self.assertIn("TEST release=3", log)
        self.assertIn("H26_DENIED changing inventory", log)


if __name__ == "__main__":
    unittest.main(verbosity=2)
