# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the survey with independent walks, real descriptor parsing and simulated USB pins."""
import os
import re
import subprocess
import unittest

import inventory
import plan
from cli import BIN, PortFixture
from inventory import SERIAL
from plan import ROOT, SECOND, FOUR, MOUSE, DISK, dump, entry


def busy(row):
    return row[0], row[1].replace(b" idle\n", b" busy\n")


def wide(n):
    return [entry(1, count=n)] + [entry(i+2, 1, i, i) for i in range(1, n+1)]


class Survey(PortFixture):
    bus = plan.Planning.bus
    supply = inventory.Inventory.supply

    def setUp(self):
        super().setUp()
        self.bus(FOUR)

    def call(self, *args, ok=True, pins=(), **flags):
        p = subprocess.run([BIN, *args], cwd=self.work, env=dict(os.environ, **flags),
                           capture_output=True, input=b"", timeout=6)
        self.assertEqual(p.returncode, 0 if ok else 1, (p.stdout[-500:], p.stderr))
        self.assertFalse(p.stderr)
        log = p.stdout.decode()
        self.assertNotRegex(log, r"START slot|TEST worker|TEST input|TEST capacity|H8_READY|H16_|H20_|"
                                 r"ticket=|approval=|slot=|package=|candidate=|cafe-1008|0627-0001|H19_SLOT")
        self.assertEqual(re.findall(r"TEST (pin|release)=(\d+)", log),
                         [(op, str(i)) for i in pins for op in ("pin", "release")])
        if not ok:
            self.assertRegex(log, r"H(19|34)_DENIED")
            self.assertNotRegex(log, "H34_PORT|H34_INTERFACE|H34_END|H19_PLAN")
        else:
            self.assertEqual(log.count("H34_END "), 1)
            self.assertIn("H3 HOST PASS workers=0 auto-bind=no", log)
            self.assertNotIn("DENIED", log)
        return log

    def test_ordinary_boot_refuses_all_forms(self):
        for args in [(), ("details",), ("1", "2")]:
            self.call("survey", *args, ok=False, H16_ORDINARY="1")

    def test_strict_syntax(self):
        for args in [("1",), ("0", "2"), ("128", "1"), ("1", "128"), ("01", "2"),
                     ("+1", "1"), ("1", "1 "), ("1", "1\n"), ("1", "01"), ("1", "0"),
                     ("1", "1", "2"), ("details", "1"), ("all",), ("guard",), ("", "2")]:
            self.call("survey", *args, ok=False)

    def test_list_orders_all_32_without_pins(self):
        self.bus(list(reversed(wide(32))))
        result = self.call("survey")
        self.assertEqual(re.findall(r"^H34_PORT hub=1 port=(\d+) group=1 state=idle$", result, re.M),
                         list(map(str, range(1, 33))))
        self.assertIn("mode=list ports=32 shown=32 idle=32 busy=0 inspected=0 unknown=0 auto-bind=no", result)
        self.assertNotIn("H34_INTERFACE", result)

    def test_details_release_every_pin_at_capacity(self):
        self.bus(wide(32))
        result = self.call("survey", "details", pins=range(3, 35))
        self.assertIn("shown=32 idle=0 busy=0 inspected=32 unknown=0", result)
        self.assertEqual(result.count("H34_INTERFACE "), 36)
        self.assertEqual(result.count("family=storage "), 30)
        self.assertIn("hub=1 port=32 interface=0 family=storage", result)

    def test_limit_is_not_truncation(self):
        self.bus(wide(33))
        for args in [(), ("details",), ("1", "1")]:
            self.call("survey", *args, ok=False)

    def test_target_reads_only_selected_last_port(self):
        self.bus(wide(32))
        result = self.call("survey", "1", "32", pins=(34,))
        self.assertEqual(result.count("H34_PORT "), 1)
        self.assertIn("mode=port ports=32 shown=1 idle=0 busy=0 inspected=1 unknown=0", result)

    def test_target_uses_hub_and_full_plan_group(self):
        self.bus([ROOT, SECOND, entry(7, 1, 1, 1), entry(3, 2, 1, 1)])
        result = self.call("survey", "2", "1", pins=(3,))
        self.assertIn("H34_PORT hub=2 port=1 group=2 state=inspected", result)
        self.assertNotIn("hub=1 ", result)

    def test_busy_is_never_pinned(self):
        self.bus([ROOT, busy(MOUSE), DISK])
        self.assertIn("idle=1 busy=1 inspected=0 unknown=0", self.call("survey"))
        self.assertIn("state=busy", self.call("survey", "1", "1"))
        result = self.call("survey", "details", pins=(4,))
        self.assertNotIn("H34_INTERFACE hub=1 port=1", result)
        self.assertIn("idle=0 busy=1 inspected=1 unknown=0", result)
        self.assertIn("H34_HELP Busy ports", result)

    def test_unstable_descriptor_is_local(self):
        self.supply(SERIAL, reads=(2,))
        result = self.call("survey", "details", pins=(3, 4, 5, 6))
        self.assertIn("hub=1 port=1 group=1 state=unknown", result)
        self.assertNotIn("H34_INTERFACE hub=1 port=1", result)
        self.assertIn("H34_INTERFACE hub=2 port=4", result)
        self.assertIn("idle=0 busy=0 inspected=3 unknown=1", result)
        self.assertIn("H34_HELP Unknown details", result)
        self.assertIn("H26_DENIED slot=1", inventory.Inventory.call(self, "inspect", ok=False))

    def test_stable_unsupported_descriptor_is_not_an_interface(self):
        self.supply(SERIAL, active=0)
        result = self.call("survey", "1", "1", pins=(3,))
        self.assertIn("inspected=0 unknown=1", result)
        self.assertNotIn("H34_INTERFACE", result)

    def test_busy_and_unknown_do_not_hide_idle_peer(self):
        self.bus([ROOT, SECOND, busy(MOUSE), *FOUR[3:]])
        self.supply(SERIAL, address=4, reported=7)
        result = self.call("survey", "details", pins=(4, 5, 6))
        self.assertIn("shown=4 idle=0 busy=1 inspected=2 unknown=1", result)
        self.assertEqual(result.count("H34_HELP "), 2)

    def test_empty_bus_needs_root_and_absent_target_is_denied(self):
        self.bus([ROOT])
        self.assertIn("ports=0 shown=0", self.call("survey", "details"))
        self.assertIn("port absent", self.call("survey", "1", "1", ok=False))
        self.bus([])
        self.call("survey", ok=False)

    def test_stale_sibling_discards_target_before_output(self):
        (self.work/"third").write_bytes(dump([ROOT, SECOND, MOUSE, busy(DISK), *FOUR[4:]]))
        self.call("survey", "1", "1", ok=False, pins=(3,))

    def test_final_walk_discards_all_rows(self):
        (self.work/"third").write_bytes(dump(FOUR[:-1]))
        self.call("survey", "details", ok=False, pins=(3, 4, 5, 6))

    def test_malformed_or_inconsistent_plans(self):
        for rows in ([MOUSE], [ROOT, MOUSE, entry(4, 1, 1, 2)], [ROOT, MOUSE, entry(3, 1, 2, 3)],
                     [ROOT, entry(3, 1, 5, 5)], [ROOT, MOUSE, entry(4, 1, 2, 2)]):
            self.bus(rows)
            self.call("survey", "details", ok=False)
        self.bus(FOUR, FOUR[:-1])
        self.call("survey", "details", ok=False)

    def test_list_never_prints_device_supplied_text(self):
        self.bus([ROOT, (MOUSE[0], MOUSE[1]+b"H34_END injected\nport 7\n")])
        self.assertNotIn("injected", self.call("survey"))

    def test_prior_modes_keep_strict_bounds(self):
        for rows in (wide(5), [ROOT, busy(MOUSE)]):
            self.bus(rows)
            for cmd in ("scan", "inspect", "diagnose", "match", "guard"):
                self.call(cmd, ok=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
