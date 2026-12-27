# SPDX-License-Identifier: GPL-3.0-only
"""Drive the actual supervisor on a synthetic endpoint-zero directory."""
import os
import re
import subprocess
import unittest

from cli import BIN, PortFixture, STALE


def entry(dev, hub=0, port=0, physical=0, count=4):
    lead = ("enabled control rw speed high maxpkt 64 ntds 1 pollival 0 samplesz 0 hz 0 uframes 0 "
            f"hub {hub} port {port} rootport {physical} addr ")
    tail = f"{port} idle\n" if hub else f"0 busy\nroothub csp 0x000009 ports {count} xhci\n"
    return f"ep{dev}.0", (lead+tail).encode()


ROOT = entry(1)
SECOND = entry(2)
MOUSE = entry(3, 1, 1, 2)
DISK = entry(4, 1, 2, 3)
PEER = entry(5, 2, 3, 4)
KEYS = entry(6, 2, 4, 5)
FOUR = [ROOT, SECOND, MOUSE, DISK, PEER, KEYS]


def dump(rows):
    return b"".join(f"{name} {len(line)}\n".encode()+line for name, line in rows)


class Planning(PortFixture):
    tag = "H18"

    def bus(self, first, second=None):
        (self.work/"first").write_bytes(dump(first))
        (self.work/"second").write_bytes(dump(second if second is not None else reversed(first)))

    def call(self, *args, success=True, **env):
        p = subprocess.run([BIN, *args], input=b"", cwd=self.work, timeout=5,
                           env=dict(os.environ, **env), capture_output=True)
        self.assertEqual(p.returncode, 0 if success else 1, p.stdout+p.stderr)
        self.assertFalse(p.stderr)
        if not success:
            self.assertIn(b"H19_DENIED", p.stdout)
        for marker in (b"START", b"TEST pin", b"H16_STATE", b"H8_READY", b"TEST capacity"):
            self.assertNotIn(marker, p.stdout)
        return p.stdout

    def reject(self, rows, second=None):
        self.bus(rows, second)
        for mode in ("scan", "guard"):
            out = self.call(mode, success=False)
            self.assertNotIn(b"H19_SLOT", out)
            self.assertNotIn(b"H19_PLAN", out)

    def supervise(self, rows):
        self.bus(rows)
        self.start("", wait=False)
        self.n = len(rows)-sum(b"roothub" in row for _, row in rows)
        for slot in range(1, self.n+1):
            self.expect(f"state=ready ticket=t{slot}-1")

    def test_requires_opt_in_and_no_manual_override(self):
        self.bus(FOUR)
        for mode in ("guard", "scan"):
            self.call(mode, success=False, H16_ORDINARY="1")
            self.call(mode, "1", "1", "1", success=False)
        self.call(success=False)
        self.call("auto", success=False)

    def test_zero_and_one_port(self):
        self.bus([ROOT])
        self.assertIn(b"ports=0 groups=0", self.call("scan"))
        self.call("guard", success=False)
        self.supervise([ROOT, DISK])
        self.state("grant 1 t1-1 size", "granted", 2)
        self.cmd("run 1 t1-2", "H16_SIZE slot=1")
        self.stop()

    def test_stable_sort_no_grants_or_device_text(self):
        self.bus([*FOUR[:-1], (KEYS[0], KEYS[1]+b"rootport 1\nH19_SLOT fake\n")])
        out = self.call("scan")
        self.assertIn(b"ports=4 groups=2 auto-bind=no", out)
        self.assertNotIn(b"fake", out)
        self.assertEqual(re.findall(rb"slot=(\d) group=(\d) hub=(\d) port=(\d)", out),
                         [(b"1", b"1", b"1", b"1"), (b"2", b"1", b"1", b"2"),
                          (b"3", b"2", b"2", b"3"), (b"4", b"2", b"2", b"4")])

    def test_duplicate_overflow_and_impossible_locations(self):
        for rows in (FOUR+[KEYS], FOUR+[ROOT], FOUR+[entry(7, 1, 3, 4)], [ROOT, MOUSE, entry(4, 1, 1, 3)],
                     [ROOT, MOUSE, entry(4, 1, 2, 2)], [ROOT, MOUSE, entry(4, 1, 4, 4)],
                     [ROOT, entry(4, 1, 2, 1)], [ROOT, entry(3, 1, 5, 7)], [ROOT, ("ep01.0", MOUSE[1])],
                     [ROOT, ("ep128.0", MOUSE[1])], [ROOT, ("ep.0", MOUSE[1])], [MOUSE],
                     [MOUSE, ROOT, entry(4, 3, 1, 1)], [MOUSE, entry(3)], [ROOT, entry(1, 1, 1, 2)]):
            self.reject(rows)

    def test_invalid_and_busy_records(self):
        for old, new in ((b"rootport 2", b"rootport 0"), (b"addr 1", b"addr 00"), (b"idle", b"busy"),
                         (b"speed", b"alias"), (b"port 1", b"port 01"), (b"addr 1", b"addr 128"),
                         (b"high", b"other"), (b"ntds 1", b"ntds X"), (b"enabled", b"reset"),
                         (b"idle", b"idle "), (b"idle", b"idle\0"), (b"\n", b""), (b"\n", b"\n"+b"x"*510)):
            self.reject([ROOT, (MOUSE[0], MOUSE[1].replace(old, new))])
        for old, new in ((b"xhci", b"ehci"), (b"ports 4", b"ports 04"), (b"busy", b"idle"),
                         (b"rootport 0", b"rootport 2"), (b"addr 0", b"addr 1"), (b"xhci\n", b"xhci")):
            self.reject([(ROOT[0], ROOT[1].replace(old, new)), MOUSE])

    def test_changed_between_walks(self):
        for changed in (FOUR[:-1], [entry(1, count=5)]+FOUR[1:], FOUR[:-1]+[entry(6, 2, 4, 6)],
                        FOUR[:-1]+[entry(9, 2, 4, 5)], FOUR[:-1]+[entry(6, 1, 4, 5)]):
            self.reject(FOUR, changed)
        (self.work/"second").unlink()
        self.call("guard", success=False)

    def test_same_physical_number_proves_distinct_controllers(self):
        self.bus([ROOT, SECOND, entry(3, 1, 1, 6), entry(4, 2, 2, 6)])
        self.assertIn(b"ports=2 groups=2", self.call("scan"))

    def test_four_distinct_groups(self):
        self.bus([entry(i) for i in range(1, 5)]+[entry(8+i, i, 1, 1) for i in range(1, 5)])
        out = self.call("scan")
        self.assertIn(b"ports=4 groups=4", out)
        self.assertEqual(re.findall(rb"group=(\d)", out), [b"1", b"2", b"3", b"4"])

    def test_failed_terminal_write_stops_before_dispatch(self):
        self.bus(FOUR)
        with open("/dev/full", "wb") as full:
            p = subprocess.run([BIN, "guard"], input=b"quit\n", cwd=self.work, timeout=5,
                               stdout=full, stderr=subprocess.PIPE)
        self.assertEqual(p.returncode, 1)
        self.assertFalse(p.stderr)
        self.assertFalse((self.work/"h4-registry"/".lock").exists())

    def test_root_rechecked_before_startup(self):
        self.bus(FOUR)
        (self.work/"root.ctl").write_bytes(ROOT[1].replace(b"xhci", b"ehci"))
        p = subprocess.run([BIN, "guard"], cwd=self.work, input=b"", timeout=5, capture_output=True)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"H19_PLAN", p.stdout)
        self.assertIn(b"DENIED use guard", p.stdout)
        self.assertNotIn(b"START", p.stdout)

    def test_transitive_uncertainty_merges_all(self):
        self.bus([ROOT, SECOND, entry(7), MOUSE, entry(4, 2, 2, 2), entry(5, 7, 1, 6)])
        self.assertIn(b"ports=3 groups=1", self.call("scan"))

    def test_no_split_for_complementary_masks(self):
        # Enumerate every nonempty pair of complementary masks on an
        # eight-port controller. Deduplicate equivalent observations.
        seen = {}
        for mask in range(1, 255):
            a = [n+1 for n in range(8) if mask & (1 << n)]
            b = [n+1 for n in range(8) if not mask & (1 << n)]
            for i, left in enumerate(a, 1):
                for j, right in enumerate(b, 1):
                    seen[i, left, j, right] = len(a), len(b)
        for (i, left, j, right), (n, m) in sorted(seen.items()):
            self.bus([entry(1, count=n), entry(2, count=m), entry(3, 1, i, left), entry(4, 2, j, right)])
            self.assertIn(b"ports=2 groups=1", self.call("scan"), (i, left, j, right))
        self.assertEqual(len(seen), 420)
        print("PASS complementary root masks, distinct observations", len(seen))

    def test_independent_disk_survives_detach(self):
        self.supervise(FOUR)
        for i in (2, 3):
            self.state(f"grant {i} t{i}-1 size", "granted", 2)
        (self.work/"absent.1").touch()
        self.expect("GROUP hold group=1 slot=1")
        self.expect("DENIED group=1 state=held", self.send("run 2 t2-2"))
        self.cmd("run 3 t3-2", "H16_SIZE slot=3")
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.cmd("run 2 t2-2", STALE)
        self.assertEqual(self.stop().count(b"H16_SIZE "), 1)

    def test_ambiguous_peer_requires_fresh_approval(self):
        self.supervise([ROOT, SECOND, MOUSE, entry(4, 2, 2, 6)])
        self.state("grant 2 t2-1 size", "granted", 2)
        (self.work/"absent.1").touch()
        self.expect("GROUP hold group=1 slot=1")
        self.expect("DENIED group=1 state=held", self.send("run 2 t2-2"))
        self.expect("RECOVERY complete group=1", self.send("recover 1"))
        self.cmd("run 2 t2-2", STALE)
        self.assertNotIn(b"TEST capacity", self.stop())


if __name__ == "__main__":
    unittest.main(verbosity=2)
