# SPDX-License-Identifier: GPL-3.0-only
"""Run the foreground command against changing kernel records without any USB reads."""
import os
import re
import shutil
import subprocess
import unittest

from cli import BIN, PortFixture
import plan
from plan import ROOT, SECOND, MOUSE, DISK, FOUR, entry, dump
from survey import wide, busy


class Monitor(PortFixture):
    bus = plan.Planning.bus

    def begin(self, rows, second=None, paused=False):
        self.bus(rows, second)
        self.log = b""
        self.proc = subprocess.Popen([BIN, "survey", "watch"], cwd=self.work, bufsize=0,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     start_new_session=True)
        self.addCleanup(self.cleanup)
        self.expect("H35_PAUSED " if paused else "H35_END ")
        self.assertIn(b"H35_WATCH mode=ports auto-bind=no commands=status,quit", self.log)
        return self.log

    def refresh(self, marker="H35_END ", auto=False):
        offset = len(self.log)
        if not auto:
            self.send("status")
        self.expect(marker, offset)
        return self.log[offset:]

    def finish(self, eof=False):
        if not eof:
            self.send("quit")
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=6), 0)
        self.log += self.proc.stdout.read()
        self.assertEqual(self.proc.stderr.read(), b"")
        self.assertIn(b"H35_STOP "+(b"eof" if eof else b"quit"), self.log)
        self.assertNotRegex(self.log, rb"TEST (pin|release|worker|input|capacity)|H8_READY|H16_|H20_|"
                                      rb"H28_|H29_|H34_|ticket=|approval=|START slot|package=|slot=|injected")
        self.assertEqual(self.log.count(b"H35_BEGIN "), self.log.count(b"H35_END "))

    def test_ordinary_boot_and_exact_command(self):
        for args,flags in [((), {"H16_ORDINARY":"1"}), (("1",), {}), (("details",), {})]:
            p = subprocess.run([BIN,"survey","watch",*args], cwd=self.work, input=b"quit\n",
                               env=dict(os.environ,**flags), capture_output=True, timeout=3)
            self.assertEqual(p.returncode, 1)
            self.assertIn(b"H34_DENIED", p.stdout)
            self.assertNotRegex(p.stdout, rb"H35_|TEST pin")

    def test_automatic_attach_and_detach(self):
        self.assertIn(b"kind=initial ports=0", self.begin([ROOT]))
        self.bus([ROOT, MOUSE])
        self.assertIn(b"event=attached hub=1 port=1 state=idle", self.refresh(auto=True))
        self.bus([ROOT])
        self.assertIn(b"event=detached hub=1 port=1 state=absent", self.refresh(auto=True))
        self.finish(eof=True)
        self.assertEqual(self.log.count(b"H35_PORT "), 2)

    def test_status_at_capacity_with_busy_peers_without_any_registry(self):
        shutil.rmtree(self.registry)
        root,*ports = wide(32)
        rows = [root]+[busy(p) if i%2 else p for i,p in enumerate(ports)]
        initial = self.begin(list(reversed(rows)))
        self.assertIn(b"events=32 idle=16 busy=16", initial)
        self.bus(rows)
        status = self.refresh()
        self.assertEqual(re.findall(rb"event=present hub=1 port=(\d+)",status),
                         [str(i).encode() for i in range(1,33)])
        self.assertIn(b"kind=status ports=32", status)
        self.finish()

    def test_busy_and_release(self):
        self.begin([ROOT, MOUSE, DISK])
        self.bus([ROOT, busy(MOUSE), DISK])
        delta = self.refresh(auto=True)
        self.assertIn(b"event=busy hub=1 port=1 state=busy", delta)
        self.assertIn(b"events=1 idle=1 busy=1", delta)
        self.bus([ROOT, MOUSE, DISK])
        self.assertIn(b"event=idle hub=1 port=1 state=idle", self.refresh())
        self.finish()

    def test_id_mapping_and_address_changes_take_precedence(self):
        self.begin([ROOT,MOUSE])
        for row in (entry(7,1,1,2), entry(7,1,1,3),
                    busy(("ep7.0",entry(7,1,1,3)[1].replace(b"addr 1",b"addr 7")))):
            self.bus([ROOT,row])
            self.assertIn(b"event=changed hub=1 port=1", self.refresh())
        self.assertIn(b"event=changed hub=1 port=1 state=busy", self.log)
        self.finish()

    def test_same_number_on_different_hubs(self):
        a,b = entry(7,1,1,1),entry(8,2,1,1)
        self.begin([ROOT,SECOND,a,b])
        self.bus([ROOT,SECOND,b])
        frame = self.refresh()
        self.assertIn(b"event=detached hub=1 port=1", frame)
        self.assertIn(b"event=present hub=2 port=1", frame)
        self.finish()

    def test_full_turnover_removes_before_additions(self):
        root,*ports = wide(32)
        second = entry(2,count=32)
        self.begin([root,second,*ports])
        self.bus([root,second]+[entry(i+2,2,i,i) for i in range(1,33)])
        frame = self.refresh()
        self.assertEqual(re.findall(rb"event=(\w+)",frame),[b"detached"]*32+[b"attached"]*32)
        self.assertIn(b"events=64 idle=32 busy=0",frame)
        self.finish()

    def test_root_resize_and_disappearance_reset(self):
        self.begin(FOUR)
        for root in (entry(1,count=8),ROOT):
            self.bus([root])
            frame = self.refresh()
            self.assertIn(b"kind=reset ports=0",frame)
            self.assertNotIn(b"H35_PORT",frame)
        self.finish()

    def test_overflow_stays_paused_then_resets_without_detach(self):
        self.begin(wide(32))
        self.bus(wide(33))
        self.assertNotIn(b"H35_PORT",self.refresh("H35_PAUSED "))
        self.assertNotIn(b"H35_PORT",self.refresh("H35_PAUSED "))
        self.bus([ROOT])
        frame = self.refresh()
        self.assertIn(b"kind=reset ports=0",frame)
        self.assertNotIn(b"detached",frame)
        self.finish()

    def test_bad_pair_and_missing_root(self):
        self.begin([ROOT,MOUSE],[ROOT],paused=True)
        for bad in ([],[MOUSE],[ROOT,MOUSE,MOUSE],[ROOT,entry(3,1,5,5)]):
            self.bus(bad)
            self.assertNotIn(b"H35_BEGIN ",self.refresh("H35_PAUSED "))
        self.bus([ROOT,DISK])
        frame = self.refresh()
        self.assertIn(b"kind=reset ports=1",frame)
        self.assertIn(b"event=present hub=1 port=2",frame)
        self.finish()

    def test_failed_third_walk_suppresses_output(self):
        (self.work/"third").write_bytes(dump([ROOT,DISK]))
        self.begin([ROOT,MOUSE],paused=True)
        self.assertNotIn(b"H35_PORT",self.log)
        self.bus([ROOT,DISK])
        self.assertIn(b"kind=reset ports=1",self.refresh(auto=True))
        self.finish()

    def test_untrusted_text_and_partial_commands(self):
        self.begin([ROOT,(MOUSE[0],MOUSE[1]+b"\x1b[2Jinjected H35_PORT\n")])
        offset = len(self.log)
        self.proc.stdin.write(b"sta")
        self.proc.stdin.write(b"tus\n")
        self.expect("kind=status",offset)
        for bad in (b"", b"Status", b"status ", b"quit\0", b"quit\r", b"status 1 1", b"a"*300+b"quit"):
            offset = len(self.log)
            self.proc.stdin.write(bad+b"\n")
            self.expect("H35_DENIED",offset)
        self.assertIn(b"kind=status",self.refresh())
        self.finish()


if __name__ == "__main__":
    unittest.main(verbosity=2)
