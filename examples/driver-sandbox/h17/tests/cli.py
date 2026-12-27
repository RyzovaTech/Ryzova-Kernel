# SPDX-License-Identifier: GPL-3.0-only
"""Run real host brokers and workers with controllable synthetic ports."""
import fcntl
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

LAB = Path(__file__).resolve().parents[2]
BIN = os.environ["H17TEST"]
MOUSE = "sample 2 motion.1.pointer.any rotate 01020403020405"
KEYS = "sample 1 keys.1.keyboard.any presence 010102010d"
STALE = "H16_DENIED stale or wrong slot"
DENIED = "H16_DENIED command or permission"


class PortFixture(unittest.TestCase):
    tag = "H17"
    width = 2

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.work = base/"h2"
        self.registry = self.work/"h4-registry"
        self.registry.mkdir(parents=True,mode=0o700)
        for pkg, name in (("keys","keys.1.keyboard.any"),("motion","motion.1.pointer.any")):
            dst = self.registry/name
            shutil.copyfile(LAB/"h4/packages"/(pkg+".rzdrv"),dst)
            dst.chmod(0o600)
        for name in ("h5/modules/rotate.rzmod","h6/presence.rzmod"):
            (base/name).parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(LAB/name,base/name)

    def start(self, ports="1 1 1 2", wait=True):
        self.log = b""
        self.proc = subprocess.Popen([BIN,"guard",*ports.split()],cwd=self.work,
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           bufsize=0,start_new_session=True)
        self.addCleanup(self.cleanup)
        self.n = len(ports.split())//self.width
        if wait:
            for slot in range(1,self.n+1):
                self.expect(f"state=ready ticket=t{slot}-1")

    def cleanup(self):
        if self.proc.poll() is None:
            os.killpg(self.proc.pid,signal.SIGKILL)
            self.proc.wait()
        for f in (self.proc.stdin,self.proc.stdout,self.proc.stderr):
            f.close()

    def expect(self, text, offset=0):
        deadline = time.monotonic()+6
        while text.encode() not in self.log[offset:]:
            left = deadline-time.monotonic()
            if left <= 0 or not select.select([self.proc.stdout],[],[],left)[0]:
                self.fail((text,self.log[-1100:]))
            block = os.read(self.proc.stdout.fileno(),8192)
            if not block:
                self.fail((text,self.log[-1100:],self.proc.stderr.read()))
            self.log += block

    def send(self, line):
        offset = len(self.log)
        self.proc.stdin.write((line+"\n").encode())
        return offset

    def cmd(self, line, result):
        slot = int(line.split()[1])
        offset = self.send(line)
        self.expect(f"{self.tag}[{slot}] "+result,offset)
        self.expect(f"{self.tag}[0] DONE slot={slot}\n",offset)

    def state(self, line, name, seq):
        slot = int(line.split()[1])
        start = self.send(line)
        self.expect(f"state={name} ticket=t{slot}-{seq}\n",start)
        self.expect(f"{self.tag}[0] DONE slot={slot}\n",start)

    def recover(self):
        start = self.send("recover")
        self.expect(f"RECOVERY complete ports={self.n}",start)
        self.assertEqual(self.log[start:].count(b"DONE slot="),self.n)

    def stop(self, fail=False, eof=False):
        if not eof:
            self.send("quit")
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=6),int(fail),self.log[-900:])
        self.log += self.proc.stdout.read()
        self.assertEqual(self.proc.stderr.read(),b"")
        self.assertIn(f"{self.tag}[0] STOP ports={self.n} ok={int(not fail)}".encode(),self.log)
        self.assertEqual(self.log.count(f"{self.tag}[0] EXIT slot=".encode()),self.n)
        if not fail:
            self.assertCountEqual(re.findall(rb"TEST pin=(\d+)",self.log),re.findall(rb"TEST release=(\d+)",self.log))
        return self.log


class Ports(PortFixture):
    def test_overlap_hid_then_storage(self):
        self.start()
        gate = self.work/"input.1"
        gate.touch()
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        self.state("grant 2 t2-1 size","granted",2)
        a = self.send("run 1 t1-2")
        self.expect("H17[1] H8_READY",a)
        self.expect("DENIED slot=1 busy",self.send("run 1 t1-2"))
        self.expect("DENIED recovery slot=1 unavailable",self.send("recover"))
        self.cmd("run 2 t2-2","H16_SIZE slot=2 block=512 bytes=16777216")
        self.assertNotIn(b"DONE slot=1",self.log[a:])
        self.expect("PORT slot=1 hub=1 port=1 state=busy",self.send("status"))
        gate.unlink()
        self.expect("H16_POINTER slot=1",a)
        self.expect("DONE slot=1",a)
        self.stop()

    def test_storage_hold_does_not_block_three_peers(self):
        self.start("1 1 1 2 1 3 1 4")
        gate = self.work/"storage.2"
        gate.touch()
        for slot, op in enumerate((MOUSE,"size","size",KEYS),1):
            self.state(f"grant {slot} t{slot}-1 {op}","granted",2)
        a = self.send("run 2 t2-2")
        self.expect("H17[2] TEST capacity=4",a)
        self.cmd("run 3 t3-2","H16_SIZE slot=3 block=512 bytes=33554432")
        self.cmd("run 4 t4-2","H16_KEYBOARD slot=4")
        self.cmd("run 1 t1-2","H16_POINTER slot=1")
        self.assertNotIn(b"DONE slot=2",self.log[a:])
        gate.unlink()
        self.expect("DONE slot=2",a)
        self.assertEqual(self.stop().count(b"H16_SIZE"),2)

    def test_simultaneous_hid_workers(self):
        self.start("1 1 1 4")
        for i in (1,2):
            (self.work/f"input.{i}").touch()
            self.state(f"grant {i} t{i}-1 "+MOUSE,"granted",2)
        a = self.send("run 1 t1-2\nrun 2 t2-2")
        for i in (1,2):
            self.expect(f"{self.tag}[{i}] H8_READY",a)
        for i in (2,1):
            (self.work/f"input.{i}").unlink()
            self.expect(f"DONE slot={i}",a)
        out = self.stop()
        self.assertLess(out.index(b"H16_POINTER slot=2"),out.index(b"H16_POINTER slot=1"))

    def test_recovery_fences_all_old_grants(self):
        self.start()
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        self.state("grant 2 t2-1 size","granted",2)
        self.recover()
        for i in (1,2):
            self.cmd(f"run {i} t{i}-2",STALE)
        self.assertNotIn(b"H8_READY",self.log)
        self.assertNotIn(b"TEST capacity",self.log)
        self.state("grant 2 t2-3 size","granted",4)
        self.cmd("run 2 t2-4","H16_SIZE slot=2")
        self.stop()

    def test_no_dispatch_during_recovery(self):
        self.start()
        gate = self.work/"control.2"
        gate.touch()
        a = self.send("recover")
        self.expect("DONE slot=1",a)
        self.expect("DENIED recovery",self.send("grant 1 t1-2 "+MOUSE))
        gate.unlink()
        self.expect("RECOVERY complete",a)
        self.state("grant 1 t1-2 "+MOUSE,"granted",3)
        self.stop()

    def test_restart_budget_survives_recovery(self):
        self.start()
        (self.work/"kill.1").touch()
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        self.state("run 1 t1-2","failed",3)
        self.recover()
        self.cmd("restart 1 t1-3",STALE)
        self.state("restart 1 t1-4","ready",5)
        self.recover()
        self.state("grant 1 t1-6 "+MOUSE,"granted",7)
        self.state("run 1 t1-7","blocked",8)
        self.recover()
        self.cmd("restart 1 t1-9",DENIED)
        self.assertNotIn(b"H16_POINTER",self.stop())

    def test_guard_blocks_changed_descriptor(self):
        self.start()
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        (self.work/"mutate.1").touch()
        self.recover()
        self.assertIn(b"state=blocked ticket=t1-3",self.log)
        self.cmd("run 1 t1-2",STALE)
        self.cmd("grant 1 t1-3 "+MOUSE,DENIED)
        self.assertNotIn(b"H8_READY",self.stop())

    def test_automatic_control_retry(self):
        f = self.work/"probe.1"
        f.touch()
        self.start(wait=False)
        self.expect("H17_PROBE_FAILED slot=1 id=3 attempt=1")
        f.unlink()
        self.expect("state=ready ticket=t1-1")
        self.assertNotIn(b"H8_READY",self.stop())

    def test_probe_budget_and_manual_recovery(self):
        f = self.work/"probe.1"
        f.touch()
        self.start(wait=False)
        self.expect("H17_PROBE_FAILED slot=1 id=3 attempt=3")
        f.unlink()
        self.cmd("status 1","H16_WAIT slot=1")
        self.recover()
        self.expect("state=ready ticket=t1-1")
        self.assertEqual(self.stop().count(b"H17_PROBE_FAILED"),3)

    def test_controller_detach_same_id(self):
        self.start()
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        self.state("grant 2 t2-1 size","granted",2)
        for i in (1,2):
            (self.work/f"absent.{i}").touch()
        for i in (1,2):
            self.expect(f"H16_DETACHED slot={i}")
        self.recover()
        for i in (1,2):
            (self.work/f"absent.{i}").unlink()
            self.expect(f"state=ready ticket=t{i}-3")
            self.cmd(f"run {i} t{i}-2",STALE)
        self.state("grant 2 t2-3 size","granted",4)
        self.cmd("run 2 t2-4","H16_SIZE slot=2")
        self.assertEqual(self.stop().count(b"TEST capacity"),1)

    def test_same_class_cross_slot_revoke_and_replay(self):
        self.start("1 2 1 3")
        self.state("grant 1 t1-1 size","granted",2)
        self.state("grant 2 t2-1 size","granted",2)
        self.cmd("run 2 t1-2",STALE)
        self.state("revoke 1 t1-2","ready",3)
        self.cmd("run 1 t1-2",STALE)
        self.cmd("run 2 t2-2","H16_SIZE slot=2")
        self.cmd("run 2 t2-2",STALE)
        self.assertEqual(self.stop().count(b"H16_SIZE"),1)

    def test_worker_killed_while_peer_holds_grant(self):
        self.start()
        self.state("grant 2 t2-1 size","granted",2)
        self.state("grant 1 t1-1 "+MOUSE,"granted",2)
        f = self.work/"kill.1"
        f.touch()
        self.state("run 1 t1-2","failed",3)
        self.cmd("run 2 t2-2","H16_SIZE slot=2")
        f.unlink()
        self.state("restart 1 t1-3","ready",4)
        self.state("grant 1 t1-4 "+MOUSE,"granted",5)
        self.cmd("run 1 t1-5","H16_POINTER slot=1")
        self.assertEqual(self.stop().count(b"H16_POINTER"),1)

    def test_lost_child_fails_recovery_closed(self):
        self.start()
        (self.work/"control.2").touch()
        a = self.send("recover")
        self.expect("DONE slot=1",a)
        pid = int(re.search(rb"START slot=2 .* pid=(\d+)",self.log)[1])
        os.kill(pid,signal.SIGKILL)
        self.expect("RECOVERY failed, quit required",a)
        self.expect("DENIED recovery",self.send("grant 1 t1-2 "+MOUSE))
        self.assertNotIn(b"RECOVERY complete",self.stop(fail=True))

    def test_lost_idle_port_preserves_peer(self):
        self.start()
        pid = int(re.search(rb"START slot=1 .* pid=(\d+)",self.log)[1])
        os.kill(pid,signal.SIGKILL)
        self.expect("OFFLINE slot=1")
        self.state("grant 2 t2-1 size","granted",2)
        self.cmd("run 2 t2-2","H16_SIZE slot=2")
        self.expect("DENIED recovery slot=1 unavailable",self.send("recover"))
        self.stop(fail=True)

    def test_invalid_command_and_partial_eof(self):
        self.start()
        for cmd in ("status 01","run 0 t1-1","run 5 t1-1","grant 11 x","run 1","1 status",
                    "grant  1 x","restart 1","recover 2","watch 1 2","recover ","grant 1 "+"x"*632):
            self.expect("DENIED command",self.send(cmd))
        for line in ("run 1 t1-1\0","x"*700):
            self.expect("DENIED line",self.send(line))
        self.state("grant 2 t2-1 size","granted",2)
        self.proc.stdin.write(b"run 2 t2-2")
        self.assertNotIn(b"TEST capacity",self.stop(eof=True))

    def test_ordinary_boot_and_topology(self):
        for params in ("1 1","1 1 1 1","0 1 1 2","1 1 1 2 1 3 1 4 1 5","1 1 1 2"):
            env = dict(os.environ)
            if params == "1 1 1 2":
                env["H16_ORDINARY"] = "1"
            proc = subprocess.run([BIN,"guard",*params.split()],cwd=self.work,env=env,
                                  input=b"",capture_output=True,timeout=5)
            self.assertEqual(proc.returncode,1)
            self.assertIn(b"DENIED use guard",proc.stdout)
            self.assertNotIn(b"START",proc.stdout)

    def test_locked_registry_and_release(self):
        fd = os.open(self.registry,os.O_RDONLY)
        self.addCleanup(os.close,fd)
        fcntl.flock(fd,fcntl.LOCK_EX)
        r = subprocess.run([BIN,"guard","1","1","1","2"],cwd=self.work,
                           input=b"",capture_output=True,timeout=5)
        self.assertEqual(r.returncode,1)
        self.assertIn(b"DENIED registry",r.stdout)
        fcntl.flock(fd,fcntl.LOCK_UN)
        self.start()
        with self.assertRaises(BlockingIOError):
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.stop()
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)

    def test_output_failure_releases_registry(self):
        with open("/dev/full","wb") as full:
            r = subprocess.run([BIN,"guard","1","1","1","2"],cwd=self.work,input=b"quit\n",
                               stdout=full,stderr=subprocess.PIPE,timeout=5)
        self.assertEqual(r.returncode,1)
        self.start()
        self.stop()

    def test_long_series_distinct_grants(self):
        self.start("1 2 1 3")
        for i in range(1,41,2):
            for slot in (1,2):
                self.state(f"grant {slot} t{slot}-{i} size","granted",i+1)
            a = self.send(f"run 1 t1-{i+1}\nrun 2 t2-{i+1}")
            for slot in (1,2):
                self.expect(f"state=ready ticket=t{slot}-{i+2}\n",a)
                self.expect(f"DONE slot={slot}\n",a)
        out = self.stop()
        self.assertEqual(out.count(b"H16_SIZE slot="),40)
        self.assertNotIn(b"DENIED",out)

    def test_quit_drains_outstanding_result(self):
        self.start()
        self.state("grant 2 t2-1 size","granted",2)
        self.send("run 2 t2-2")
        self.assertEqual(self.stop().count(b"H16_SIZE slot=2"),1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
