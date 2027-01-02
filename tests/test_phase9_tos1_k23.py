# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the exact Core workspace argv with independent M32 interpreters."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests/fixtures'))
import tos1_k23 as k
from test_tos1_m31_desktop import build_display


class WorkspaceLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        list(k.inputs(cls.root))
        sp.run(['cc','-std=c11','-O1',ROOT/'tests/fixtures/core_launch.c',
                '-o',cls.root/'vector'],check=True)
        build_display(cls.root/'display')

    def capture(self, size, apps, keys, expected=None):
        opts = ['--capture','--demand','2','--memory',str(len(apps)*2),
                '--mac-workspace',*size,*apps]
        vector = sp.check_output([self.root/'vector','auto',*opts],cwd=self.root).split(b'\0')[:-1]
        self.assertEqual(vector[:4],[b'/amd64/bin/ryzgui',b'capture',
                                     b'/amd64/bin/compact-macos-m8',b'-G'])
        run = sp.run([self.root/'display','--capture',*vector[4:]],cwd=self.root,
                     input=keys,capture_output=True,timeout=20)
        if expected is None:
            self.assertEqual(run.returncode,65,run.stderr)
            self.assertEqual(run.stdout,b'')
            return
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertIn(f'M32_WORKSPACE ok=1 clients={len(apps)} '.encode(),run.stderr)
        self.assertEqual(run.stdout,(self.root/expected).read_bytes())
        return run.stderr

    def test_ipc_pasteboard_and_focus_after_early_close(self):
        apps = ['send23','recv23']
        self.capture(('192','128'),apps,b'')
        log = self.capture(('192','128'),apps,k.m32.KEYS,'pair23.ppm')
        self.assertIn(b'frames=4 routed=3 raises=1 names=1 sent=2 received=2 revision=3 writes=2 reads=2',log)

    def test_amd64_and_arm64_exchange(self):
        log = self.capture(('160','120'),['intel23','arm23'],b'x','mixed23.ppm')
        self.assertIn(b'sent=1 received=1',log)

    def test_four_clients_and_order(self):
        apps = ['tile23'+str(i) for i in range(1,5)]
        self.capture(('32','32'),apps[::-1],b'')
        self.capture(('32','32'),apps,b'','tiles23.ppm')


if __name__ == '__main__':
    unittest.main()
