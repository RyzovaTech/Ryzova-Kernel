# SPDX-License-Identifier: GPL-3.0-only
"""Feed the exact Core launch vector to the M33 broker and real Reader."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tests/fixtures'))
import tos1_k24 as k


class ShellLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.bin = Path(tmp.name)
        compat = ROOT/'ryzova/compat'
        flags = ['cc','-std=c11','-O0','-Wall','-Wextra','-Werror']
        sp.run([*flags, ROOT/'tests/fixtures/core_launch.c','-o',cls.bin/'vector'], check=True)
        sp.run([*flags, '-DMAC_NATIVE_XML','-pedantic',ROOT/'tests/fixtures/tos1_m33_display.c',
                ROOT/'sys/src/cmd/ryzgui/input.c',
                *(compat/'macos'/(s+'.c') for s in 'bundle m8_image m8_start m8_fma m8_heap'.split()),
                *(compat/'windows'/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
                '-o',cls.bin/'display'], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        list(k.inputs(self.root))
        self.state = self.root/'desk24'

    def capture(self, keys, state='desk24', ok=True):
        opts = ['--capture','--memory','2','--demand','2','--mac-shell','480','320','apps24',state]
        data = sp.check_output([self.bin/'vector','auto',*opts], cwd=self.root)
        vector = data.split(b'\0')[:-1]
        self.assertEqual(vector[:4], [b'/amd64/bin/ryzgui',b'capture',
                                      b'/amd64/bin/compact-macos-m8',b'-G'])
        p = sp.run([self.bin/'display','--capture',*vector[4:]], cwd=self.root, input=keys,
                   capture_output=True, timeout=20)
        self.assertEqual(p.returncode, 0 if ok else 65, p.stderr)
        summary, = (line for line in p.stderr.splitlines() if line.startswith(b'M33_SHELL '))
        if ok:
            self.assertEqual(hashlib.sha256(p.stdout).hexdigest(), k.ref.RASTER)
            self.assertIn(b'launches=1 exits=1 failures=0 ', summary)
            self.assertIn(b'delivered=1 reads=1 ', summary)
        else:
            self.assertEqual(p.stdout, b'')
        return summary

    def test_association_and_reopen(self):
        expected = (self.root/'expected24.state').read_bytes()
        for keys, frames, restored in [(k.ref.KEYS,3,0), (b'',1,1)]:
            log = self.capture(keys)
            self.assertIn(f'frames={frames} '.encode(), log)
            self.assertIn(f'restored={restored} '.encode(), log)
            self.assertIn(f'opens={1-restored} '.encode(), log)
            self.assertEqual(self.state.read_bytes(), expected)

    def test_volatile_does_not_touch_a_checkpoint(self):
        self.assertIn(b'saved=0 restored=0', self.capture(k.ref.KEYS, '-'))
        self.assertFalse(self.state.exists())
        self.assertFalse((self.root/'-').exists())

    def test_corrupt_checkpoint_preserved_by_broker(self):
        self.state.write_bytes(b'x'*384)
        self.capture(b'', ok=False)
        self.assertEqual(self.state.read_bytes(), b'x'*384)

    def test_invalid_second_registration_stops_before_display(self):
        p = sp.run([self.bin/'vector','auto','--capture','--demand','2','--mac-shell',
                    '480','320','bad24','desk24'], cwd=self.root, capture_output=True, timeout=5)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, b'')
        self.assertIn(b'thin shell Mach-O', p.stderr)
        self.assertFalse(self.state.exists())


if __name__ == '__main__':
    unittest.main()
