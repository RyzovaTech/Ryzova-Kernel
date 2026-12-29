# SPDX-License-Identifier: GPL-3.0-only
"""Use the actual application, input decoder and rasterizer as the host oracle."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from work_gui import INITIAL, KEYS, PAINTED


class Graphics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.bin = Path(tmp.name) / 'render'
        gui = ROOT / 'sys/src/cmd/ryzgui'
        subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror',
                        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-no-pie',
                        '-I', ROOT / 'ryzova/sdk', '-I', gui,
                        gui / 'input.c', gui / 'surface.c', ROOT / 'tests/fixtures/work_gui.c',
                        '-o', cls.bin], check=True)

    def frame(self, keys):
        proc = subprocess.run([self.bin], input=keys, capture_output=True, check=True, timeout=5)
        self.assertTrue(proc.stdout.startswith(b'P6\n384 240\n255\n'))
        return hashlib.sha256(proc.stdout).hexdigest(),proc.stderr

    def test_interactive_frame_parity(self):
        self.assertEqual(self.frame(b''), (INITIAL,b'frames=1\n'))
        self.assertEqual(self.frame(KEYS), (PAINTED,b'frames=4\n'))
        self.assertEqual(self.frame(KEYS+b'uu')[0], PAINTED)
        self.assertEqual(self.frame(b'cu')[0], self.frame(b'  u')[0])

    def test_key_pointer_and_release(self):
        data = b'k\x1b[A\x1b[<0;5;5M\x1b[<2;72;20m\x1b[<0;0;5M\x11'
        proc = subprocess.run([self.bin,'events'], input=data, capture_output=True, check=True, timeout=5)
        self.assertEqual(list(map(int,proc.stdout.split())),
                         [0x100006b,0x1000077,(2<<24)|(54<<12)|24,(5<<24)|(234<<12)|381,-1,0])

    def test_k22_desktop_unicode_arrows_and_mouse(self):
        def keys(data):
            p = subprocess.run([self.bin,'desktop'],input=data,capture_output=True,check=True,timeout=5)
            return list(map(int,p.stdout.split()))
        samples = 'qéම🚀\u07ff\u0800\ud7ff\ue000\U0010ffff'
        data = samples.encode()+b'\x1b[A\x1b[B\x1b[C\x1b[D\x1b[<0;5;5M\x11ignored'
        self.assertEqual(keys(data),[(1<<24)|ord(c) for c in samples]+
                         [0x100f700,0x100f701,0x100f703,0x100f702,(2<<24)|(54<<12)|24,0])
        for bad in (b'\x80',b'\xc0\x80',b'\xe0\x9f\xbf',b'\xed\xa0\x80',b'\xf0\x80\x80\x80',
                    b'\xf4\x90\x80\x80',b'\xf5\x80\x80\x80',b'\xe2',b'\xf0\x9f'):
            self.assertEqual([v for v in keys(bad+b'A') if v!=-1],[0x1000041,0])
            self.assertEqual([v for v in keys(bad+b'\x11Z') if v!=-1],[0])
        self.assertEqual(keys(b'\xf0\x9f'),[0])
        self.assertEqual(keys(b'\xe1'+'ම'.encode()),[(1<<24)|ord('ම'),0])

    def test_frame_validation_and_atomicity(self):
        subprocess.run([self.bin,'bounds'], check=True, timeout=5)

    def test_close_and_resume(self):
        self.assertEqual(self.frame(b'\x11unused'),(INITIAL,b'frames=1\n'))
        self.assertEqual(self.frame(b'qother'),(INITIAL,b'frames=1\n'))
        self.assertNotEqual(self.frame(b'd ')[0], INITIAL)
        self.assertEqual(self.frame(b''), (INITIAL,b'frames=1\n'))


if __name__ == '__main__':
    unittest.main()
