# SPDX-License-Identifier: GPL-3.0-only
"""Replay Core's desktop vectors through the M31 interpreter and ryzgui receiver."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'),str(ROOT/'tests/fixtures')]
import tos1_k22 as k
from test_tos1_m31_desktop import build_display, fields


class DesktopLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        list(k.inputs(cls.root))
        sp.run(['cc','-std=c11','-O1',ROOT/'tests/fixtures/core_launch.c',
                '-o',cls.root/'vector'],check=True)
        build_display(cls.root/'display')

    def capture(self,app,keys,ok=True,closed=1):
        cmd = [self.root/'vector','auto','--capture','--demand','1',
               '--mac-profile','desktop',app,'--read-only','literal']
        vector = sp.check_output(cmd,cwd=self.root).split(b'\0')[:-1]
        self.assertEqual(vector[:4],[b'/amd64/bin/ryzgui',b'capture',
                                    b'/amd64/bin/compact-macos-m8',b'-G'])
        p = sp.run([self.root/'display','--capture',*vector[4:]],cwd=self.root,
                   input=keys,capture_output=True,timeout=15)
        self.assertEqual(p.returncode==0,ok,p.stderr)
        if not ok:
            self.assertEqual(p.stdout,b'')
            return
        stats = fields(p.stderr)
        self.assertEqual((stats['ws_native'],stats['ws_closed'],stats['ui_pending'],
                          stats['ui_windows'],stats['ui_views'],stats['remaining']),(1,closed,0,0,0,0))
        return p.stdout,stats

    def test_click_and_full_frame(self):
        ppm,stats = self.capture('click22',k.m31.KEYS)
        self.assertEqual(ppm,k.m31.frame(True))
        self.assertEqual((stats['ws_frames'],stats['ws_packets'],stats['ws_events']),(3,4,2))

    def test_interactive_pad_close_and_frame_cap(self):
        empty,_ = self.capture('pad22',b'')
        typed,stats = self.capture('pad22',b'abc\x11ignored')
        self.assertNotEqual(typed,empty)
        self.assertEqual(typed,self.capture('pad22',b'abc')[0])
        self.assertEqual(stats['ws_frames'],4)
        _,limited = self.capture('pad22',b'\x1b[A'*130,closed=0)
        self.assertEqual(limited['ws_frames'],128)

    def test_utf8_edits_match_direct_entry(self):
        edited,stats = self.capture('type22',k.EDIT)
        direct,_ = self.capture('type22',k.DIRECT+b'\x11ignored')
        self.assertEqual(edited,direct)
        self.assertEqual(edited,self.capture('pad22',k.EDIT)[0])
        self.assertTrue(edited.startswith(b'P6\n160 64\n255\n'))
        self.assertEqual(len(edited),14+160*64*3)
        self.assertEqual((stats['ws_frames'],stats['ui_events']),(11,10))
        for bad in (b'',k.EDIT[:-1],k.EDIT.replace(b'Z',b'Y'),k.EDIT+b'x'):
            self.capture('type22',bad,ok=False)


if __name__ == '__main__':
    unittest.main()
