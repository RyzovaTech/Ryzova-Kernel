# SPDX-License-Identifier: GPL-3.0-only
"""Build the three hosted runtimes and replay actual ryzwork launch vectors."""
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

from compact_windows_w20_rg import build

ROOT = Path(__file__).resolve().parents[2]


class TerminalRuntimes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        source = ROOT/'ryzova/compat'
        flags = ['cc','-O0','-std=c11','-fsanitize=undefined','-fno-sanitize-recover=all']
        sp.run([*flags,ROOT/'tests/fixtures/core_launch.c','-o',cls.root/'vector'],check=True)
        sp.run([*flags,*(source/'macos'/(s+'.c') for s in
                 'm20_runner m8_image m8_start m8_fma m8_heap'.split()),
                *(source/'windows'/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
                '-o',cls.root/'compact-macos-m8'],check=True)
        build(cls.root/'compact-windows')
        sp.run([*flags,'-pthread',*(source/'linux'/(s+'.c') for s in
                'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()),
                '-o',cls.root/'linux'],check=True)

    def launch(self,*args,ok=True):
        raw = sp.check_output([self.root/'vector','auto',*args],cwd=self.root)
        binary,*argv = raw.decode().split('\0')[:-1]
        self.assertIn(binary,('/amd64/bin/compact-macos-m8','/amd64/bin/compact-windows'))
        if binary.endswith('compact-windows'):
            self.assertEqual(argv.pop(0),'-scale')  # Host main enters cw_scale directly.
        p = sp.run([self.root/Path(binary).name,*argv],cwd=self.root,capture_output=True,timeout=20)
        self.assertEqual(p.returncode==0,ok,p.stderr)
        self.assertNotIn(b'runtime error:',p.stderr)
        return p
