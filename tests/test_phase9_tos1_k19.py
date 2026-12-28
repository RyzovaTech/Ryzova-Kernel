# SPDX-License-Identifier: GPL-3.0-only
"""Render in M28, edit two W27 views, validate and reopen a disposable L22 volume."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests/fixtures')]
import tos1_k19 as k
from compact_linux_l22_store import create
from compact_windows_w20_rg import build


class K19(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        list(k.inputs(cls.root))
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

    def test_cross_runtime_views_and_volume(self):
        base = ['--demand','1','--mac-profile']
        denied = self.launch(*base,'graphics','font19',ok=False)
        self.assertEqual(denied.stdout,b'')
        self.assertIn(b'reason=unsupported-framework',denied.stderr)
        self.assertIn(b'remaining=0 steps=0 ',denied.stderr)
        metrics = self.launch(*base,'text','arm19')
        self.assertEqual(metrics.stdout,(self.root/'widths19').read_bytes())
        self.assertIn(b'cpu=arm64 ',metrics.stderr)
        rendered = self.launch(*base,'text','font19')
        self.assertIn(b'text_drawn=4 text_contours=6 ',rendered.stderr)
        self.assertIn(b'text_left=0',rendered.stderr)
        sheet = rendered.stdout
        self.assertEqual(len(sheet),k.SIZE)
        share = self.root/'share'
        store = self.root/'store'
        share.mkdir()
        store.mkdir()
        (share/'sheet').write_bytes(sheet)
        high = self.root/'high'
        with high.open('wb') as dest:
            dest.write(b'prefix')
            dest.seek(k.HIGH)
            dest.write(sheet)
        views = b''.join(sheet[:4091]+patch+sheet[4099:] for patch in k.EDITS)
        for image,source in [('views0.exe','share/sheet'),('views19.exe','high')]:
            out = self.launch('--win-cow','data',source,image,'-output-dir','ignored')
            self.assertEqual(out.stdout,views)
            self.assertFalse((self.root/'ignored').exists())
        self.assertEqual((share/'sheet').read_bytes(),sheet)
        with high.open('rb') as src:
            self.assertEqual(src.read(6),b'prefix')
            src.seek(k.HIGH)
            self.assertEqual(src.read(),sheet)

        create(store/'volume.img')
        cmd = [self.root/'linux','-r','--vm-cow','1000000','--job-locks',
               '--store-lock','/data','--store-mib','160','--volume','--volume-wait',
               '-M',f'rw:/data={store}','-M',f'r:/home/share={share}',self.root/'proof19']

        def run(action,code):
            result = sp.run([*cmd,action],capture_output=True,timeout=25)
            self.assertEqual(result.returncode,2 if code else 0,result.stderr)
            self.assertIn(f'status=0 exited=1 exit={code} '.encode(),result.stderr)
            if code:
                self.assertNotIn(b'COMPACT_VOLUME',result.stderr)
            return result.stderr

        for bad,code in [(views[:-1],1),(views+b'!',1),(views[:k.SIZE]*2,2),
                         (bytes([views[0]^1])+views[1:],2)]:
            (share/'views').write_bytes(bad)
            run('s',code)
        (share/'views').write_bytes(views)
        self.assertIn(b'generation=1 barriers=1 ',run('s',0))
        self.assertIn(b'generation=1 barriers=0 ',run('v',0))


if __name__ == '__main__':
    unittest.main()
