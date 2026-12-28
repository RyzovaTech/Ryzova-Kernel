# SPDX-License-Identifier: GPL-3.0-only
"""Render three frames, pick one by private setting and persist a verified record."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'),str(ROOT/'tests/fixtures')]
from compact_linux_l23_store import create, directory
from terminal_runtimes import TerminalRuntimes
import tos1_k20 as k


class K20(TerminalRuntimes):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        list(k.inputs(cls.root))

    def test_frames_selection_and_restart(self):
        base = ['--demand','1','--mac-profile']
        denied = self.launch(*base,'text','motion20',ok=False)
        self.assertEqual(denied.stdout,b'')
        self.assertIn(b'reason=unsupported-framework',denied.stderr)
        self.assertIn(b'remaining=0 steps=0 ',denied.stderr)
        render = self.launch(*base,'animation','motion20')
        for counter in [b'ca_live=0 ',b'ca_windows=0 ',b'ca_tracks=1 ',b'ca_presents=3 ']:
            self.assertIn(counter,render.stderr)
        frames = [b''.join(bytes((0,255,0,255)) if 4<=y<12 and left<=x<left+8
                           else bytes((0,0,255,255)) for y in range(16) for x in range(32))
                  for left in (0,12,24)]
        self.assertEqual(render.stdout,b''.join(frames))

        temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(temp.cleanup)
        share = Path(temp.name)/'share'
        share.mkdir()
        store = Path(temp.name)/'store'
        store.mkdir()
        disk = store/'volume.img'
        create(disk)
        source, result = share/'frames', share/'pick'
        source.write_bytes(render.stdout)
        grant = ['--win-cow','data',source]
        tag = ['--win-env','නම',k.LABEL]
        settings = ['--win-env','RYZ_FRAME','1']
        # Without a file grant the runtime refuses the mapping API itself.
        denied = self.launch(*tag,*settings,'pick20.exe',ok=False)
        self.assertEqual((denied.returncode,denied.stdout),(13,b''),denied.stderr)
        self.assertIn(b'unsupported kernel32.dll!CreateFileMappingW',denied.stderr)
        with patch.dict(os.environ, RYZ_FRAME='1'):
            for opts in [[*grant,*tag], [*grant,*settings],
                         *[[*grant,*tag,'--win-env','ryz_frame',s] for s in ('','3','A','11','１')]]:
                p = self.launch(*opts,'pick20.exe',ok=False)
                self.assertEqual((p.returncode,p.stdout),(23,b''),p.stderr)

        def verify(index,action=None,code=0,cache=True):
            args = [self.root/'linux','-r','--vm-cow','4000000']
            if action:
                rights = 'rw' if action=='s' else 'r'
                args += ['--job-locks','--store-lock','/data','--store-mib','576','--volume']
                if cache:
                    args.append('--volume-cache')
                args += ['-M',f'{rights}:/data={store}']
            args += ['-M',f'r:/home/share={share}',self.root/'proof20',str(index)]
            if action:
                args.append(action)
            proc = sp.run(args,capture_output=True,timeout=30)
            self.assertEqual(proc.returncode,2 if code else 0,proc.stderr)
            self.assertIn(f'status=0 exited=1 exit={code} '.encode(),proc.stderr)
            self.assertNotIn(b'runtime error:',proc.stderr)
            return proc.stderr

        for index in (0,2,1):
            out = self.launch(*grant,*tag,'--win-env','RyZ_Frame',str(index),
                              'pick20.exe','-env','RYZ_FRAME','0')
            self.assertEqual(out.stdout,k.LABEL.encode('utf-16le')+frames[index])
            self.assertEqual(source.read_bytes(),render.stdout)
            result.write_bytes(out.stdout)
            verify(index)
        good = result.read_bytes()
        verify(0,'s',2)
        for bad,code in [(good[:-1],1),(good+b'!',1),(b'!'+good[1:],2),(good[:-1]+b'!',2)]:
            result.write_bytes(bad)
            verify(1,'s',code)
        result.write_bytes(good)
        # Even an unselected frame must be genuine.
        source.write_bytes(b'!'+render.stdout[1:])
        verify(1,'s',2)
        source.write_bytes(render.stdout)
        with disk.open('rb') as f:
            self.assertEqual(directory(f)[::2],(0,{}))
        self.assertIn(b'generation=1 barriers=1 ',verify(1,'s'))
        cached = verify(1,'v')
        plain = verify(1,'v',cache=False)
        for log in cached,plain:
            self.assertIn(b'generation=1 barriers=0 ',log)
        self.assertIn(b'reads=2 writes=0 hits=2',cached)
        self.assertIn(b'reads=4 writes=0 hits=0',plain)


if __name__ == '__main__':
    unittest.main()
