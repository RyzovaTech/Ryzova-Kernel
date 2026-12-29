# SPDX-License-Identifier: GPL-3.0-only
"""Verify a private desktop selection across three hosted runtimes and a v4 restart."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'),str(ROOT/'tests/fixtures')]
from compact_linux_l23_store import MAP, PAGE, directory
from compact_linux_l24_store import V4, create
from terminal_runtimes import TerminalRuntimes
import tos1_k21 as k


class K21(TerminalRuntimes):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        list(k.inputs(cls.root))

    def test_private_desktops_and_restart(self):
        profile = ['--demand','1','--mac-profile']
        denied = self.launch(*profile,'appkit','desk21',ok=False)
        self.assertEqual(denied.stdout,b'')
        self.assertIn(b'reason=unresolved-symbol',denied.stderr)
        self.assertIn(b'remaining=0 steps=0 ',denied.stderr)
        render = self.launch(*profile,'desktop','desk21')
        for field in (b'ws_frames=2 ',b'ws_spaces=1 ',b'ws_native=0 ',b'ui_windows=0 ui_views=0 '):
            self.assertIn(field,render.stderr)
        bg,blue,red = [bytes.fromhex(s)*4 for s in ('123456ff','0000ffff','ff0000ff')]
        frames = [(blue+bg)*4,(bg+red)*4]
        self.assertEqual(render.stdout,b''.join(frames))

        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        store, share = Path(tmp.name)/'store', Path(tmp.name)/'share'
        store.mkdir()
        share.mkdir()
        disk = store/'volume.img'
        create(disk)
        source, result = share/'spaces', share/'reply'
        source.write_bytes(render.stdout)
        grant = ['--win-child','Tile.EXE','tile21.exe']
        data = ['--win-child-input','spaces',source]
        setting = ['--win-env','RYZ_SPACE','2']

        def reject(*opts):
            p = self.launch(*opts,'request21.exe',ok=False)
            self.assertEqual(p.stdout,b'',p.stderr)

        with patch.dict(os.environ,RYZ_SPACE='1'):
            reject(*grant,*data)
        reject(*setting)
        reject(*grant,*setting)
        reject('--win-child','other.exe','tile21.exe',*data,*setting)
        for value in ('0','3','２','12',''):
            reject(*grant,*data,'--win-env','ryz_space',value)
        for bad in (render.stdout[:-1],render.stdout+b'!'):
            source.write_bytes(bad)
            reject(*grant,*data,*setting)
        source.write_bytes(render.stdout)

        def verify(index,action=None,code=0):
            args = [self.root/'linux','-r','--vm-cow','4000000']
            if action:
                rights = 'rw' if action=='s' else 'r'
                args += ['--job-locks','--store-lock','/data','--store-mib','1152',
                         '--volume','--volume-cache','--volume-retry','-M',f'{rights}:/data={store}']
            args += ['-M',f'r:/home/share={share}',self.root/'proof21',str(index)]
            if action:
                args.append(action)
            p = sp.run(args,capture_output=True,timeout=30)
            self.assertEqual(p.returncode,2 if code else 0,p.stderr)
            self.assertIn(f'status=0 exited=1 exit={code} '.encode(),p.stderr)
            self.assertNotIn(b'runtime error:',p.stderr)
            return p.stderr

        for i,frame in enumerate(frames,1):
            opts = [*grant,*data,'--win-env','ryz_space',str(i),'request21.exe','-child','other']
            output = self.launch(*opts)
            self.assertEqual(output.stdout,frame)
            self.assertEqual(source.read_bytes(),render.stdout)
            result.write_bytes(output.stdout)
            verify(i)

        # Run the same vector in diagnostic mode to account for every pipe.
        vec = sp.check_output([self.root/'vector','auto',*opts],cwd=self.root).split(b'\0')[:-1]
        vec.remove(b'-stdio')
        log = sp.run([self.root/'compact-windows',*vec[2:]],cwd=self.root,
                     check=True,capture_output=True,timeout=20).stderr
        self.assertIn(b'CW_CHILD runs=1 waits=1 pipes=3 live=0 ',log)
        self.assertIn(b'stdin=2 stdout=128 stderr=0',log)

        verify(1,'s',2)
        for bad,code in ((frame[:-1],1),(frame+b'!',1),(frame[:-1]+b'!',2)):
            result.write_bytes(bad)
            verify(2,'s',code)
        result.write_bytes(frame)
        source.write_bytes(b'!'+render.stdout[1:])
        verify(2,'s',2)
        source.write_bytes(render.stdout)
        with disk.open('rb') as f:
            self.assertEqual(directory(f,V4)[::2],(0,{}))
        self.assertIn(b'generation=1 barriers=1 ',verify(2,'s'))
        restarted = verify(2,'v')
        self.assertIn(b'generation=1 barriers=0 ',restarted)
        self.assertIn(b'reads=2 writes=0 hits=2 ',restarted)
        with disk.open('rb') as f:
            generation, bank, files = directory(f,V4)
            self.assertEqual((generation,list(files)),(1,['desktop']))
            slot, length = files['desktop']
            self.assertEqual(length,(1<<30)+64)
            # Independently read the two committed halves from the stopped disk.
            for i in (0,1):
                page = slot*V4.pages+(1<<30)//PAGE-1+i
                selector = (bank[MAP+page//4] >> (2*(page%4))) & 3
                self.assertIn(selector,(1,2))
                offset = 2*V4.meta+(2*page+selector-1)*PAGE
                self.assertGreater(offset,1<<32)
                f.seek(offset+(0 if i else PAGE-64))
                self.assertEqual(f.read(64),frame[i*64:(i+1)*64])


if __name__ == '__main__':
    unittest.main()
