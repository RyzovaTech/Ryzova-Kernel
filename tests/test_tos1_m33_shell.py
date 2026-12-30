# SPDX-License-Identifier: GPL-3.0-only
"""Drive the persistent shell through real WS31 input and Mach-O workers."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
import hashlib

from test_tos1_m30_appkit import Desk
from test_tos1_m31_desktop import ROOT
import compact_macos_m33_check as ref

KEY = 1 << 24
ENTER, FIND, DOWN, CLOSE, PIN, CHOOSE = [KEY+i for i in (13,6,14,23,16,15)]
IDLE = 0x06001001
FRAME = b'P6\n480 320\n255\n'
SIZE = len(FRAME)+480*320*3


def client():
    return Desk(16384).app().call('ryz_ws_open',480,320,0).check(1)


def loop(a,color='blue'):
    a.window(1,2,(60,106,360,150)).nscolor(2,color)
    start=len(a.code)
    a.fp(0).call('ryz_ws_step')
    a.code.extend(b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',start-len(a.code)-9))
    return a.msg(1,'close').end().image()


def take(a,name,data):
    for symbol,value in [('ryz_ls_next',name.encode()+b'\0'),('ryz_ls_read',data)]:
        ptr=a.put(bytes(len(value)))
        a.call(symbol,ptr,len(value)).check(len(value))
        if value:
            a.call('memcmp',ptr,a.put(value),len(value)).check(0)


def click(x,y,right=False):
    return tuple((k<<24)|(y<<12)|x for k in ((3 if right else 2),5))


class Shell(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.display=Path(tmp.name)/'display'
        mac=ROOT/'ryzova/compat/macos'
        win=ROOT/'ryzova/compat/windows'
        subprocess.run(['cc','-DMAC_NATIVE_XML','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic',
            ROOT/'tests/fixtures/tos1_m33_display.c',ROOT/'sys/src/cmd/ryzgui/input.c',
            *(mac/(s+'.c') for s in 'bundle m8_image m8_start m8_fma m8_heap'.split()),
            *(win/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
            '-o',cls.display],check=True)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.state=self.root/'desktop'
        self.cat=self.root/'catalog'
        self.catalog='app\tlk.first\tNotes\ttxt,rtf\tnotes\tfirst\n'
        self.second='app\tlk.second\tPaper\ttxt\tpaper\tsecond\n'
        self.file='file\tDraft.txt\tbody\n'
        self.cat.write_text(self.catalog+self.file)
        (self.root/'body').write_bytes(b'draft')
        (self.root/'first').write_bytes(loop(client()))
        (self.root/'second').write_bytes(loop(client(),'red'))

    def cmd(self,mode='--stream',state='desktop'):
        return [self.display,mode,'--demand','2','--shell','480','320','catalog',state]

    def drive(self,*events,want=0,state='desktop',keys=None):
        cmd=self.cmd('--stream' if keys is None else '--capture',state)
        data=keys if keys is not None else struct.pack('<%dI'%(len(events)+1),*events,0)
        p=subprocess.run(cmd,input=data,cwd=self.root,timeout=20,capture_output=True)
        err=p.stderr.decode(errors='replace')
        self.assertEqual(p.returncode,want,err[-1800:])
        if want:
            return p.stdout,{}
        line,=[v for v in err.splitlines() if v.startswith('M33_SHELL ')]
        stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}
        self.assertEqual(stats['ok'],1)
        if keys is None:
            self.assertEqual(len(p.stdout),SIZE*(len(events)+1))
            self.assertEqual(stats['frames'],len(events)+1)
        return p.stdout,stats

    def test_capture_bundle_launch_and_restore(self):
        catalog=ref.CATALOG.replace(b'/tmp/',b'./')
        self.cat.write_bytes(catalog)
        b=self.root/'Reader33.app/Contents'
        (b/'MacOS').mkdir(parents=True)
        (b/'MacOS/Reader').write_bytes(ref.reader(Desk))
        (b/'Info.plist').write_bytes(ref.INFO)
        (self.root/'island33').write_bytes(ref.BODY)
        for i,keys in enumerate((ref.KEYS,b'')):
            data,s=self.drive(keys=keys)
            self.assertEqual(hashlib.sha256(data).hexdigest(),ref.RASTER)
            self.assertEqual(self.state.read_bytes(),ref.checkpoint(catalog))
            self.assertEqual((s['launches'],s['exits'],s['reads'],s['delivered'],s['restored']),(1,1,1,1,i))
            self.assertEqual((s['saved'],s['generation'],s['stars']),(0 if i else 3,3,1))
            for row in range(64,214):
                off=len(FRAME)+3*(row*480+60)
                self.assertEqual(data[off:off+1080],bytes.fromhex('ff0000')*360)

    def test_dock_hide_raise_quit_and_relaunch(self):
        dock=click(267,276)
        raw,s=self.drive(*dock,*dock,*dock,CLOSE,*dock)
        self.assertEqual((s['launches'],s['failures'],s['exits']),(2,0,2))
        self.assertEqual(raw[2*SIZE:3*SIZE],raw[6*SIZE:7*SIZE])
        self.assertNotEqual(raw[2*SIZE:3*SIZE],raw[4*SIZE:5*SIZE])
        self.assertEqual(self.drive()[1]['launches'],1)

    def test_checkpoint_closed_apps_stay_closed(self):
        _,s=self.drive(ENTER,CLOSE)
        self.assertEqual((s['exits'],s['failures']),(1,0))
        _,s=self.drive()
        self.assertEqual((s['launches'],s['restored']),(0,1))

    def test_running_app_gets_second_open(self):
        a=client()
        take(a,'Draft.txt',b'draft')
        a.fp(0).call('ryz_ws_step').check(1).fp(0).call('ryz_ws_step').check(1)
        take(a,'Draft.txt',b'draft')
        (self.root/'first').write_bytes(loop(a))
        _,s=self.drive(ENTER,FIND,ENTER)
        self.assertEqual((s['launches'],s['delivered'],s['reads'],s['failures']),(1,2,2,0))

    def test_open_with_sets_default_for_extension(self):
        self.cat.write_text(self.catalog+self.second+self.file+'file\tNext.TXT\tbody\n')
        raw,s=self.drive(CHOOSE,DOWN,ENTER)
        self.assertEqual(s['failures'],0)
        self.assertIn(b'\xff\x00\x00'*360,raw[-SIZE:])
        self.assertIn(b'\xff\x00\x00'*360,self.drive()[0])

    def test_workspace_api_and_deferred_launch(self):
        self.cat.write_text(self.catalog+self.second+self.file)
        a=client().msg('NSWorkspace','sharedWorkspace').stow(3)
        a.string(4,'lk.second').msg(3,'launchApplication:',4).check(1)
        a.string(5,'paper:hello').msg(3,'openFile:',5).check(1)
        a.string(6,'unknown').msg(3,'openFile:',6).check(0).drop(4,5,6)
        b=client().call('ryz_ws_apps').check(3).call('ryz_ws_frontmost').check(2)
        take(b,'paper:hello',b'')
        (self.root/'first').write_bytes(loop(a))
        (self.root/'second').write_bytes(loop(b))
        _,s=self.drive(ENTER)
        self.assertEqual((s['launches'],s['exits'],s['failures'],s['delivered']),(2,2,0,1))

    def test_open_fifo_backpressure_and_private_contents(self):
        self.cat.write_text(self.catalog+self.second+self.file)
        a=client()
        a.call('ryz_ls_launch',a.put(b'paper\0')).check(2)
        b=client().call('ryz_ls_read',0,0).check(0)
        for i in range(8):
            target=f'paper:{i}'
            a.call('ryz_ls_open',a.put(target.encode()+b'\0')).check(2)
            take(b,target,b'')
        a.call('ryz_ls_open',a.put(b'paper:full\0')).check(0)
        a.call('ryz_ls_pin',0).check(1)
        (self.root/'first').write_bytes(loop(a))
        (self.root/'second').write_bytes(loop(b))
        _,s=self.drive(ENTER)
        self.assertEqual((s['delivered'],s['pins'],s['failures']),(8,2,0))

    def test_folder_filter_skips_ungranted_entries(self):
        root=self.root/'Library'
        root.mkdir()
        (root/'Z.txt').write_bytes(b'z')
        (root/'A.txt').write_bytes(b'a')
        (root/'.hidden').write_bytes(b'h')
        (root/'long').write_bytes(bytes(4096))
        (root/'linked').symlink_to('../body')
        (root/'folder').mkdir()
        self.cat.write_text(self.catalog+'folder\tWork\tLibrary\n')
        a=client()
        take(a,'Work/Z.txt',b'z')
        for name in (b'Work/linked',b'../body',b'body',b'Work/.hidden',b'Work/long',b'Work/../A.txt'):
            a.call('ryz_ls_open',a.put(name+b'\0')).check(0)
        (self.root/'first').write_bytes(loop(a))
        _,s=self.drive(KEY+ord('z'),ENTER)
        self.assertEqual((s['files'],s['reads'],s['failures']),(2,1,0))

    def test_shell_survives_fault_and_preserves_other_app(self):
        self.cat.write_text(self.catalog+self.second+self.file)
        (self.root/'first').write_bytes(b'not a valid image')
        raw,s=self.drive(*click(294,280),*click(240,280),FIND)
        self.assertEqual((s['failures'],s['launches'],s['exits']),(1,2,1))
        self.assertIn(b'\xff\x00\x00'*360,raw[-SIZE:])

    def test_no_changes_no_new_generation(self):
        _,s=self.drive(*([IDLE]*7))
        self.assertEqual((s['saved'],s['generation']),(1,1))
        before=self.state.read_bytes()
        self.assertEqual(self.drive(IDLE)[1]['saved'],0)
        self.assertEqual(self.state.read_bytes(),before)

    def test_invalid_newest_slot_recovers_old(self):
        self.drive(PIN,KEY+12)
        b=bytearray(self.state.read_bytes())
        b[15]^=1
        self.state.write_bytes(b)
        _,s=self.drive()
        self.assertEqual((s['restored'],s['theme'],s['stars'],s['generation']),(1,0,1,2))
        self.assertEqual(self.drive(KEY+12)[1]['generation'],3)

    def test_catalog_change_cannot_retarget_restore(self):
        self.drive(PIN,ENTER)
        self.cat.write_text(self.second+self.file)
        _,s=self.drive()
        self.assertEqual((s['launches'],s['restored'],s['stars']),(0,0,0))

    def test_reject_foreign_state_and_symlink(self):
        self.state.write_bytes(b'foreign')
        self.drive(want=65)
        self.assertEqual(self.state.read_bytes(),b'foreign')
        self.state.unlink()
        self.state.symlink_to('body')
        self.drive(want=65)
        self.assertEqual((self.root/'body').read_bytes(),b'draft')

    def test_writer_lock_and_durable_visible_frame(self):
        with subprocess.Popen(self.cmd(),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,cwd=self.root) as proc:
            try:
                self.assertEqual(len(proc.stdout.read(SIZE)),SIZE)
                self.assertEqual(self.state.stat().st_size,192)
                self.drive(want=65)
                proc.communicate(bytes(4),timeout=12)
                self.assertEqual(proc.returncode,0)
            finally:
                if proc.poll() is None:proc.kill()

    def test_duplicate_bundles_and_bad_grants(self):
        for c in (self.catalog*2,self.catalog+self.file*2,self.catalog+'file\t../escape\tbody\n',
                  self.catalog+'file\tbad.txt\tmissing\n',self.catalog.replace('txt,rtf','txt,,rtf'),
                  self.catalog+'\0',self.catalog+'bad\trow\n',self.file):
            self.cat.write_text(c)
            self.drive(want=65,state='-')
        self.assertFalse(self.state.exists())

    def test_drag_finder_and_unpin(self):
        raw,s=self.drive(*click(267,276,True),(2<<24)|(60<<12)|140,(2<<24)|(70<<12)|154,(5<<24)|(70<<12)|154)
        self.assertEqual(s['pins'],0)
        self.assertNotEqual(raw[:SIZE],raw[-SIZE:])
        _,s=self.drive()
        self.assertEqual((s['pins'],s['restored'],s['launches']),(0,1,0))
