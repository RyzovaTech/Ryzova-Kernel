# SPDX-License-Identifier: GPL-3.0-only
"""Full interpreter processes connected through private workspace pipes."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from test_tos1_m31_desktop import Session, Desk, APP, PROFILE, ROOT, dy
import compact_macos_m32_check as ref


def finish(a,*windows):
    a.fp(1).call('ryz_ws_step').check(0)
    for w in windows:
        a.msg(w,'close')
    return a.end().image()


def arm_sender():
    # An ARM64 PIE with chained fixups. Send to the AMD64 recipient before
    # rendezvous. The recipient checks the bytes and the broker-stamped ID.
    names = ['ryz_ws_open','ryz_ws_send','ryz_ws_step']
    code = [0xa9bf7bfd]
    def invoke(i,*args):
        code.extend(0xd2800000+(v<<5)+j for j,v in enumerate(args))
        code.extend([0x90000030,0xf9400210+(i<<10),0xd63f0200])
    invoke(0,160,120,0)
    code.extend([0x90000042,0xd2800063])  # x2 = __DATA, x3 = 3
    invoke(1,1,55)
    for _ in range(2):
        code.append(0x9e6703e0)  # fmov d0, xzr
        invoke(2)
    code.extend([0xa8c17bfd,0xd65f03c0])
    return dy.image(dy.words(*code),arm=True,data=b'arm',needs=[dy.SYSTEM,
        b'/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit'],
        imports=[(1,('_'+k).encode()) for k in names])


class Workspace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name)
        cls.display=cls.root/'display'
        root=ROOT/'ryzova/compat'
        subprocess.run(['cc','-std=c11','-O0','-Werror','-Wall','-Wextra','-pedantic',
            ROOT/'tests/fixtures/tos1_m31_display.c',ROOT/'sys/src/cmd/ryzgui/input.c',
            *(root/'macos'/(s+'.c') for s in 'm8_image m8_start m8_fma m8_heap'.split()),
            *(root/'windows'/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
            '-o',cls.display],check=True)

    def launch(self,*images,events=(0,),size=(160,120),want=0,options=None):
        paths=[]
        for i,data in enumerate(images):
            app=self.root/f'app{i+1}'
            app.write_bytes(data)
            paths.append(app)
        if options is None:
            options=['--demand','2','--workspace',*map(str,size)]
        mode='--capture' if isinstance(events,bytes) else '--stream'
        raw=events if isinstance(events,bytes) else struct.pack('<%dI'%len(events),*events)
        p=subprocess.run([self.display,mode,*options,*paths,*(['--','probe'] if options==PROFILE else [])],input=raw,capture_output=True,timeout=20)
        self.assertEqual(p.returncode,want,p.stderr.decode(errors='replace')[-1200:])
        if want:
            return p.stdout,{}
        lines=[s for s in p.stderr.splitlines() if s.startswith(b'M32_WORKSPACE ')]
        self.assertEqual(len(lines),1)
        stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',lines[0].decode())}
        self.assertEqual((stats['ok'],stats['clients']),(1,len(images)))
        return p.stdout,stats

    def test_native_capture_fixture(self):
        apps=[ref.scene(Desk,n).image() for n in (1,2)]
        data,s=self.launch(*apps,events=ref.KEYS,size=(192,128))
        self.assertEqual(data,ref.frame(True))
        self.assertEqual([s[k] for k in ('frames','routed','raises','names','sent','received',
            'revision','writes','reads','layer_bytes','display_bytes')],[4,3,1,1,2,2,3,2,2,196608,79092])

    def test_exact_z_order_and_delta(self):
        apps=[ref.scene(Desk,n).image() for n in (1,2)]
        down=(2<<24)|(100<<12)|25
        data,_=self.launch(*apps,size=(192,128),events=(down,down+(3<<24),(1<<24)|118,0))
        self.assertEqual(data,ref.frame(False)+ref.frame(True)*3)

    def test_four_process_visibility_and_lifetime(self):
        apps=[]
        for i in range(1,5):
            a=Session(9,5).call('ryz_ws_apps').check(15)
            a.window(1,2,(0,0,9,5)).nscolor(2,['red','blue','green','white'][i-1])
            a.call('ryz_ws_frontmost').check(4)
            a.step()
            if i==1:
                a.call('ryz_ws_hide',4).check(1).call('ryz_ws_frontmost').check(3)
            a.step()
            if i==1:
                a.call('ryz_ws_activate',2).check(1)
            apps.append(finish(a,1))
        raw,s=self.launch(*apps,size=(9,5),events=(0x06001001,0x06001001,0))
        header=b'P6\n9 5\n255\n'
        self.assertEqual(raw,b''.join(header+bytes.fromhex(k)*45 for k in ('ffffff','00ff00','0000ff')))
        self.assertEqual(s['raises'],1)

    def test_amd64_and_arm64_exchange(self):
        a=Session().step()
        ref.receive(a,2,55,1,b'arm')
        _,s=self.launch(finish(a),arm_sender(),events=(0x06001001,0))
        self.assertEqual((s['sent'],s['received']),(1,1))

    def test_bounded_fifo_and_nonconsuming_size_query(self):
        a=Session()
        b=Session()
        for i in range(8):
            payload=bytes([i])*(4095 if i==7 else 12)
            a.call('ryz_ws_send',2,100+i,a.put(payload),len(payload)).check(1)
            b.call('ryz_ws_receive',b.base+720,b.base+740,1).check(len(payload))
            addr=b.put(bytes(12+len(payload)))
            expected=b.put(struct.pack('<III',1,100+i,i+1)+payload)
            b.call('ryz_ws_receive',addr,addr+12,len(payload)).check(len(payload))
            b.call('memcmp',addr,expected,len(payload)+12).check(0)
        a.call('ryz_ws_send',2,77,a.put(b'!'),1).check(0)
        b.call('ryz_ws_receive',0,0,0).check(0)
        _,s=self.launch(finish(a),finish(b))
        self.assertEqual((s['sent'],s['received']),(8,8))

    def test_service_lookup_name_conflict_and_isolation(self):
        for _ in range(2):
            a=Session()
            k=a.put(b'org.example.notes\0')
            a.call('ryz_ws_lookup',k).check(0).call('ryz_ws_publish',k).check(1)
            a.call('ryz_ws_publish',k).check(1)
            a.call('ryz_ws_publish',a.put(b'alias\0')).check(0)
            b=Session()
            k=b.put(b'org.example.notes\0')
            b.call('ryz_ws_lookup',k).check(1).call('ryz_ws_publish',k).check(0)
            b.call('ryz_ws_publish',b.put(b'bad/name\0')).check(0)
            _,s=self.launch(finish(a),finish(b))
            self.assertEqual(s['names'],1)

    def test_owner_exit_removes_name_keeps_pasteboard(self):
        a=Session().msg('NSPasteboard','generalPasteboard').stow(1).constant(2,'NSPasteboardTypeString')
        a.msg(1,'changeCount').check(0).string(3,ref.TEXT).msg(1,'setString:forType:',3,2).check(1)
        a.call('ryz_ws_publish',a.put(b'edit\0')).check(1).step().drop(3).end()
        b=Session().msg('NSPasteboard','generalPasteboard').stow(1).constant(2,'NSPasteboardTypeString')
        b.step().call('ryz_ws_apps').check(2).call('ryz_ws_lookup',b.put(b'edit\0')).check(0)
        b.call('ryz_ws_send',1,1,b.put(b'x'),1).check(0)
        b.string(3,ref.TEXT).msg(1,'stringForType:',2).stow(4).msg(4,'isEqual:',3).check(1)
        b.msg(1,'clearContents').check(2).msg(1,'stringForType:',2).check(0).drop(3)
        _,s=self.launch(a.image(),finish(b),events=(0x06001001,0))
        self.assertEqual(s['revision'],2)

    def test_focused_keyboard_and_pointer_capture(self):
        images=[]
        for i in range(2):
            a=Session().window(1,2,(i*80,0,80,100))
            a.view(3,2,(1,1,77,30),'NSTextField').msg(1,'makeFirstResponder:',3)
            a.view(4,2,(1,44,77,36),'NSButton').msg(4,'setButtonType:',(3,))
            for _ in range(5):a.step()
            a.msg(4,'state').check(1-i)
            a.msg(3,'stringValue').stow(5).string(6,'B' if i else '').msg(5,'isEqual:',6).check(1)
            a.msg(APP,'isActive').check(1-i)
            images.append(finish(a.drop(3,4,6),1))
        down=(2<<24)|(60<<12)
        events=((1<<24)|66,down+36,down+130,down+36,down+(3<<24)+36,0)
        _,s=self.launch(*images,events=events)
        self.assertEqual((s['routed'],s['raises']),(5,1))

    def test_application_activation_and_hidden_state(self):
        a=Session().msg(APP,'activateIgnoringOtherApps:',(1,)).msg(APP,'isActive').check(1)
        a.msg(APP,'hide:',(0,)).msg(APP,'isHidden').check(1).msg(APP,'isActive').check(0)
        b=Session().msg(APP,'isActive').check(1).call('ryz_ws_activate',1).check(1)
        b.msg(APP,'isActive').check(0)
        self.launch(finish(a),finish(b))

    def test_reject_unknown_and_overlong_messages(self):
        a=Session()
        for args in [(0,1,1),(1,1,1),(3,1,1),(2,0,1),(2,1,0),(2,1,4096)]:
            a.call('ryz_ws_send',args[0],args[1],a.base,args[2]).check(0)
        a.call('ryz_ws_hide',3).check(0).call('ryz_ws_activate',7).check(0)
        _,s=self.launch(finish(a),finish(Session()))
        self.assertEqual(s['sent'],0)

    def test_alpha_only_damage_reveals_lower_layer(self):
        # The top client sees white on its own white backdrop in every
        # frame. Only the alpha mask changes as the 2 x 2 window hides and returns.
        a=Session(5,2).window(1,2,(0,0,5,2)).nscolor(2,'blue').step().step()
        b=Session(5,2,0xffffff).window(1,2,(0,0,2,2)).nscolor(2,'white').step()
        b.msg(1,'orderOut:',(0,)).step()
        b.msg(1,'makeKeyAndOrderFront:',(0,))
        raw,s=self.launch(finish(a,1),finish(b,1),size=(5,2),events=(0x06001001,0x06001001,0))
        h=b'P6\n5 2\n255\n'
        blue=bytes.fromhex('0000ff')
        front=h+(bytes([255])*6+blue*3)*2
        self.assertEqual(raw,front+h+blue*10+front)
        self.assertEqual(s['layer_bytes'],2*5*2*4+2*2*2*4)

    def test_profile_restrictions(self):
        a=finish(Session())
        for args in [[],[a],[a]*5]:
            self.launch(*args,want=64)
        for mem,w,h in [('65','3','3'),('4','0','1'),('4','1025','12'),('4','12','801')]:
            self.launch(a,a,options=['--demand',mem,'--workspace',w,h],want=64)
        for sym in ['ryz_ws_publish','ryz_ws_apps']:
            self.launch(Desk().call(sym).image(),options=PROFILE,want=65)

    def test_failed_worker_stops_peer(self):
        good=finish(Session())
        for bad in (b'not a Mach-O',finish(Session(151,99)),Session().end().image(),
                    finish(Session().call('ryz_ws_receive',0,1,40)),
                    finish(Session().call('ryz_ws_send',2,1,1,40))):
            self.assertEqual(self.launch(bad,good,want=65)[0],b'')
            self.assertEqual(self.launch(good,bad,want=65)[0],b'')
