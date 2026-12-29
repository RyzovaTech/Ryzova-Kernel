# SPDX-License-Identifier: GPL-3.0-only
"""Run actual paged guests with private screens, HID and the ryzgui receiver."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m30_appkit import Desk, APP, KIT, ca, PROFILE as PREVIOUS
import compact_macos_m31_check as ref

PROFILE=PREVIOUS+['--desktop']
ROOT=Path(__file__).resolve().parents[1]


class Session(Desk):
    def __init__(self,w=160,h=120,bg=0x123456):
        super().__init__(16384)
        self.app().call('ryz_ws_open',w,h,bg).check(1)
        self.w,self.h=w,h

    def step(self,t=0):
        return self.fp(t).call('ryz_ws_step').check(1)

    def pixels(self,pad=0):
        stride=4*self.w+pad
        count=stride*self.h
        addr=self.put(b'\xdd'*count)
        return self.call('ryz_ws_read',addr,stride,count).check(4*self.w*self.h).call('write',1,addr,count)

    def damage(self):
        return self.call('ryz_ws_damage',self.base+640).call('write',1,self.base+640,16)

    def report(self,dev,data,us):
        return self.call('ryz_ws_hid',dev,self.put(bytes(data)),len(data),us)

    def keyboard(self,us,*codes,mods=0):
        return self.report(1,bytes([mods,0,*codes]).ljust(8,b'\0'),us)

    def mouse(self,us,b,dx=0,dy=0,wheel=0):
        return self.report(2,struct.pack('<Bbbb',b,dx,dy,wheel),us)

    def take(self,kind,slot=90):
        self.code.extend(b'\x45\x31\xc0\x49\xb9'+struct.pack('<Q',1))
        return self.msg(APP,'nextEventMatchingMask:untilDate:inMode:dequeue:',(1<<kind,),(0,)).stow(slot)


def build_display(program):
    root=ROOT/'ryzova/compat'
    subprocess.run(['cc','-std=c11','-O0','-Werror','-Wall','-Wextra','-pedantic',
                    ROOT/'tests/fixtures/tos1_m31_display.c',ROOT/'sys/src/cmd/ryzgui/input.c',
                    *(root/'macos'/(s+'.c') for s in 'm8_image m8_start m8_fma m8_heap'.split()),
                    *(root/'windows'/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
                    '-o',program],check=True)


class Desktop(DemandFixture):
    def guest(self,a,reason='ok',profile=PROFILE):
        out,s=ca.cg.Graphics.guest(self,a,reason,profile)
        if reason=='ok':
            for k in ('ui_windows','ui_views','ui_pending','ca_windows','ca_live','text_left','ws_native'):
                self.assertEqual(s[k],0,k)
        return out,s

    def test_profile_and_providers(self):
        for provider,symbol in [(KIT,b'_CGMainDisplayID'),(ca.cg.CG,b'_ryz_ws_step'),
                                (dy.SYSTEM,b'_CGEventPost'),(ca.OBJC,b'_OBJC_CLASS_$_NSScreen')]:
            self.guest(dy.image(b'\xc3',needs=[provider],imports=[(1,symbol)]),'unresolved-symbol')
        self.guest(Desk().call('ryz_ws_open',32,32,0),'unresolved-symbol',PREVIOUS)
        self.guest(Desk().call('CGMainDisplayID'),'unresolved-symbol',PREVIOUS)
        self.guest(dy.image(b'\xc3',needs=[dy.SYSTEM],imports=[(1,b'_ryz_ws_open')]))

    def test_screen_geometry_and_cursor_nesting(self):
        a=Session(247,147).call('CGMainDisplayID').check(1)
        a.call('CGDisplayPixelsWide',1).check(247).call('CGDisplayPixelsHigh',1).check(147)
        a.call('CGDisplayIsMain',2).check(0).call('CGDisplayIsOnline',1).check(1)
        a.call('CGGetActiveDisplayList',1,a.base+560,a.base+564).check(0).call('write',1,a.base+560,8)
        a.call('CGDisplayBounds',a.base+608,1).call('write',1,a.base+608,32)
        a.msg('NSScreen','mainScreen').stow(5).rect_out(5)
        a.msg(5,'backingScaleFactor').doubles(1).call('ryz_ws_cursor',1)
        a.call('CGDisplayHideCursor',1).call('CGDisplayHideCursor',1).call('CGDisplayShowCursor',1)
        a.call('CGCursorIsVisible').check(0).call('CGDisplayShowCursor',1).call('CGCursorIsVisible').check(1)
        a.fp(24,40).call('CGWarpMouseCursorPosition').msg('NSEvent','mouseLocation').doubles(2)
        out,_=self.guest(a.end())
        self.assertEqual(struct.unpack('<2I11d',out),(1,1,0,0,247,147,0,0,247,147,1,24,106))

    def test_delta_and_padded_readback(self):
        a=Session(6,3).step().damage().step().damage().window(1,2,(2,0,2,1)).nscolor(2,'red')
        a.step().damage().pixels(3).msg(1,'close').step().damage()
        out,s=self.guest(a.end())
        bg=bytes.fromhex('123456ff')
        pad=b'\xdd'*3
        self.assertEqual(struct.unpack('<12I',out[:48]),(0,0,6,3,0,0,0,0,2,2,2,1))
        self.assertEqual(out[48:-16],(bg*6+pad)*2+bg*2+ca.RED*2+bg*2+pad)
        self.assertEqual(struct.unpack('<4I',out[-16:]),(2,2,2,1))
        self.assertEqual((s['ws_frames'],s['ws_skips'],s['ws_changed']),(4,1,22))

    def test_spaces_order_and_keyboard_focus(self):
        a=Session(4,2).window(1,2,(0,0,4,2)).nscolor(2,'blue').window(3,4,(0,0,4,2)).nscolor(4,'red')
        a.arg(7,3).arg(6,(2,)).call('ryz_ws_move').check(1).msg(APP,'keyWindow').same(1)
        a.msg(3,'isOnActiveSpace').check(0).msg(3,'isVisible').check(0).step().pixels()
        a.call('ryz_ws_space',2).msg(APP,'keyWindow').same(3).step().pixels()
        a.call('ryz_ws_space',3).msg(APP,'keyWindow').check(0)
        a.call('ryz_ws_space',1).msg(APP,'keyWindow').same(1)
        a.fp(1,1).call('ryz_ws_window_at').check(1)
        out,s=self.guest(a.msg(3,'close').msg(1,'close').end())
        self.assertEqual(out,ca.BLUE*8+ca.RED*8)
        self.assertEqual(s['ws_spaces'],3)

    def test_tile_zoom_restore(self):
        a=Session(301,200).window(1,2,(11,15,100,65),7)
        for mode in (1,2):
            a.arg(7,1).arg(6,(mode,)).call('ryz_ws_tile').rect_out(1)
        a.msg(1,'zoom:',(0,)).msg(1,'isZoomed').check(1).rect_out(1)
        a.msg(1,'zoom:',(0,)).rect_out(1).msg(1,'close')
        out,_=self.guest(a.end())
        self.assertEqual(struct.unpack('<16d',out),(0,0,150,200,150,0,151,200,0,0,301,200,11,15,100,93))

    def test_hid_keyboard_rollover_and_repeat(self):
        a=Session().window(1,2,(0,0,156,100)).view(3,2,(8,8,80,36),'NSTextField')
        a.msg(1,'makeFirstResponder:',3).check(1)
        a.keyboard(1,4,mods=2).keyboard(2,4,mods=2).check(0).keyboard(3).keyboard(4,5,6)
        a.keyboard(5).keyboard(6,80).keyboard(7).keyboard(8,30,mods=2).keyboard(9)
        a.msg(APP,'run').msg(3,'stringValue').stow(5).string(6,'Ab!c').msg(5,'isEqual:',6).check(1)
        a.keyboard(125000,20).take(10).msg(90,'keyCode').check(12).msg(90,'timestamp').doubles(1)
        out,s=self.guest(a.drop(3,6).msg(1,'close').end())
        self.assertEqual(struct.unpack('<d',out),(.125,))
        self.assertEqual((s['ws_hid'],s['ws_events']),(10,15))

    def test_mouse_capture_and_event_coalescing(self):
        a=Session().window(1,2,(0,0,160,120)).view(3,2,(50,36,72,50),'NSButton')
        a.msg(3,'setButtonType:',(3,)).mouse(1,0,3,1).mouse(2,0,4,-1)
        a.mouse(3,1).mouse(4,1,100,0).mouse(5,1,-74,0).mouse(6,0).mouse(7,0,0,0,-3)
        a.take(22).msg(90,'scrollingDeltaY').doubles(1).msg(APP,'run')
        a.msg(3,'state').check(1).msg('NSEvent','pressedMouseButtons').check(0)
        out,s=self.guest(a.drop(3).msg(1,'close').end())
        self.assertEqual(struct.unpack('<d',out),(-3,))
        self.assertEqual((s['ws_events'],s['ws_merged'],s['ui_events']),(7,1,5))

    def test_quartz_private_post(self):
        a=Session().window(1,2,(0,0,160,120)).view(3,2,(4,6,94,32),'NSTextField')
        for kind in (1,2):
            a.fp(10,99).call('CGEventCreateMouseEvent',0,kind,0).stow(9)
            a.arg(6,9).call('CGEventPost',0).drop(9)
        a.call('CGEventCreateKeyboardEvent',0,12,1).stow(9)
        a.arg(7,9).arg(6,(0x20000,)).call('CGEventSetFlags')
        a.arg(6,9).call('CGEventPost',0).drop(9).msg(APP,'run')
        a.msg(3,'stringValue').stow(4).string(5,'Q').msg(4,'isEqual:',5).check(1)
        _,s=self.guest(a.drop(5,3).msg(1,'close').end())
        self.assertEqual(s['ui_events'],3)

    def test_event_probe(self):
        a=Desk().call('CGEventCreateKeyboardEvent',0,12,1).stow(1)
        a.arg(7,1).arg(6,(1<<17,)).call('CGEventSetFlags')
        a.arg(7,1).call('CGEventCreateCopy').stow(2).arg(7,1).arg(6,(0,)).call('CGEventSetFlags')
        a.fp(17,29).call('CGEventCreateMouseEvent',0,1,0).stow(3)
        a.arg(7,2).call('CGEventGetType').stow(4)
        a.arg(7,2).arg(6,(9,)).call('CGEventGetIntegerValueField').stow(5)
        a.arg(7,2).call('CGEventGetFlags').stow(6).arg(7,3).call('CGEventGetType').stow(7)
        a.call('write',1,a.base+32,32).arg(7,3).call('CGEventGetLocation').doubles(2)
        out,s=self.guest(a.drop(1,2,3))
        self.assertEqual(out,ref.OUTPUT)
        ref.check_stats('x86_64',s)

    def test_suspend_resume_and_cursor(self):
        a=Session(20,20).window(1,2,(0,0,20,20)).nscolor(2,'blue').step().pixels()
        a.call('ryz_ws_cursor',1).step().pixels().keyboard(12,4).call('ryz_ws_suspend',1)
        a.step().pixels().call('ryz_ws_suspend',0).msg(APP,'keyWindow').same(1)
        a.call('ryz_ws_cursor',0).step().pixels()
        out,s=self.guest(a.msg(1,'close').end())
        self.assertNotEqual(out[:1600],out[1600:3200])
        self.assertEqual(out[3200:],bytes.fromhex('101620ff')*400+ca.BLUE*400)
        self.assertEqual(s['ui_events'],0)

    def test_reject_invalid_reports_and_spans(self):
        for a in (Session().report(1,[1,0],1),Session().report(2,[7,1,1],1),
                  Session().keyboard(1,4,4),Session().keyboard(1,1),Session().mouse(2,0).keyboard(1),
                  Session().step(2).step(1),Session().step().call('ryz_ws_read',0,640,100),
                  Session().call('ryz_ws_space',5),Session().call('ryz_ws_open',32,32,0),
                  Desk().call('ryz_ws_open',1025,768,0),Desk().call('ryz_ws_step'),
                  Session().call('ryz_ws_input',0x0100d800),Session().call('ryz_ws_input',0x02ffffff)):
            self.guest(a,'desktop-service')

    def test_display_wire_atomicity(self):
        program=self.root/"wire"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-pedantic",
                        ROOT/"tests/fixtures/tos1_m31_wire.c","-o",program],check=True)
        subprocess.run([program],check=True,timeout=10)

    def test_private_display_roundtrip(self):
        program=self.root/'display'
        build_display(program)
        app=self.root/'scene'
        app.write_bytes(ref.scene(Desk).image())
        p=subprocess.run([program,'--capture',*PROFILE,app,'--','test'],input=ref.KEYS,
                         capture_output=True,timeout=15,check=True)
        self.assertEqual(p.stdout,ref.frame(True))
        s=fields(p.stderr)
        self.assertEqual((s['ws_native'],s['ws_frames'],s['ws_packets'],s['ws_skips'],s['ws_closed']),
                         (1,3,4,1,1))
        self.assertEqual(s['ws_bytes'],79056)
        mouse=(2<<24)|(100<<12)|25
        p=subprocess.run([program,'--stream',*PROFILE,app,'--','test'],
                         input=struct.pack('<3I',mouse,mouse+(3<<24),0),capture_output=True,timeout=15,check=True)
        self.assertEqual(p.stdout,ref.frame(False)+ref.frame(True)*2)
        for args in (PREVIOUS,PROFILE+['--stdin']):
            p=subprocess.run([program,'--capture',*args,app,'--','test'],input=b'',capture_output=True)
            self.assertEqual(p.returncode,64)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES') and
                         (Path(os.getenv('MAC_M8_REFERENCES',''))/'macos-m8-jq-arm64'/'event31').exists(),
                         'M31 Mac reference pair required')
    def test_mac_quartz_events(self):
        for arch in ref.CPUS:
            directory=Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            receipt=json.loads((directory/'reference.json').read_text())
            app=ref.verify(arch,directory,receipt['paged_desktop'])
            out,s=self.guest(app)
            self.assertEqual(out,ref.OUTPUT)
            ref.check_stats(arch,s)
