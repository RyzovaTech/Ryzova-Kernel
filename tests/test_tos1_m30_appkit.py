# SPDX-License-Identifier: GPL-3.0-only
"""Exercise AppKit from Mach-O guests, including callback re-entry and actual pixels."""
import json
import os
from pathlib import Path
import struct
import unittest

import test_tos1_m14_dyld as dy
import test_tos1_m29_animation as ca
from test_tos1_m20_demand import DemandFixture
import compact_macos_m30_check as ref

KIT = b'/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit'
PROFILE = ca.PROFILE + ['--appkit']
APP = 110


class Desk(ca.Stage):
    def image(self):
        def provider(k):
            if k.startswith((b'_CA', b'_kCA', b'_OBJC_CLASS_$_CA')):
                return ca.QC
            if k.startswith((b'_CGImageSource', b'_CGImageDestination')):
                return b'/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO'
            if k.startswith(b'_CG'):
                return ca.cg.CG
            if k.startswith((b'_CT', b'_kCT')):
                return ca.ct.CT
            if k.startswith((b'_CF', b'_kCF')) or k == b'_OBJC_CLASS_$_NSNumber':
                return ca.CF
            if k.startswith((b'_objc_', b'_sel_', b'_object_', b'_class_')):
                return ca.OBJC
            if k.startswith((b'_OBJC_CLASS_$_NS', b'_NSApp', b'_NSPasteboardTypeString', b'_NSPasteboardTypeRTF')):
                return KIT
            return dy.SYSTEM

        needs = [KIT]
        imports = []
        for _, name in self.imports:
            owner = provider(name)
            if owner not in needs:
                needs.append(owner)
            imports.append((needs.index(owner)+1, name))
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', needs=needs,
                        imports=imports, data=self.data, segment_size=self.segment,
                        large=max(0, (len(self.data)-self.segment+4095)//4096)*4096)

    def app(self):
        return self.begin().msg('NSApplication','sharedApplication').stow(APP)

    def window(self, slot, root, frame, style=0):
        self.arg(7,'NSWindow').call('objc_alloc').stow(slot).stack(*frame)
        self.code.extend(b'\x45\x31\xc0')
        self.msg(slot,'initWithContentRect:styleMask:backing:defer:',(style,),(2,))
        self.code.extend(b'\x48\x83\xc4\x20')
        return self.msg(slot,'contentView').stow(root).msg(slot,'makeKeyAndOrderFront:',(0,))

    def view(self, slot, parent, frame, cls='NSView'):
        self.arg(7,cls).call('objc_alloc').stow(slot).stack(*frame).msg(slot,'initWithFrame:')
        self.code.extend(b'\x48\x83\xc4\x20')
        if parent is not None:
            self.msg(parent,'addSubview:',slot)
        return self

    def nscolor(self, slot, name, prop='Background'):
        return self.msg('NSColor',name+'Color').stow(100).msg(slot,'set'+prop+'Color:',100)

    def post(self, kind, x=0, y=0, ch=0, flags=0):
        return self.fp(x,y).call('ryz_ui_post',kind,ch,flags)

    def key(self, c, flags=0):
        return self.post(10,ch=ord(c),flags=flags)

    def same(self, slot):
        self.rip(b'\x48\x3b\x05',self.base+8*slot)
        self.code.extend(b'\x74\x07\xb8\x62\0\0\0\x5d\xc3')
        return self

    def present(self, time=0):
        return ca.load(self.fp(time)).call('ryz_ui_present',None)


class AppKit(DemandFixture):
    def guest(self, app, reason='ok', profile=PROFILE):
        out,s = ca.cg.Graphics.guest(self,app,reason,profile)
        if reason == 'ok':
            for k in ('ca_depth','ca_windows','ca_live','text_left','ui_windows','ui_views','ui_pending'):
                self.assertEqual(s[k],0,k)
        return out,s

    def test_framework_admission(self):
        self.guest(dy.image(b'\xc3',needs=[KIT]),'unsupported-framework',ca.PROFILE)
        for path in (KIT.replace(b'/C/',b'/Z/'), b'@rpath/AppKit.framework/AppKit'):
            self.guest(dy.image(b'\xc3',needs=[path]),'unsupported-framework')
        for lib,name in [(KIT,b'_OBJC_CLASS_$_NSWorkspace'),(ca.CF,b'_OBJC_CLASS_$_NSWindow'),
                         (KIT,b'_ryz_ui_post'),(dy.SYSTEM,b'_NSApplicationMain')]:
            self.guest(dy.image(b'\xc3',needs=[lib],imports=[(1,name)]),'unresolved-symbol')
        self.guest(dy.image(b'\xc3',needs=[KIT.replace(b'/Versions/C',b'')]))

    def test_view_geometry_contract(self):
        a = Desk().begin().view(1,None,(0,0,80,40)).view(2,1,(8,6,20,12))
        a.msg(2,'setAutoresizingMask:',(2,)).fp(96,40).msg(1,'setFrameSize:')
        a.msg(2,'superview').same(1).fp(10,8).msg(1,'hitTest:').same(2)
        a.rect_out(2).fp(10,8).msg(2,'convertPoint:fromView:',1).doubles(2)
        out,s = self.guest(a.msg(2,'removeFromSuperview').drop(2,1).end())
        self.assertEqual(out,ref.OUTPUT)
        ref.check_stats('x86_64',s)

    def test_screen_order_and_lifetime(self):
        a = Desk(8192).start(4,2,ptr=0).app().constant(11,'NSApp').same(APP)
        a.msg(11,'isRunning').check(0).window(1,2,(0,0,4,2)).nscolor(2,'red')
        a.window(3,4,(1,0,2,1)).nscolor(4,'blue').msg(APP,'keyWindow').same(3)
        a.present().read(32).present().check(0)
        a.msg(3,'miniaturize:',(0,)).msg(APP,'keyWindow').same(1).present().read(32)
        a.msg(3,'deminiaturize:',(0,)).msg(APP,'hide:',(0,)).msg(1,'isVisible').check(0)
        a.msg(APP,'unhide:',(0,)).msg(3,'isKeyWindow').check(1)
        a.msg(3,'close').msg(1,'close').present().read(32)
        out,s = self.guest(a.end().done())
        self.assertEqual(out, ca.RED*5+ca.BLUE*2+ca.RED*9+ca.CLEAR*8)
        self.assertEqual(s['ca_presents'],4)

    def test_controls_editing_and_dirty_paint(self):
        a = Desk(8192).app().start(120,110,ptr=0).window(1,2,(4,4,110,74),7)
        a.view(3,2,(5,5,92,24),'NSTextField').view(4,2,(5,39,92,24),'NSButton')
        a.msg(4,'setButtonType:',(3,)).string(5,'Apply').msg(4,'setTitle:',5)
        a.present().read(52800).present().check(0)
        a.post(1,19,16).post(2,19,16)
        for c in 'අa🙂\uf702\bX':
            a.key(c)
        a.key('\t').key(' ').msg(APP,'run').msg(4,'state').check(1)
        a.msg(1,'firstResponder').same(4).msg(3,'stringValue').stow(6)
        a.string(7,'අX🙂').msg(6,'isEqual:',7).check(1)
        a.msg(3,'needsDisplay').check(1).present().read(52800).msg(3,'needsDisplay').check(0)
        out,s = self.guest(a.drop(3,4,5,7).msg(1,'close').end().done())
        self.assertNotEqual(out[:52800],out[52800:])
        self.assertEqual((s['ui_paints'],s['ui_events']),(5,10))

    def test_capture_drag_and_slider(self):
        a = Desk(8192).app().window(1,2,(10,20,140,80),7)
        a.view(3,2,(4,10,108,20),'NSSlider')
        a.post(1,22,40).post(6,180,40).post(2,91,40).call('ryz_ui_pump')
        a.msg(3,'doubleValue').doubles(1)
        a.post(1,90,112).post(6,200,144).post(2,192,150).msg(APP,'run').rect_out(1)
        out,s = self.guest(a.drop(3).msg(1,'close').end())
        self.assertEqual(struct.unpack('<5d',out),(.75,112,58,140,108))
        self.assertEqual(s['ui_events'],6)

    def test_tree_ownership_transform_and_hit(self):
        a = Desk(8192).app().view(1,None,(0,0,80,80)).view(2,1,(4,8,40,40))
        a.view(3,1,(8,8,28,28)).fp(10,10).msg(1,'hitTest:').same(3)
        a.msg(3,'setHidden:',(1,)).fp(10,10).msg(1,'hitTest:').same(2)
        a.stack(1,2,20,20).msg(2,'setBounds:')
        a.code.extend(b'\x48\x83\xc4\x20')
        a.fp(8,16).msg(2,'convertPoint:fromView:',1).doubles(2)
        a.msg(2,'setTag:',(55,)).msg(3,'addSubview:',2).msg(1,'viewWithTag:',(55,)).same(2)
        a.drop(1,3).msg(2,'superview').check(0).drop(2)
        out,_ = self.guest(a.end())
        self.assertEqual(struct.unpack('<2d',out),(3,6))

    def test_action_imp_and_resume(self):
        a = Desk(8192).app().window(1,2,(0,0,80,32)).view(3,2,(4,4,64,24),'NSButton')
        a.call('objc_allocateClassPair',0,a.put(b'Controller\0'),0).stow(4)
        a.sel('clicked:').stow(5).arg(7,4).arg(6,5)
        offset = len(a.code)+2
        a.arg(2,(0,)).arg(1,(a.put(b'v@:@\0'),)).call('class_addMethod').check(1)
        a.arg(7,4).call('objc_registerClassPair').arg(7,4).arg(6,(0,)).call('class_createInstance').stow(6)
        a.msg(3,'setTarget:',6).msg(3,'setAction:',5)
        a.post(1,20,12).post(2,20,12).key(' ').key('\x1b').msg(APP,'run')
        a.msg(1,'firstResponder').same(1).msg(3,'state').check(1)
        a.arg(7,6).call('object_dispose').drop(3).msg(1,'close').end()
        a.code.extend(b'\x31\xc0\x5d\xc3')
        struct.pack_into('<Q',a.code,offset,(1<<32)+dy.ENTRY+len(a.code))
        # IMP receives sender in rdx, calls back into AppKit, and returns to the pump.
        a.code.extend(b'\x55\x48\x89\xd0')
        a.stow(7).msg(7,'setState:',(1,))
        a.code.extend(b'\x5d\xc3')
        _,s = self.guest(a)
        self.assertEqual((s['ui_actions'],s['ui_callbacks'],s['ui_events']),(2,2,4))

    def test_filtered_queue_stop_and_resume(self):
        a = Desk(8192).app().window(1,2,(0,0,80,32)).view(3,2,(4,4,64,24),'NSButton')
        a.sel('stop:').stow(4).msg(3,'setAction:',4)
        a.post(5,3,6).post(1,20,12).post(2,20,12).key('A',0x20000)
        a.code.extend(b'\x45\x31\xc0\x49\xb9'+struct.pack('<Q',1))
        a.msg(APP,'nextEventMatchingMask:untilDate:inMode:dequeue:',(1<<10,),(0,)).stow(5)
        a.msg(5,'type').check(10).msg(5,'modifierFlags').check(0x20000)
        a.msg(APP,'postEvent:atStart:',5,(0,)).msg(APP,'run')
        a.msg(APP,'isRunning').check(0).msg(APP,'currentEvent').check(0)
        a.call('NSApplicationMain',0,0).check(0)
        _,s = self.guest(a.drop(3).msg(1,'close').end())
        self.assertEqual((s['ui_actions'],s['ui_posted'],s['ui_events']),(1,5,4))

    def test_fail_closed(self):
        for a in (Desk().app().post(10,ch=0xd800), Desk().app().post(7),
                  Desk().view(1,None,(0,0,-1,2)),
                  Desk().new(1,'NSView').new(2,'NSView').msg(1,'addSubview:',2).msg(2,'addSubview:',1),
                  Desk().new(1,'NSView').msg(1,'missingMethod'),
                  Desk().app().window(1,2,(0,0,40,20)).msg(1,'makeFirstResponder:',(42,)).check(0)
                        .msg(1,'setContentView:',1)):
            self.guest(a,'appkit-service')
        a=Desk(8192).app()
        for i in range(33):
            a.post(5,i,i)
        self.guest(a,'appkit-service')

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES') and
                         (Path(os.getenv('MAC_M8_REFERENCES',''))/'macos-m8-jq-arm64'/'view30').exists(),
                         'M30 Mac reference pair required')
    def test_mac_view_images(self):
        for arch in ref.CPUS:
            directory = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            receipt = json.loads((directory/'reference.json').read_text())
            app = ref.verify(arch,directory,receipt['paged_appkit'])
            out,s = self.guest(app)
            self.assertEqual(out,ref.OUTPUT)
            ref.check_stats(arch,s)
