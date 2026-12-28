# SPDX-License-Identifier: GPL-3.0-only
"""Mach-O guests exercise Objective-C calls, Core Animation time and RGBA output."""
import json
import os
from pathlib import Path
import struct
import unittest

import compact_macos_m29_check as ref

import test_tos1_m14_dyld as dy
import test_tos1_m27_graphics as cg
import test_tos1_m28_text as ct
from test_tos1_m20_demand import DemandFixture
from test_tos1_m24_ipc import load
from test_tos1_m26_foundation import CF, OBJC, UTF8

QC = b'/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore'
PROFILE = ct.PROFILE + ['--animation']
RED, BLUE, GREEN, CLEAR = (bytes.fromhex(k) for k in ('ff0000ff','0000ffff','00ff00ff','00000000'))
TX = 'CATransaction'


class Stage(cg.Canvas):
    """x86_64 guest with writable handle slots, direct class binds and registered selectors."""
    def __init__(self, segment=4096):
        super().__init__(bytes(1024))
        self.segment = segment
        self.base = (1 << 32)+2*segment
        self.names = {}

    def image(self):
        def provider(k):
            if k.startswith((b'_CA', b'_kCA', b'_OBJC_CLASS_$_CA')):
                return 1
            if k.startswith(b'_CG'):
                return 2
            if k.startswith((b'_CF', b'_kCF', b'_OBJC_CLASS_$_NS')):
                return 3
            if k.startswith((b'_objc_', b'_sel_', b'_object_')):
                return 4
            return 5
        imports = [(provider(k), k) for _, k in self.imports]
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', needs=[QC,cg.CG,CF,OBJC,dy.SYSTEM],
                        imports=imports, data=self.data, segment_size=self.segment,
                        large=max(0, (len(self.data)-self.segment+4095)//4096)*4096)

    def put(self, b):
        addr = self.base+len(self.data)
        self.data += b
        return addr

    def rip(self, op, addr):
        self.code.extend(op)
        self.code.extend(struct.pack('<i', addr-(1 << 32)-dy.ENTRY-len(self.code)-4))
        return self

    def symbol(self, name):
        key = (1, ('_'+name).encode())
        if key not in self.imports:
            self.imports.append(key)
        return (1 << 32)+self.segment+8*self.imports.index(key)

    def call(self, name, *args):
        for reg, value in zip((7,6,2,1), args):
            if value is None:
                self.code.extend(bytes([0x48,0x89,0xc0+reg]))
            else:
                self.arg(reg, (value,))
        return self.rip(b'\xff\x15', self.symbol(name))

    def fp(self, *values):
        for i, value in enumerate(values):
            self.rip(b'\xf2\x0f\x10'+bytes([5+8*i]), self.put(struct.pack('<d',value)))
        return self

    def floats(self, *values):
        return self.fp(*(struct.unpack('<d',struct.pack('<fI',v,0))[0] for v in values))

    def stow(self, slot):
        return self.rip(b'\x48\x89\x05', self.base+8*slot)

    def arg(self, reg, value):
        if isinstance(value, tuple):
            self.code.extend(bytes([0x48,0xb8+reg])+struct.pack('<Q',value[0]))
            return self
        if value == 'ctx':
            self.code.extend(bytes([0x4c,0x89,0xe0+reg]))
            return self
        addr = self.symbol('OBJC_CLASS_$_'+value) if isinstance(value,str) else self.base+8*value
        return self.rip(bytes([0x48,0x8b,5+8*reg]), addr)

    def new(self, slot, cls='CALayer'):
        return self.arg(7,cls).call('objc_alloc_init').stow(slot)

    def sel(self, name):
        if name not in self.names:
            self.names[name] = self.put(name.encode()+b'\0')
        return self.call('sel_registerName',self.names[name])

    def msg(self, who, name, *args):
        self.sel(name)
        self.code.extend(b'\x48\x89\xc6')
        self.arg(7,who)
        for reg, value in zip((2,1),args):
            self.arg(reg,value)
        return self.call('objc_msgSend')

    def drop(self, *slots):
        for slot in slots:
            self.arg(7,slot).call('CFRelease')
        return self

    def string(self, slot, s):
        return self.call('CFStringCreateWithCString',0,self.put(s.encode()+b'\0'),UTF8).stow(slot)

    def number(self, slot, n):
        return self.fp(n).msg('NSNumber','numberWithDouble:').stow(slot)

    def begin(self):
        return self.call('objc_autoreleasePoolPush').stow(120)

    def end(self):
        return self.arg(7,120).call('objc_autoreleasePoolPop')

    def frame(self, slot, *rect):
        self.stack(*rect).msg(slot,'setFrame:')
        self.code.extend(b'\x48\x83\xc4\x20')
        return self

    def color(self, slot, rgba, prop='Background'):
        self.fp(*(v/255 for v in rgba)).call('CGColorCreateGenericRGB').stow(121)
        return self.msg(slot,'set'+prop+'Color:',121).drop(121)

    def layer(self, slot, rect, color=None):
        self.new(slot).frame(slot,*rect)
        return self.color(slot,color) if color else self

    def open(self, slot, token, level=0):
        return self.arg(7,slot).arg(6,(level,)).call('ryz_ca_window_open').stow(token)

    def close(self, *tokens):
        for token in tokens:
            self.arg(7,token).call('ryz_ca_window_close')
        return self

    def present(self, time):
        return load(self.fp(time)).call('ryz_ca_present',None)

    def read(self, size):
        return load(self).call('CGBitmapContextGetData',None).call('write',1,None,size)

    def done(self):
        return load(self.drop('ctx'),1).call('CFRelease',None)

    def numbers(self, slot, values):
        for i, n in enumerate(values):
            self.number(80+i,n)
        self.rip(b'\x48\x8b\x0d', self.symbol('kCFTypeArrayCallBacks'))
        return self.call('CFArrayCreate',0,self.base+8*80,len(values)).stow(slot)

    def constant(self, slot, name):
        self.rip(b'\x48\x8b\x05', self.symbol(name))
        self.code.extend(b'\x48\x8b\x00')
        return self.stow(slot)

    def rect_out(self, slot, name='frame'):
        self.sel(name)
        self.code.extend(b'\x48\x89\xc2')
        self.arg(6,slot).call('objc_msgSend_stret',self.base+800)
        return self.call('write',1,self.base+800,32)

    def doubles(self, count):
        for i in range(count):
            self.rip(b'\xf2\x0f\x11'+bytes([5+8*i]),self.base+800+8*i)
        return self.call('write',1,self.base+800,count*8)

    def sample(self, slot, time):
        self.fp(time).call('ryz_ca_set_time').msg(slot,'presentationLayer').stow(119)
        return self.msg(119,'position').doubles(2)


class Animation(DemandFixture):
    def guest(self, app, reason='ok', profile=PROFILE):
        out, s = cg.Graphics.guest(self,app,reason,profile)
        if reason == 'ok':
            for key in ('ca_depth','ca_windows','ca_live','text_left'):
                self.assertEqual(s[key],0)
        return out,s

    def test_admission_and_ordinals(self):
        self.guest(dy.image(b'\xc3', needs=[QC]), 'unsupported-framework',ct.PROFILE)
        for bad in (QC.replace(b'/A/',b'/B/'),b'@rpath/QuartzCore.framework/QuartzCore'):
            self.guest(dy.image(b'\xc3',needs=[bad]),'unsupported-framework')
        for owner,key in [(dy.SYSTEM,b'_CACurrentMediaTime'),(CF,b'_OBJC_CLASS_$_CALayer'),
                          (QC,b'_ryz_ca_present'),(QC,b'_OBJC_CLASS_$_Unsupported'),
                          (QC,b'_objc_msgSend_stret'),(OBJC,b'_kCAFillModeBoth')]:
            self.guest(dy.image(b'\xc3',needs=[owner],imports=[(1,key)]),'unresolved-symbol')
        self.guest(dy.image(b'\xc3',needs=[QC.replace(b'/Versions/A',b'')]))

    def test_present_changed_rows_and_clear(self):
        a = Stage().start(4,2,ptr=0).layer(1,(1,0,2,1),RED).open(1,5).drop(1)
        a.present(0).check(2).read(32).present(0).check(0)
        a.close(5).present(1).check(2).read(32)
        out,s = self.guest(a.done())
        self.assertEqual(out, CLEAR*5+RED*2+CLEAR*9)
        self.assertEqual((s['ca_presents'],s['ca_rows'],s['ca_skipped'],s['ca_changed']),(3,2,4,4))

    def test_group_alpha_clipping_and_z(self):
        a = Stage().start(4,1,ptr=0).layer(1,(1,0,2,1),RED)
        a.layer(2,(-1,0,4,1),BLUE).layer(3,(1,0,2,1),GREEN)
        a.msg(1,'addSublayer:',2).msg(1,'addSublayer:',3).msg(1,'setMasksToBounds:',(1,))
        a.floats(0.5).msg(1,'setOpacity:').fp(2).msg(2,'setZPosition:')
        a.open(1,8).present(0).read(16).msg(2,'setHidden:',(1,)).present(0).read(16)
        out,s = self.guest(a.drop(1,2,3).close(8).done())
        self.assertEqual(out, CLEAR+bytes.fromhex('00008080')*2+CLEAR*2+
                         bytes.fromhex('80000080 00800080')+CLEAR)
        self.assertEqual(s['ca_peak'],3)

    def test_model_versus_presentation(self):
        a = Stage().start(6,1,ptr=0).begin().layer(1,(0,0,2,1),GREEN).open(1,2)
        a.msg(TX,'begin').fp(2).msg(TX,'setAnimationDuration:')
        a.fp(5,0.5).msg(1,'setPosition:').msg(TX,'commit')
        a.present(1).read(24).msg(1,'presentationLayer').stow(3)
        a.present(2).read(24).msg(1,'renderInContext:','ctx').read(24)
        a.drop(1).close(2).present(2).msg(3,'renderInContext:','ctx').read(24)
        out,s = self.guest(a.end().done())
        self.assertEqual(out, CLEAR*2+GREEN*2+CLEAR*6+GREEN*4+CLEAR*2+GREEN*4+CLEAR*4)
        self.assertEqual((s['ca_tracks'],s['ca_renders'],s['ca_commits']),(1,2,1))

    def test_failures(self):
        for app in [Stage().new(0).msg(0,'addSublayer:',0),
                    Stage().msg(TX,'commit'),
                    Stage().new(0).open(0,1).close(1).open(0,2).close(1),
                    Stage().new(0).msg(0,'presentationLayer').stow(1).msg(1,'setHidden:',(1,)),
                    Stage().fp(2).call('ryz_ca_set_time').fp(1).call('ryz_ca_set_time'),
                    Stage().new(0).fp(float('nan')).msg(0,'setCornerRadius:'),
                    Stage().new(0).msg(0,'unsupportedSelector'),
                    Stage().start(ptr=0).msg(TX,'begin').present(0)]:
            self.guest(app,'animation-service')

    def test_window_order_passthrough_and_visibility(self):
        a = Stage().start(1,1,ptr=0).layer(1,(0,0,1,1),RED).layer(2,(0,0,1,1),BLUE)
        a.open(1,3,5).open(2,4,2).present(0).read(4)
        a.arg(7,4).arg(6,(5,)).call('ryz_ca_window_order').present(0).read(4)
        a.fp(.5,.5).call('ryz_ca_window_at').stow(5)
        a.arg(7,4).arg(6,(1,)).call('ryz_ca_window_ignores_mouse')
        a.fp(.5,.5).call('ryz_ca_window_at').stow(6)
        a.call('write',1,a.base+24,32).arg(7,4).arg(6,(0,)).call('ryz_ca_window_show')
        out,s = self.guest(a.present(0).read(4).drop(2,1).close(4,3).done())
        self.assertEqual(out[:8]+out[-4:],RED+BLUE+RED)
        one,two,top,behind = struct.unpack('<4Q',out[8:-4])
        self.assertNotEqual(one,two)
        self.assertEqual((top,behind,s['ca_hits']),(two,one,2))

    def test_reparent_borrowed_layer_and_cycle(self):
        a = Stage().new(1).new(2).new(3).msg(1,'addSublayer:',2).drop(2)
        a.msg(3,'insertSublayer:atIndex:',2,(0,)).drop(1).msg(2,'superlayer').stow(4)
        a.call('write',1,a.base+24,16).msg(2,'retain').drop(3).msg(2,'superlayer').check(0)
        out,_ = self.guest(a.drop(2))
        self.assertEqual(out[:8],out[8:])
        a = Stage().new(1).new(2).new(3).msg(1,'addSublayer:',2).msg(2,'addSublayer:',3)
        self.guest(a.msg(3,'addSublayer:',1),'animation-service')

    def test_capacity(self):
        a = Stage()
        for i in range(1,14):
            a.new(i)
            if i>1:
                a.msg(i-1,'addSublayer:',i)
        self.guest(a,'animation-service')
        a = Stage()
        for i in range(17):
            a.new(i).open(i,32+i)
        self.guest(a,'animation-service')
        a = Stage()
        for _ in range(13):
            a.msg(TX,'begin')
        self.guest(a,'animation-service')

    def test_x86_frame_position_and_clock(self):
        a = Stage().layer(1,(3,4,7,2)).rect_out(1).rect_out(1,'bounds')
        a.msg(1,'position').doubles(2).fp(2.75).call('ryz_ca_set_time')
        out,_ = self.guest(a.call('CACurrentMediaTime').doubles(1).drop(1))
        self.assertEqual(struct.unpack('<11d',out),(3,4,7,2,0,0,7,2,6.5,5,2.75))

    def test_implicit_retarget_and_nested_transactions(self):
        a = Stage().begin().layer(1,(0,0,2,2))
        a.msg(TX,'begin').fp(2).msg(TX,'setAnimationDuration:').msg(TX,'begin')
        a.msg(TX,'setDisableActions:',(1,)).fp(2,1).msg(1,'setPosition:').msg(TX,'commit')
        a.fp(10,1).msg(1,'setPosition:').msg(TX,'commit').sample(1,1)
        a.msg(TX,'begin').fp(1).msg(TX,'setAnimationDuration:').fp(0,1).msg(1,'setPosition:')
        a.msg(TX,'commit').sample(1,1).sample(1,1.5).sample(1,2)
        out,s = self.guest(a.msg(1,'animationKeys').check(0).drop(1).end())
        self.assertEqual(struct.unpack('<8d',out),(6,1,6,1,3,1,0,1))
        self.assertEqual((s['ca_tracks'],s['ca_commits']),(2,3))

    def test_basic_copy_fill_autoreverse_and_pause(self):
        a = Stage().begin().layer(1,(0,0,2,2)).string(2,'position.x')
        a.msg('CABasicAnimation','animationWithKeyPath:',2).stow(3)
        a.number(4,2).number(5,10).msg(3,'setFromValue:',4).msg(3,'setToValue:',5)
        a.fp(1).msg(3,'setBeginTime:').fp(2).msg(3,'setDuration:').msg(3,'setAutoreverses:',(1,))
        a.constant(6,'kCAFillModeBoth').msg(3,'setFillMode:',6).msg(3,'setRemovedOnCompletion:',(0,))
        a.msg(1,'addAnimation:forKey:',3,2).msg(3,'setToValue:',4)
        a.sample(1,0).sample(1,2).sample(1,3).sample(1,3.5)
        a.floats(0).msg(1,'setSpeed:').fp(4).msg(1,'setTimeOffset:').sample(1,20)
        a.fp(7).msg(1,'setTimeOffset:').sample(1,21)
        a.msg(1,'removeAnimationForKey:',2).sample(1,22)
        out,_ = self.guest(a.drop(1,2).end())
        self.assertEqual(struct.unpack('<14d',out)[::2],(2,6,10,8,6,2,1))

    def test_keyframe_modes_and_irregular_stops(self):
        for discrete,expected in [(False,(2,6,10,8,6)),(True,(2,2,10,10,10))]:
            a = Stage().begin().new(1).new(2,'CAKeyframeAnimation').string(3,'position.x')
            a.msg(2,'setKeyPath:',3).fp(4).msg(2,'setDuration:')
            a.numbers(4,[2,10,6]).numbers(5,[0,.25,1]).msg(2,'setValues:',4).msg(2,'setKeyTimes:',5)
            if discrete:
                a.constant(6,'kCAAnimationDiscrete').msg(2,'setCalculationMode:',6)
            a.msg(1,'addAnimation:forKey:',2,(0,)).drop(2,3,4,5)
            for t in (0,.5,1,2.5,3.999999):
                a.sample(1,t)
            out,_ = self.guest(a.drop(1).end())
            self.assertEqual(tuple(round(x,4) for x in struct.unpack('<10d',out)[::2]),
                             expected)

    def test_reject_bad_times_and_curve(self):
        a = Stage().begin().new(1,'CAKeyframeAnimation').numbers(2,[0,.5,.5])
        self.guest(a.msg(1,'setKeyTimes:',2),'animation-service')
        a = Stage().begin().floats(1.1,0,.5,1)
        self.guest(a.msg('CAMediaTimingFunction','functionWithControlPoints::::'),'animation-service')

    def test_cubic_time_inversion(self):
        a = Stage().begin().new(1).msg(TX,'begin').fp(1).msg(TX,'setAnimationDuration:')
        a.constant(2,'kCAMediaTimingFunctionEaseIn').msg('CAMediaTimingFunction','functionWithName:',2)
        a.stow(3).msg(TX,'setAnimationTimingFunction:',3).fp(100,0).msg(1,'setPosition:')
        a.msg(TX,'commit').sample(1,.5)
        out,_ = self.guest(a.drop(1).end())
        self.assertAlmostEqual(struct.unpack('<2d',out)[0],31.53568,places=4)

    def test_multi_page_image_is_immutable_and_pinned(self):
        a = Stage().start(64,32,ptr=0).paint(1,0,0,1).rect('FillRect',0,0,64,32)
        load(a).call('CGBitmapContextCreateImage',None).stow(2)
        a.layer(1,(0,0,2,1)).msg(1,'setContents:',2).drop(2).done()
        a.start(2,1,ptr=0).open(1,3).present(0).read(8)
        out,s = self.guest(a.close(3).drop(1).done())
        self.assertEqual((out,s['snapshots']),(RED*2,1))

    def test_transform_rounding_border_shadow_and_hit_test(self):
        a = Stage().start(12,12,ptr=0).layer(1,(0,0,6,6),RED).color(1,BLUE,'Border')
        a.fp(1).msg(1,'setBorderWidth:').fp(3).msg(1,'setCornerRadius:')
        a.stack(1,0,0,1,3,3).msg(1,'setAffineTransform:')
        a.code.extend(b'\x48\x83\xc4\x30')
        a.fp(0,-1).msg(1,'setShadowOffset:').floats(.5).msg(1,'setShadowOpacity:')
        a.fp(1).msg(1,'setShadowRadius:').open(1,2).present(0).read(12*12*4)
        a.fp(.5,.5).msg(1,'hitTest:').check(0).fp(6,6).msg(1,'hitTest:').stow(3)
        out,s = self.guest(a.call('write',1,a.base+8,24).close(2).drop(1).done())
        def pixel(x,y):
            n = ((11-y)*12+x)*4
            return out[n:n+4]
        self.assertEqual((pixel(6,6),pixel(0,11),s['ca_hits']),(RED,CLEAR,1))
        self.assertGreater(pixel(5,8)[2],200)
        self.assertTrue(0 < pixel(5,2)[3] < 128)
        self.assertEqual(out[-24:-16],out[-8:])

    def test_arm64_homogeneous_rect_and_animated_position(self):
        code, imports = [0xaa1e03f3], []
        data = bytearray(struct.pack('<7d',2,3,4,6,12,6,.125)+bytes(56))

        def call(owner,name):
            code.extend([0x90000030,0xf9400210 | len(imports)<<10,0xd63f0200])
            imports.append((owner,('_'+name).encode()))

        def address(reg,offset):
            code.extend([0x90000040 | reg,0x91000000 | offset<<10 | reg<<5 | reg])

        def mov(rd,rn):
            code.append(0xaa0003e0 | rn<<16 | rd)

        def string(s):
            address(0,len(data))
            data.extend(s.encode()+b'\0')

        def msg(reg,name,first=0,n=0):
            string(name)
            call(2,'sel_registerName')
            mov(1,0)
            mov(0,reg)
            address(9,0)
            for i in range(n):
                code.append(0xfd400120 | (first+i)<<10 | i)
            call(2,'objc_msgSend')

        def result(first,n):
            address(9,0)
            for i in range(n):
                code.append(0xfd000120 | (first+i)<<10 | i)

        call(2,'objc_autoreleasePoolPush')
        mov(20,0)
        string('CALayer')
        call(2,'objc_getClass')
        mov(21,0)
        msg(21,'layer')
        mov(21,0)
        msg(21,'setFrame:',0,4)
        msg(21,'frame')
        result(7,4)
        string('CATransaction')
        call(2,'objc_getClass')
        mov(22,0)
        msg(22,'begin')
        msg(21,'setPosition:',4,2)
        msg(22,'commit')
        address(9,48)
        code.append(0xfd400120)
        call(3,'ryz_ca_set_time')
        msg(21,'presentationLayer')
        mov(23,0)
        msg(23,'position')
        result(11,2)
        call(1,'CACurrentMediaTime')
        result(13,1)
        mov(0,20)
        call(2,'objc_autoreleasePoolPop')
        code.append(0xd2800020)
        address(1,56)
        code.append(0xd2800002 | 56<<5)
        call(3,'write')
        code.append(0xd2800000)
        mov(30,19)
        code.append(0xd65f03c0)
        app = dy.image(dy.words(*code),arm=True,imports=imports,needs=[QC,OBJC,dy.SYSTEM],data=data)
        out,s = self.guest(app)
        self.assertEqual((struct.unpack('<7d',out),s['cpu'],s['ca_tracks']),
                         ((2,3,4,6,8,6,.125),'arm64',1))

    def test_model_probe_contract(self):
        # Same operations as the Mac probe, encoded independently of clang.
        a = Stage().start(8,4,ptr=0).begin().msg(TX,'begin').msg(TX,'setDisableActions:',(1,))
        a.msg('CALayer','layer').stow(1).msg('CALayer','layer').stow(2)
        a.frame(1,0,0,8,4).frame(2,2,0,4,4).color(2,bytes.fromhex('000000ff'))
        a.msg(1,'addSublayer:',2).string(3,'position.x').string(4,'slide')
        a.msg('CABasicAnimation','animationWithKeyPath:',3).stow(5)
        for n,key in [(2,'From'),(4,'To')]:
            a.msg('NSNumber','numberWithInt:',(n,)).stow(6).msg(5,'set'+key+'Value:',6)
        a.fp(1).msg(5,'setDuration:').msg(2,'addAnimation:forKey:',5,4).msg(TX,'commit')
        a.msg(1,'renderInContext:','ctx').msg(2,'removeAllAnimations').msg(2,'removeFromSuperlayer')
        out,s = self.guest(a.drop(3,4).end().read(128).done())
        self.assertEqual(out,ref.OUTPUT)
        ref.check_stats('x86_64',s)

    def test_copied_key_and_animated_z_order(self):
        a = Stage(8192).begin().start(2,1,ptr=0).layer(1,(0,0,2,1))
        a.layer(2,(0,0,2,1),RED).layer(3,(0,0,2,1),BLUE)
        a.msg(1,'addSublayer:',2).msg(1,'addSublayer:',3).open(1,4)
        a.fp(1).msg(3,'setZPosition:').string(5,'zPosition').string(6,'rise')
        a.new(7,'CABasicAnimation').msg(7,'setKeyPath:',5).number(8,2)
        a.msg(7,'setByValue:',8).fp(2).msg(7,'setDuration:')
        a.msg(2,'addAnimation:forKey:',7,6).drop(7,5)
        a.msg(2,'animationForKey:',6).stow(7).msg(7,'duration').doubles(1)
        a.msg(2,'animationKeys').msg(7,'copy').stow(8).drop(8)
        for t in (0,1,1.5,2):
            a.present(t).read(8)
        out,s = self.guest(a.drop(6,2,3,1).close(4).end().done())
        self.assertEqual(out,struct.pack('<d',2)+BLUE*4+RED*2+BLUE*2)
        self.assertEqual((s['ca_tracks'],s['ca_samples']),(1,4))

    def test_animation_storage_expansion_and_replacement(self):
        a = Stage(8192).begin().layer(1,(0,0,4,4)).new(2,'CABasicAnimation').string(3,'position.x')
        a.msg(2,'setKeyPath:',3).number(4,9).msg(2,'setToValue:',4)
        for i in [*range(12),4]:
            a.string(5,'motion-%d'%i).msg(1,'addAnimation:forKey:',2,5).drop(5)
        a.msg(1,'animationKeys').call('CFArrayGetCount',None).check(12)
        a.msg(1,'removeAllAnimations').msg(1,'animationKeys').check(0)
        _,s = self.guest(a.drop(1,2,3).end())
        self.assertEqual(s['ca_tracks'],13)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES') and
                         (Path(os.getenv('MAC_M8_REFERENCES',''))/'macos-m8-jq-arm64'/'layer29').exists(),
                         'M29 Mac reference pair required')
    def test_mac_model_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            directory = refs/f'macos-m8-jq-{arch}'
            receipt = json.loads((directory/'reference.json').read_text())
            app = ref.verify(arch,directory,receipt['paged_animation'])
            out,s = self.guest(app)
            self.assertEqual(out,ref.OUTPUT)
            ref.check_stats(arch,s)
