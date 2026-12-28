# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the actual Mach-O calling convention and read back the guest pixels."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m22_posix import Client, DATA
from test_tos1_m24_ipc import save, load
from test_tos1_m26_foundation import CF, OPTIONS
import compact_macos_m27_check as ref

CG = b'/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics'
PROFILE = OPTIONS + ['--graphics']
BUFFER = DATA + 2048
RGBA, BGRA = 0x4001, 0x2002


class Canvas(Client):
    """r12 holds the context. r13 holds the space. r14 and r15 are scratch."""
    def image(self):
        imports = [(1 if k.startswith(b'_CG') else 2 if k.startswith(b'_CF') else 3, k)
                   for _, k in self.imports]
        assert len(imports) <= 16 and len(self.code)+4 <= 4096-dy.ENTRY
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', needs=[CG, CF, dy.SYSTEM],
                        imports=imports, data=self.data)

    def fp(self, *values):
        for i, value in enumerate(values):
            offset = DATA+len(self.data)-(1 << 32)-dy.ENTRY-len(self.code)-8
            self.code.extend(b'\xf2\x0f\x10'+bytes([5+8*i])+struct.pack('<i', offset))
            self.data += struct.pack('<d', value)
        return self

    def stack(self, *values):
        for value in reversed(values):
            self.code.extend(b'\x48\xb8'+struct.pack('<d', value)+b'\x50')
        return self

    def start(self, w=4, h=4, stride=None, info=RGBA, ptr=BUFFER, gray=False, bits=8):
        save(self.call('CGColorSpaceCreateDeviceGray' if gray else 'CGColorSpaceCreateDeviceRGB'), 1)
        if stride is None:
            stride = w if gray else w*4
        self.code.extend(b'\x49\xb8'+struct.pack('<Q', stride)+b'\x4d\x89\xe9')
        self.code.extend(b'\x6a\x00\x68'+struct.pack('<I', info))
        save(self.call('CGBitmapContextCreate', ptr, w, h, bits))
        self.code.extend(b'\x48\x83\xc4\x10')
        return self

    def context(self, op, *args):
        return load(self).call('CGContext'+op, None, *args)

    def paint(self, *rgba):
        return self.fp(*rgba).context('SetRGBFillColor')

    def rect(self, op, x, y, w, h):
        self.stack(x, y, w, h).context(op)
        self.code.extend(b'\x48\x83\xc4\x20')
        return self

    def finish(self, size=64):
        if size:
            self.call('write', 1, BUFFER, size)
        self.context('Release')
        return load(self, 1).call('CGColorSpaceRelease', None)


class Graphics(DemandFixture):
    def guest(self, code, reason='ok', profile=PROFILE, argv=('probe',)):
        path = self.root/'quartz'
        path.write_bytes(code.image() if isinstance(code, Canvas) else code)
        result = subprocess.run([self.runner, *profile, path, '--', *argv], input=b'',
                                cwd=self.root, capture_output=True, timeout=12)
        s = fields(result.stderr)
        self.assertEqual((result.returncode, s['reason'], s['remaining']),
                         (0 if reason == 'ok' else 65, reason, 0), result.stderr)
        if 'cg_left' in s:
            self.assertEqual(s['cg_left'], 0)
        if reason == 'ok':
            for k in ('cg_live', 'cg_depth', 'owned', 'deferred'):
                self.assertEqual(s[k], 0, result.stderr)
            self.assertLessEqual(s['charged'], 256)
        return result.stdout, s

    def test_ordinal_and_profile(self):
        self.guest(dy.image(b'\xc3', needs=[CG]), 'unsupported-framework', OPTIONS)
        for bad in [CG.replace(b'/A/', b'/X/'), b'@rpath/CoreGraphics.framework/CoreGraphics',
                    b'/System/Library/Frameworks/Quartz.framework/Quartz']:
            self.guest(dy.image(b'\xc3', needs=[bad]), 'unsupported-framework')
        for owner, key in [(CG, b'_CGContextMystery'), (CG, b'_CFRelease'),
                           (CF, b'_CGContextRelease'), (dy.SYSTEM, b'_CGContextFlush')]:
            self.guest(dy.image(b'\xc3', needs=[owner], imports=[(1,key)]), 'unresolved-symbol')
        self.guest(dy.image(b'\xc3', needs=[CG.replace(b'/Versions/A', b'')]))

    def test_row_orientation_and_caller_padding(self):
        a = Canvas(bytes(2048)+b'x'*24).start(2, 2, 12).paint(1,0,0,1)
        a.rect('FillRect',0,0,2,1).rect('ClearRect',0,1,2,1)
        out,s = self.guest(a.finish(24))
        self.assertEqual(out, bytes(8)+b'xxxx'+bytes.fromhex('ff0000ff')*2+b'xxxx')
        self.assertEqual(s['pixels'], 4)

    def test_premultiplication_and_aliasing(self):
        a = Canvas().start(2,1,info=BGRA).paint(1,0,0,0.5)
        a.rect('FillRect',0,0,2,1)
        a.call('memset', BUFFER, 0, 4)
        a.paint(0,0,1,0.5).rect('FillRect',0,0,2,1)
        self.assertEqual(self.guest(a.finish(8))[0], bytes.fromhex('80000080 800040c0'))

    def test_gray_and_transform_stack(self):
        a = Canvas().start(4,2,info=0,gray=True)
        a.context('SaveGState').fp(0.5,1).context('SetGrayFillColor')
        a.fp(1,0).context('TranslateCTM').fp(2,1).context('ScaleCTM')
        a.rect('FillRect',0,0,1,2).context('RestoreGState')
        self.assertEqual(self.guest(a.finish(8))[0], b'\0\x80\x80\0'*2)

    def test_rotation_and_concat(self):
        a = Canvas().start(4,2,info=0,gray=True).fp(1,1).context('SetGrayFillColor')
        a.stack(1,0,0,1,3,0).context('ConcatCTM')
        a.code.extend(b'\x48\x83\xc4\x30')
        a.fp(1.5707963267948966).context('RotateCTM').rect('FillRect',0,0,1,2)
        self.assertEqual(self.guest(a.finish(8))[0], bytes(5)+b'\xff\xff\0')

    def test_clip_intersection_and_restore(self):
        a = Canvas().start(4,2,info=0,gray=True).fp(1,1).context('SetGrayFillColor')
        a.rect('ClipToRect',0,0,3,2).context('SaveGState')
        a.rect('ClipToRect',1,0,3,1).rect('FillRect',0,0,4,2).context('RestoreGState')
        a.rect('FillRect',0,1,4,1)
        self.assertEqual(self.guest(a.finish(8))[0], bytes.fromhex('ffffff00 00ffff00'))

    def test_fractional_coverage_and_repeated_clip(self):
        a = Canvas().start(1,1).paint(0,1,0,1)
        for _ in range(2):
            a.rect('ClipToRect',0,0,0.5,1)
        a.rect('FillRect',0,0,1,1)
        self.assertEqual(self.guest(a.finish(4))[0], bytes.fromhex('00800080'))

    def test_porter_duff(self):
        for mode,expected in [(0,'80007fff'), (1,'00007fff'), (2,'8000ffff'),
                              (16,'00000000'), (17,'80000080'), (18,'80000080'),
                              (21,'0000ffff'), (22,'00008080'), (23,'00007f7f'),
                              (25,'00007f7f'), (27,'8000ffff')]:
            a = Canvas().start(1,1).paint(0,0,1,1).rect('FillRect',0,0,1,1)
            a.context('SetBlendMode',mode).paint(1,0,0,0.5).rect('FillRect',0,0,1,1)
            self.assertEqual(self.guest(a.finish(4))[0].hex(), expected, mode)

    def test_linear_gradient(self):
        a = Canvas(struct.pack('<8d',1,0,0,1,0,0,1,1)).start(2,1)
        save(load(a,1).call('CGGradientCreateWithColorComponents',None,DATA,0,2),2)
        a.fp(0,0,2,0)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xf6\x31\xd2')
        a.call('CGContextDrawLinearGradient')
        load(a,2).call('CGGradientRelease',None)
        out,s = self.guest(a.finish(8))
        self.assertEqual((out.hex(), s['gradients']), ('bf0040ff4000bfff',1))

    def test_color_space_lifetime(self):
        a = Canvas().start()
        load(a,1).call('CFGetRetainCount',None).check(2)
        load(a,1).call('CFRelease',None)
        load(a).call('CGBitmapContextGetColorSpace',None)
        a.call('CGColorSpaceGetNumberOfComponents',None).check(3)
        self.guest(a.context('Release'))

    def test_invalid_bitmap_returns_null(self):
        for params in [dict(bits=16), dict(w=1025), dict(h=0), dict(stride=15),
                       dict(info=3), dict(info=0x10001), dict(ptr=(1<<64)-8)]:
            a = Canvas().start(**params)
            load(a).check(0)
            self.guest(load(a,1).call('CGColorSpaceRelease',None))

    def test_unbalanced_and_stale_references(self):
        for a in [Canvas().start().context('RestoreGState'),
                  Canvas().start().context('Release').context('Release'),
                  Canvas().start().fp(float('nan')).context('SetAlpha'),
                  Canvas().start().context('SetBlendMode',99)]:
            self.guest(a,'graphics-service')

    def test_budget_limits_and_teardown(self):
        for op, count in [('SaveGState',16), ('AddLineToPoint',512)]:
            a = Canvas().start()
            if op == 'AddLineToPoint':
                a.fp(0,0).context('MoveToPoint')
            # Loop over a single bind slot using a callee-saved counter.
            a.code.extend(b'\x41\xbe'+struct.pack('<I',count))
            top = len(a.code)
            a.context(op)
            a.code.extend(b'\x49\xff\xce\x75')
            a.code.extend(struct.pack('b',top-len(a.code)-1))
            self.guest(a,'graphics-service')

    def test_round_corners_and_immutable_path(self):
        a = Canvas().start(8,8,info=0,gray=True).context('SetShouldAntialias',0)
        a.fp(1,1).context('SetGrayFillColor')
        a.fp(3,3).stack(0,0,8,8)
        save(a.call('CGPathCreateWithRoundedRect',0),2)
        a.code.extend(b'\x48\x83\xc4\x20\x4c\x89\xe7\x4c\x89\xf6')
        a.call('CGContextAddPath')
        load(a,2).call('CGPathRelease',None)
        a.context('FillPath')
        out,_ = self.guest(a.finish())
        # Pixel centers on this row are 2.5 units from the corner centers.
        self.assertEqual(out[:8],bytes.fromhex('00ffffffffffff00'))
        self.assertEqual(out[24:32], b'\xff'*8)
        a = Canvas().stack(0,0,1,1).call('CGPathCreateWithRect',0)
        a.code.extend(b'\x48\x83\xc4\x20')
        self.guest(a.call('CGPathCloseSubpath',None),'graphics-service')

    def test_arc_and_implicit_close(self):
        a = Canvas().start(8,8,info=0,gray=True).context('SetShouldAntialias',0)
        a.fp(1,1).context('SetGrayFillColor')
        a.fp(4,4,4,0,3.141592653589793).context('AddArc',0).context('FillPath')
        out,s = self.guest(a.finish())
        self.assertEqual((out[27], out[32:], s['curves']), (255, bytes(32), 1))

    def test_dashes_and_phase(self):
        for phase, expected in [(0,'ffff0000ffff0000'),(1,'ff0000ffff0000ff')]:
            a = Canvas(struct.pack('<2d',2,2)).start(8,1,info=0,gray=True)
            a.fp(1,1).context('SetGrayStrokeColor')
            a.fp(phase).context('SetLineDash',DATA,2)
            a.fp(0,0.5).context('MoveToPoint').fp(8,0.5).context('AddLineToPoint')
            self.assertEqual(self.guest(a.context('StrokePath').finish(8))[0].hex(), expected)
        a = Canvas(struct.pack('<2d',0,0)).start().fp(0).context('SetLineDash',DATA,2)
        self.guest(a,'graphics-service')

    def test_even_odd_and_nonzero(self):
        for mode,center in [('FillPath',255),('EOFillPath',0)]:
            a = Canvas().start(3,3,info=0,gray=True).fp(1,1).context('SetGrayFillColor')
            a.rect('AddRect',0,0,3,3).rect('AddRect',1,1,1,1)
            a.context(mode).context('IsPathEmpty').check(1)
            self.assertEqual(self.guest(a.finish(9))[0], b'\xff'*4+bytes([center])+b'\xff'*4)

    def test_array_of_rectangles(self):
        a = Canvas(struct.pack('<8d',0,0,1,2,2,0,1,2)).start(4,2,info=0,gray=True)
        a.fp(1,1).context('SetGrayFillColor').context('FillRects',DATA,2)
        self.assertEqual(self.guest(a.finish(8))[0],bytes.fromhex('ff00ff00'*2))
        self.guest(Canvas().start().context('AddRects',DATA,129),'graphics-service')

    def test_stroke_coverage_at_join_is_not_doubled(self):
        a = Canvas(struct.pack('<6d',0,1,3,1,3,4)).start()
        a.fp(1,0,1,0.5).context('SetRGBStrokeColor')
        a.fp(2).context('SetLineWidth').context('SetLineJoin',0)
        a.context('AddLines',DATA,3).context('StrokePath')
        out,_ = self.guest(a.finish())
        self.assertEqual(out[-16:],bytes.fromhex('80008080')*4)
        self.assertEqual(set(out[3::4]),{0,128})

    def test_rgba_color_object(self):
        a = Canvas().start(1,1)
        save(a.fp(0.25,1,0.5,1).call('CGColorCreateGenericRGB'),2)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xf6')
        a.call('CGContextSetFillColorWithColor')
        load(a,2).call('CGColorRelease',None)
        a.rect('FillRect',0,0,1,1)
        self.assertEqual(self.guest(a.finish(4))[0],bytes.fromhex('40ff80ff'))

    def test_mutable_path_with_matrix_and_retained_copy(self):
        a = Canvas(struct.pack('<6d',1,0,0,1,1,1)).start(3,3,info=0,gray=True)
        save(a.call('CGPathCreateMutable'),2)
        a.stack(0,0,1,1)
        load(a,2).call('CGPathAddRect',None,DATA)
        a.code.extend(b'\x48\x83\xc4\x20')
        save(load(a,2).call('CGPathCreateCopy',None),3)
        load(a,2).call('CGPathRelease',None)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xfe')
        a.call('CGContextAddPath')
        load(a,3).call('CFRelease',None)
        a.fp(1,1).context('SetGrayFillColor').context('FillPath')
        self.assertEqual(self.guest(a.finish(9))[0],bytes(4)+b'\xff'+bytes(4))

    def test_cross_type_and_borrowed_color_space(self):
        a = Canvas().start()
        load(a,1).call('CGColorSpaceRelease',None)
        load(a).call('CGBitmapContextGetColorSpace',None).call('CFRelease',None)
        self.guest(a,'foundation-service')
        self.guest(load(Canvas().start()).call('CGImageRelease',None),'graphics-service')

    def test_isolated_internal_bitmap(self):
        a = Canvas().start(2,1,ptr=0,stride=0)
        a.paint(1,0,0,1).rect('FillRect',0,0,1,1)
        load(a).call('CGBitmapContextGetData',None).call('write',1,None,8)
        self.assertEqual(self.guest(a.finish(0))[0],bytes.fromhex('ff0000ff00000000'))

    def test_bounded_work_on_large_surface(self):
        a = Canvas().start(1024,1024,ptr=0,info=0,gray=True).fp(1,1).context('SetGrayFillColor')
        a.code.extend(b'\x41\xbe'+struct.pack('<I',80))
        top = len(a.code)
        a.rect('FillRect',1023,1023,1,1)
        a.code.extend(b'\x49\xff\xce\x75')
        a.code.extend(struct.pack('b',top-len(a.code)-1))
        load(a).call('CGBitmapContextGetData',None)
        a.code.extend(b'\x48\x05\xff\x03\0\0')  # last pixel of the first row
        a.call('write',1,None,1)
        out,s = self.guest(a.finish(0))
        self.assertEqual((out,s['draws'],s['pixels']), (b'\xff',80,80))
        self.assertLess(s['cg_work'],10000)

    def test_fractional_bounds_clip_and_stride(self):
        a = Canvas(bytes(2048)+b'\x00'*4+b'ab'+b'\x00'*4+b'cd').start(4,2,6,0,gray=True)
        a.fp(1,1).context('SetGrayFillColor').rect('FillRect',-300,0,200,2)
        a.rect('FillRect',2.5,1.5,100,100)
        a.rect('ClipToRect',1,0,1,1).rect('FillRect',-1,-1,10,10)
        out,s = self.guest(a.finish(12))
        self.assertEqual(out,bytes.fromhex('00004080')+b'ab'+bytes.fromhex('00ff0000')+b'cd')
        self.assertEqual(s['pixels'],3)

    def test_separable_blends(self):
        # d = (64,192,0), s = (192,64,255). Both branches of the light
        # operators, the zero denominator cases and alpha are observable.
        expected = ['60a100','404000','c0c0ff','ffff00','010400',
                    '60a800','a160ff','8080ff','a0a0ff']
        for mode in range(3,12):
            with self.subTest(mode=mode):
                a = Canvas().start(1,1).paint(64/255,192/255,0,1).rect('FillRect',0,0,1,1)
                a.context('SetBlendMode',mode).paint(192/255,64/255,1,1).rect('FillRect',0,0,1,1)
                self.assertEqual(self.guest(a.finish(4))[0].hex(),expected[mode-3]+'ff')
        # Only the overlap is darkened. Color outside it must survive.
        a = Canvas().start(1,1).paint(1,0,0,0.5).rect('FillRect',0,0,1,1)
        a.context('SetBlendMode',4).paint(0,1,0,0.5).rect('FillRect',0,0,1,1)
        self.assertEqual(self.guest(a.finish(4))[0].hex(),'404000c0')

    @staticmethod
    def radial_program(values, flags=0, scale=1):
        a = Canvas(struct.pack('<4d',0,1,1,1)).start(6,1,info=0,gray=True)
        save(load(a,1).call('CGGradientCreateWithColorComponents',None,DATA,0,2),2)
        a.fp(scale,1).context('ScaleCTM').fp(*values)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xf6\xba'+struct.pack('<I',flags))
        a.call('CGContextDrawRadialGradient')
        load(a,2).call('CGGradientRelease',None)
        return a.finish(6).image()

    def radial(self, values, flags=0, scale=1, reason='ok'):
        return self.guest(self.radial_program(values, flags, scale), reason)

    def test_concentric_gradient_and_extensions(self):
        values = (0.5,0.5,1,0.5,0.5,3)
        for flags in range(4):
            out,s = self.radial(values,flags)
            self.assertEqual(out,bytes([0,0,128,255]+[255 if flags&2 else 0]*2))
            self.assertEqual((s['gradients'],s['pixels']),(1,3+bool(flags&1)+2*bool(flags&2)))
        out,_ = self.radial((0.25,0.5,2,0.25,0.5,0),3,scale=2)
        self.assertEqual(out,bytes([255,191,128,64,0,0]))

    def test_moving_gradient_and_tangent(self):
        # The outer boundary advances 4 pixels, the center moves by 1.
        self.assertEqual(self.radial((0.5,0.5,0,1.5,0.5,3))[0],bytes([0,64,128,191,255,0]))
        # Linear equation when the displacement equals the radius change.
        self.assertEqual(self.radial((0.5,0.5,0,2.5,0.5,2))[0],bytes([0,64,128,191,255,0]))
        # Equal radii give two roots. Use the later visible intersection.
        self.assertEqual(self.radial((0.5,0.5,1,4.5,0.5,1))[0],bytes([64,128,191,255,191,255]))
        self.assertEqual(self.radial((0,3,1,5,3,1),3)[1]['pixels'],0)
        self.assertEqual(self.radial((0,0,1,0,0,1))[1]['pixels'],0)
        for radius,flags in [(-1,0),(float('inf'),0),(1,4)]:
            self.radial((0,0,0,0,0,radius),flags,reason='graphics-service')

    def test_context_path_copy_in_user_coordinates(self):
        a = Canvas().start(5,1,info=0,gray=True).fp(1,1).context('SetGrayFillColor')
        a.fp(2,0).context('TranslateCTM').rect('AddRect',0,0,1,1)
        save(a.context('CopyPath'),2).context('BeginPath')
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xf6')
        a.call('CGContextAddPath').context('FillPath')
        load(a,2).call('CGPathRelease',None)
        self.assertEqual(self.guest(a.finish(5))[0],bytes([0,0,255,0,0]))

    def test_transformed_copies_and_mutability(self):
        for mutable in (True,False):
            a = Canvas(struct.pack('<6d',1,0,0,1,2,0)).start(4,1,info=0,gray=True)
            a.stack(0,0,1,1)
            save(a.call('CGPathCreateWithRect',0),2)
            a.code.extend(b'\x48\x83\xc4\x20')
            op = 'CGPathCreate'+('Mutable' if mutable else '')+'CopyByTransformingPath'
            save(load(a,2).call(op,None,DATA),3)
            load(a,2).call('CGPathRelease',None)
            if mutable:
                a.stack(0,0,1,1)
                load(a,3).call('CGPathAddRect',None,0)
                a.code.extend(b'\x48\x83\xc4\x20')
            a.code.extend(b'\x4c\x89\xe7\x4c\x89\xfe')
            a.call('CGContextAddPath').fp(1,1).context('SetGrayFillColor').context('FillPath')
            load(a,3).call('CGPathRelease',None)
            self.assertEqual(self.guest(a.finish(4))[0],bytes([255*mutable,0,255,0]))

    def test_reusable_stroke_and_disjoint_pairs(self):
        a = Canvas(struct.pack('<8d',0,0.5,1,0.5,4,0.5,5,0.5)).start(5,2,info=0,gray=True)
        a.fp(1,1).context('SetGrayStrokeColor').fp(0.5,1).context('SetGrayFillColor')
        a.fp(1,1.5).context('MoveToPoint').fp(4,1.5).context('AddLineToPoint')
        a.context('StrokeLineSegments',DATA,4).context('ReplacePathWithStrokedPath')
        a.context('FillPath')
        self.assertEqual(self.guest(a.finish(10))[0],bytes([0,128,128,128,0,255,0,0,0,255]))
        self.guest(Canvas().start().context('StrokeLineSegments',DATA,3),'graphics-service')

    @staticmethod
    def arm_radial_program():
        # Chained ARM64 imports. The six CGFloat arguments use D0 through D5,
        # leaving the options word in X2 and the gradient handle in X1.
        code,imports = [0xaa1e03f3],[]  # preserve LR in X19

        def call(name):
            code.extend([0x90000030, 0xf9400210 | len(imports) << 10, 0xd63f0200])
            imports.append((2 if name == 'write' else 1, ('_'+name).encode()))

        def imm(rd,n):
            code.append(0xd2800000 | n << 5 | rd)

        def mov(rd,rn):
            code.append(0xaa0003e0 | rn << 16 | rd)

        def data(rd,offset):
            code.extend([0x90000040 | rd, 0x91000000 | offset << 10 | rd << 5 | rd])

        call('CGColorSpaceCreateDeviceGray')
        mov(20,0)
        data(0,128)
        for reg,n in enumerate((6,1,8,6),1):
            imm(reg,n)
        mov(5,20)
        imm(6,0)
        call('CGBitmapContextCreate')
        mov(21,0)
        mov(0,20)
        data(1,0)
        imm(2,0)
        imm(3,2)
        call('CGGradientCreateWithColorComponents')
        mov(22,0)
        data(9,32)
        for lane in range(6):
            code.append(0xfd400000 | lane << 10 | 9 << 5 | lane)  # LDR Dn,[X9,#8*n]
        mov(0,21)
        mov(1,22)
        imm(2,2)
        call('CGContextDrawRadialGradient')
        for reg,kind in [(22,'Gradient'),(21,'Context'),(20,'ColorSpace')]:
            mov(0,reg)
            call('CG'+kind+'Release')
        imm(0,1)
        data(1,128)
        imm(2,6)
        call('write')
        imm(0,0)
        mov(30,19)
        code.append(0xd65f03c0)
        app = dy.image(dy.words(*code),needs=[CG,dy.SYSTEM],imports=imports,arm=True,
                       data=struct.pack('<10d',0,1,1,1,0.5,0.5,0,1.5,0.5,3))
        return app

    def test_arm64_radial_abi(self):
        out,s = self.guest(self.arm_radial_program())
        self.assertEqual((out,s['gradients'],s['cpu']),(bytes([0,64,128,191,255,255]),1,'arm64'))

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            directory = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((directory/'reference.json').read_text())
            if 'paged_graphics' not in proof:
                self.skipTest('reference predates M27')
            app = ref.verify(arch, directory, proof['paged_graphics'])
            for name in ref.CASES:
                out,s = self.guest(app, argv=('probe', name))
                self.assertEqual(out,(directory/(name+'27.rgba')).read_bytes())
                self.assertEqual(s['frameworks'],2)
        commands,markers = [],{}
        ref.guest_checks(commands,markers,self.root,'http://10.0.2.2:8000',refs)
        self.assertEqual(len(markers),6)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()),240)
