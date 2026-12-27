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
