# SPDX-License-Identifier: GPL-3.0-only
"""Real bind slots, glyph data, typography and bitmap reads in the paged runner."""
import json
import os
from pathlib import Path
import struct
import unittest

import test_tos1_m27_graphics as cg
from test_tos1_m26_foundation import Kit, CF, UTF8
from test_tos1_m24_ipc import save, load
from test_tos1_m22_posix import DATA
from test_tos1_m20_demand import DemandFixture
import test_tos1_m14_dyld as dy
import compact_macos_m28_check as ref

CT = b'/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText'
PROFILE = cg.PROFILE + ['--text']


class Writer(cg.Canvas):
    global_arg = Kit.global_arg

    def image(self):
        imports = [(1 if k.startswith((b'_CT', b'_kCT')) else 2 if k.startswith(b'_CG')
                    else 3 if k.startswith((b'_CF', b'_kCF')) else 4, k) for _, k in self.imports]
        assert len(imports) <= 16 and len(self.code)+4 <= 4096-dy.ENTRY
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', needs=[CT, cg.CG, CF, dy.SYSTEM],
                        imports=imports, data=self.data, large=max(0,(len(self.data)-1)//4096)*4096)

    def put(self, data):
        addr = DATA+len(self.data)
        self.data += data
        return addr

    def release(self, slot):
        return load(self, slot).call('CFRelease', None)

    def font(self, size=32, data=None):
        data = ref.face() if data is None else data
        save(self.call('CGDataProviderCreateWithData', 0, self.put(data), len(data), 0), 2)
        save(self.call('CGFontCreateWithDataProvider', None), 3)
        self.release(2).fp(size)
        save(load(self, 3).call('CTFontCreateWithGraphicsFont', None, 0, 0), 2)
        return self.release(3)

    def draw(self, ids, points):
        gid = self.put(struct.pack('<%dH'%len(ids), *ids))
        pts = self.put(struct.pack('<%dd'%len(points), *points))
        self.code.extend(b'\x4d\x89\xe0')  # r8 = context
        return load(self, 2).call('CTFontDrawGlyphs', None, gid, pts, len(ids))

    def text(self, value, with_font=False):
        save(self.call('CFStringCreateWithCString',0,self.put(value.encode()+b'\0'),UTF8))
        if with_font:
            self.global_arg('kCFTypeDictionaryKeyCallBacks',2).global_arg('kCFTypeDictionaryValueCallBacks',1)
            save(self.call('CFDictionaryCreateMutable',0,0),1)
            self.global_arg('kCTFontAttributeName',6).code.extend(b'\x48\x8b\x36\x4c\x89\xf2')
            load(self,1).call('CFDictionarySetValue',None)
            self.code.extend(b'\x4c\x89\xea')
            load(self).call('CFAttributedStringCreate',0,None)
        else:
            load(self).call('CFAttributedStringCreate',0,None,0)
        save(self,3).release(0)
        if with_font:
            self.release(1).release(2)
        return self

    def bitmap(self, size):
        load(self).call('CGBitmapContextGetData',None).call('write',1,None,size)
        return self.release(2).release(0).release(1)


class Typography(DemandFixture):
    def guest(self, program, reason='ok', profile=PROFILE, argv=('probe',)):
        out,s = cg.Graphics.guest(self,program,reason,profile,argv)
        if reason=='ok':
            self.assertEqual(s['text_left'],0)
            self.assertEqual(s['status'],0)
        return out,s

    def test_profile_and_ordinals(self):
        self.guest(dy.image(b'\xc3', needs=[CT]),'unsupported-framework',cg.PROFILE)
        self.guest(dy.image(b'\xc3', needs=[CT.replace(b'/Versions/A',b'')]))
        for provider,symbol in [(CT,b'_CGFontRetain'),(cg.CG,b'_CTLineDraw'),
                                (CF,b'_kCTFontAttributeName'),(CT,b'_CTUnknown')]:
            self.guest(dy.image(b'\xc3', needs=[provider], imports=[(1,symbol)]),'unresolved-symbol')

    def test_utf16_mapping_surrogates_and_advances(self):
        a = Writer().font()
        p = a.put('HIOĤ😀?'.encode('utf-16le'))
        a.put(bytes(48))
        load(a,2).call('CTFontGetGlyphCount',None).check(6)
        load(a,2).call('CTFontGetUnitsPerEm',None).check(1024)
        load(a,2).call('CTFontGetGlyphsForCharacters',None,p,p,7).check(0)
        a.code.extend(b'\x49\xc7\xc0\x03\0\0\0')
        load(a,2).call('CTFontGetAdvancesForGlyphs',None,1,p,p+14)
        a.call('write',1,p,62).release(2)
        out,s=self.guest(a)
        self.assertEqual(out,struct.pack('<7H6d',2,3,4,5,0,0,0,24,0,12,0,24,0))
        self.assertEqual((s['text_mapped'],s['text_missing']),(6,2))

    def test_curves_holes_composite_and_pixel_coverage(self):
        a=Writer().start(96,40,ptr=0).font().paint(0,0,0,1)
        a.draw([2,3,4,5],[4,8,28,8,40,8,68,8])
        out,s=self.guest(a.bitmap(96*40*4))
        def sample(x,y):
            at=4*((39-y)*96+x)
            return out[at:at+4]
        points=[(0,0),(7,10),(15,11),(16,20),(24,30),(33,16),
                (38,23),(42,20),(52,20),(52,30),(52,10),(65,10)]
        self.assertEqual(b''.join(sample(*p) for p in points),ref.expected('line'))
        self.assertEqual(sample(79,36),b'\0\0\0\xff')
        self.assertTrue(any(0<alpha<255 for alpha in out[3::4]))
        self.assertEqual((s['text_drawn'],s['text_contours']),(4,6))

    def test_path_reuse_after_font_release(self):
        a=Writer().start(36,36,ptr=0).font().paint(1,0,0,1)
        translate=a.put(struct.pack('<6d',1,0,0,1,6,4))
        save(load(a,2).call('CTFontCreatePathForGlyph',None,3,translate),3)
        a.release(2).code.extend(b'\x4c\x89\xfe')
        a.context('AddPath').context('FillPath')
        load(a).call('CGBitmapContextGetData',None).call('write',1,None,36*36*4)
        out,_=self.guest(a.release(3).release(0).release(1))
        self.assertEqual(out[3::4],bytes(8*36)+(bytes(10)+b'\xff'*4+bytes(22))*24+bytes(4*36))

    def test_attribute_lifetime_and_metrics(self):
        a=Writer().font().text('HIO',True)
        save(load(a,3).call('CTLineCreateWithAttributedString',None)).release(3)
        p=DATA+1800
        load(a).call('CTLineGetTypographicBounds',None,p,p+8,p+16)
        load(a).call('CTLineGetOffsetForStringIndex',None,2,p+24)
        a.fp(35,0)
        load(a).call('CTLineGetStringIndexForPosition',None).check(2)
        out,s=self.guest(a.call('write',1,p,32).release(0))
        self.assertEqual(out,struct.pack('<4d',26,6,0,36))
        self.assertEqual(s['text_lines'],1)

    def test_run_survives_parent_and_slice(self):
        a=Writer().text('AV😀B')
        save(load(a,3).call('CTLineCreateWithAttributedString',None)).release(3)
        load(a).call('CTLineGetGlyphRuns',None).call('CFArrayGetValueAtIndex',None,0)
        save(a.call('CFRetain',None),1).release(0)
        load(a,1).call('CTRunGetGlyphCount',None).check(4)
        p=DATA+1024
        load(a,1).call('CTRunGetStringIndices',None,1,0,p)
        load(a,1).call('CTRunGetGlyphs',None,1,2,p+24)
        load(a,1).call('CTRunGetPositions',None,1,1,p+28)
        out,s=self.guest(a.call('write',1,p,44).release(1))
        self.assertEqual(struct.unpack('<3Q2H',out[:28]),(1,2,4,86,0))
        self.assertAlmostEqual(struct.unpack('<2d',out[28:])[0],6.24)
        self.assertEqual(s['text_missing'],1)

    def test_breaks_and_line_range(self):
        a=Writer().text('hi abc\r\ndef')
        save(load(a,3).call('CTTypesetterCreateWithAttributedString',None)).release(3)
        for kind,index,width,count in [('Line',0,32,3),('Cluster',0,32,4),('Line',3,80,5)]:
            load(a.fp(width)).call('CTTypesetterSuggest'+kind+'Break',None,index).check(count)
        save(load(a).call('CTTypesetterCreateLine',None,3,3),1).release(0)
        load(a,1).call('CTLineGetGlyphCount',None).check(3)
        self.guest(a.release(1))

    def test_invalid_file_returns_null(self):
        data=bytearray(ref.face())
        loca=struct.unpack_from('>I',data,data.index(b'loca')+8)[0]
        data[loca+4:loca+8]=b'\xff'*4
        for raw in (b'x',data,ref.face()[:300]):
            a=Writer(raw)
            save(a.call('CGDataProviderCreateWithData',0,DATA,len(raw),0))
            a.call('CGFontCreateWithDataProvider',None).check(0)
            self.guest(a.release(0))

    def test_component_cycle_and_limits(self):
        data=bytearray(ref.face())
        loca=struct.unpack_from('>I',data,data.index(b'loca')+8)[0]
        start=struct.unpack_from('>I',data,data.index(b'glyf')+8)[0]
        offset=struct.unpack_from('>I',data,loca+20)[0]
        struct.pack_into('>H',data,start+offset+12,5)
        a=Writer().font(data=data)
        self.guest(load(a,2).call('CTFontCreatePathForGlyph',None,5,0),'text-service')
        self.guest(Writer().call('CGDataProviderCreateWithData',0,DATA,3<<20,0),'text-service')
        a=Writer().font()
        self.guest(load(a,2).call('CTFontGetGlyphsForCharacters',None,DATA,DATA,513),'text-service')
        a=Writer().font().release(2)
        self.guest(load(a,2).call('CTFontGetGlyphCount',None),'text-service')

    def test_multi_page_font_and_full_advance_array(self):
        a=Writer(b'pad').font(data=ref.face()+bytes(16384))
        p=a.put(struct.pack('<H',2)*512+bytes(7168))
        a.code.extend(b'\x49\xc7\xc0\x00\x02\0\0')
        load(a,2).call('CTFontGetAdvancesForGlyphs',None,1,p,p)
        out,_=self.guest(a.call('write',1,p,8192).release(2))
        self.assertEqual(out,struct.pack('<dd',24,0)*512)

    def test_classic_kerning_and_hit_test(self):
        data=bytearray(ref.face())
        # Reuse the optional post table's footprint for one H-I kern pair.
        pos=data.index(b'post')
        offset=struct.unpack_from('>I',data,pos+8)[0]
        data[pos:pos+4]=b'kern'
        struct.pack_into('>11Hh',data,offset,0,1,0,20,1,1,6,0,0,2,3,-96)
        a=Writer().font(data=data).text('HI',True)
        save(load(a,3).call('CTLineCreateWithAttributedString',None)).release(3)
        p=DATA+1800
        load(a).call('CTLineGetOffsetForStringIndex',None,1,p)
        load(a).call('CTLineGetOffsetForStringIndex',None,2,p+8)
        load(a.fp(11,0)).call('CTLineGetStringIndexForPosition',None).check(1)
        out,_=self.guest(a.call('write',1,p,16).release(0))
        self.assertEqual(out,struct.pack('<2d',21,33))

    def test_named_substitute_and_family(self):
        a=Writer(b'Helvetica\0')
        save(a.call('CFStringCreateWithCString',0,DATA,UTF8))
        save(load(a.fp(14)).call('CTFontCreateWithName',None,0),2).release(0)
        save(load(a,2).call('CTFontCopyFamilyName',None)).release(2)
        load(a).call('CFStringGetCString',None,DATA+100,64,UTF8).check(1)
        out,s=self.guest(a.call('write',1,DATA+100,12).release(0))
        self.assertEqual(out,b'Ryzova Grid\0')
        self.assertEqual((s['text_files'],s['text_fonts']),(0,1))

    def test_dense_glyph_single_fill_and_crossing_budget(self):
        from compact_macos_m28_font import simple
        def dense(pts,count):
            data=bytearray(ref.face())
            rec=data.index(b'glyf')
            start=struct.unpack_from('>I',data,rec+8)[0]
            loc=struct.unpack_from('>I',data,data.index(b'loca')+8)[0]
            first=struct.unpack_from('>I',data,loc+20)[0]
            glyphs=data[start:start+first]+simple(*[pts]*count)
            struct.pack_into('>II',data,rec+8,len(data),len(glyphs))
            struct.pack_into('>I',data,loc+24,len(glyphs))
            a=Writer().start(12,12,ptr=0).font(data=data+glyphs).paint(0,0,0,0.5)
            return a.draw([5],[0,0])
        # 576 points in overlapping contours. Painting contours separately
        # would accumulate alpha instead of producing a single 50% fill.
        shape=[(0,0,1),(0,128,1),(0,256,1),(256,256,1),(256,128,1),(256,0,1)]
        out,s=self.guest(dense(shape,96).bitmap(12*12*4))
        self.assertEqual(out[3::4],bytes(48)+(bytes([128])*8+bytes(4))*8)
        self.assertEqual((s['text_contours'],s['draws']),(96,1))
        self.guest(dense([(32*i,256*(i%2),1) for i in range(6)],100),'text-service')

    def test_format12_supplementary_mapping(self):
        data=bytearray(ref.face())
        at=struct.unpack_from('>I',data,data.index(b'cmap')+8)[0]
        # Replace format 4 with a single U+1F600 group in format 12.
        struct.pack_into('>H',data,at+6,10)
        struct.pack_into('>HH6I',data,at+12,12,0,28,0,1,0x1f600,0x1f600,4)
        a=Writer().font(data=data)
        p=a.put('😀'.encode('utf-16le'))
        load(a,2).call('CTFontGetGlyphsForCharacters',None,p,p,2).check(1)
        out,s=self.guest(a.call('write',1,p,4).release(2))
        self.assertEqual(out,struct.pack('<HH',4,0))
        self.assertEqual((s['text_mapped'],s['text_missing']),(1,0))

    def test_text_matrix_and_context_position(self):
        a=Writer().text('A')
        save(load(a,3).call('CTLineCreateWithAttributedString',None),2).release(3)
        a.start(40,20,ptr=0).paint(1,0,0,1)
        a.stack(1,0,0,1,3,4).context('SetTextMatrix')
        a.code.extend(b'\x48\x83\xc4\x30')
        for _ in range(2):
            a.code.extend(b'\x4c\x89\xe6')
            load(a,2).call('CTLineDraw',None)
        out,s=self.guest(a.bitmap(40*20*4))
        ink=[(i%40,19-i//40) for i,c in enumerate(out[3::4]) if c]
        self.assertEqual((min(x for x,y in ink),min(y for x,y in ink)),(3,4))
        self.assertGreater(max(x for x,y in ink),14)
        self.assertEqual(s['text_drawn'],2)

    def test_empty_line_and_invalid_slice(self):
        a=Writer().text('')
        save(load(a,3).call('CTLineCreateWithAttributedString',None)).release(3)
        load(a).call('CTLineGetGlyphCount',None).check(0)
        load(a).call('CTLineGetGlyphRuns',None).call('CFArrayGetCount',None).check(0)
        self.guest(a.release(0))
        a=Writer().text('😀')
        load(a,3).call('CTTypesetterCreateWithAttributedString',None)
        self.guest(a.call('CTTypesetterCreateLine',None,1,1),'text-service')

    def test_data_provider_snapshot_and_copy(self):
        a=Writer(ref.face())
        save(a.call('CFDataCreate',0,DATA,len(a.data)))
        save(a.call('CGDataProviderCreateWithCFData',None),1).release(0)
        save(load(a,1).call('CGFontCreateWithDataProvider',None)).release(1)
        save(load(a.fp(32)).call('CTFontCreateWithGraphicsFont',None,0,0),2).release(0)
        save(load(a.fp(16),2).call('CTFontCreateCopyWithAttributes',None,0,0),3).release(2)
        p=a.put(struct.pack('<H',4))
        a.code.extend(b'\x49\xc7\xc0\x01\0\0\0')
        load(a,3).call('CTFontGetAdvancesForGlyphs',None,1,p,p)
        out,s=self.guest(a.call('write',1,p,16).release(3))
        self.assertEqual(out,struct.pack('<dd',12,0))
        self.assertEqual(s['text_fonts'],2)

    @staticmethod
    def arm_metrics():
        # Size in D0, CGFont in X0, optional pointers in X1 and X2.
        # Save the returned width independently of the CGSize output array.
        code,imports=[0xaa1e03f3],[]
        def call(owner,name):
            code.extend([0x90000030,0xf9400210 | len(imports)<<10,0xd63f0200])
            imports.append((owner,('_'+name).encode()))
        def imm(rd,value):
            code.append(0xd2800000 | value<<5 | rd)
        def mov(rd,rn):
            code.append(0xaa0003e0 | rn<<16 | rd)
        def data(rd,offset):
            code.extend([0x90000040 | rd,0x91000000 | offset<<10 | rd<<5 | rd])
        font=ref.face()
        imm(0,0)
        data(1,128)
        imm(2,len(font))
        imm(3,0)
        call(2,'CGDataProviderCreateWithData')
        mov(20,0)
        call(2,'CGFontCreateWithDataProvider')
        mov(21,0)
        data(9,0)
        code.append(0xfd400120)  # LDR D0,[X9]
        imm(1,0)
        imm(2,0)
        call(1,'CTFontCreateWithGraphicsFont')
        mov(22,0)
        imm(1,1)
        data(2,8)
        data(3,16)
        imm(4,3)
        call(1,'CTFontGetAdvancesForGlyphs')
        data(9,64)
        code.append(0xfd000120)  # STR D0,[X9]
        for reg in (20,21,22):
            mov(0,reg)
            call(3,'CFRelease')
        imm(0,1)
        data(1,16)
        imm(2,56)
        call(4,'write')
        imm(0,0)
        mov(30,19)
        code.append(0xd65f03c0)
        return dy.image(dy.words(*code),needs=[CT,cg.CG,CF,dy.SYSTEM],imports=imports,arm=True,
                     data=struct.pack('<d3H',16,2,3,4).ljust(128,b'\0')+font)

    def test_arm64_font_size_and_double_return(self):
        out,s=self.guest(self.arm_metrics())
        self.assertEqual((out,s['cpu']),(struct.pack('<7d',12,0,6,0,12,0,30),'arm64'))

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            directory = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((directory/'reference.json').read_text())
            if 'paged_text' not in proof:
                self.skipTest('reference predates M28')
            app = ref.verify(arch, directory, proof['paged_text'])
            for name in ref.CASES:
                out,s = self.guest(app, argv=('probe', name))
                self.assertEqual(out,(directory/(name+'28.bin')).read_bytes())
                self.assertEqual(s['frameworks'],3)
        commands,markers = [],{}
        ref.guest_checks(commands,markers,self.root,'http://10.0.2.2:8000',refs)
        self.assertEqual(len(markers),4)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()),240)
