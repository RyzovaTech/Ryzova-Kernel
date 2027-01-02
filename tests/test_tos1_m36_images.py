# SPDX-License-Identifier: GPL-3.0-only
"""ImageIO and NSImage through actual guest calls, plus standalone codec vectors."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zlib

import test_tos1_m14_dyld as dy
import test_tos1_m33_shell as shell
import test_tos1_m34_documents as docs
import compact_macos_m36_check as ref
import compact_macos_m36_preview as preview
from compact_macos_m36_preview import chunk


def png(w,h,rows,kind=6,depth=8,extra=b'',level=6,packed=None):
    stream=zlib.compress(rows,level) if packed is None else packed
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,depth,kind,0,0,0))+
            extra+chunk(b'IDAT',stream[:3])+chunk(b'IDAT',stream[3:])+chunk(b'IEND',b''))


def stripes():
    return png(200,20,(b'\0'+bytes.fromhex('ff0000ff00ff00ff')*100)*20)


class Pixels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get('M36_PIXELS'):
            cls.probe=Path(os.environ['M36_PIXELS']).resolve()
            return
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.probe=Path(tmp.name)/'codec'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-pedantic','-O2',
                        shell.ROOT/'tests/fixtures/tos1_m36_pixels.c','-o',cls.probe],check=True)

    def read(self,blob,*args,want=0):
        p=subprocess.run([self.probe,*(args or ['raw'])],input=blob,capture_output=True,timeout=10)
        self.assertEqual(p.returncode,want,p.stderr)
        return p.stdout

    def test_png_stored_fixed_dynamic_and_adaptive_filters(self):
        src=preview.coast()
        raw=self.read(src)
        self.assertEqual(raw[:7],b'200 76\n')
        self.assertEqual(self.read(self.read(src,'png')),raw)
        data=(b'\0'+bytes(range(120)))*70
        for level in [0,1,9]:
            self.assertEqual(self.read(png(30,70,data,level=level)),b'30 70\n'+bytes(range(120))*70)
        self.assertEqual(len(zlib.decompress(self.read(src,'png')[41:-16])),801*76)

    def test_palette_packed_gray_and_transparency(self):
        table=chunk(b'PLTE',bytes.fromhex('ffffff223344'))+chunk(b'tRNS',b'\0\x80')
        self.assertEqual(self.read(png(2,1,b'\0@',3,1,table)),b'2 1\n'+bytes.fromhex('ffffff0022334480'))
        self.assertEqual(self.read(png(2,1,b'\0\x1f',0,4)),b'2 1\n'+bytes.fromhex('111111ffffffffff'))
        self.assertEqual(self.read(png(1,1,b'\0\x7f\x04',4)),b'1 1\n'+bytes.fromhex('7f7f7f04'))
        self.read(png(2,1,b'\0\xc0',3,2,table),want=2)

    def test_real_png_filters(self):
        for f in range(5):
            # First pixel of the second row, predictors 0, 0, 6, 3, 6.
            row=bytes([f])+bytes([9-[0,0,6,3,6][f]])*4
            self.assertEqual(self.read(png(1,2,b'\0'+b'\6'*4+row)),b'1 2\n'+b'\6'*4+b'\t'*4)

    def test_png_integrity_and_limits(self):
        src=stripes()
        for blob in [src[:-1],src+b'x',src[:30]+b'x'+src[31:],png(1,1,b'\0'*6),png(1,1,b'\0'*4),
                     png(1025,1,b''),png(0,1,b''),png(1,1,b'\5abcd'),png(1,1,b'\0abcd',depth=16),
                     png(1,1,b'\0abcd',extra=chunk(b'FAIL',b'')),png(1,1,b'',packed=b'\x78\x01\x07xxxx'),
                     png(1,1,b'',packed=zlib.compress(b'\0abcd')[:-1]+b'\0')]:
            self.read(blob,want=2)

    def test_jpeg_odd_dimensions_chroma_and_alpha(self):
        src=png(17,13,(b'\0'+bytes.fromhex('08163300')*17)*13)
        for quality in ['1','55','85','100']:
            blob=self.read(src,'jpeg',quality)
            self.assertTrue(blob.startswith(b'\xff\xd8\xff\xe0') and blob.endswith(b'\xff\xd9'))
            raw=self.read(blob)
            self.assertTrue(raw.startswith(b'17 13\n'))
            self.assertGreater(min(raw[6:]),239)
            self.assertEqual(self.read(self.read(blob,'png')),raw)

    def test_invalid_jpeg_and_output_capacity(self):
        src=stripes()
        blob=self.read(src,'jpeg')
        for broken in [blob[:-2],blob[:30],blob+b'\0',blob.replace(b'\xff\xc0',b'\xff\xc2',1),
                       blob.replace(b'\xff\xdb\0C',b'\xff\xdb\xff\xff',1),b'\xff\xd8\xff\xe0\0\1xx']:
            self.read(broken,want=2)
        for fmt in ['png','jpeg']:
            self.assertEqual(self.read(src,fmt,'80','10',want=4),b'')
        for q in ['0','101']:
            self.read(src,'jpeg',q,want=4)


class Images(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shell.Shell.setUpClass.__func__(cls)

    def setUp(self):
        # Leave room for the extra LC_LOAD_DYLIB records.
        self.addCleanup(setattr,dy,'ENTRY',dy.ENTRY)
        dy.ENTRY=2048
        docs.Documents.setUp(self)

    cmd=shell.Shell.cmd
    drive=shell.Shell.drive
    app=docs.Documents.app

    def test_imageio_source_and_thumbnail_ownership(self):
        src=stripes()
        a=shell.client()
        a.call('CFDataCreate',0,a.put(src),len(src)).stow(3)
        a.call('CGImageSourceCreateWithData',None,0).stow(4).drop(3)
        a.arg(7,4).call('CGImageSourceGetCount').check(1)
        a.arg(7,4).call('CGImageSourceGetStatus').check(0)
        a.arg(7,4).call('CGImageSourceGetType').stow(5)
        a.string(6,'public.png').arg(7,5).arg(6,6).call('CFEqual').check(1)
        for index,op,slot in [(1,'Image',None),(0,'Thumbnail',7),(0,'Image',8)]:
            a.arg(7,4).arg(6,(index,)).arg(2,(0,)).call('CGImageSourceCreate'+op+'AtIndex')
            a.stow(slot) if slot else a.check(0)
        a.drop(4,6)
        for slot,w,h in [(7,128,13),(8,200,20)]:
            a.arg(7,slot).call('CGImageGetWidth').check(w)
            a.arg(7,slot).call('CGImageGetHeight').check(h)
        self.app(a.drop(7,8))

    def test_imageio_destination_pins_and_reopens(self):
        a=shell.client()
        src=stripes()
        a.call('CFDataCreate',0,a.put(src),len(src)).stow(3)
        a.call('CGImageSourceCreateWithData',None,0).stow(4).drop(3)
        a.arg(7,4).arg(6,(0,)).arg(2,(0,)).call('CGImageSourceCreateImageAtIndex').stow(5).drop(4)
        a.string(7,'public.jpeg').call('CFDataCreateMutable',0,0).stow(6)
        for n in [2,1]:
            a.arg(7,6).arg(6,7).arg(2,(n,)).arg(1,(0,)).call('CGImageDestinationCreateWithData')
            a.stow(8) if n==1 else a.check(0)
        a.arg(7,8).call('CGImageDestinationFinalize').check(0)
        a.arg(7,8).arg(6,5).arg(2,(0,)).call('CGImageDestinationAddImage').drop(5)
        for result in [1,0]:
            a.arg(7,8).call('CGImageDestinationFinalize').check(result)
        a.drop(8).arg(7,6).arg(6,(0,)).call('CGImageSourceCreateWithData').stow(9).drop(6)
        a.arg(7,9).call('CGImageSourceGetType').arg(6,7).call('CFEqual',None).check(1)
        self.app(a.drop(7,9))

    def test_nsimage_shared_view_transform_and_export(self):
        src=stripes()
        a=shell.client()
        a.call('CFDataCreate',0,a.put(src),len(src)).stow(3)
        a.new(4,'NSImage').msg(4,'initWithData:',3).same(4).drop(3)
        a.msg(4,'isValid').check(1)
        for slot in [5,6]:
            a.new(slot,'NSImageView').msg(slot,'setImage:',4)
        a.drop(4).msg(5,'image').same(4)
        a.msg(5,'rotateRight:',(0,)).msg(5,'zoomIn:',(0,))
        a.msg(5,'ryz_quarterTurns').check(1).msg(6,'ryz_quarterTurns').check(0)
        a.msg(5,'ryz_copyPNGData').stow(7).drop(5,6)
        a.arg(7,7).arg(6,(0,)).call('CGImageSourceCreateWithData').stow(8)
        a.arg(7,8).arg(6,(0,)).arg(2,(0,)).call('CGImageSourceCreateImageAtIndex').stow(9)
        a.arg(7,9).call('CGImageGetWidth').check(20)
        a.arg(7,9).call('CGImageGetHeight').check(200)
        self.app(a.drop(7,8,9))

    def test_corrupt_data_returns_nil(self):
        a=shell.client()
        a.call('CFDataCreate',0,a.put(b'not a PNG'),9).stow(3)
        a.call('CGImageSourceCreateWithData',None,0).check(0)
        a.new(4,'NSImage').msg(4,'initWithData:',3).check(0)
        self.app(a.drop(3))

    def test_preview_export_reopen_and_restore(self):
        root=self.root/'preview'
        preview.install(root,small=True)
        self.assertGreater((root/'coast.png').stat().st_size,4095)
        for boot,keys in enumerate([ref.KEYS,b'']):
            p=subprocess.run([self.display,'--capture','--demand','8','--shell','528','352','apps.tsv','state'],
                             cwd=root,input=keys,capture_output=True,timeout=30,check=True)
            self.assertIn(b'failures=0',p.stderr)
            self.assertIn(b'restored=%d'%boot,p.stderr)
            self.assertIn(b'cg_left=0 ',p.stderr)
            self.assertEqual(hashlib.sha256(p.stdout).hexdigest(),ref.RASTER)
            disk=(root/'images.rfs').read_bytes()
            self.assertEqual(hashlib.sha256(disk).hexdigest(),ref.VOLUME)
            version,files=docs.entries(disk)
            self.assertEqual(version,3)
            self.assertEqual(files[preview.DEFAULT+'.png'][2][:8],preview.coast()[:8])
            self.assertEqual(files[preview.DEFAULT+'.jpg'][2][:2],b'\xff\xd8')

    def test_oversized_grant_and_malformed_input(self):
        root=self.root/'preview'
        preview.install(root,small=True)
        for blob,code in [(b'x'*(2097152+1),65),(b'bad image',0)]:
            (root/'coast.png').write_bytes(blob)
            p=subprocess.run([self.display,'--capture','--demand','8','--shell','528','352','apps.tsv','-'],
                             cwd=root,input=b'\rpj',capture_output=True,timeout=30)
            self.assertEqual(p.returncode,code)
            if not code:
                self.assertIn(b'failures=0',p.stderr)
                self.assertIn(b'commits=0',p.stderr)
