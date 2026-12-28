# SPDX-License-Identifier: GPL-3.0-only
"""Guest AMD64 private view isolation, rollback and resource limits."""
from pathlib import Path
import struct
import tempfile
import unittest

import test_compact_windows_w22_maps as m
from compact_windows_w27_cow import (EXPECTED, GRANTS, HIGH, OPTS, RECEIPT, backing,
                                      check_backing, fixture)

API = m.API+('MapViewOfFileEx','FlushViewOfFile')
GRANT = ('-cow-file','data','source')
EDIT = [*OPTS[5:],'-output-dir','saved',*GRANTS]


def call(c,name):
    return c.invoke(API.index(name))


def private(c=None,**kwargs):
    return m.view(m.section(protection=8) if c is None else c,access=1,**kwargs).emit('4889c3')


def flush(c,delta=0,length=0):
    c.emit('488d8b').emit(m.dword(delta)).emit('48ba').emit(struct.pack('<Q',length))
    return call(c,'FlushViewOfFile')


def unmap(c):
    return call(c.emit('4889d9'),'UnmapViewOfFile')


def repeat(c,start):
    c.emit('0f85')
    return c.emit(struct.pack('<i',start-len(c.bytes)-4))


def touch(c,pages):
    c.emit('bd').emit(m.dword(pages))  # EBP = remaining pages, RDX walks the view
    c.emit('4889da')
    start = len(c.bytes)
    c.emit('c60221 4881c200100000 ffcd')
    return repeat(c,start)


class PrivateViews(unittest.TestCase):
    run_blob = m.MappedCLI.run_blob

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.runner = Path(tmp.name).resolve()/'scale'
        m.build(cls.runner)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.source = self.work/'source'
        self.source.write_bytes(b'abcd')

    def check(self,c,flags=GRANT,code=0,status='ok',error=0,cli=True):
        if error:
            call(c,'GetLastError')
            code = error if error<256 else 1
        data = 'data\0'.encode('utf-16le').ljust(m.COUNT+8-m.PATH,b'\0')
        before = self.source.read_bytes()
        report = self.run_blob(m.client(c,API,data),flags,code,status,cli=cli)
        self.assertEqual(self.source.read_bytes(),before)
        if error:
            self.assertIn(f' code={error} '.encode(),report)
        return report

    def test_exported_windows_bytes(self):
        backing(self.work/'high')
        log = self.run_blob(fixture(),EDIT)
        self.assertIn(RECEIPT,log)
        self.assertIn(b'bytes=393258 loads=33 fetched=131086',log)
        self.assertIn(b'charged=393290 size=393258 published=3',log)
        self.assertEqual({p.name:p.read_bytes() for p in (self.work/'saved').iterdir()},EXPECTED)
        check_backing(self.work/'high')

    def test_aborted_exports(self):
        backing(self.work/'high')
        log = self.run_blob(fixture(True),EDIT,code=23)
        self.assertIn(RECEIPT,log)
        self.assertIn(b'published=0',log)
        self.assertFalse((self.work/'saved').exists())
        self.assertFalse(list(self.work.glob('.cw25-*')))
        check_backing(self.work/'high')

    def test_only_opted_in_inputs(self):
        for flag in ('-map-file','-input-file'):
            flags = (flag,'data','source')
            self.check(m.section(protection=8),flags,error=5)
            self.check(private(m.section()),flags,error=5)
        for flags in (GRANT+('-output-file','DATA','other'),GRANT+('-map-file','data/x','source'),
                      ('-cow-file','data','.'),('-cow-file','data','missing')):
            self.check(m.prologue(),flags,10,'api-policy')
        self.check(m.prologue(),code=10,status='api-policy',cli=False)

    def test_no_disk_write_or_permission_upgrade(self):
        self.check(m.open_file(m.prologue(),access=0xc0000000),error=5)
        for prot in (4,0x40,0x80,0x1000008):
            self.check(m.section(protection=prot),error=5)
        for access in (0,2,3,6,0x20,0xf001f):
            self.check(m.view(m.section(protection=8),access=access),error=5)
        self.check(m.section(protection=8,access=0),error=5)
        self.check(m.section(protection=8,named=True),error=50)
        self.check(m.section(maximum=5,protection=8),error=5)
        self.check(m.view(m.section(protection=8)).emit('c60021'),code=6,status='memory-fault')

    def test_cow_from_readonly_and_ansi(self):
        for prot in (2,8):
            c = private(m.section(protection=prot,ansi=True)).emit('c6430321 0fb64303')
            self.assertIn(b'pages=1 live=1 peak=1 stored=1',self.check(c,code=33))

    def test_bounds_and_partial_last_page(self):
        self.check(private(offset=1),error=1132)
        self.check(private(length=2**64-1),error=87)
        self.check(private(m.section(3),length=4),error=87)
        self.check(private(length=3).emit('c6430231 0fb64301'),code=98)
        self.check(private(length=3).emit('c6430231 0fb64303'),code=6,status='memory-fault')
        self.check(private().emit('c7430141424344'),code=6,status='memory-fault')
        self.source.write_bytes(b'')
        self.check(m.section(protection=8),error=1006)

    def test_no_address_placement(self):
        c = m.section(protection=8).emit('4889f1 ba01000000 4531c0 4531c9')
        m.stack(c,32,0)
        self.check(call(m.stack(c,40,1<<32),'MapViewOfFileEx'),error=50)

    def test_duplicate_section_and_independent_same_offset(self):
        c = m.duplicate(m.section(protection=8).emit('4889f7'))
        private(c).emit('c60321 4889dd 4889f1')
        call(c,'CloseHandle').rip('488b35',m.COUNT)
        private(c).emit('c6033f 0fb64500')
        self.assertIn(b'pages=2 live=2 peak=2 stored=2',self.check(c,code=33))

    def test_flush_preserves_private_and_disk_read_uses_clean_bytes(self):
        c = flush(private().emit('c60321'),1,3)
        m.read(c,4).rip('0fb605',m.BUF).emit('0fb60b 01c8')
        self.check(c,code=97+33)
        for delta,length in ((4,0),(1,4),(2,2**64-1)):
            self.check(flush(private(),delta,length),error=487)
        self.check(flush(unmap(private())),error=487)
        self.check(flush(private()),GRANT+('-a','0xfffbfff'),10,'api-policy')

    def test_readfile_to_view_across_pages(self):
        self.source.write_bytes(b'abcd'+bytes(8192))
        c = private().emit('4889f9 488d93fe0f0000 41b804000000').lea('r9',m.COUNT)
        call(m.stack(c,32,0),'ReadFile').emit('0fb68301100000')
        self.assertIn(b'pages=2 live=2 peak=2 stored=4',self.check(c,code=100))

    def test_unmap_discards_and_retires_address(self):
        c = unmap(private().emit('c60321'))
        self.assertIn(b'pages=1 live=0 peak=1 stored=1',self.check(private(c).emit('0fb603'),code=97))
        self.check(unmap(private()).emit('0fb603'),code=6,status='memory-fault')
        self.check(m.view(unmap(private())).emit('c60021'),code=6,status='memory-fault')

    def test_full_length_64_bit_page_keys_and_eviction(self):
        # Offset 65536 and HIGH differ by exactly 2**32, including in one view.
        backing(self.work/'high')
        c = private().emit('c6830000010021 48ba').emit(struct.pack('<Q',HIGH))
        c.emit('4801da c6023f 0fb602 0fb68b00000100 01c8')
        log = self.check(c,('-cow-file','data','high'),code=33+63)
        self.assertIn(b'pages=2 live=2 peak=2 stored=2',log)
        self.assertIn(b'loads=2 fetched=8192',log)
        check_backing(self.work/'high')

    def test_live_limit_spans_views(self):
        self.source.write_bytes(bytes(1<<20))
        c = touch(private(),256)
        log = self.check(touch(private(c),1),code=3,status='bounds')
        self.assertIn(b'pages=256 live=256 peak=256 stored=256',log)

    def test_unmap_reclaims_live_pages_but_not_first_touch_budget(self):
        self.source.write_bytes(bytes(1<<20))
        c = m.section(protection=8)
        for _ in range(4):
            unmap(touch(private(c),256))
        log = self.check(touch(private(c),1),code=3,status='bounds')
        self.assertIn(b'pages=1024 live=0 peak=256 stored=1024',log)

    def test_repeated_stores_are_charged(self):
        self.source.write_bytes(bytes(65536))
        c = private().emit('bd41000000')
        start = len(c.bytes)
        m.seek(c,0,0).emit('4889f9 4889da 41b800000100').lea('r9',m.COUNT)
        call(m.stack(c,32,0),'ReadFile').emit('ffcd')
        log = self.check(repeat(c,start),code=3,status='bounds')
        self.assertIn(b'pages=16 live=16 peak=16 stored=4194304',log)

    def test_interrupted_live_view(self):
        log = self.check(private().emit('c60321 ebfe'),GRANT+('-b','100'),8,'instruction-budget')
        self.assertIn(b'pages=1 live=1 peak=1 stored=1',log)

    def test_private_hits_obey_combined_read_limit(self):
        self.source.write_bytes(bytes(65536))
        c = private().emit('c60321 bd00040000')
        start = len(c.bytes)
        m.read(m.seek(c,0,0),65536).emit('ffcd')
        log = self.check(repeat(c,start).emit('0fb603'),code=3,status='bounds')
        self.assertIn(b'reads=1024 bytes=67108864 ',log)

    def test_fault_after_export_discards_group(self):
        c = private().emit('c60321')
        c.lea('rcx',m.PATH+16).emit('ba00000040 4531c0 4531c9')
        for at,value in [(32,1),(40,128),(48,0)]:
            m.stack(c,at,value)
        call(c,'CreateFileW').emit('4889c1 4889da 41b804000000').lea('r9',m.COUNT)
        call(m.stack(c,32,0),'WriteFile')
        unmap(c).emit('c60321')
        data = 'data\0'.encode('utf-16le').ljust(16,b'\0')+'out\0'.encode('utf-16le')
        blob = m.client(c,API,data.ljust(m.COUNT+8-m.PATH,b'\0'))
        log = self.run_blob(blob,(*GRANT,'-output-dir','saved','-output-file','out','first'),
                            code=6,status='memory-fault')
        self.assertIn(b'writes=1 bytes=4 charged=5 size=4 published=0',log)
        self.assertFalse((self.work/'saved').exists())
        self.assertEqual(self.source.read_bytes(),b'abcd')


if __name__=='__main__':
    unittest.main()
