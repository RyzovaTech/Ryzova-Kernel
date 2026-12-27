# SPDX-License-Identifier: GPL-3.0-only
"""Execute real AMD64 instructions and imported calls against bounded guest views."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w21_files import (API as FILE_API, BUF, PATH, COUNT, build,
                                           client, dword, open_file, prologue, read, seek)
from compact_windows_w22_maps import HIGH, MAP_RECEIPT, TAIL, fixture, sparse

API = FILE_API + ('MapViewOfFile','UnmapViewOfFile','DuplicateHandle','CreateFileMappingA')
GRANT = ('-map-file','data','source')
ROOT = Path(__file__).resolve().parents[1]


def invoke(c,name):
    return c.invoke(API.index(name))


def stack(c,offset,value):
    return c.emit('48b8').emit(struct.pack('<Q',value)).emit('48894424').emit(bytes([offset]))


def section(maximum=0,protection=2,access=0x80000000,named=False,ansi=False):
    c=open_file(prologue(),access=access).emit('4889c7 4889c1 31d2 41b8')
    c.emit(dword(protection)).emit('41b9').emit(dword(maximum>>32))
    stack(c,32,maximum & 0xffffffff)
    stack(c,40,int(named))
    return invoke(c,'CreateFileMappingA' if ansi else 'CreateFileMappingW').emit('4889c6')


def view(c,offset=0,length=0,access=4):
    c.emit('4889f1 ba').emit(dword(access)).emit('41b8').emit(dword(offset>>32))
    c.emit('41b9').emit(dword(offset & 0xffffffff))
    return invoke(stack(c,32,length),'MapViewOfFile')


def duplicate(c,flags=2,inherit=0,process=-1):
    c.emit('48c7c1 ffffffff 4889fa 49c7c0').emit(dword(process & 0xffffffff)).lea('r9',COUNT)
    stack(c,32,0)
    stack(c,40,inherit)
    return invoke(stack(c,48,flags),'DuplicateHandle')


class MappedCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work=Path(tmp.name)
        cls.runner=cls.work/'scale'
        build(cls.runner)
        sparse(cls.work/'high')

    def setUp(self):
        self.source=self.work/'source'
        self.source.write_bytes(b'abcd')

    def run_blob(self,blob,flags=GRANT,code=0,status='ok',output=b'',cli=True):
        exe=self.work/'views.exe'
        exe.write_bytes(blob)
        cmd=[self.runner]+(['-cli'] if cli else [])+list(flags)+['-swap','private','-argv',exe]
        p=subprocess.run(cmd,cwd=self.work,input=b'',capture_output=True,timeout=30)
        self.assertEqual((p.returncode,p.stdout),(code,output),p.stderr)
        self.assertIn(('status='+status+' ').encode(),p.stderr)
        self.assertFalse((self.work/'private').exists())
        self.assertEqual(exe.read_bytes(),blob)
        return p.stderr

    def check(self,c,**kwargs):
        payload='data\0'.encode('utf-16le').ljust(COUNT+8-PATH,b'\0')
        return self.run_blob(client(c,API,payload),**kwargs)

    def error(self,c,expected,**kwargs):
        report=self.check(invoke(c,'GetLastError'),code=expected if expected<256 else 1,**kwargs)
        self.assertIn(f' code={expected} '.encode(),report)

    def test_high_offset_prefix_cross_page_and_closed_handles(self):
        report=self.run_blob(fixture(),('-map-file','source.bin','high'),output=TAIL)
        self.assertIn(MAP_RECEIPT,report)
        self.assertIn(b'reads=0 bytes=0 ',report)

    def test_64_bit_size_and_seek(self):
        flags=('-map-file','data','high')
        for name,offset in [('GetFileAttributesExW',28),('GetFileInformationByHandle',32),
                            ('GetFileSizeEx',4)]:
            if name=='GetFileAttributesExW':
                c=prologue().lea('rcx',PATH).emit('31d2').lea('r9',BUF).emit('4d89c8')
            else:
                c=open_file(prologue()).emit('4889c1').lea('rdx',BUF)
            self.check(invoke(c,name).rip('8b05',BUF+offset),code=1,flags=flags)
        c=open_file(prologue()).emit('4889c7')
        seek(c,HIGH,0)
        report=self.check(read(c,4096).rip('8b05',COUNT),code=len(TAIL),flags=flags)
        self.assertIn(b'loads=1 fetched=12',report)

    def test_page_cache_hit_and_eviction(self):
        self.source.write_bytes(b'a'+bytes(64*4096-1)+b'z')
        c=view(section()).emit('4889c3 0fb603 0fb603 0fb68300000400 0fb603')
        report=self.check(c,code=97)
        self.assertIn(b'bytes=4 loads=3 fetched=8193',report)

    def test_explicit_length_and_offset_zero_to_end(self):
        self.source.write_bytes(bytes(65536)+b'xyz')
        self.check(view(section(65538),65536).emit('0fb64001'),code=121)
        for c in (view(section(65538),65536),view(section(),65536,2)):
            self.check(c.emit('0fb64002'),code=6,status='memory-fault')
        self.error(view(section(),65536,4),87)
        self.error(view(section(),65536,2**64-1),87)
        self.error(view(section(),2**64-65536),87)
        self.error(view(section(),1),1132)

    def test_mapped_snapshot_uses_captured_bytes_and_old_size_limit(self):
        report=self.check(view(section(ansi=True)).emit('0fb64003'),flags=('-input-file','data','source'),code=100)
        self.assertIn(b'CW_MAP files=0 maps=1 views=1',report)
        self.assertIn(b'bytes=1 loads=0 fetched=0',report)
        self.source.write_bytes(bytes(65537))
        self.check(prologue(),flags=('-input-file','data','source'),code=10,status='api-policy')

    def test_rights_never_upgrade(self):
        for protection in [4,8,0x20,0x40,0x1000002]:
            self.error(section(protection=protection),5)
        for access in [0,1,2,6,0x20,0xf001f]:
            self.error(view(section(),access=access),5)
        self.error(section(access=0),5)
        self.error(section(named=True),50)
        self.error(section(maximum=5),5)
        self.source.write_bytes(b'')
        self.error(section(),1006)

    def test_view_rejects_writes_execution_and_partial_overflow(self):
        for op in ['c60000','ffe0','8b4001','0fb64004']:
            with self.subTest(op=op):
                self.check(view(section()).emit(op),code=6,status='memory-fault')
        self.assertEqual(self.source.read_bytes(),b'abcd')

    def test_stale_view_never_aliases_a_reused_slot(self):
        c=view(section()).emit('4889c3 4889c1')
        invoke(c,'UnmapViewOfFile')
        self.check(view(c).emit('0fb603'),code=6,status='memory-fault')
        c=view(section()).emit('4889c3 4889c1')
        invoke(c,'UnmapViewOfFile')
        self.error(invoke(c.emit('4889d9'),'UnmapViewOfFile'),487)
        c=view(section()).emit('488d4801')
        self.error(invoke(c,'UnmapViewOfFile'),487)

    def test_mapping_handle_is_not_a_file(self):
        c=section().emit('4889f7')
        self.error(read(c,1),6)
        c=section().emit('4889f1')
        invoke(c,'CloseHandle')
        self.error(view(c),6)
        self.error(view(open_file(prologue()).emit('4889c6')),6)

    def test_distinct_views_and_capacity(self):
        for n in (16,17):
            c=section().emit('bb').emit(dword(n))
            loop=len(c.bytes)
            view(c).emit('ffcb 75')
            c.emit(struct.pack('b',loop-len(c.bytes)-1))
            if n==17:
                self.error(c,8)
            else:
                report=self.check(c.emit('0fb600'),code=97)
                self.assertIn(b'views=16 unmapped=0 peak=16',report)

    def test_duplicate_shares_position_and_survives_close(self):
        c=open_file(prologue()).emit('4889c7')
        duplicate(c)
        read(c,1,count=COUNT-8)  # Keep the duplicate token intact.
        invoke(c.emit('4889f9'),'CloseHandle')
        c.rip('488b3d',COUNT)
        self.check(read(c,1).rip('0fb605',BUF),code=98)
        c=section().emit('4889f7')
        duplicate(c)
        invoke(c.emit('4889f1'),'CloseHandle')
        self.check(view(c.rip('488b35',COUNT)).emit('0fb600'),code=97)

    def test_cross_process_inheritance_and_close_source_refused(self):
        for options in [dict(process=1),dict(inherit=1),dict(flags=3),dict(flags=0)]:
            c=open_file(prologue()).emit('4889c7')
            self.error(duplicate(c,**options),5)

    def test_admission_never_widens_legacy_profiles(self):
        for flags in [('-a','7',*GRANT),('-pipe',*GRANT),('-surface',*GRANT),
                      ('-map-file','../x','source'),('-map-file','NUL','source'),
                      (*GRANT,'-input-file','DATA','source'),
                      (*GRANT,'-input-file','Data/x','source'),
                      ('-input-file','data/x','source',*GRANT)]:
            report=self.check(prologue(),flags=flags,code=10,status='api-policy')
            self.assertIn(b'steps=0 ',report)
        self.check(prologue(),cli=False,code=10,status='api-policy')

    def test_source_and_count_limits(self):
        (self.work/'link').symlink_to(self.source)
        os.mkfifo(self.work/'fifo')
        with (self.work/'over').open('wb') as stream:
            stream.truncate((8<<30)+1)
        for name in ['over','link','fifo','missing','.']:
            self.check(prologue(),flags=('-map-file','data',name),code=10,status='api-policy')
        flags=tuple(x for i in range(32) for x in ('-map-file',str(i),'source'))
        self.check(prologue().emit('31c0'),flags=flags)
        self.check(prologue(),flags=flags+GRANT,code=10,status='api-policy')
        self.check(prologue(),flags=tuple(x for i in range(8) for x in ('-map-file',str(i),'high')),
                   code=3,status='bounds')
        self.check(view(section()).emit('0fb600'),code=97)

    def test_open_descriptor_identity_truncation_and_limits(self):
        probe=self.work/'provider'
        w=ROOT/'ryzova/compat/windows'
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror',
                        '-I',w,ROOT/'tests/fixtures/windows_w22_provider.c',
                        *[w/(s+'.c') for s in ('loader','cpu','api','crt','sync_objects','files')],
                        '-o',probe],check=True)
        subprocess.run([probe],cwd=self.work,check=True,timeout=10)


if __name__=='__main__':
    unittest.main()
