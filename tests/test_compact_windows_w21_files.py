# SPDX-License-Identifier: GPL-3.0-only
"""Offline PE32+ regressions for read-only file grants in the paged CLI."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, prologue
from compact_windows_w21_files import compare

API = ('CreateFileW','ReadFile','CloseHandle','GetLastError','SetFilePointerEx',
       'GetFileSizeEx','GetFileInformationByHandle','GetFileInformationByHandleEx',
       'GetFileType','FindFirstFileW','FindNextFileW','FindClose','GetFileAttributesW',
       'GetFullPathNameW','GetFileAttributesExW','GetFinalPathNameByHandleW',
       'CreateFileMappingW','WriteFile')
GRANT = ('-input-file','dir/file.txt','source')
PATH, BUF, COUNT = 0x2600, 0x2800, 0x12a00


def dword(value):
    return struct.pack('<I',value)


def call(c, name):
    return c.invoke(API.index(name))


def open_file(c, access=0x80000000, share=7, mode=3, flags=0):
    c.lea('rcx',PATH).emit('ba').emit(dword(access)).emit('41b8').emit(dword(share))
    c.emit('4531c9 48c7442420').emit(dword(mode))
    c.emit('48c7442428').emit(dword(flags)).emit('48c744243000000000')
    return call(c,'CreateFileW')


def read(c, n, dest=BUF, count=COUNT, name='ReadFile'):
    c.emit('4889f9').lea('rdx',dest).emit('41b8').emit(dword(n))
    c.lea('r9',count).emit('48c744242000000000')
    return call(c,name)


def seek(c, amount, origin):
    c.emit('4889f9 48ba').emit(struct.pack('<q',amount)).emit('4531c0 41b9').emit(dword(origin))
    return call(c,'SetFilePointerEx')


class FileCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name).resolve()
        cls.runner = cls.work/'scale'
        build(cls.runner)

    def setUp(self):
        self.source = self.work/'source'
        self.source.write_bytes(b'abcd')

    def check(self, c, path='dir/file.txt', flags=GRANT, code=0, status='ok', cli=True):
        data = (path+'\0').encode('utf-16le').ljust(COUNT-PATH+4,b'\0')
        blob = client(c,API,data)
        exe = self.work/'file.exe'
        exe.write_bytes(blob)
        original = self.source.read_bytes()
        cmd = [self.runner]+(['-cli'] if cli else [])+list(flags)+['-swap','private','-argv',exe]
        p = subprocess.run(cmd, cwd=self.work, capture_output=True, input=b'',timeout=15)
        self.assertEqual((p.returncode,p.stdout),(code,b''),p.stderr)
        self.assertIn(('status='+status+' ').encode(),p.stderr)
        self.assertEqual(self.source.read_bytes(),original)
        self.assertEqual(exe.read_bytes(),blob)
        self.assertFalse((self.work/'private').exists())
        return p.stderr

    def error(self, c, expected, **kwargs):
        report = self.check(call(c,'GetLastError'),code=expected,**kwargs)
        self.assertIn(f' code={expected} '.encode(),report)

    def test_alias_rejection_is_pre_execution(self):
        for name in ['NUL','x/con.txt','x/../y','/x','d:relative','x:y','x.','x ','x//y',
                     r'\\?\C:\a','a'*64,'/'.join(['a']*17),'東京','a*']:
            with self.subTest(name=name):
                report = self.check(prologue().emit('31c0'), flags=('-input-file',name,'source'),
                                    status='api-policy',code=10)
                self.assertIn(b'steps=0 ',report)

    def test_conflict_both_orders_duplicates_and_limit(self):
        for flags in [GRANT+('-input-file',name,'source') for name in
                      ['dir','DIR/FILE.TXT','dir/file.txt/sub']]+[
                          ('-input-file','x','source')*9,
                          tuple(x for i in range(9) for x in ('-input-file',str(i),'source'))]:
            self.check(prologue().emit('31c0'),flags=flags,code=10,status='api-policy')

    def test_missing_directory_link_and_oversize(self):
        (self.work/'link').symlink_to('source')
        self.source.write_bytes(bytes(65537))
        for path in ['missing','.', 'link','source']:
            self.check(prologue().emit('31c0'),flags=GRANT[:2]+(path,),code=10,status='api-policy')
        self.source.write_bytes(bytes(65536))
        self.check(prologue().emit('31c0'))

    def test_no_implicit_grants_or_mask_bypass(self):
        self.check(prologue().emit('31c0'),cli=False,code=10,status='api-policy')
        self.error(open_file(prologue()),5,flags=())
        for bit in [9,10,11,13]:
            self.check(prologue().emit('31c0'),flags=GRANT+('-a',str(0xffff^(1<<bit))),
                       status='api-policy',code=10)
        c = open_file(prologue()).emit('4889c7')
        self.check(seek(c,0,0),flags=GRANT+('-a','0xefff'),status='api-policy',code=10)

    def test_real_path_omitted_and_unsafe_guest_names(self):
        self.error(open_file(prologue()),2,path='source')
        for path in ['../source',r'\\server\share',r'\\.\C:\dir\file.txt',r'\\?\D:\file',
                     r'C:dir\file.txt',r'C:\..\source','dir/file.txt:ads','dir/東京','dir/*']:
            with self.subTest(path=path):
                self.error(open_file(prologue()),123,path=path)

    def test_relative_absolute_and_extended_paths_share_contents(self):
        for path in ['./DIR/file.txt',r'C:\dir\FILE.TXT',r'\\?\C:\dir\file.txt']:
            c = open_file(prologue()).emit('4889c7')
            report = self.check(read(c,20).rip('8b05',BUF).emit('2d61626364'),path)
            self.assertIn(b'reads=1 bytes=4 ',report)

    def test_metadata_and_invalid_read_access(self):
        for name,offset,expected in [('GetFileInformationByHandle',36,4),
                                     ('GetFileInformationByHandle',40,1),('GetFileSizeEx',0,4)]:
            c = open_file(prologue(),access=0).emit('4889c1').lea('rdx',BUF)
            self.check(call(c,name).rip('8b05',BUF+offset),code=expected)
        c = open_file(prologue()).emit('4889c1')
        self.check(call(c,'GetFileType'),code=1)
        c = open_file(prologue(),access=0).emit('4889c7')
        self.error(read(c,1),5)

    def test_extended_metadata_bounds_and_layout(self):
        for kind,size,offset,value in [(0,40,32,128),(1,24,8,4),(9,8,0,128),(18,24,8,3)]:
            for length in (size,size-1):
                c = open_file(prologue()).emit('4889c1').lea('rdx',BUF)
                c.emit('4989d0 ba').emit(dword(kind)).emit('41b9').emit(dword(length))
                call(c,'GetFileInformationByHandleEx')
                if length==size:
                    self.check(c.rip('8b05',BUF+offset),code=value)
                else:
                    self.error(c,122)

    def test_eof_short_reads_and_seeks(self):
        c = open_file(prologue()).emit('4889c7')
        read(c,2)
        read(c,8)
        read(c,8)
        report = self.check(c.rip('8b05',COUNT))
        self.assertIn(b'reads=3 bytes=4 ',report)
        for amount,origin,char in [(1,0,'b'),(2,1,'c'),(-1,2,'d')]:
            c = open_file(prologue()).emit('4889c7')
            seek(c,amount,origin)
            self.check(read(c,1).rip('8b05',BUF),code=ord(char))
        c = open_file(prologue()).emit('4889c7')
        self.error(seek(c,-5,2),131)

    def test_sharing_and_stale_handle(self):
        for first,second in [(0,1),(1,0)]:
            c = open_file(prologue(),share=first)
            self.error(open_file(c,share=second),32)
        c = open_file(prologue()).emit('4889c7 4889c1')
        call(c,'CloseHandle')
        open_file(c)
        self.error(read(c,1),6)

    def test_handle_exhaustion_is_bounded(self):
        c = prologue().emit('bb1f000000')
        loop = len(c.bytes)
        open_file(c).emit('ffcb 75')
        c.emit(struct.pack('b',loop-len(c.bytes)-1))
        self.error(c,4)

    def test_write_create_overlapped_and_mapping_denied(self):
        for kwargs in [dict(access=0x40000000),dict(mode=2),dict(mode=4),dict(flags=0x40000000)]:
            self.error(open_file(prologue(),**kwargs),5)
        c = open_file(prologue()).emit('4889c1 31d2 41b804000000 4531c9')
        self.error(call(c,'CreateFileMappingW'),5)
        c = open_file(prologue()).emit('4889c7')
        self.check(read(c,1,name='WriteFile'),code=10,status='api-policy')

    def test_buffer_permissions_and_read_quota(self):
        for dest,count in [(0x1000,COUNT),(0x2200,COUNT),(BUF,0x1000)]:
            c = open_file(prologue()).emit('4889c7')
            self.check(read(c,4,dest,count),code=6,status='memory-fault')
        self.source.write_bytes(b'X'*65536)
        c = open_file(prologue()).emit('4889c7 bb41000000')
        loop = len(c.bytes)
        seek(c,0,0)
        read(c,65536).emit('ffcb 75')
        c.emit(struct.pack('b',loop-len(c.bytes)-1))
        report = self.check(c,code=3,status='bounds')
        self.assertIn(b'reads=64 bytes=4194304 ',report)

    def test_directory_exact_search_and_handle_types(self):
        def first():
            return call(prologue().lea('rcx',PATH).lea('rdx',BUF),'FindFirstFileW')
        for path,attr in [('*',16),('dir/*',128),('dir/file.txt',128)]:
            self.check(first().rip('8b05',BUF),path,code=attr)
        self.check(first().rip('0fb705',BUF+44),'dir/*',code=ord('f'))
        self.error(call(first().emit('4889c1').lea('rdx',BUF),'FindNextFileW'),18,path='dir/*')
        self.error(call(first().emit('4889c1'),'CloseHandle'),6,path='dir/*')
        c = first().emit('4889c7 4889c1')
        call(c,'FindClose')
        self.error(call(c.emit('4889f9'),'FindClose'),6,path='dir/*')

    def test_directories_attributes_and_paths(self):
        c = prologue().lea('rcx',PATH)
        self.check(call(c,'GetFileAttributesW'),path='.',code=16)
        c = prologue().lea('rcx',PATH).emit('31d2').lea('r9',BUF).emit('4d89c8')
        self.check(call(c,'GetFileAttributesExW').rip('8b05',BUF+32),code=4)
        c = prologue().lea('rcx',PATH).emit('31d2 4531c0 4531c9')
        self.check(call(c,'GetFullPathNameW'),code=len('C:/dir/file.txt')+1)
        c = open_file(prologue()).emit('4889c1').lea('rdx',BUF).emit('41b800010000 4531c9')
        self.check(call(c,'GetFinalPathNameByHandleW'),code=len(r'\\?\C:\dir\file.txt'))

    def test_wrong_binary_never_runs(self):
        path = self.work/'wrong.exe'
        path.write_bytes(b'MZ')
        with self.assertRaises(ValueError):
            compare(path,self.work,True)


if __name__ == '__main__':
    unittest.main()
