# SPDX-License-Identifier: GPL-3.0-only
"""Offline PE32+ tests for the opt-in private working directory."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_compact_windows_w21_files import (API as FILE_API, PATH, build, client, dword,
                                           open_file, prologue, read)
from compact_windows_w23_paths import (CWD, EXPECTED, FILES, fixture, grants, wide)

API=FILE_API+('SetCurrentDirectoryW','GetCurrentDirectoryW','GetStdHandle')
BUF,COUNT=0x2900,0x2c00
ROOT=('-workdir','.')
BASE='資料😀'
NAME='සිංහල.txt'
GRANT=('-workdir',BASE,'-map-file',BASE+'/'+NAME,'source')


def invoke(c,name):
    return c.invoke(API.index(name))


def chdir(c):
    return invoke(c.lea('rcx',PATH),'SetCurrentDirectoryW')


def cwd(c,capacity=260):
    return invoke(c.emit('b9').emit(dword(capacity)).lea('rdx',BUF),'GetCurrentDirectoryW')


def full(capacity,leaf=False):
    c=prologue().lea('rcx',PATH).emit('ba').emit(dword(capacity)).lea('r9',BUF).emit('4d89c8')
    if leaf:
        c.lea('r9',COUNT)
    else:
        c.emit('4531c9')
    return invoke(c,'GetFullPathNameW')


def write(c,n,at=BUF):
    invoke(c.emit('b9f5ffffff'),'GetStdHandle').emit('4889c1')
    if at is None:
        c.rip('488b15',COUNT)
    else:
        c.lea('rdx',at)
    c.emit('41b8').emit(dword(n)).lea('r9',COUNT+8).emit('48c744242000000000')
    return invoke(c,'WriteFile').emit('31c0')


class Workdir(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work=Path(tmp.name).resolve()
        cls.runner=cls.work/'scale'
        build(cls.runner)
        (cls.work/'source').write_bytes(b'abcd')
        (cls.work/'hidden').write_bytes(b'host')
        for i,data in enumerate(FILES.values()):
            (cls.work/('in'+str(i))).write_bytes(data)

    def launch(self,blob,flags=GRANT,output=b'',code=0,status='ok',cli=True):
        exe=self.work/'paths.exe'
        exe.write_bytes(blob)
        cmd=[self.runner]+(['-cli'] if cli else [])+list(flags)+['-swap','private','-argv',exe]
        p=subprocess.run(cmd,cwd=self.work,capture_output=True,input=b'',timeout=20)
        self.assertEqual((p.returncode,p.stdout),(code,output),p.stderr)
        self.assertIn(('status='+status+' ').encode(),p.stderr)
        self.assertFalse((self.work/'private').exists())
        self.assertEqual(exe.read_bytes(),blob)
        self.assertEqual((self.work/'source').read_bytes(),b'abcd')
        self.assertEqual((self.work/'hidden').read_bytes(),b'host')
        return p.stderr

    def check(self,c,path=NAME,**kwargs):
        raw=path.encode('utf-16le',errors='surrogatepass')+b'\0\0'
        self.assertLess(len(raw),BUF-PATH)
        data=raw.ljust(BUF-PATH,b'\0')+b'!'*(COUNT-BUF+16)
        return self.launch(client(c,API,data),**kwargs)

    def error(self,c,error,**kwargs):
        log=self.check(invoke(c,'GetLastError'),code=error if error<256 else 1,**kwargs)
        self.assertIn(f' code={error} '.encode(),log)

    def refuse(self,flags,**kwargs):
        log=self.check(prologue().emit('31c0'),flags=flags,code=10,status='api-policy',**kwargs)
        self.assertIn(b'steps=0 ',log)

    def test_relative_read_and_directory_round_trip(self):
        log=self.launch(fixture(),['-workdir',CWD,*grants()],output=EXPECTED)
        self.assertIn(b'reads=1 ',log)
        self.assertIn(b'listed=1',log)

    def test_explicit_cli_only_and_one_workdir(self):
        self.refuse(GRANT[2:])
        self.refuse(GRANT,cli=False)
        self.refuse(ROOT)
        self.refuse(GRANT+ROOT)
        self.refuse(('-workdir','',*GRANT[2:]))
        self.refuse(('-workdir',BASE+'/'+NAME,*GRANT[2:]))
        self.refuse(('-workdir','missing',*GRANT[2:]))
        self.refuse(('-workdir','../'+BASE,*GRANT[2:]))

    def test_bad_aliases_and_encoding(self):
        for name in ('','/a','a//b','a/','.',r'C:\a','a/../b','a/./b','a:stream',
                     'a\\b.','a ','*','?','a\x01','a\x7f','a\x85','x~1','f<','f>',r'a|b',
                     b'x\xc0\x80',b'a\xed\xa0\x80',b'a\xf0\x9f',b'a\xf4\x90\x80\x80'):
            with self.subTest(name=name):
                self.refuse(ROOT+('-input-file',name,'source'))

    def test_devices_and_superscript_digits(self):
        for name in ('CON','nUl .log','LPT².txt','COM¹','com³.x','conin$','CONOUT$.log','AUX.txt','lpt9'):
            self.refuse(ROOT+('-map-file',BASE+'/'+name,'source'))
            self.error(open_file(prologue()),123,path=name)

    def test_conflicts_across_mapped_and_snapshot_grants(self):
        for alias in (BASE+'/'+NAME.upper(),BASE,BASE+'/'+NAME+'/other'):
            self.refuse(GRANT+('-input-file',alias,'source'))
        self.refuse(ROOT+('-input-file',BASE,'source')+GRANT[2:])

    def test_limits_count_units_not_utf8_bytes(self):
        for name in ['文'*63,'😀'*31+'x','/'.join(['a']*16),'/'.join(['文'*59]*3+['文'*60])]:
            self.check(invoke(prologue().lea('rcx',PATH),'GetFileAttributesW'),
                       name,flags=ROOT+('-input-file',name,'source'),code=128)
        for name in ['😀'*32,'文'*64,'/'.join(['a']*17),'/'.join(['文'*59]*3+['文'*61])]:
            self.refuse(ROOT+('-input-file',name,'source'))

    def test_unpaired_surrogate_cannot_match_a_grant(self):
        for path in ['\ud800','\udfff','x\ud800a','\ud800/../'+NAME,'\udc00'+NAME]:
            self.error(open_file(prologue()),123,path=path)

    def test_normalization_is_not_lossy(self):
        flags=ROOT+('-input-file','café','source','-map-file','cafe\u0301','hidden')
        for path,expected in [('CAFé',b'abcd'),('cafe\u0301',b'host')]:
            c=read(open_file(prologue()).emit('4889c7'),4,dest=BUF,count=COUNT)
            self.check(write(c,4),path,flags=flags,output=expected)
        self.error(open_file(prologue()),2,path='CAFÉ',flags=flags)

    def test_root_relative_parent_and_extended_local_paths(self):
        for path in ['./'+NAME,NAME[:-3]+'TXT','../'+BASE+'/'+NAME,
                     'C:/'+BASE+'/'+NAME,'\\\\?\\C:\\'+BASE+'\\'+NAME]:
            c=read(open_file(prologue()).emit('4889c7'),4,dest=BUF,count=COUNT)
            self.check(write(c,4),path,output=b'abcd')

    def test_no_host_or_other_drive_fallback(self):
        for path in ['../../hidden','C:/../hidden',r'\\server\share',r'\\.\C:\hidden',
                     r'\\?\C:\..\hidden',r'D:\hidden',r'C:hidden','./../..','./a:b','a//b']:
            self.error(open_file(prologue()),123,path=path)
        for path in ('hidden','source','../hidden','../source','C:/hidden'):
            self.error(open_file(prologue()),2,path=path)

    def test_relative_resolution_obeys_combined_limits(self):
        self.error(open_file(prologue()),123,path='/'.join(['x']*16))
        self.error(open_file(prologue()),123,path='/'.join(['文'*59]*4))

    def test_failed_change_preserves_directory(self):
        expected=wide('C:\\'+BASE+'\0')
        for path,error in [('unknown',3),(NAME,267),('../..',123),('D:/',123)]:
            self.error(chdir(prologue()),error,path=path)
            self.check(write(cwd(chdir(prologue())),len(expected)),path,output=expected)

    def test_current_directory_buffer_lengths_and_no_partial_write(self):
        expected=wide('C:\\'+BASE+'\0')
        n=len(expected)//2
        for capacity in (0,n-1):
            self.check(cwd(prologue(),capacity),code=n)
            self.check(write(cwd(prologue(),capacity),4),output=b'!!!!')
        self.check(cwd(prologue(),n),code=n-1)
        self.check(write(cwd(prologue(),n),len(expected)),output=expected)

    def test_full_path_leaf_pointer_and_required_size(self):
        name='📁/'+NAME
        expected=wide('C:\\'+BASE+'\\📁\\'+NAME+'\0')
        n=len(expected)//2
        self.check(full(0),name,code=n)
        self.check(write(full(n-1,True),4),name,output=b'!!!!')
        self.check(full(n),name,code=n-1)
        self.check(write(full(n),len(expected)),name,output=expected)
        self.check(write(full(n,True),len(wide(NAME))+2,None),name,output=wide(NAME+'\0'))
        self.check(write(full(260,True),8,COUNT),'.',output=bytes(8))

    def test_final_handle_path_preserves_granted_spelling(self):
        flags=('-workdir','pRoJ','-input-file','Proj/A','source','-map-file','PROJ/'+NAME,'source')
        expected=wide('\\\\?\\C:\\Proj\\'+NAME+'\0')
        c=open_file(prologue()).emit('4889c1').lea('rdx',BUF).emit('41b804010000 4531c9')
        self.check(write(invoke(c,'GetFinalPathNameByHandleW'),len(expected)),
                   NAME[:-3]+'TXT',flags=flags,output=expected)

    def test_enumeration_returns_both_surrogate_units(self):
        name='🍵'+NAME
        flags=ROOT+('-map-file',name,'source')
        c=invoke(prologue().lea('rcx',PATH).lea('rdx',BUF),'FindFirstFileW')
        self.check(write(c,len(wide(name))+2,BUF+44),'*',flags=flags,output=wide(name+'\0'))

    def test_root_change_and_no_cross_launch_state(self):
        self.check(write(cwd(chdir(prologue())),8),'..',output=wide('C:\\\0'))
        self.check(cwd(prologue()),code=len(wide('C:\\'+BASE))//2)


if __name__=='__main__':
    unittest.main()
