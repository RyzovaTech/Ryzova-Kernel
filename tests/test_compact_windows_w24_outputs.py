# SPDX-License-Identifier: GPL-3.0-only
"""Offline tests for a single, explicitly granted Windows result."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, image, prologue
from compact_windows_w24_outputs import API, EXPECTED, GRANT, OPTS, fixture, dword

NAMES=API+('CreateFileMappingW','FindFirstFileW','GetFileAttributesW','FindClose')
PATH,DATA,COUNT,BUF=0x2600,0x2640,0x2650,0x2700
GRANTED=('-output-file','result','out')
REDIR=('-stdout-file','result','out')
LIMIT=1024*1024


def call(c,name):
    return c.invoke(NAMES.index(name))


def opened(c=None,mode=1,access=0xc0000000,share=3,flags=0):
    if c is None:
        c=prologue()
    c.lea('rcx',PATH).emit('ba').emit(dword(access)).emit('41b8').emit(dword(share))
    c.emit('4531c9 48c7442420').emit(dword(mode))
    c.emit('48c7442428').emit(dword(flags)).emit('48c744243000000000')
    return call(c,'CreateFileW').emit('4889c7')


def seek(c,n):
    c.emit('4889f9 48ba').emit(struct.pack('<q',n)).emit('4531c0 4531c9')
    return call(c,'SetFilePointerEx')


def handle(c,name):
    return call(c.emit('4889f9'),name)


def write(c,n=4,at=DATA,count=COUNT,overlap=0):
    c.emit('4889f9').lea('rdx',at).emit('41b8').emit(dword(n)).lea('r9',count)
    return call(c.emit('48c7442420').emit(dword(overlap)),'WriteFile')


def program(c,name='result'):
    data=bytearray(0x400)
    path=(name+'\0').encode('utf-16le')
    data[:len(path)]=path
    data[DATA-PATH:DATA-PATH+4]=b'ABCD'
    return client(c,NAMES,data)


class Outputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.runner=Path(tmp.name).resolve()/'scale'
        build(cls.runner)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work=Path(tmp.name)
        self.target=self.work/'out'
        self.source=self.work/'in'
        self.source.write_bytes(b'original')

    def check(self,c,flags=GRANTED,name='result',code=0,status='ok',stdout=b'',quiet=False):
        exe=self.work/'write.exe'
        data=c if isinstance(c,bytes) else program(c,name)
        exe.write_bytes(data)
        cmd=[self.runner,'-cli',*flags,'-swap','private',*(['-stdio'] if quiet else []),'-argv',exe]
        proc=subprocess.run(cmd,cwd=self.work,capture_output=True,input=b'',timeout=15)
        self.assertEqual((proc.returncode,proc.stdout),(code,stdout),proc.stderr)
        if quiet:
            self.assertEqual(proc.stderr,b'')
        else:
            self.assertIn(('status='+status+' ').encode(),proc.stderr)
        self.assertEqual(self.source.read_bytes(),b'original')
        self.assertEqual(exe.read_bytes(),data)
        self.assertFalse((self.work/'private').exists())
        self.assertFalse(list(self.work.glob('.cw24-*')))
        return proc.stderr

    def error(self,c,expected,**kwargs):
        log=self.check(call(c,'GetLastError'),code=expected,**kwargs)
        self.assertIn(f' code={expected} '.encode(),log)
        self.assertFalse(self.target.exists())

    def test_unicode_duplicate_truncate_reopen_and_readback(self):
        log=self.check(fixture(),flags=OPTS[-2:]+GRANT,stdout=EXPECTED)
        self.assertIn(b'writes=2 bytes=35 charged=40 size=31 published=1',log)
        self.assertEqual((self.work/'client.bin').read_bytes(),EXPECTED)
        self.assertFalse((self.work/GRANT[1]).exists())

    def test_invalid_host_paths_and_multiple_results(self):
        for dest in ('','.','..','.temp','/absolute','../out','./out','a/b',r'a\b','c:out',
                     'out ','a'*64,'private','x\n','資料'):
            with self.subTest(dest=dest):
                log=self.check(prologue().emit('31c0'),flags=GRANTED[:2]+(dest,),code=10,status='api-policy')
                self.assertIn(b'steps=0 ',log)
        for extra in [REDIR,('-output-file','other','b'),('-map-file','RESULT','in'),
                      ('-input-file','result/child','in'),('-a','0xffffffd')]:
            for opts in (GRANTED+extra,extra+GRANTED):
                log=self.check(prologue().emit('31c0'),flags=opts,code=10,status='api-policy')
                self.assertIn(b'steps=0 ',log)
        self.assertEqual(sorted(p.name for p in self.work.iterdir()),['in','write.exe'])

    def test_invisible_before_create(self):
        for op,name in [('GetFileAttributesW','result'),('FindFirstFileW','result'),('FindFirstFileW','*')]:
            self.error(call(prologue().lea('rcx',PATH).lea('rdx',BUF),op),2,name=name)
        for mode in (3,5):
            self.error(opened(mode=mode),2)
        self.check(prologue().emit('31c0'))
        self.assertFalse(self.target.exists())

    def test_published_empty_and_permissions(self):
        self.check(opened(mode=4).emit('31c0'))
        self.assertEqual(self.target.read_bytes(),b'')
        self.assertEqual(self.target.stat().st_mode & 0o077,0)

    def test_dispositions_and_attributes(self):
        self.error(opened(opened()),80)
        self.error(opened(opened(),mode=2),183)
        self.error(opened(opened(),mode=4),183)
        self.error(opened(mode=6),87)
        self.error(opened(flags=0x40000000),5)
        for mode in (2,5):
            c=opened(write(opened()),mode=mode)
            self.check(write(c,2).emit('31c0'))
            self.assertEqual(self.target.read_bytes(),b'AB')
            self.target.unlink()
        c=call(write(opened()).lea('rcx',PATH).lea('rdx',BUF),'FindFirstFileW')
        c=call(c.emit('4889c1'),'FindClose')
        self.check(c.rip('8b05',BUF+32).emit('83e804'))
        self.assertEqual(self.target.read_bytes(),b'ABCD')

    def test_no_implicit_or_ungranted_writes(self):
        self.error(opened(),2,name='in')
        for grant in ('-map-file','-input-file'):
            opts=GRANTED+(grant,'source','in')
            self.error(opened(mode=2),5,flags=opts,name='source')
            c=opened(mode=3,access=0x80000000)
            self.error(write(c),5,flags=opts,name='source')
        self.error(opened(access=4),5)

    def test_share_checks_in_both_directions_precede_truncation(self):
        self.error(opened(opened(share=1),mode=2),32)
        self.error(opened(opened(),mode=3,access=0x80000000,share=1),32)
        c=opened(write(opened(share=1)),mode=2)
        self.check(call(c,'GetLastError').emit('83e820'))
        self.assertEqual(self.target.read_bytes(),b'ABCD')

    def test_denied_mapping_and_stale_handles(self):
        c=write(opened()).emit('4889f9 31d2 41b802000000 4531c9')
        self.error(call(c,'CreateFileMappingW'),5)
        self.error(write(handle(opened(),'CloseHandle')),6)
        for op in ('SetEndOfFile','FlushFileBuffers'):
            self.error(handle(opened(opened(),mode=3,access=0x80000000),op),5)
        self.check(handle(opened(),'FlushFileBuffers').emit('31c0'),
                   flags=GRANTED+('-a','0xfffbfff'),code=10,status='api-policy')

    def test_extend_truncate_and_zero_length_write_past_end(self):
        c=handle(seek(write(opened(access=0x40000000)),1),'SetEndOfFile')
        c=handle(seek(c,5),'SetEndOfFile')
        self.check(write(seek(c,LIMIT+1),0).emit('31c0'))
        self.assertEqual(self.target.read_bytes(),b'A'+bytes(4))

    def test_exact_limit_and_overflow(self):
        self.check(write(seek(opened(),LIMIT-4)).emit('31c0'))
        self.assertEqual(self.target.read_bytes(),bytes(LIMIT-4)+b'ABCD')
        self.target.unlink()
        for pos in (LIMIT-3,2**63-1):
            self.check(write(seek(opened(),pos)),code=3,status='bounds')
            self.assertFalse(self.target.exists())

    def test_gap_work_is_bounded_across_truncations(self):
        c=opened()
        for pos in [LIMIT,0]*4+[1]:
            handle(seek(c,pos),'SetEndOfFile')
        log=self.check(c,code=3,status='bounds')
        self.assertIn(b'charged=4194304 size=0 published=0',log)
        self.assertFalse(self.target.exists())

    def test_interrupted_or_faulted_jobs_discard_prior_bytes(self):
        for fault,code,status in [(lambda c:c.emit('ebfe'),8,'instruction-budget'),
                                  (lambda c:write(c,at=0x5000),6,'memory-fault'),
                                  (lambda c:write(c,overlap=1),10,'api-policy'),
                                  (lambda c:write(c,count=0x1000),10,'api-policy')]:
            c=fault(write(opened()))
            log=self.check(c,flags=GRANTED+('-b','100'),code=code,status=status)
            self.assertIn(b'bytes=4 charged=',log)
            self.assertIn(b'published=0',log)
            self.assertFalse(self.target.exists())
        self.check(write(opened()).emit('b92a000000').invoke(API.index('ExitProcess')),
                   code=42,quiet=True)
        self.assertFalse(self.target.exists())

    def test_preexisting_and_symlink_are_never_replaced(self):
        self.target.write_bytes(b'keep')
        for _ in range(2):
            log=self.check(write(opened()).emit('31c0'),code=10)
            self.assertIn(b'published=0',log)
            if self.target.is_symlink():
                self.assertEqual(self.target.resolve(),self.source)
                break
            self.assertEqual(self.target.read_bytes(),b'keep')
            self.target.unlink()
            self.target.symlink_to(self.source)

    def test_two_publishers_can_only_create_one_result(self):
        jobs=[]
        for n in (2,4):
            exe=self.work/f'client{n}.exe'
            exe.write_bytes(program(write(opened(),n).emit('31c0')))
            jobs.append(subprocess.Popen([self.runner,'-cli',*GRANTED,'-stdio','-argv',exe],
                                         cwd=self.work,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        logs=[p.communicate(timeout=15) for p in jobs]
        codes=[p.returncode for p in jobs]
        self.assertEqual(sorted(codes),[0,10],logs)
        self.assertEqual(self.target.read_bytes(),[b'AB',b'ABCD'][codes.index(0)])
        self.assertFalse(list(self.work.glob('.cw24-*')))

    def test_output_waits_for_terminal_streams(self):
        c=call(write(opened()).emit('b9f5ffffff'),'GetStdHandle').emit('4889c7')
        exe=self.work/'stream.exe'
        exe.write_bytes(program(write(c).emit('31c0')))
        with self.source.open('rb') as unwritable:
            proc=subprocess.run([self.runner,'-cli',*GRANTED,'-stdio','-argv',exe],
                                cwd=self.work,stdout=unwritable,stderr=subprocess.PIPE,timeout=15)
        self.assertEqual(proc.returncode,10)
        self.assertIn(b'published=0',proc.stderr)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.source.read_bytes(),b'original')

    def test_stdout_disk_handle_and_separate_stderr(self):
        c=call(prologue().emit('b9f5ffffff'),'GetStdHandle').emit('4889c7')
        c=write(c)
        c=call(c.emit('b9f4ffffff'),'GetStdHandle').emit('4889c7')
        log=self.check(write(c,2).emit('31c0'),flags=REDIR)
        self.assertIn(b'stdout=0 stderr=2',log)
        self.assertIn(b'AB',log)
        self.assertEqual(self.target.read_bytes(),b'ABCD')

    def test_nt_write_uses_current_position_and_io_status(self):
        c=call(prologue().emit('b9f5ffffff'),'GetStdHandle').emit('4889c7')
        c=write(c,2)
        # Make room for all nine arguments before setting up the IO_STATUS_BLOCK.
        c.emit('4889f9 31d2 4531c0 4531c9')
        c.emit('4883ec10').lea('rdx',COUNT).emit('4889542420').lea('rdx',DATA)
        c.emit('4889542428 31d2 48c744243004000000 4889542438 4889542440')
        c.invoke(len(NAMES)+1).rip('8b0d',COUNT+8).emit('83e904 09c1')
        call(c,'ExitProcess')
        blob=image(c.bytes,(('KERNEL32.dll',NAMES),('ntdll.dll',('NtWriteFile',))),
                   bytes(DATA-PATH)+b'ABCD'+bytes(64))
        self.check(blob,flags=REDIR)
        self.assertEqual(self.target.read_bytes(),b'ABABCD')


if __name__=='__main__':
    unittest.main()
