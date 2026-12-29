# SPDX-License-Identifier: GPL-3.0-only
"""Exercise real AMD64 parent and child PEs in the paged interpreter."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, pe, prologue
from compact_windows_w29_children import (APP, BLOCK, BUF, CMD, COUNT, EXIT, FIRST, INPUT,
    KEY, KEY_PTR, NAME, PI, SA, SI, TEXT, VAL, Parent, dword, pipe, wide)


def done(code=0):
    return pe(b'\xb8'+dword(code)+b'\xc3')


def echo():
    c=Parent().emit('b9f6ffffff').call('GetStdHandle').emit('4889c1')
    c.lea('rdx',BUF).emit('41b800040000').lea('r9',COUNT)
    c.emit('48c744242000000000').check('ReadFile')
    c.emit('b9f5ffffff').call('GetStdHandle').emit('4889c1')
    c.lea('rdx',BUF).rip('448b05',COUNT).lea('r9',COUNT+4)
    return c.emit('48c744242000000000').check('WriteFile').emit('31c0').finish()


def spawn(**kw):
    return Parent().prepare().launch(**kw).collect(0,1,2)


def error(c,n):
    return c.expect(0).call('GetLastError').expect(n).emit('31c0')


def getvar(c):
    return c.lea('rcx',KEY_PTR).lea('rdx',BUF).emit('41b880000000').call('GetEnvironmentVariableW')


class Children(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.runner=Path(tmp.name).resolve()/'scale'
        build(cls.runner)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/'config').write_bytes(b'cfg')

    def check(self,c,child=None,flags=(),code=0,status='ok',out=b'',grant=True,budget=262144):
        parent=c.finish()
        child=done() if child is None else child
        (self.root/'parent.exe').write_bytes(parent)
        (self.root/APP).write_bytes(child)
        opts=['-child',APP,APP] if grant else []
        p=subprocess.run([self.runner,'-cli','-b',str(budget),*opts,*flags,'-argv','parent.exe'],
                         env=dict(os.environ,RIPGREP_CONFIG_PATH='host-only'),cwd=self.root,
                         input=b'not for the child',capture_output=True,timeout=30)
        self.assertEqual((p.returncode,p.stdout),(code,out),p.stderr)
        self.assertIn(f'status={status} '.encode(),p.stderr)
        self.assertEqual((self.root/'parent.exe').read_bytes(),parent)
        self.assertEqual((self.root/APP).read_bytes(),child)
        self.assertEqual((self.root/'config').read_bytes(),b'cfg')
        self.assertEqual({x.name for x in self.root.iterdir()},{APP,'config','parent.exe'})
        return p.stderr

    def test_opaque_pid_thread_and_full_exit_dword(self):
        for n in (0,1,259,0xf1234567):
            p=spawn().eof(1).eof(2).rip('8b05',EXIT).expect(n).emit('31c0')
            self.assertIn(b'runs=1 waits=1 pipes=3 live=0',self.check(p,done(n)))

    def test_child_pid_and_main_thread_match_process_information(self):
        for name,offset in [('GetCurrentProcessId',16),('GetCurrentThreadId',20)]:
            child=client(prologue().invoke(0),(name,))
            p=spawn().rip('8b05',EXIT).rip('3b05',PI+offset).fail('0f85').emit('31c0')
            self.check(p,child)

    def test_sealed_pipe_replaces_host_stdin(self):
        p=spawn().forward(1).eof(2).emit('31c0')
        log=self.check(p,echo(),out=TEXT)
        self.assertIn(f'stdin={len(TEXT)} stdout={len(TEXT)} stderr=0'.encode(),log)

    def test_both_streams_remain_separate(self):
        child=Parent()
        for std,data,at in [(0xfffffff5,b'out',BUF),(0xfffffff4,b'err',BUF+8)]:
            child.put(at,data).emit('b9').emit(dword(std)).call('GetStdHandle').emit('4889c1')
            child.lea('rdx',at).emit('41b803000000').lea('r9',COUNT)
            child.emit('48c744242000000000').check('WriteFile')
        self.check(spawn().forward(2).forward(1).emit('31c0'),child.emit('31c0').finish(),out=b'errout')

    def test_live_parent_environment_is_copied(self):
        c=Parent()
        getvar(c).expect(len(wide(FIRST))//2-1)
        c.lea('rcx',KEY_PTR).emit('31d2').check('SetEnvironmentVariableW')
        child=error(getvar(c),203).finish()
        p=Parent().lea('rcx',KEY_PTR).lea('rdx',VAL).check('SetEnvironmentVariableW')
        p.prepare().launch().collect(0,1,2).rip('8b05',EXIT).expect(0)
        self.check(getvar(p).expect(len(wide(FIRST))//2-1).emit('31c0'),child)

    def test_explicit_unicode_block_replaces_inherited_environment(self):
        for value,expect in [('ය😀',3),('',0)]:
            p=Parent().put(BLOCK,wide(KEY+'='+value+'\0')).prepare()
            p.launch(flags=0x400,env=BLOCK).collect(0,1,2).rip('8b05',EXIT).expect(expect)
            self.check(getvar(p).expect(6).emit('31c0'),getvar(Parent()).finish(),['-env',KEY,'parent'])
        child=error(getvar(Parent()),203).finish()
        self.check(Parent().put(BLOCK,wide('\0')).prepare().launch(flags=0x400,env=BLOCK)
                   .collect(0,1,2).rip('8b05',EXIT),child,['-env',KEY,'parent'])

    def test_malformed_blocks_rejected_before_execution(self):
        for data in (wide('A=1\0a=2\0'),wide('bad\0'),wide('=value\0'),b'\x00\xd8\0\0\0\0'):
            p=Parent().put(BLOCK,data).prepare().launch(flags=0x400,env=BLOCK)
            self.assertIn(b'runs=0 ',self.check(error(p,87)))

    def test_default_child_cannot_read_host_environment(self):
        self.check(spawn().rip('8b05',EXIT),error(getvar(Parent()),203).finish())

    def test_child_input_is_explicit(self):
        c=prologue().lea('rcx',NAME).invoke(0)
        data=bytearray(0x200)
        data[NAME-SA:NAME-SA+len(wide('input'))]=wide('input')
        child=client(c,('GetFileAttributesW',),data)
        for flags,found in [(['-child-input','input','config'],True),
                            (['-input-file','input','config'],False)]:
            p=spawn().rip('8b05',EXIT).emit('83f8ff').fail('0f84' if found else '0f85').emit('31c0')
            self.check(p,child,flags)

    def test_explicit_name_or_quoted_command(self):
        for opts in ({'app':0},{'cmd':0},{}):
            p=Parent().put(NAME,wide('C:\\RG.exe')).prepare().launch(**opts)
            self.check(p.collect(0,1,2).rip('8b05',EXIT))

    def test_command_keeps_unicode_and_spaces(self):
        child=client(prologue().invoke(0).emit('0fb74012'),('GetCommandLineW',))
        p=Parent().put(CMD,wide('"rg.exe" සිංහල')).prepare().launch()
        self.check(p.collect(0,1,2).rip('8b05',EXIT).expect(ord('ස')).emit('31c0'),child)

    def test_ungranted_or_nested_create_fails_closed(self):
        child=error(Parent().launch(),5).finish()
        self.check(error(Parent().launch(),5),grant=False)
        self.check(spawn().rip('8b05',EXIT),child)

    def test_guest_cannot_select_another_image(self):
        for name in ('parent.exe','..\\rg.exe','C:\\dir\\rg.exe','\\\\server\\rg.exe','rg','rg.exe.extra'):
            p=Parent().put(NAME,wide(name)).prepare().launch()
            self.assertIn(b'runs=0 ',self.check(error(p,2)))
        p=Parent().put(CMD,wide('"rg.exe"other')).prepare().launch(app=0)
        self.check(error(p,87))

    def test_invalid_grants_rejected_before_guest_entry(self):
        for opts in (['-child','again.exe',APP],['-child-input',APP,'config'],['-a','0xfffffbf']):
            self.assertIn(b'steps=0 ',self.check(Parent(),flags=opts,status='api-policy',code=10))
        for opts in (['-child-input','input','config'],['-child','../x.exe',APP],
                     ['-child','test.com',APP],['-child','NUL.exe',APP],['-child',APP,'absent']):
            self.check(Parent(),flags=opts,grant=False,status='api-policy',code=10)

    def test_bad_image_is_a_creation_error(self):
        self.check(error(Parent().prepare().launch(),193),bytes(512))

    def test_startup_info_and_handle_validation(self):
        for kw in ({'flags':4},{'env':BLOCK},{'cwd':NAME},{'inherit':0},{'err':1}):
            self.check(error(Parent().prepare().launch(**kw),87))
        for addr in (SI,SI+60,SI+16):
            self.check(error(Parent().put(addr,dword(7)).prepare().launch(),87))
        p=Parent().prepare().inherit(pipe(1,True),0).launch()
        self.check(error(p,6))
        self.check(error(Parent().prepare().close(pipe(0)).launch(),6))

    def test_open_stdin_writer_cannot_block(self):
        p=Parent().channel(0).channel(1).channel(2).feed().launch()
        self.check(error(p,87))

    def test_invalid_guest_addresses_fail_before_child(self):
        # Nonzero arguments are image-relative offsets. Use unmapped RVAs.
        for kw in ({'pi':0},{'si':0},{'cmd':0x5000},{'app':0x5000},{'env':0x5000,'flags':0x400}):
            p=Parent().prepare().launch(**kw)
            self.assertIn(b'runs=0 ',self.check(p,code=6,status='memory-fault'))

    def test_process_and_thread_handle_lifetimes(self):
        p=Parent().prepare().launch().emit('85c0').fail()
        p.rip('488b0d',PI+8).emit('31d2').call('WaitForSingleObject').expect(0)
        error(p.rip('488b0d',PI+8).lea('rdx',EXIT).call('GetExitCodeProcess'),6)
        p.close(PI+8).close(PI)
        p.rip('488b0d',PI).emit('31d2').call('WaitForSingleObject').expect(0xffffffff)
        p.call('GetLastError').expect(6)
        self.check(error(p.rip('488b0d',PI).call('CloseHandle'),6))

    def test_pipe_lifetimes_short_reads_and_broken_pipe(self):
        p=Parent().channel(0)
        error(p.read(0),232)
        p.feed().close(pipe(0,True))
        p.rip('488b0d',pipe(0)).lea('rdx',BUF).emit('41b802000000').lea('r9',COUNT)
        p.emit('48c744242000000000').check('ReadFile').rip('8b05',COUNT).expect(2)
        p.read(0).emit('85c0').fail().rip('8b05',COUNT).expect(len(TEXT)-2)
        self.check(p.eof(0).emit('31c0'))
        p=Parent().channel(0).close(pipe(0)).rip('488b0d',pipe(0,True))
        p.lea('rdx',INPUT).emit('41b801000000').lea('r9',COUNT).emit('48c744242000000000')
        self.check(error(p.call('WriteFile'),109))

    def test_pipe_count_and_capacity(self):
        p=Parent()
        for i in range(8):
            p.channel(0)
        p.lea('rcx',pipe(0)).lea('rdx',pipe(0,True)).emit('4531c0 4531c9')
        self.check(error(p.call('CreatePipe'),8))
        p=Parent().channel(0).rip('488b0d',pipe(0,True)).lea('rdx',INPUT)
        p.emit('41b801000100').lea('r9',COUNT).emit('48c744242000000000')
        self.check(error(p.call('WriteFile'),112))

    def test_four_process_limit(self):
        p=Parent().prepare()
        for _ in range(4):
            p.launch().emit('85c0').fail().close(PI).close(PI+8)
        self.assertIn(b'runs=4 ',self.check(error(p.launch(),8)))

    def test_child_and_parent_share_instruction_budget(self):
        p=Parent().prepare().launch()
        log=self.check(p,pe(b'\xeb\xfe'),budget=2048,code=8,status='instruction-budget')
        self.assertIn(b'steps=2048 ',log)

    def test_child_fault_stops_parent_and_discards_publication(self):
        self.check(Parent().prepare().launch(),pe(bytes.fromhex('31c0 8b00 c3')),
                   ['-stdout-file','result','discard'],code=6,status='memory-fault')


if __name__=='__main__':
    unittest.main()
