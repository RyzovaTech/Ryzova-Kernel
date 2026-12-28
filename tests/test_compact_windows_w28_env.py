# SPDX-License-Identifier: GPL-3.0-only
"""Run environment API calls, pointer probes and a configuration writer as AMD64 PEs."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, prologue
from compact_windows_w28_env import (API, LAUNCH, MODE, OPTS, PROFILE, fixture,
                                     dword, grants, wide, writer)

NAMES=API+('GetStdHandle','SetLastError','GetEnvironmentStrings','GetEnvironmentStringsA',
           'FreeEnvironmentStringsA','ExpandEnvironmentStringsA')
KEY,VALUE,BUF,COUNT=0x2600,0x2800,0x3200,0x7800


def call(c,name):
    return c.invoke(NAMES.index(name))


def query(c,cap=1024,api='GetEnvironmentVariableW',destination=BUF):
    c.lea('rcx',KEY)
    if destination:
        c.lea('rdx',destination)
    else:
        c.emit('31d2')
    return call(c.emit('41b8').emit(dword(cap)),api)


def setvar(c,delete=False,api='SetEnvironmentVariableW'):
    c.lea('rcx',KEY)
    if delete:
        c.emit('31d2')
    else:
        c.lea('rdx',VALUE)
    return call(c,api)


def stdout(c,n,src=BUF):
    call(c.emit('b9f5ffffff'),'GetStdHandle').emit('4889c1')
    if src:
        c.lea('rdx',src)
    else:
        c.emit('4889da')  # RBX points to the snapshot or the PEB block.
    c.emit('41b8').emit(dword(n)).lea('r9',COUNT).emit('48c744242000000000')
    return call(c,'WriteFile')


def peb(c):
    return c.emit('65488b042560000000 488b4020 488b9880000000')


def branch(c,start):
    c.emit('0f85')
    return c.emit(struct.pack('<i',start-len(c.bytes)-4))


class Environment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.runner=Path(temp.name).resolve()/'scale'
        build(cls.runner)

    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work=Path(temp.name)
        self.exe=self.work/'client.exe'

    def check(self,c,key='K',value='V',values=None,flags=(),out=b'',code=0,status='ok',
              error=0,cli=True,profile=None):
        if isinstance(c,bytes):
            blob=c
        else:
            data=bytearray(COUNT+8-KEY)
            for at,text in [(KEY,key),(VALUE,value)]:
                content=wide(text) if isinstance(text,str) else text
                data[at-KEY:at-KEY+len(content)]=content
            if error:
                call(c,'GetLastError')
                code=error if error<256 else 1
            blob=client(c,NAMES,data)
        self.exe.write_bytes(blob)
        cmd=[self.runner,*(['-cli'] if cli else []),'-swap','private',
             *grants(values or {}),*flags,'-argv',self.exe]
        p=subprocess.run(cmd,cwd=self.work,env=dict(os.environ,W28_HOST_ONLY='never disclose'),
                         input=b'',capture_output=True,timeout=30)
        self.assertEqual((p.returncode,p.stdout),(code,out),p.stderr)
        self.assertIn(f'status={status} '.encode(),p.stderr)
        if error:
            self.assertIn(f' code={error} '.encode(),p.stderr)
        self.assertFalse((self.work/'private').exists())
        self.assertEqual(self.exe.read_bytes(),blob)
        saved=self.work/'profile'
        if profile is None:
            self.assertFalse(saved.exists())
        else:
            self.assertEqual(saved.read_bytes(),profile)
        return p.stderr

    def test_real_configuration_client(self):
        log=self.check(fixture(),flags=[*OPTS[5:],*writer()],profile=PROFILE)
        self.assertIn(b'entries=2 queries=4 changes=2 expands=2 snapshots=1 live=0',log)
        self.assertNotIn(MODE.encode(),log)
        self.assertNotIn(LAUNCH['W28_RULES'].encode(),log)

    def test_late_exit_discards_profile(self):
        self.check(fixture(True),flags=[*OPTS[5:],*writer()],code=23)

    def test_missing_host_and_cross_launch_isolation(self):
        self.check(query(prologue()),key='W28_HOST_ONLY',error=203)
        self.check(setvar(prologue()),code=1)
        self.check(query(prologue()),error=203)

    def test_launch_rejects_duplicates_and_invalid_text(self):
        for flags in [('-env','K','x','-env','k','y'),('-env','','v'),('-env','a=b','v'),
                      ('-env','A'*64,'v'),('-env','k','x'*256),('-env','k',b'\xff'),
                      ('-env','k','v','-a','0xfffffbf'),('-a','0xfffffbf','-env','k','v')]:
            log=self.check(prologue(),flags=flags,code=10,status='api-policy')
            self.assertIn(b'steps=0 ',log)
        self.check(prologue(),values={'K':'v'},cli=False,code=10,status='api-policy')

    def test_api_mask_covers_mutation_and_snapshots(self):
        for c in (setvar(prologue()),call(prologue(),'GetEnvironmentStringsW'),query(prologue())):
            self.check(c,flags=['-a','0xfffffbf'],code=10,status='api-policy')

    def test_name_and_value_limits_count_utf16_units(self):
        name='k'*61+'📘'
        val='漢'*253+'📘'
        self.check(query(prologue(),0,destination=None),key=name,values={name:val},code=1)
        self.check(prologue(),values={name+'a':val},code=10,status='api-policy')
        self.check(prologue(),values={name:val+'x'},code=10,status='api-policy')

    def test_get_exact_size_and_query(self):
        text='සිංහල 📄=東京'
        b=wide(text)
        self.check(query(prologue(),0,destination=None),values={'k':text},code=len(b)//2)
        c=query(prologue(),len(b)//2).emit('4889c5')
        self.check(stdout(c,len(b)).emit('89e8'),values={'k':text},code=len(b)//2-1,out=b)

    def test_small_buffer_untouched(self):
        c=prologue().lea('rdx',BUF).emit('c70241414141')
        query(c,2).emit('4889c5')
        self.check(stdout(c,4).emit('89e8'),values={'K':'ab'},out=b'AAAA',code=3)

    def test_empty_value_differs_from_deleted(self):
        c=setvar(prologue()).emit('b9cb000000')
        call(c,'SetLastError')
        self.check(call(query(c),'GetLastError'),value='')
        self.check(query(prologue(),0,destination=None),values={'k':''},code=1)
        self.check(query(setvar(prologue(),True)),values={'k':'x'},error=203)
        self.check(setvar(prologue(),True),error=203)

    def test_invalid_updates_are_atomic(self):
        for bad in ('a'*256,b'\x00\xd8\x00\x00'):
            self.check(setvar(prologue()),value=bad,error=87)
            self.check(query(setvar(prologue())).emit('31c0').rip('0fb605',BUF),
                       value=bad,values={'K':'A'},code=65)
        for key in ('','bad=name'):
            self.check(setvar(prologue()),key=key,error=87)
        self.check(setvar(prologue(),api='SetEnvironmentVariableA'),key=b'K\0',
                   value=b'\xc0\x80\0',error=87)

    def test_narrow_utf8_byte_count_and_mutation(self):
        name='පද'
        text='a😀🌍'
        encoded=text.encode()+b'\0'
        c=setvar(prologue(),api='SetEnvironmentVariableA')
        query(c,len(encoded),'GetEnvironmentVariableA').emit('4889c5')
        self.check(stdout(c,len(encoded)).emit('89e8'),key=name.encode()+b'\0',
                   value=encoded,out=encoded,code=len(encoded)-1)

    def test_expansion_is_single_pass(self):
        raw='%A%/%unknown%/%B%/%empty%/%unfinished'
        want='東京/%unknown%/%a%//%unfinished'
        vals={'a':'東京','b':'%a%','empty':''}
        for wide_api in (True,False):
            api='ExpandEnvironmentStrings'+('W' if wide_api else 'A')
            src=wide(raw) if wide_api else raw.encode()+b'\0'
            dst=wide(want) if wide_api else want.encode()+b'\0'
            needed=len(dst)//(2 if wide_api else 1)
            self.check(query(prologue(),0,api,None),key=src,values=vals,code=needed)
            c=query(prologue(),needed,api).emit('4889c5')
            self.check(stdout(c,len(dst)).emit('89e8'),key=src,values=vals,code=needed,out=dst)

    def test_expansion_limit(self):
        self.check(query(prologue(),0,'ExpandEnvironmentStringsW',None),
                   key='%K%'*17,values={'K':'x'*255},error=122)

    def test_sorted_peb_block_tracks_updates(self):
        c=peb(setvar(prologue()))
        expect=wide('a=B\0K=V\0z=😀\0')
        self.check(stdout(c,len(expect),None).emit('31c0'),values={'z':'😀','a':'B'},out=expect)
        c=peb(setvar(prologue(),True))
        self.check(stdout(c,4,None).emit('31c0'),values={'K':'x'},out=bytes(4))

    def test_snapshot_is_stable_and_separately_freed(self):
        c=call(prologue(),'GetEnvironmentStringsW').emit('4889c3')
        setvar(c)
        call(c,'GetEnvironmentStringsW').emit('4889c5')
        stdout(c,10,None).emit('4889d9')
        call(c,'FreeEnvironmentStringsW').emit('4889eb')
        stdout(c,10,None).emit('4889d9')
        log=self.check(call(c,'FreeEnvironmentStringsW'),values={'K':'A'},
                       out=wide('K=A\0')+wide('K=V\0'),code=1)
        self.assertIn(b'snapshots=2 live=0',log)

    def test_ansi_block_and_encoding_specific_free(self):
        want='K=📄\0\0'.encode()
        for name in ('GetEnvironmentStrings','GetEnvironmentStringsA'):
            c=call(prologue(),name).emit('4889c3')
            stdout(c,len(want),None).emit('4889d9')
            self.check(call(c,'FreeEnvironmentStringsA'),values={'K':'📄'},code=1,out=want)
        c=call(prologue(),'GetEnvironmentStringsW').emit('4889c1')
        self.check(call(c,'FreeEnvironmentStringsA'),error=87)

    def test_read_only_guarded_and_non_executable(self):
        for suffix in ('c60041','0fb64004','ffe0'):
            c=call(prologue(),'GetEnvironmentStringsW').emit(suffix)
            self.check(c,code=6,status='memory-fault')
        self.check(peb(prologue()).emit('c60341'),code=6,status='memory-fault')

    def test_free_requires_live_base_and_never_reuses_addresses(self):
        c=call(prologue(),'GetEnvironmentStringsW').emit('488d4802')
        self.check(call(c,'FreeEnvironmentStringsW'),error=87)
        for again in (True,False):
            c=call(prologue(),'GetEnvironmentStringsW').emit('4889c3 4889c1')
            call(c,'FreeEnvironmentStringsW')
            if again:
                self.check(call(c.emit('4889d9'),'FreeEnvironmentStringsW'),error=87)
            else:
                call(c,'GetEnvironmentStringsW').emit('0fb603')
                self.check(c,code=6,status='memory-fault')

    def test_large_block_spans_pages_without_aliasing(self):
        vals={f'N{i:02}':'😀'*127+'漢' for i in range(16)}
        b=wide(''.join(f'{k}={v}\0' for k,v in vals.items()))
        c=call(prologue(),'GetEnvironmentStringsW').emit('4889c3')
        self.check(stdout(c,len(b),None).emit('31c0'),values=vals,out=b)
        c=peb(prologue())
        self.check(stdout(c,len(b),None).emit('31c0'),values=vals,out=b)

    def test_entry_count_and_replacement_at_capacity(self):
        vals={f'N{i}':'x' for i in range(16)}
        self.check(setvar(prologue()),values=vals,error=8)
        self.check(setvar(prologue()),key='n1',values=vals,code=1)
        self.check(prologue(),values=dict(vals,EXTRA='x'),code=10,status='api-policy')

    def test_live_snapshot_limit(self):
        c=prologue()
        for _ in range(9):
            call(c,'GetEnvironmentStringsW')
        self.assertIn(b'snapshots=8 live=8',self.check(c,error=8))

    def test_free_does_not_refund_byte_budget(self):
        vals={f'N{i}':'x'*255 for i in range(16)}
        c=prologue().emit('bd00040000')
        start=len(c.bytes)
        call(c,'GetEnvironmentStringsW').emit('4889c1')
        call(c,'FreeEnvironmentStringsW').emit('ffcd')
        self.check(branch(c,start),values=vals,code=3,status='bounds')

    def test_api_call_limit_applies_to_misses(self):
        c=prologue().emit('bd01100000')
        start=len(c.bytes)
        query(c).emit('ffcd')
        self.check(branch(c,start),code=3,status='bounds')


if __name__=='__main__':
    unittest.main()
