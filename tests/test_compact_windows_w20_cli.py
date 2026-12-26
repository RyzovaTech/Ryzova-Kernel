# SPDX-License-Identifier: GPL-3.0-only
"""Offline regression vectors for the opt-in paged Windows CLI."""
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from compact_windows_w2 import pe, PREFERRED
from compact_windows_w15_link import image, patch, Program
from compact_windows_w20_rg import ROOT, build, compare


def client(c, names, payload=b'', dll='KERNEL32.DLL'):
    blob = image(c.emit('4883c438 c3').bytes, ((dll,names),), payload)
    # The W2 helper assumes one page of data. Stream buffers can be larger.
    size = (0x2600+len(payload)+4095) & ~4095
    return patch(blob,0x98+56,'I',size)


def prologue():
    return Program().emit('4883ec38')


def echo():
    c = prologue().emit('48c744242000000000 b9f6ffffff').invoke(0)
    c.emit('4889c1').lea('rdx',0x2600).emit('41b810000000').lea('r9',0x2610).invoke(1)
    c.emit('b9f5ffffff').invoke(0).emit('4889c1').lea('rdx',0x2600)
    c.rip('448b05',0x2610).lea('r9',0x2610).invoke(2).emit('31c0')
    return client(c, ('GetStdHandle','ReadFile','WriteFile'), bytes(20))


class PagedCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name).resolve()
        cls.runtime = cls.work/'scale'
        # W6 and W7 package Windows sources and system headers without
        # the ryzwork source directory. Mirror that boundary here.
        cls.sources = cls.work/'ryzova/compat/windows'
        shutil.copytree(ROOT/'ryzova/compat/windows',cls.sources)
        shutil.copytree(ROOT/'sys/include',cls.work/'sys/include')
        build(cls.runtime,cls.sources)

    def run_pe(self, blob, *options, args=(), data=b'', cli=True, expected=0):
        exe = self.work/'app.exe'
        exe.write_bytes(blob)
        cmd = [self.runtime]+(['-cli'] if cli else [])+list(options)+['-argv',exe,*args]
        p = subprocess.run(cmd, cwd=self.work, capture_output=True, timeout=15, input=data)
        self.assertEqual(p.returncode, expected, p.stderr)
        self.assertEqual(exe.read_bytes(), blob)
        if not expected and '-stdio' not in cmd:
            self.assertIn(b'status=ok ', p.stderr)
        return p

    def test_isolated_guest_build_has_its_import_reader(self):
        for file in ('mkfile','scale.c','scale_foundations.h'):
            self.assertNotIn('sys/src/cmd/ryzwork', (self.sources/file).read_text())
        self.assertIn('k10imports(', (self.sources/'scale_foundations.h').read_text())

    def test_virtual_cpuid_is_opt_in(self):
        blob = pe(bytes.fromhex('31c0 0fa2 c3'))
        self.assertIn(b'status=ok ',self.run_pe(blob,expected=1).stderr)
        self.run_pe(blob,cli=False,expected=7)
        self.run_pe(pe(bytes.fromhex('b801000000 0fa2 89d0 3500000006 c3')))

    def test_integer_and_sse2(self):
        for code, value in [
            ('b890000000 0fbcc0',4), ('b890000000 0fbdc0',7),
            ('b801000000 b902000000 0fa4c804',16),
            ('b810000000 b902000000 0facc804 3500000020',1),
            ('b804000000 660f6ec0 660fd4c0 660fc5c000',8),
            ('b807002100 660f6ec0 f20f70c001 660fc5c000',33),
            ('b806000000 660f6ec0 0fc6c000 660fc5c006',6),
            ('b80a000000 660f6ec0 f30f10c8 660fc5c100',10),
            ('b880800000 660f6ec0 660fd7c0',3),
            ('b801000000 660f6ec0 660f73f040 660fc5c000',0),
            ('4883ec08 4889e7 b902000000 b81f000000 f366ab 8b442402 4883c408',31),
        ]:
            with self.subTest(code=code):
                p = self.run_pe(pe(bytes.fromhex(code+' c20000')), expected=value)
                self.assertIn(f'status=ok steps='.encode(),p.stderr)
                self.assertIn(f' code={value} '.encode(),p.stderr)

    def test_sse2_search_reduction(self):
        # Insert a word into lane 7 via R11, then read it back.
        code = '41bb7b000000 66410fc4c30f 660fc5c007 c3'
        self.assertIn(b' code=123 ',self.run_pe(pe(bytes.fromhex(code)),expected=123).stderr)
        # Saturate signed words, pack against self, and sum absolute
        # differences from 0 in the upper group of eight bytes.
        data = struct.pack('<8h',-2,1,2,256,0,0,0,0)
        c = Program().rip('660f6f05',0x2000).emit('660f67c0 660fefc9 660ff6c1')
        c.emit('660fc5c004 2d02010000 c3')
        self.run_pe(pe(c.bytes,data))
        # PACKUSWB requires an aligned, fully mapped 16-byte memory source.
        self.run_pe(pe(Program().rip('660f6705',0x2001).emit('c3').bytes,data),expected=6)

    def test_locked_memory_and_invalid_encodings(self):
        # 7 + 4 in memory, 7 in EAX, then increment and subtract old value.
        c = Program().emit('b804000000').rip('f00fc105',0x2000).rip('f0ff05',0x2000)
        c.rip('2b05',0x2000).emit('f7d8 c3')
        self.assertIn(b' code=5 ',self.run_pe(pe(c.bytes,struct.pack('<I',7)),expected=5).stderr)
        for code in ['f00fc1c0','f0ffc0','f0ffd0','c20800']:
            self.run_pe(pe(bytes.fromhex(code+' c3')),expected=7)

    def test_utf16_argv_uses_only_basename(self):
        c = prologue().invoke(0).emit('0fb74016 2d850d0000')
        self.run_pe(client(c,('GetCommandLineW',)),args=('අ',))
        c = prologue().invoke(0).emit('c60001')
        self.run_pe(client(c,('GetCommandLineA',)),expected=6)

    def test_streams_require_input_and_preserve_exact_bytes(self):
        blob = echo()
        for data in (b'', b'abc\x00\xff\n', bytes(range(16))):
            p = self.run_pe(blob,'-stdin','-stdio',data=data)
            self.assertEqual((p.stdout,p.stderr),(data,b''))
        for flags in [(), ('-stdin','-a','3'), ('-stdin','-a','1')]:
            p = self.run_pe(blob,*flags,data=b'private',expected=10)
            self.assertEqual(p.stdout,b'')

    def test_input_limit_distinguishes_eof_from_overflow(self):
        # A regular file guarantees full reads up to the final one-byte probe.
        c = prologue().emit('48c744242000000000 b9f6ffffff').invoke(0).emit('4889c7')
        for _ in range(9):
            c.emit('4889f9').lea('rdx',0x2600).emit('41b800200000').lea('r9',0x4600).invoke(1)
        c.rip('8b05',0x4600)
        exe = self.work/'read.exe'
        exe.write_bytes(client(c,('GetStdHandle','ReadFile'),bytes(8196)))
        for extra in (0,1):
            with tempfile.TemporaryFile() as stream:
                stream.write(b'X'*(65536+extra))
                stream.seek(0)
                p = subprocess.run([self.runtime,'-cli','-stdin','-argv',exe],stdin=stream,
                                   cwd=self.work,capture_output=True,timeout=10)
                self.assertEqual(p.returncode,3 if extra else 0,p.stderr)
                self.assertIn(b'stdin=65536 ',p.stderr)

    def test_output_limit_is_transactional(self):
        for extra in (0,1):
            c = prologue().emit('48c744242000000000 b9f5ffffff').invoke(0).emit('4889c7')
            for n in (65536,65536,extra):
                c.emit('4889f9').lea('rdx',0x2600).emit('41b8').emit(struct.pack('<I',n))
                c.lea('r9',0x12600).invoke(1)
            blob = client(c.emit('31c0'),('GetStdHandle','WriteFile'),b'Q'*65536+bytes(4))
            p = self.run_pe(blob,expected=3 if extra else 0)
            self.assertEqual(p.stdout,b'' if extra else b'Q'*131072)

    def test_closed_stdin_cannot_read_image(self):
        exe = self.work/'closed.exe'
        exe.write_bytes(echo())
        p = subprocess.run(['sh','-c','exec "$@" <&-', 'sh', self.runtime, '-cli','-stdin','-argv',exe],
                           cwd=self.work, capture_output=True, timeout=10)
        self.assertEqual((p.returncode,p.stdout),(10,b''))
        self.assertIn(b'steps=0 ',p.stderr)

    def test_peb_heap_and_parameters_match_api(self):
        for symbol, code in [('GetProcessHeap','483b4130'), ('GetCommandLineW','488b4920 483b4178')]:
            c = prologue().invoke(0).emit('65488b0c2560000000')
            c.emit(code).emit('0f95c0 0fb6c0')
            self.run_pe(client(c,(symbol,)))

    def test_bounded_heap_and_free(self):
        names = ('GetProcessHeap','HeapAlloc','HeapFree')
        def allocate(n):
            return prologue().invoke(0).emit('4889c3 4889c1 31d2 41b8').emit(struct.pack('<I',n)).invoke(1)
        self.run_pe(client(allocate(0x400001).emit('4885c0 0f95c0'),names))
        c = allocate(12).emit('4889c7 c7002a000000 4989f8 4889d9 31d2').invoke(2).emit('8b07')
        self.assertIn(b'heap_peak=16 ',self.run_pe(client(c,names),expected=6).stderr)
        self.run_pe(client(allocate(16).emit('c6401000'),names),expected=6)
        self.run_pe(client(allocate(16).emit('ffe0'),names),expected=6)

    def test_page_protection_is_never_executable(self):
        for flags, status in [(2,6),(4,0),(0x40,10)]:
            c = prologue().lea('rcx',0x2600).emit('ba01000000 41b8').emit(struct.pack('<I',flags))
            c.emit('4c8d4c2420').invoke(0).emit('31c0').rip('8905',0x2600)
            self.run_pe(client(c,('VirtualProtect',),bytes(4)),expected=status)

    def test_no_unimplemented_call_is_forwarded(self):
        for module, symbol in [('unrelated.dll','GetProcessHeap'),('kernel32.dll','MissingExport')]:
            self.run_pe(client(prologue().emit('31c0'),(symbol,),dll=module))
            p = self.run_pe(client(prologue().invoke(0),(symbol,),dll=module),expected=13)
            self.assertIn((module+'!'+symbol).encode(),p.stderr)
            self.assertEqual(p.stdout,b'')

    def test_tls_callback_and_malformed_table(self):
        # At attach, save the reason in .data. The main routine expects 1.
        code = Program().rip('8b05',0x2050).emit('ffc8 c3')
        code.emit(bytes(32-len(code.bytes))).rip('8915',0x2050).emit('c3')
        base = PREFERRED+0x2000
        data = struct.pack('<4QIIQQ',base+80,base+81,base+64,base+40,0,0,PREFERRED+0x1020,0)+bytes(28)
        blob = patch(pe(code.bytes,data),0x98+112+9*8,'II',0x2000,40)
        self.assertIn(b'callbacks=1 ',self.run_pe(blob).stderr)
        for off, value in [(40,base),(16,PREFERRED+0x1000),(24,base+41),(8,base+8192)]:
            p = self.run_pe(patch(blob,0x400+off,'Q',value),expected=2 if off==8 else 4)
            self.assertIn(b'steps=0 ',p.stderr)

    def test_limits_and_recovery(self):
        blob = pe(bytes.fromhex('31c0 c3'))
        for opt in ['-inspect','-pipe','-surface','-cli']:
            self.run_pe(blob,opt,expected=10)
        self.run_pe(blob,'-stdin',cli=False,expected=10)
        self.run_pe(blob,'-b','16777217',expected=8)
        self.run_pe(blob,args=('x'*1024,),expected=10)
        self.run_pe(blob,'-b','1','-swap','private',expected=8)
        self.assertFalse((self.work/'private').exists())
        self.run_pe(blob,cli=False)

    def test_external_control_rejects_wrong_executable_before_launch(self):
        path = self.work/'wrong.exe'
        path.write_bytes(b'MZ')
        with self.assertRaises(ValueError):
            compare(path,self.work,True)
