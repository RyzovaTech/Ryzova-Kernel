# SPDX-License-Identifier: GPL-3.0-only
"""Offline x64 regression cases for worker lifetime, isolation and SIMD."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, pe, patch, PREFERRED, Program, image

API = ('CreateThread','WaitForSingleObject','GetExitCodeThread','GetThreadId','CloseHandle',
       'GetCurrentThreadId','GetLastError','SetLastError','ExitThread','ExitProcess',
       'TlsAlloc','TlsGetValue','TlsSetValue','TlsFree','FlsAlloc','FlsGetValue','FlsSetValue',
       'FlsFree','InitializeCriticalSection','EnterCriticalSection','LeaveCriticalSection',
       'DeleteCriticalSection','WaitForSingleObjectEx','AreFileApisANSI')
CHECK = '7402 0f0b'  # An unequal comparison must trap.
RESTORE = '4883c448 c3'


class Code(Program):
    def __init__(self,worker=False):
        super().__init__()
        if worker:
            self.emit(bytes(512))  # RIP-relative calls from RVA 0x1200.
        self.emit('4883ec48')

    def api(self,name):
        return self.invoke(API.index(name))

    def expect(self,value):
        return self.emit('3d').emit(struct.pack('<I',value)).emit(CHECK)

    def launch(self,address=0x1200,flags=0,stack=0,tid=True):
        # LPVOID points to a local in the caller. Thread id is at RSP+38h.
        self.emit('31c9 ba').emit(struct.pack('<I',stack)).rip('4c8d05',address)
        self.emit('4c8d4c2430 48c7442420').emit(struct.pack('<I',flags))
        self.emit('488d442438' if tid else '31c0')
        return self.emit('4889442428').api('CreateThread').emit('4889c3')

    def handle(self,name):
        return self.emit('4889d9').api(name)

    def finish(self,worker='31c0 c3',tls=False):
        self.emit('31c0 '+RESTORE)
        self.emit(bytes(512-len(self.bytes)))
        if isinstance(worker,Code):
            self.emit(worker.emit(RESTORE).bytes[512:])
        else:
            self.emit(worker)
        data = bytearray(256)
        if tls:
            self.emit(bytes(768-len(self.bytes)))
            # Append each TLS notification reason to a decimal sequence.
            self.rip('8b05',0x2660).emit('6bc00a 01d0').rip('8905',0x2660).emit('c3')
            base = PREFERRED+0x2600
            struct.pack_into('<4QIIQQ',data,0,base+80,base+81,base+64,base+40,0,0,
                             PREFERRED+0x1300,0)
            data[80] = 42
        blob = image(self.bytes,(('KERNEL32.dll',API),),data)
        return patch(blob,0x98+112+9*8,'II',0x2600,40) if tls else blob


class Workers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner = cls.root/'scale'
        build(cls.runner)

    def check(self,blob,code=0,status='ok',budget=262144,cli=True,tls=False):
        exe = self.root/'worker.exe'
        exe.write_bytes(blob)
        opts = ['-cli'] if cli else []
        if tls:
            opts.extend(['-a','0x8fffffff','-A','7'])
        cmd = [self.runner,*opts,'-b',str(budget),'-argv',exe]
        p = subprocess.run(cmd,cwd=self.root,input=b'',capture_output=True,timeout=30)
        self.assertEqual((p.returncode,p.stdout),(code,b''),p.stderr)
        self.assertIn(f'status={status} '.encode(),p.stderr)
        self.assertEqual(exe.read_bytes(),blob)
        return p.stderr

    def test_wait_full_dword_thread_id_stack_parameter_and_retired_handle(self):
        c = Code().launch(flags=65536,stack=32<<20)
        c.emit('8b442430 3b442438 '+CHECK).handle('GetThreadId').emit('3b442438 '+CHECK)
        c.emit('baffffffff').handle('WaitForSingleObject').expect(0)
        c.emit('31d2 4531c0').handle('WaitForSingleObjectEx').expect(0)
        c.emit('488d542430').handle('GetExitCodeThread').expect(1)
        c.emit('8b442430').expect(0xdeadbeef).handle('CloseHandle').expect(1)
        c.handle('CloseHandle').expect(0).api('GetLastError').expect(6)
        c.emit('31d2').handle('WaitForSingleObject').expect(0xffffffff)
        w = Code(True).emit('4889cf').api('GetCurrentThreadId')
        w.emit('653b042548000000 '+CHECK+' 8907 b8efbeadde')
        log = self.check(c.finish(w))
        self.assertIn(b'CW_THREADS started=1 returned=1 joins=2 live=0',log)

    def test_own_stack_registers_and_last_error(self):
        c = Code().emit('b92a000000').api('SetLastError').emit('bf11000000').launch()
        c.api('GetLastError').expect(42).emit('89f8').expect(17)
        w = Code(True).api('GetLastError').expect(0).emit('bf63000000 b907000000').api('SetLastError')
        w.emit('4881ec00000200 c6042421 4881c400000200 31c0')
        self.check(c.finish(w))

    def test_tls_template_and_notifications(self):
        tls = '65488b042558000000 488b00'
        c = Code().emit(tls+' c60063').launch()
        c.rip('8b05',0x2660).expect(123).emit(tls+' 0fb600').expect(99)
        w = Code(True).emit(tls+' 0fb600').expect(42)
        self.check(c.finish(w,tls=True))

    def test_tls_and_fls_indices_shared_values_private(self):
        for prefix in ('Tls','Fls'):
            with self.subTest(prefix=prefix):
                c = Code().api(prefix+'Alloc').expect(0)
                c.emit('31c9 ba25000000').api(prefix+'SetValue').expect(1).launch()
                c.emit('31c9').api(prefix+'GetValue').expect(37)
                w = Code(True).emit('31c9').api(prefix+'GetValue').expect(0)
                w.emit('31c9 ba44000000').api(prefix+'SetValue').expect(1)
                self.check(c.finish(w),tls=prefix=='Tls')

    def test_slot_recycling_clears_suspended_values(self):
        for prefix in ('Tls','Fls'):
            c = Code().api(prefix+'Alloc').expect(0)
            c.emit('31c9 ba25000000').api(prefix+'SetValue').expect(1).launch()
            c.emit('31c9').api(prefix+'GetValue').expect(0)
            w = Code(True).emit('31c9').api(prefix+'Free').expect(1).api(prefix+'Alloc').expect(0)
            self.check(c.finish(w),tls=prefix=='Tls')

    def test_nested_worker(self):
        c = Code().launch().emit('31d2').handle('WaitForSingleObject').expect(0)
        w = Code(True).launch(0x1200+176).emit('31d2').handle('WaitForSingleObject').expect(0)
        w.handle('CloseHandle').expect(1).emit('31c0 '+RESTORE)
        w.emit(bytes(512+176-len(w.bytes))).emit('31c0 c3')
        log = self.check(c.handle('CloseHandle').expect(1).finish(w))
        self.assertIn(b'started=2 returned=2 joins=2 live=0',log)

    def test_exit_thread_and_exit_process_are_distinct(self):
        c = Code().launch(tid=False).emit('488d542430').handle('GetExitCodeThread').expect(1)
        c.emit('8b442430').expect(39)
        self.check(c.finish(Code(True).emit('b927000000').api('ExitThread').emit('0f0b')))
        self.check(Code().launch().emit('0f0b').finish(
            Code(True).emit('b927000000').api('ExitProcess')),39)

    def test_non_executable_start_and_bad_id_address(self):
        self.check(Code().launch(0x2600).finish(),6,'memory-fault')
        c = Code().launch()
        pos = c.bytes.index(bytes.fromhex('488d442438'))
        c.bytes[pos:pos+5] = bytes.fromhex('b801000000')
        self.check(c.finish(),6,'memory-fault')

    def test_worker_fault_and_budget_are_process_wide(self):
        self.check(Code().launch().finish('0f0b'),7,'unsupported-opcode')
        log = self.check(Code().launch().finish('ebfe'),8,'instruction-budget',2048)
        self.assertIn(b'steps=2048 ',log)
        self.check(Code().launch().finish())

    def test_creation_refusals_and_lifetime_bound(self):
        for kwargs in (dict(flags=4),dict(flags=1),dict(stack=1<<20),dict(stack=33<<20,flags=65536)):
            c = Code().launch(**kwargs).expect(0).api('GetLastError').expect(87)
            self.assertNotIn(b'CW_THREADS',self.check(c.finish('0f0b')))
        c = Code().emit('bf08000000')
        loop = len(c.bytes)
        c.launch().handle('CloseHandle').expect(1).emit('ffcf 75')
        c.emit(struct.pack('b',loop-len(c.bytes)-1)).launch().expect(0).api('GetLastError').expect(8)
        self.assertIn(b'started=8 returned=8',self.check(c.finish()))

    def test_invalidated_stack_and_read_only_teb(self):
        c = Code().launch().emit('488b442430 8b00')
        self.check(c.finish('488921 31c0 c3'),6,'memory-fault')
        self.check(Code().launch().finish('65c604253000000000 c3'),6,'memory-fault')

    def test_critical_section_ownership(self):
        c = Code().api('AreFileApisANSI').expect(1)
        for name in ('Initialize','Enter','Enter','Leave','Leave','Delete'):
            c.lea('rcx',0x2600).api(name+'CriticalSection')
        self.check(c.finish())
        c = Code().lea('rcx',0x2600).api('InitializeCriticalSection')
        c.lea('rcx',0x2600).api('EnterCriticalSection').launch()
        w = Code(True).lea('rcx',0x2600).api('LeaveCriticalSection')
        self.check(c.finish(w),10,'api-policy')

    def test_signed_lane_order_and_shuffle_alias(self):
        for op,mask in [('64',0x91),('65',0xf0)]:
            data = bytes.fromhex('7f00 80ff 0100 ff01 0000000000000000')
            other = bytes.fromhex('8000 7f00 0000 0000 0000000000000000')
            c = Program().rip('f30f6f05',0x2000).rip('f30f6f0d',0x2010)
            c.emit('660f'+op+'c1 660fd7c0 35').emit(struct.pack('<I',mask)).emit('c3')
            self.check(pe(c.bytes,data+other))
        c = Program().rip('f30f6f05',0x2000).emit('660fc6c001 66480f7ec0 83f802 '+CHECK+' 31c0 c3')
        self.check(pe(c.bytes,struct.pack('<QQ',1,2)))

    def test_byte_shifts_and_large_counts(self):
        for ins,expected in [('d8 01',0x010203),('f8 01',0x02030400),('d8 00',0x01020304),
                             ('f8 10',0),('d8 ff',0)]:
            c = Code().emit('b804030201 660f6ec0 660f73'+ins+' 660f7ec0').expect(expected)
            self.check(c.finish())

    def test_finite_scalar_sse_and_unsupported_operands(self):
        c = Code().emit('b80f000000 f3480f2ac0 b864000000 f30f2ac8 f30f5ec1')
        c.emit('660f7ec0').expect(0x3e19999a).emit('0f2ec1 7202 0f0b')
        c.emit('f30f58c0 f30f59c1 f30f5cc0 0f2fc0 '+CHECK)
        self.check(c.finish())
        for ins in ('660f731001','f30f5ec0','b80000807f 660f6ec0 0f2ec0'):
            self.check(pe(bytes.fromhex(ins+' c3')),7,'unsupported-opcode')
        self.check(pe(bytes.fromhex('660f73d808 c3')),7,'unsupported-opcode',cli=False)


if __name__=='__main__':
    unittest.main()
