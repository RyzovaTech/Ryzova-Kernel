# SPDX-License-Identifier: GPL-3.0-only
"""Offline AMD64 startup, libuv and virtual memory regressions."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, pe, image, patch
from test_compact_windows_w30_threads import Code, CHECK, RESTORE
from compact_windows_w34_node import stage, record, VERSION

API = ('CreateThread', 'WaitForSingleObject', 'GetLastError', 'CloseHandle',
       'InitOnceExecuteOnce', 'InitOnceBeginInitialize', 'InitOnceComplete',
       'VirtualAlloc', 'VirtualFree', 'CreateIoCompletionPort', 'PostQueuedCompletionStatus',
       'GetQueuedCompletionStatus', 'GetQueuedCompletionStatusEx', 'InitializeCriticalSection',
       'EnterCriticalSection', 'LeaveCriticalSection', 'SleepConditionVariableCS',
       'WakeConditionVariable', 'TryEnterCriticalSection', 'GetModuleHandleA',
       'GetProcAddress', 'EncodePointer', 'DecodePointer', 'AcquireSRWLockShared',
       'ReleaseSRWLockShared', 'TryAcquireSRWLockExclusive', 'ReleaseSRWLockExclusive',
       'GetModuleHandleExW', 'FreeLibraryAndExitThread', 'GetFileType')


class Task(Code):
    def api(self, name):
        return self.invoke(API.index(name))

    def program(self, callback=None, data=bytes(512)):
        self.emit('31c0 '+RESTORE)
        if callback:
            self.emit(bytes(512-len(self.bytes)))
            self.emit(callback.emit(RESTORE).bytes[512:])
        return image(self.bytes, (('KERNEL32.dll', API),), data)

    def once(self, parameter=40):
        return (self.lea('rcx', 0x2600).lea('rdx', 0x1200).emit('41b8')
                .emit(parameter.to_bytes(4, 'little')).lea('r9', 0x2608).api('InitOnceExecuteOnce'))

    def reserve(self):
        return (self.emit('31c9 ba00000008 41b800200000 41b901000000').api('VirtualAlloc')
                .emit('4889c7'))

    def commit(self, mode=4):
        return (self.emit('488d8fffff0000 ba02000000 41b800100000 41b9')
                .emit(mode.to_bytes(4, 'little')).api('VirtualAlloc'))

    def port(self):
        return (self.emit('48c7c1ffffffff 31d2 4531c0 41b901000000')
                .api('CreateIoCompletionPort').emit('4889c7'))

    def send(self):
        return (self.emit('4889f9 ba2a000000 49b81122334455667788 41b963000000')
                .api('PostQueuedCompletionStatus').expect(1))

    def receive(self):
        return (self.emit('4889f9').lea('rdx', 0x2620).rip('4c8d05', 0x2628).lea('r9', 0x2630)
                .emit('48c744242000000000').api('GetQueuedCompletionStatus'))

    def lock(self, op):
        return self.lea('rcx', 0x2600).api(op+'CriticalSection')


class NodeStartup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner = cls.root/'scale'
        build(cls.runner)

    def check(self, blob, code=0, options=('-cli', '-mt', '-large')):
        exe = self.root/'app.exe'
        exe.write_bytes(blob)
        p = subprocess.run([self.runner, *options, '-swap', 'private', '-argv', 'app.exe'],
                           cwd=self.root, input=b'', capture_output=True, timeout=30)
        self.assertEqual((p.returncode, p.stdout), (code, b''), p.stderr)
        self.assertFalse((self.root/'private').exists())
        self.assertEqual(exe.read_bytes(), blob)
        if not code:
            self.assertIn(b'status=ok ', p.stderr)
        return p.stderr

    def test_cpu_stack_and_fences(self):
        for code in ('31c0 0faee8 0f0d08 f27402 0f0b f2c3',
                     'b82a000000 4893 4883ec10 53 8f442408 8b442408 4883c410 83e82a c3',
                     '6a2a e801000000 c3 8b442408 83e82a c20800'):
            self.check(pe(bytes.fromhex(code)))
        for code in ('0f0dc8', '8fc8', 'c20800'):
            self.check(pe(bytes.fromhex(code+' c3')), 7)
        self.check(pe(bytes.fromhex('0faee8 c3')), 7, ())

    def test_single_precision_and_mxcsr(self):
        for code in ('b8d6ffffff 660f6ec0 0f5bc0 f30f2cc0 83c02a c3',
                     'b80000c07f 660f6ec0 f30f2cc0 3500000080 c3',
                     '4883ec08 c70424a01f0000 0fae1424 0fae1c24 58 35a01f0000 c3'):
            self.check(pe(bytes.fromhex(code)))
        self.check(pe(bytes.fromhex('6a00 0fae1424 58 c3')), 7)

    def test_once_callback_caches_context(self):
        cb = Task(True).emit('498910 b801000000')
        c = Task().once().expect(1).once(80).expect(1).rip('8b05', 0x2608).expect(40)
        self.check(c.program(cb))
        self.check(Task().once(43).program(Task(True).emit('498910 b801000000')), 10)

    def test_failed_initializer_allows_retry(self):
        c = Task().once().expect(0).lea('rcx', 0x2600).emit('31d2').rip('4c8d05', 0x2610)
        c.emit('4531c9').api('InitOnceBeginInitialize').expect(1).rip('8b05', 0x2610).expect(1)
        c.lea('rcx', 0x2600).emit('31d2 41b850000000').api('InitOnceComplete').expect(1)
        c.once().expect(1).rip('8b05', 0x2608).expect(80)
        self.check(c.program(Task(True).emit('31c0')))

    def test_shared_lock_and_pointer_roundtrip(self):
        c = Task()
        c.lea('rcx', 0x2600).api('AcquireSRWLockShared')
        c.lea('rcx', 0x2600).api('TryAcquireSRWLockExclusive').expect(0)
        c.lea('rcx', 0x2600).api('ReleaseSRWLockShared')
        c.lea('rcx', 0x2600).api('TryAcquireSRWLockExclusive').expect(1)
        c.lea('rcx', 0x2600).api('ReleaseSRWLockExclusive')
        c.emit('b92a000000').api('EncodePointer').emit('4889c1').api('DecodePointer').expect(42)
        self.check(c.program())
        self.check(Task().lea('rcx', 0x2600).api('ReleaseSRWLockShared').program(), 10)

    def test_virtual_reserve_commit_cross_page_and_decommit(self):
        c = Task().reserve().commit().emit('66c787ffff0000aabb').commit()
        c.emit('0fb787ffff0000').expect(0xbbaa)
        c.emit('4889f9 ba00000100 41b800400000').api('VirtualFree').expect(1)
        c.commit().emit('0fb787ffff0000').expect(0xbb00)
        c.emit('4889f9 31d2 41b800800000').api('VirtualFree').expect(1)
        log = self.check(c.program())
        self.assertIn(b'vm_peak=8192 vm_live=0 vm_work=12288', log)

    def test_virtual_memory_denials(self):
        self.check(Task().reserve().emit('8b07').program(), 6)
        self.check(Task().reserve().commit(2).emit('c687ffff000001').program(), 6)
        self.check(Task().reserve().commit().emit('c600c3 ffd0').program(), 6)
        self.check(Task().reserve().commit(0x40).expect(0).program())
        self.check(Task().reserve().expect(0).program(), options=('-cli', '-mt'))

    def test_completion_packet_and_empty_poll(self):
        c = Task().port().receive().expect(0).api('GetLastError').expect(258)
        c.send().receive().expect(1).rip('8b05', 0x2620).expect(42)
        c.rip('8b05', 0x262c).expect(0x88776655).rip('8b05', 0x2630).expect(99)
        c.emit('4889f9').api('CloseHandle').expect(1).receive().expect(0)
        c.api('GetLastError').expect(6)
        self.check(c.program())

    def test_worker_dequeues_reserved_packet(self):
        c = Task().port().rip('48893d', 0x2600).launch().send()
        c.emit('baffffffff').handle('WaitForSingleObject').expect(0)
        c.rip('8b05', 0x2638).expect(42).rip('8b05', 0x2648).expect(1)
        w = Task(True).rip('488b0d', 0x2600).lea('rdx', 0x2620).emit('41b801000000')
        w.lea('r9', 0x2648).emit('48c7442420ffffffff 48c744242800000000')
        w.api('GetQueuedCompletionStatusEx').expect(1).emit('31c0')
        self.assertIn(b'returned=1 joins=1', self.check(c.program(w)))

    def test_condition_reacquires_before_return(self):
        c = Task().lock('Initialize').lock('Enter').launch()
        c.lea('rcx', 0x2640).lea('rdx', 0x2600).emit('41b8ffffffff')
        c.api('SleepConditionVariableCS').expect(1).lock('Leave')
        c.emit('baffffffff').handle('WaitForSingleObject').expect(0)
        w = Task(True).lock('TryEnter').expect(0).lock('Enter')
        w.lea('rcx', 0x2640).api('WakeConditionVariable').lock('Leave').emit('31c0')
        self.assertIn(b'returned=1', self.check(c.program(w)))

    def test_winsock_ordinals_are_offline(self):
        c = Code().emit('b902020000').lea('rdx', 0x2600).invoke(0).expect(0)
        c.rip('8b05', 0x2600).expect(0x02020202).emit('b934120000').invoke(1).expect(0x3412)
        c.invoke(2).expect(0xffffffff).invoke(3).expect(10050).invoke(4).expect(0)
        blob = image(c.emit('31c0 '+RESTORE).bytes, (('WS2_32.dll', (115,9,23,111,116)),), bytes(408))
        self.check(blob)
        self.check(image(b'\xc3', (('ws2_32.dll', (65535,)),)), 2)

    def test_nt_module_and_unavailable_symbol(self):
        c = Task().lea('rcx', 0x2600).api('GetModuleHandleA').emit('4889c3 4889c1')
        c.lea('rdx', 0x2610).api('GetProcAddress').lea('rcx', 0x2640).emit('ffd0').expect(0)
        c.rip('8b05', 0x2644).expect(10)
        c.emit('4889d9').lea('rdx', 0x2620).api('GetProcAddress').expect(0)
        c.api('GetLastError').expect(127)
        buf = b'ntdll.dll'.ljust(16,b'\0')+b'RtlGetVersion'.ljust(16,b'\0')+b'Unknown'
        self.check(c.program(data=buf.ljust(64,b'\0')+(284).to_bytes(4,'little')+bytes(280)))

    def test_export_directory_bounds(self):
        blob = pe(bytes.fromhex('31c0 c3'), bytes(512))
        self.check(patch(blob, 0x98+112, 'II', 0x2000, 40))
        self.check(patch(blob, 0x98+112, 'II', 0x2000, 39), 1)
        self.check(patch(blob, 0x98+112, 'II', 0x2800, 40), 4)

    def test_wrong_binary_and_false_success_rejected(self):
        exe = self.root/'wrong.exe'
        exe.write_bytes(b'MZ')
        with self.assertRaises(ValueError):
            stage(exe, self.root/'node.exe')
        with self.assertRaises(ValueError):
            record('flags', 0, b'v22.14.0\r\n', b'', VERSION)
        with self.assertRaises(ValueError):
            record('unknown', 0, b'', b'bad option', VERSION)

    def test_synchronous_stdio_is_explicit(self):
        for option, expected in [((), 3), (('-disk-stdio',), 1)]:
            c = Code().emit('b9f5ffffff').invoke(0).emit('4889c1').invoke(1).expect(expected)
            blob = image(c.emit('31c0 '+RESTORE).bytes, (('KERNEL32.dll', ('GetStdHandle','GetFileType')),))
            self.check(blob, options=('-cli', *option))

    def test_volume_and_stat_only_on_live_grants(self):
        (self.root/'source').write_bytes(b'grant')
        modules = (('kernel32.dll', ('CreateFileW','CloseHandle')),
                   ('ntdll.dll', ('NtQueryVolumeInformationFile','NtQueryInformationFile')))
        c = Code().lea('rcx',0x2600).emit('ba80000000 41b807000000 4531c9')
        c.emit('48c744242003000000 48c744242800000000 48c744243000000000').invoke(0).emit('4889c7')

        def query(slot, kind, length):
            c.emit('4889f9').lea('rdx',0x2620).rip('4c8d05',0x2640)
            c.emit('41b9').emit(length.to_bytes(4,'little')).emit('48c7442420')
            return c.emit(kind.to_bytes(4,'little')).invoke(slot)

        query(3, 4, 8).expect(0).rip('8b05',0x2640).expect(7)
        query(4, 18, 104).expect(0x80000005).rip('8b05',0x2670).expect(5)
        c.rip('8b05',0x2628).expect(104)
        query(4, 18, 160).expect(0).rip('8b05',0x26a0).expect(16)
        c.emit('4889f9').invoke(1).expect(1)
        query(4, 18, 160).expect(0xc0000008)
        blob = image(c.emit('31c0 '+RESTORE).bytes, modules, 'file.js'.encode('utf-16le')+bytes(256))
        self.check(blob, options=('-cli','-input-file','file.js','source'))

    def test_completion_port_rejects_association_and_alertable_wait(self):
        c = Task().emit('31c9 31d2 4531c0 4531c9').api('CreateIoCompletionPort').expect(0)
        c.port().emit('4889f9').lea('rdx',0x2620).emit('41b801000000').lea('r9',0x2648)
        c.emit('48c744242000000000 48c744242801000000').api('GetQueuedCompletionStatusEx')
        c.expect(0).api('GetLastError').expect(87)
        self.check(c.program())

    def test_bounded_system_rng(self):
        c = Code().emit('31c9').lea('rdx',0x2600).emit('41b830000000 41b902000000')
        c.invoke(0).expect(0).emit('31c9').lea('rdx',0x2600).emit('41b881000000 41b902000000')
        c.invoke(0).expect(0xc000000d)
        self.check(image(c.emit('31c0 '+RESTORE).bytes, (('bcrypt.dll', ('BCryptGenRandom',)),), bytes(256)))

    def test_unbalanced_condition_wait_is_denied(self):
        c = Task().lock('Initialize').lock('Enter').lock('Enter')
        c.lea('rcx',0x2640).lea('rdx',0x2600).emit('41b8ffffffff').api('SleepConditionVariableCS')
        self.check(c.program(), 10)

    def test_free_pinned_image_and_exit_worker(self):
        c = Task().launch().emit('baffffffff').handle('WaitForSingleObject').expect(0)
        w = Task(True).emit('31c9').api('GetModuleHandleA').emit('4889c1 31d2')
        w.api('FreeLibraryAndExitThread').emit('0f0b')
        self.assertIn(b'returned=1 joins=1', self.check(c.program(w)))


if __name__ == '__main__':
    unittest.main()
