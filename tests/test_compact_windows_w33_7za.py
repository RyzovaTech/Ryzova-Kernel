# SPDX-License-Identifier: GPL-3.0-only
"""Offline x64 worker coordination and large private file regressions."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, image
from test_compact_windows_w30_threads import Code, RESTORE
import test_compact_windows_w24_outputs as files
from compact_windows_w33_7za import BIG, CASES, FULL, FULL_CASES, FULL_SHA, check_workers, options, receipt

API = ('CreateThread', 'WaitForSingleObject', 'GetLastError', 'CloseHandle',
       'CreateEventW', 'SetEvent', 'ResetEvent', 'CreateSemaphoreW', 'ReleaseSemaphore',
       'ResumeThread', 'InitializeCriticalSection', 'EnterCriticalSection',
       'LeaveCriticalSection', 'DeleteCriticalSection', 'GetExitCodeThread',
       'SetLastError', 'GetSystemInfo', 'GetProcessAffinityMask')
LIMIT = 32*1024*1024


class Task(Code):
    def api(self, name):
        return self.invoke(API.index(name))

    def event(self, manual=False, signaled=False):
        return (self.emit('31c9 ba').emit(struct.pack('<I', manual))
                .emit('41b8').emit(struct.pack('<I', signaled)).emit('4531c9')
                .api('CreateEventW').emit('4889c7'))

    def semaphore(self, initial=0, limit=2):
        return (self.emit('31c9 ba').emit(struct.pack('<I', initial))
                .emit('41b8').emit(struct.pack('<I', limit)).emit('4531c9')
                .api('CreateSemaphoreW').emit('4889c7'))

    def signal(self, name):
        return self.emit('4889f9').api(name)

    def poll(self, result):
        return self.emit('31d2').signal('WaitForSingleObject').expect(result)

    def release(self, count, previous=False):
        self.emit('ba').emit(struct.pack('<I', count))
        if previous:
            self.rip('4c8d05', 0x2660)
        else:
            self.emit('4531c0')
        return self.signal('ReleaseSemaphore')

    def join(self):
        return self.emit('baffffffff').handle('WaitForSingleObject').expect(0)

    def lock(self, op):
        return self.lea('rcx', 0x2600).api(op+'CriticalSection')

    def program(self, worker=None):
        self.emit('31c0 '+RESTORE)
        if worker:
            self.emit(bytes(512-len(self.bytes)))
            self.emit(worker.emit(RESTORE).bytes[512:])
        return image(self.bytes, (('KERNEL32.dll', API),), bytes(256))


class ArchiveWorkers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner = cls.root/'scale'
        build(cls.runner)

    def check(self, blob, code=0, flags=('-mt',), budget=262144, file=False):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            cwd = Path(tmp)
            (cwd/'app.exe').write_bytes(blob)
            options = [*flags, *(files.GRANTED if file else ())]
            cmd = [self.runner, '-cli', '-b', str(budget), *options, '-argv', 'app.exe']
            p = subprocess.run(cmd, cwd=cwd, input=b'', capture_output=True, timeout=30)
            self.assertEqual((p.returncode, p.stdout), (code, b''), p.stderr)
            self.assertEqual((cwd/'app.exe').read_bytes(), blob)
            if file and not code:
                return (cwd/'out').read_bytes()
            self.assertFalse((cwd/'out').exists())
            return p.stderr

    def test_auto_and_manual_reset(self):
        for manual in (False, True):
            c = Task().event(manual, True).poll(0).poll(0 if manual else 258)
            c.signal('ResetEvent').expect(1).poll(258)
            c.signal('SetEvent').expect(1).signal('SetEvent').expect(1).poll(0)
            c.poll(0 if manual else 258).signal('CloseHandle').expect(1)
            c.poll(0xffffffff).api('GetLastError').expect(6)
            self.check(c.program())

    def test_semaphore_previous_count_and_overflow(self):
        c = Task().semaphore(1).release(1, True).expect(1)
        c.rip('8b05', 0x2660).expect(1).release(1).expect(0).api('GetLastError').expect(298)
        c.poll(0).poll(0).poll(258).release(0).expect(0).api('GetLastError').expect(87)
        self.check(c.program())

    def test_invalid_count_and_object_type(self):
        c = Task().semaphore(3, 2).expect(0).api('GetLastError').expect(87)
        c.event().release(1).expect(0).api('GetLastError').expect(6)
        c.semaphore().signal('SetEvent').expect(0).api('GetLastError').expect(6)
        self.check(c.program())

    def test_block_wake_join_and_last_error(self):
        for sem in (False, True):
            c = Task().semaphore() if sem else Task().event()
            c.emit('48897c2430').launch().emit('b91f000000').api('SetLastError')
            (c.release(1) if sem else c.signal('SetEvent')).expect(1)
            c.poll(258).join().api('GetLastError').expect(31)
            c.emit('488d542438').handle('GetExitCodeThread').expect(1).emit('8b442438').expect(37)
            c.handle('CloseHandle').expect(1).signal('CloseHandle').expect(1)
            w = Task(True).emit('488b39 b92c000000').api('SetLastError').emit('baffffffff')
            w.signal('WaitForSingleObject').expect(0).api('GetLastError').expect(44).emit('b825000000')
            log = self.check(c.program(w))
            self.assertIn(b'waits=2 wakes=2', log)
            self.assertIn(b'returned=1 joins=1 live=0', log)

    def test_manual_broadcast_reserves_two_wakes(self):
        c = Task().event(True).emit('48897c2430').launch().emit('4889de').launch()
        c.signal('SetEvent').expect(1).signal('ResetEvent').expect(1)
        c.join().emit('4889f3').join()
        w = Task(True).emit('488b39 baffffffff').signal('WaitForSingleObject').expect(0).emit('31c0')
        self.assertIn(b'started=2 returned=2 joins=2', self.check(c.program(w)))

    def test_suspended_resume_and_retirement(self):
        c = Task().launch(flags=4).emit('31d2').handle('WaitForSingleObject').expect(258)
        c.handle('ResumeThread').expect(1).join().handle('CloseHandle').expect(1)
        c.handle('ResumeThread').expect(0xffffffff).api('GetLastError').expect(6)
        self.check(c.program(Task(True).emit('31c0')))

    def test_contended_recursive_lock(self):
        c = Task().lock('Initialize').lock('Enter').lock('Enter').launch()
        c.lock('Leave').lock('Leave').join().lock('Delete')
        w = Task(True).lock('Enter').lock('Leave').emit('31c0')
        self.assertIn(b'waits=2 wakes=2', self.check(c.program(w)))

    def test_quantum_allows_parent_to_stop_spinning_worker(self):
        c = Task().launch().emit('c744243001000000').join()
        # A worker spins on the caller's local until preempted.
        w = Task(True).emit('833900 74fb 31c0')
        self.assertIn(b'waits=1 wakes=1', self.check(c.program(w)))

    def test_no_runnable_thread_and_no_unbounded_finite_wait(self):
        for timeout in ('ffffffff', '01000000'):
            c = Task().event().emit('ba'+timeout).signal('WaitForSingleObject')
            self.check(c.program(), 10)

    def test_close_while_waiting_and_bad_count_pointer(self):
        c = Task().event().emit('48897c2430').launch().signal('CloseHandle')
        w = Task(True).emit('488b39 baffffffff').signal('WaitForSingleObject')
        self.check(c.program(w), 10)
        c = Task().semaphore().emit('ba01000000 41b801000000').signal('ReleaseSemaphore')
        self.check(c.program(), 6)

    def test_process_budget_and_large_opt_in(self):
        c = Task().launch().join()
        self.assertIn(b'steps=65536 ', self.check(c.program(Task(True).emit('ebfe')), 8, budget=65536))
        self.check(Task().program(), 8, budget=16777217)
        self.check(Task().program(), 8, flags=('-large',), budget=1073741825)
        self.check(Task().program(), flags=('-large',), budget=1073741824)

    def test_large_output_growth_holes_and_default_limit(self):
        c = files.write(files.opened())
        files.write(files.seek(c, 8388608)).emit('31c0')
        blob = files.program(c)
        self.check(blob, 3, flags=(), file=True)
        data = self.check(blob, flags=('-large',), file=True)
        self.assertEqual(data, b'ABCD'+bytes(8388608-4)+b'ABCD')

    def test_large_limit_and_aggregate_work_rollback(self):
        c = files.write(files.seek(files.opened(), LIMIT-3)).emit('31c0')
        self.check(files.program(c), 3, flags=('-large',), file=True)
        c = files.opened()
        for pos in (LIMIT, 0, LIMIT, 0, 1):
            files.handle(files.seek(c, pos), 'SetEndOfFile')
        self.check(files.program(c.emit('31c0')), 3, flags=('-large',), file=True)

    def test_schedule_evidence_rejects_unfinished_threads(self):
        with self.assertRaises(ValueError):
            check_workers(b'CW_THREADS started=2 returned=1 joins=1 live=1\n')

    def test_schedule_evidence_requires_work_and_clean_stderr(self):
        log = (b'CW_THREADS started=2 returned=2 joins=2 live=0\n'
               b'CW_MT workers=2 steps=5000 switches=6 waits=2 wakes=2 events=1 '
               b'semaphores=1 min_steps=2000 open=0\n'
               b'CW_CRT vm_live=0\nCW_CLI stderr=0\nCW_SCALE status=ok code=0 steps=7000\n'
               b'CW_OUTPUT published=1\n')
        self.assertEqual(check_workers(log)['workers'], 2)
        for old, new in [(b'steps=5000', b'steps=3999'), (b'steps=7000', b'steps=5000'),
                         (b'stderr=0', b'stderr=1'), (b'wakes=2', b'wakes=1'),
                         (b'open=0', b'open=1'), (b'code=0', b'code=2')]:
            with self.subTest(field=old), self.assertRaises(ValueError):
                check_workers(log.replace(old, new))

    def test_full_roundtrip_grants_and_receipt(self):
        pack = options('compress')
        unpack = options('restore')
        self.assertEqual(pack[pack.index('-map-file')+1:pack.index('-output-file')],
                         ['work/'+BIG, 'big'])
        self.assertIn('-mx=5', pack)
        self.assertIn('-mmt=2', pack)
        self.assertNotIn('-stdio', pack)
        self.assertIn('-stdio', unpack)
        self.assertEqual(unpack.count('-output-file'), 1)
        self.assertEqual(unpack[unpack.index('-output-file')+1], 'work/'+BIG)
        self.assertNotIn(FULL, receipt(CASES)['archives'])
        self.assertEqual(receipt({**CASES, **FULL_CASES})['archives'][FULL], FULL_SHA)


if __name__ == '__main__':
    unittest.main()
