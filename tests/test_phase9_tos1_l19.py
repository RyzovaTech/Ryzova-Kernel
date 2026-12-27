# SPDX-License-Identifier: GPL-3.0-only
"""Store lifetime, bounded large files, committed WAL and backup publication."""
import errno
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l19 import command, inspect_wal, validate
sys.path.insert(0, str(FIX))
import tos1_l19_wal as ledger


class Store(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.runner = cls.root/'runner'
        cls.program = cls.root/'store'
        parts = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE/(s+'.c') for s in parts), '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l19_store.c',
                '-o', cls.program], check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name)

    def args(self, flags=None, rights='rw', small=False):
        if flags is None:
            flags = ['--job-locks', '--store-lock', '/db']
        return [self.runner, '-r', *([] if small else ['--large', '100000']),
                *flags, '-M', f'{rights}:/db={self.store}', self.program,
                'r' if rights == 'r' else ('s' if small or not flags else 'l'), '/db/file']

    def check(self, args, code=0):
        r = sp.run(args, capture_output=True, timeout=30)
        self.assertEqual(r.returncode, code, r.stderr)
        self.assertNotIn(b'Sanitizer', r.stderr)
        if code:
            self.assertNotIn(b'COMPACT_JOBS_RESULT', r.stderr)
        else:
            self.assertIn(b'status=0 exited=1 exit=0', r.stderr)

    def test_larger_writes_only_for_locked_large_jobs(self):
        self.check(self.args(flags=[]))
        self.assertEqual((self.store/'file').stat().st_size, 65535)
        self.check(self.args(small=True))
        self.check(self.args())
        self.assertEqual((self.store/'file').stat().st_size, 1048575)

    def test_read_only_store_is_not_upgraded(self):
        self.check(self.args(rights='r'))
        self.assertEqual(list(self.store.iterdir()), [])

    def test_requires_one_exact_mount_and_job_locks(self):
        self.check(self.args(['--store-lock', '/db']), 64)
        self.check(self.args(['--job-locks', '--store-lock', '/db', '--store-lock', '/db']), 64)
        self.check(self.args(['--job-locks', '--store-lock', '/db/sub']), 75)
        self.check(self.args(['--job-locks', '--store-lock', '/db',
                              '-M', f'rw:/second={self.root}']), 75)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_other_process_excluded_and_killed_holder_releases(self):
        # The probe acquires the lock before opening -i. A connected FIFO
        # gives a deterministic rendezvous without sleeping for guest code.
        pipe = self.root/'ready'
        os.mkfifo(pipe)
        args = self.args()
        with sp.Popen([*args[:2], '-i', pipe, *args[2:]], stderr=sp.PIPE) as holder:
            try:
                deadline = time.monotonic()+12
                while True:
                    try:
                        writer = os.open(pipe, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as e:
                        if e.errno != errno.ENXIO or time.monotonic() > deadline or holder.poll() is not None:
                            raise
                        time.sleep(.01)
                self.addCleanup(os.close, writer)
                self.check(args, 75)
                self.check(self.args(rights='r'), 75)
                self.assertFalse((self.store/'file').exists())
                with tempfile.TemporaryDirectory() as other:
                    self.check([s if not isinstance(s, str) else s.replace(str(self.store), other)
                                for s in args])
            finally:
                holder.kill()
                holder.wait(timeout=10)
        self.check(args)


class Wal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'orders.db'
        self.db = str(self.path)

    def test_full_sync_failure_leaves_no_database(self):
        with patch.object(os, 'fsync', side_effect=OSError(errno.EIO, 'sync')):
            with self.assertRaises(OSError):
                ledger.connect(self.db, True, True)
        self.assertFalse(self.path.exists())

    def test_pending_journals_block_immutable_reads_and_restore(self):
        for suffix in ('-wal', '-shm', '-journal'):
            side = Path(self.db+suffix)
            side.touch()
            with self.assertRaises(FileExistsError):
                ledger.report(self.db, True)
            with self.assertRaises(FileExistsError):
                ledger.snapshot(self.db, False, True)
            side.unlink()

    def test_incomplete_or_corrupt_archive_not_published(self):
        archive = Path(self.db+'.backup')
        archive.write_bytes(bytes(32)+b'broken')
        with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
            ledger.snapshot(self.db, True, True)
        with self.assertRaises(FileExistsError):
            ledger.snapshot(self.db, True, True)
        self.assertFalse(self.path.exists())

    def test_data_sync_error_never_publishes_snapshot(self):
        self.path.write_bytes(b'test data')
        with patch.object(os, 'fsync', side_effect=[None, OSError(errno.EIO, 'data sync')]):
            with self.assertRaisesRegex(OSError, 'data sync'):
                ledger.snapshot(self.db, True, False)
        self.assertFalse(Path(self.db+'.backup').exists())
        self.assertEqual(self.path.read_bytes(), b'test data')

    def test_invalid_framing_fails_before_recovery(self):
        path = Path(self.db+'-wal')
        for data in (bytes(20), bytes(65537), bytes.fromhex('377f0682')+bytes(71000)):
            path.write_bytes(data)
            with self.assertRaises(RuntimeError):
                inspect_wal(path)

    def test_recovery_and_snapshot_roundtrip(self):
        # Run the intentionally exiting writer in a separate interpreter.
        result = sp.run([sys.executable, '-c',
                         'import tos1_l19_wal as m,sys; m.write(sys.argv[1], True)', self.db],
                        cwd=FIX, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 17, result.stderr)
        wal = inspect_wal(Path(self.db+'-wal'))
        self.assertGreater(wal['uncommitted'], 0)
        with patch('builtins.print'):
            ledger.recover(self.db, True)
        validate(self.path)
        saved = self.path.read_bytes()
        with patch('builtins.print'):
            ledger.snapshot(self.db, True, False)
            with self.assertRaises(FileExistsError):
                ledger.snapshot(self.db, True, True)
            self.path.unlink()
            ledger.snapshot(self.db, True, True)
        self.assertEqual(saved, self.path.read_bytes())

    def test_access_policy(self):
        root = self.path.parent
        for mode in ('report', 'reference', 'write', 'recover', 'snapshot', 'restore'):
            argv = command(mode, root, root)
            self.assertEqual(argv[argv.index('--store-lock')+1], '/data')
            self.assertEqual(any(a.startswith('rw:') for a in argv), mode not in ('report', 'reference'))
            self.assertEqual(argv[-1], 'full')
        with self.assertRaises(ValueError):
            command('write', root, root, 'automatic')


if __name__ == '__main__':
    unittest.main()
