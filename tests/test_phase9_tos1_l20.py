# SPDX-License-Identifier: GPL-3.0-only
"""Bounded mounts, volatile WAL index, process snapshots and ledger invariants."""
from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import sqlite3
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l20 import command, validate, SAMPLE
sys.path.insert(0, str(FIX))
import tos1_l20_ledger as ledger


class Store(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.runner = cls.root/'runner'
        cls.program = cls.root/'probe'
        parts = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE/(s+'.c') for s in parts), '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l20_store.c',
                '-o', cls.program], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.options = ['--vm-cow', '1000000', '--job-locks', '--store-lock', '/db',
                        '--store-mib', '2']
        self.index = ['--wal-index', 'test-shm']

    def job(self, options, mode='index', rights='rw', fail=None):
        args = [self.runner, '-r', *options, '-M', f'{rights}:/db={self.store}',
                '-M', f'r:/app={self.root}', self.program, mode]
        result = sp.run(args, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, fail or 0, result.stderr)
        self.assertNotIn(b'Sanitizer', result.stderr)
        if not fail:
            self.assertIn(b'status=0 exited=1 exit=0', result.stderr)
        elif fail == 64:
            self.assertNotIn(b'COMPACT_JOBS_RESULT', result.stderr)
        else:
            self.assertIn(b'steps=0 ', result.stderr)

    def test_exact_store_limit_shared_traffic_and_other_mount(self):
        (self.root/'small').write_bytes(b'T')
        with (self.root/'large').open('wb') as f:
            f.truncate(1048577)
        self.job(self.options, 'budget')
        self.assertEqual((self.store/'test').stat().st_size, 2*1048576)
        self.job(self.options, 'read', 'r')

    def test_native_marker_release_waits_for_directory_change(self):
        probe = self.store/'release'
        sp.run(['cc', *SAN, '-I', CORE, FIX/'tos1_l20_hjfs.c', '-o', probe], check=True)
        sp.run([probe], check=True, timeout=5)

    def test_shared_index_lifetime_and_locks(self):
        self.job(self.options+self.index)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_bad_grants_before_execution(self):
        opts = self.options
        for invalid in ('1', '0', '9', '02', '', '-2', '2x', '18446744073709551618'):
            self.job(opts[:-1]+[invalid], fail=64)
        for bad in (opts[2:], opts[:2]+opts[-2:], opts[:-2]+self.index,
                    opts+opts[-2:], opts+self.index*2, ['--large', *opts[1:]]):
            self.job(bad, fail=64)

    def test_index_never_shadows_host_file_or_escapes(self):
        (self.store/'test-shm').write_bytes(b'keep me')
        for name in ('dir/a-shm', '../a-shm', '/a-shm', 'db', '.ryz-store-lock',
                     '-shm', '', 'test-shm', 'a'*300+'-shm'):
            self.job(self.options+['--wal-index', name], fail=2)
        self.job(self.options+['--wal-index', 'other-shm'], rights='r', fail=2)
        self.assertEqual((self.store/'test-shm').read_bytes(), b'keep me')


class Application(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name).resolve()
        self.db = self.store/'bank.db'
        self.csv = self.store/'bank.db.csv'
        self.path = str(self.db)

    def cli(self, *args):
        output = io.StringIO()
        with redirect_stdout(output):
            ledger.run(self.path, 'full', list(args))
        return output.getvalue()

    def test_full_requires_a_directory_barrier(self):
        with patch.object(ledger.os, 'fsync', side_effect=OSError(95, 'unsupported')):
            with self.assertRaises(OSError):
                self.cli('init')
        self.assertFalse(self.db.exists())

    def test_no_implicit_creation_or_replacement(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.cli('show', '1')
        self.assertFalse(self.db.exists())
        self.cli('init')
        with self.assertRaises(FileExistsError):
            self.cli('init')
        validate(self.db, [])

    def test_batch_commit_report_history_and_readback(self):
        self.cli('init')
        self.csv.write_bytes(SAMPLE)
        self.assertIn('revision 3', self.cli('batch'))
        validate(self.db, [(2, 1, 100), (1, 3, 11), (3, 8192, 7)])
        self.assertIn('balance 100090', self.cli('show', '1'))
        self.assertEqual(self.cli('history', '1').splitlines()[2:], ['2,1,3,11', '1,2,1,100'])
        groups = [list(map(int, row.split(','))) for row in self.cli('report').splitlines()[1:]]
        self.assertEqual([row[:2] for row in groups], [[i, 512] for i in range(16)])
        self.assertEqual(sum(row[2] for row in groups), 8192*100000+8192*8193//2)

    def test_invalid_batch_rolls_back_earlier_rows(self):
        self.cli('init')
        for data in (b'', b'1,2,8\n1,3,999999\n', b'1,2,8\n3,3,7\n', b'1,2,-1\n',
                     b'1,2,0\n', b'1,2,3\n'*257, b'1,2,'+b'1'*100, b'1,2,3,4\n'):
            self.csv.write_bytes(data)
            with self.assertRaises(RuntimeError):
                self.cli('batch')
            validate(self.db, [])

    def test_reject_bad_command_or_account(self):
        self.cli('init')
        for args in (['transfer', '1', '1', '3'], ['transfer', '0', '2', '1'],
                     ['transfer', '1', '2', '-1'], ['show', '8193'], ['init', 'x'], ['delete']):
            with self.assertRaises(RuntimeError):
                self.cli(*args)
        validate(self.db, [])

    def test_reconcile_detects_balanced_corruption(self):
        self.cli('init')
        db = sqlite3.connect(self.path)
        db.execute('UPDATE accounts SET balance=balance+3-2*id WHERE id IN (1,2)')
        db.commit()
        db.close()
        with self.assertRaisesRegex(RuntimeError, 'ledger mismatch'):
            self.cli('audit')

    def test_overlapping_processes_and_recovery(self):
        self.cli('init')
        job = sp.run([sys.executable, '-B', '-c',
                      "import tos1_l20_ledger as m,sys; m.run(sys.argv[1],'full',['readers'])",
                      self.path], cwd=FIX, capture_output=True, text=True, timeout=30)
        self.assertEqual(job.returncode, 0, job.stderr)
        self.assertIn('snapshots 0=100001 1=99984 2=99961', job.stdout)
        (self.store/'bank.db-shm').unlink()
        wal = self.store/'bank.db-wal'
        raw = wal.read_bytes()
        self.assertEqual((self.store/'bank.db.pending').read_bytes(), hashlib.sha256(raw).digest())
        wal.write_bytes(raw[:-1])
        before = self.db.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'WAL digest mismatch'):
            self.cli('recover')
        self.assertEqual(before, self.db.read_bytes())
        self.assertEqual(wal.read_bytes(), raw[:-1])
        wal.write_bytes(raw)
        self.assertIn('revision 2', self.cli('recover'))
        validate(self.db, [(1, 8192, 17), (1, 2, 23)])
        self.assertEqual(list(self.store.iterdir()), [self.db])

    def test_stale_artifacts_block_immutable_reads(self):
        self.cli('init')
        for suffix in ('-wal', '-shm', '-journal', '.pending'):
            path = Path(self.path+suffix)
            path.touch()
            with self.assertRaises(FileExistsError):
                self.cli('report')
            path.unlink()

    def test_launcher_keeps_reports_read_only(self):
        for cmd in ('audit', 'history', 'show', 'report', 'help'):
            argv = command(self.store, self.store, [cmd], 'reboot', True)
            self.assertIn(f'r:/data={self.store}', argv)
            self.assertNotIn('--hjfs-sync', argv)
            self.assertNotIn('--wal-index', argv)
        argv = command(self.store, self.store, ['batch'], 'reboot', True)
        self.assertIn('--hjfs-sync', argv)
        self.assertIn('bank.db-shm', argv)


if __name__ == '__main__':
    unittest.main()
