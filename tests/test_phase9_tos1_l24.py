# SPDX-License-Identifier: GPL-3.0-only
"""V4 storage, admission, concurrency, atomic settlement and replay."""
from contextlib import redirect_stdout
import fcntl
import io
import os
from pathlib import Path
import sqlite3
import struct
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l22_store import MAP, PAGE, populate
from compact_linux_l23 import file_hash, sample
from compact_linux_l24 import command, check_output
from compact_linux_l24_check import terminal
from compact_linux_l24_store import V4, create, inspect, seed
sys.path.insert(0, str(FIX))
import tos1_l23_office

# The kit installs the L23 fixture under the bytecode name office.
with patch.dict(sys.modules, office=tos1_l23_office):
    import tos1_l24_firm as firm


class Store(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner = cls.root/'runner'
        cls.probe = cls.root/'probe'
        names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, '-pthread', *(CORE/(s+'.c') for s in names), FIX/'tos1_l21_fault.c',
                '-Wl,--wrap=fsync', '-Wl,--wrap=pwrite', '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, '-DL24', FIX/'compact_process_start.S',
                FIX/'tos1_l23_volume.c', '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def args(self, action='test', size='1152', extra=('--volume-retry',)):
        rights = 'r' if action == 'scan' else 'rw'
        return [self.runner, '-r', '--vm-cow', '16777216', '--job-locks', '--store-lock',
                '/data', '--store-mib', size, '--volume', '--volume-cache', *extra,
                '-M', f'{rights}:/data={self.store}', self.probe, action]

    def job(self, expected=0, fault='', **kw):
        p = sp.run(self.args(**kw), timeout=100, capture_output=True,
                   env=dict(os.environ, L21_FAULT=fault))
        self.assertEqual(p.returncode, expected, p.stderr)
        self.assertNotIn(b'Sanitizer', p.stderr)
        if expected:
            self.assertNotIn(b'COMPACT_VOLUME', p.stderr)
        else:
            self.assertIn(b'status=0 exited=1 exit=0 ', p.stderr)
        return p

    def test_profile_is_explicit_and_legacy_geometry_rejected(self):
        for size in ('576', '1024', '160'):
            self.job(expected=64, size=size)
        self.job(expected=64, extra=('--volume-wait', '--volume-retry'))
        self.job(expected=64, extra=('--volume-retry', '--volume-retry'))
        self.job(expected=75, size='576', extra=())
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.image.open('r+b') as f:
            f.truncate(V4.size-512)
        self.job(expected=75)
        with self.assertRaisesRegex(ValueError, 'size'):
            inspect(self.image)

    def test_retry_exceeds_old_timeout_without_relaunch(self):
        with self.image.open('rb') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            self.job(expected=75, extra=())
            with sp.Popen(self.args(), stdout=sp.PIPE, stderr=sp.PIPE) as proc:
                try:
                    time.sleep(5.6)
                    self.assertIsNone(proc.poll())
                finally:
                    fcntl.flock(stream, fcntl.LOCK_UN)
                _, err = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, err)
                self.assertRegex(err, rb'waits=[1-9][0-9]+ ')
        self.assertEqual(inspect(self.image), (3, {}))

    def test_last_copy_past_eight_gib_and_older_bank(self):
        self.job(action='crash', expected=2)
        with self.image.open('r+b') as f:
            f.seek(V4.meta)
            bank = bytearray(f.read(V4.meta))
            self.assertEqual(bank[MAP+V4.pages-1], 0x55)
            self.assertGreater(V4.size-PAGE-1, 2**33)
            f.seek(V4.size-PAGE-1)
            self.assertEqual(f.read(1), b'X')
            f.seek(V4.size-1)
            self.assertEqual(f.read(1), b'Y')
            # Good checksum, invalid final selector in the expanded region.
            bank[MAP+V4.pages-1] |= 0xc0
            struct.pack_into('<I', bank, V4.meta-4, zlib.crc32(bank[:-4]))
            f.seek(V4.meta)
            f.write(bank)
        self.assertEqual(inspect(self.image), (0, {}))
        self.job()
        self.assertEqual(inspect(self.image), (3, {}))

    def test_short_writes_and_flush_failures(self):
        for fault in ('data', 'before', 'tear'):
            self.job(expected=2, fault=fault)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(expected=2, fault='lost')
        self.assertEqual(inspect(self.image)[0], 1)

    def test_full_gibibyte(self):
        db = self.store/'seed.db'
        self.assertGreater(seed(db), 130000)
        self.assertEqual(db.stat().st_size, 2**30)
        sha, expected = file_hash(db), sample(db)
        self.image.unlink()
        create(self.image, db)
        db.unlink()
        p = self.job(action='scan')
        self.assertEqual(p.stdout.decode().strip(), expected)
        self.assertIn(b'reads=32768 writes=0 hits=32', p.stderr)
        self.assertEqual(inspect(self.image), (0, {'trade.db': (2**30, sha)}))


class Tills(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root/'trade.db'
        self.orders = self.root/'orders'
        self.payments = self.root/'payments'
        self.orders.write_text('S1,1,1,2\nS2,2,1,3\nS3,1,2,1\n')
        self.payments.write_text('P1,1,100\nP2,2,20\nP3,1,10\n')
        populate(self.db, 4, indexed=True)

    def invoke(self, line):
        out = io.StringIO()
        with redirect_stdout(out):
            firm.run(str(self.db), line.split(), self.orders, self.payments)
        return out.getvalue()

    def test_contention_uneven_queues_shared_stock_and_replay(self):
        text = self.invoke('settle 1')
        self.assertRegex(text, r'writers 2 commits 2 1 busy_retries [1-3]')
        self.assertIn('posted 6 replays 0', text)
        self.assertIn('entries 6 due_cents 477', text)
        sha = file_hash(self.db)
        self.assertIn('posted 0 replays 6', self.invoke('settle 64'))
        self.assertIn('1,194,4,', self.invoke('portfolio'))
        self.assertIn('2,283,2,', self.invoke('portfolio'))
        self.assertEqual(file_hash(self.db), sha)
        self.assertFalse(Path(str(self.db)+'-wal').exists())
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT qty FROM stock WHERE sku=1').fetchone(), (9995,))

    def test_bounded_busy_and_non_busy_errors(self):
        with sqlite3.connect(self.db, isolation_level=None) as leader, \
                sqlite3.connect(self.db, isolation_level=None, timeout=0) as contender:
            leader.execute('BEGIN IMMEDIATE')
            events = []
            with self.assertRaises(sqlite3.OperationalError):
                firm.begin(contender, lambda: events.append(1), 3)
            self.assertEqual(events, [1, 1, 1])
            self.assertEqual(firm.begin(contender, leader.commit, 1), 1)
            with self.assertRaises(sqlite3.OperationalError):
                firm.begin(contender, lambda: self.fail('retried nested BEGIN'), 2)

    def test_failed_till_reaped_and_prefix_retry(self):
        self.orders.write_text('S1,1,1,2\nS2,2,1,10000\n')
        self.payments.write_text('P1,1,100\nP2,2,20\n')
        with self.assertRaisesRegex(RuntimeError, 'disconnected'):
            self.invoke('settle 1')
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)
        self.assertIn('entries 2 due_cents 102', self.invoke('status'))
        self.orders.write_text('S1,1,1,2\nS2,2,1,3\n')
        self.assertIn('posted 2 replays 2', self.invoke('settle 1'))
        self.assertIn('entries 4 due_cents 385', self.invoke('status'))

    def test_invalid_and_conflicting_deposits(self):
        sha = file_hash(self.db)
        for data in ('P1,1,10\n', 'P1,1,203\nP2,2,1\nP3,1,1\n',
                     'S1,1,1\nP2,2,1\nP3,1,1\n', 'P1,2,1\nP2,2,1\nP3,1,1\n'):
            self.payments.write_text(data)
            with self.assertRaises(RuntimeError):
                self.invoke('settle 1')
        self.assertEqual(file_hash(self.db), sha)
        self.payments.write_text('P1,1,100\nP2,2,20\nP3,1,10\n')
        self.invoke('settle 2')
        self.payments.write_text('P1,1,101\nP2,2,20\nP3,1,10\n')
        with self.assertRaisesRegex(RuntimeError, 'reference conflict'):
            self.invoke('settle 2')
        self.payments.write_text('NEW,1,100\nP2,2,20\nP3,1,10\n')
        with self.assertRaisesRegex(RuntimeError, 'partial pair'):
            self.invoke('settle 2')
        self.assertIn('entries 6 due_cents 477', self.invoke('status'))

    def test_no_native_claim_from_incomplete_log(self):
        with self.assertRaisesRegex(ValueError, 'expected settlement'):
            terminal('', {})
        prefix = 'rc /usr/glenda/l24/firm.rc '
        fragment = ('settle 64 && echo RUN_OK\nRUN_OK\n'
                    'COMPACT_LINUX_RESULT status=0 exited=1 exit=0 steps=1\n')
        with self.assertRaisesRegex(ValueError, 'diagnostics'):
            terminal((prefix+fragment)*3, {})

    def test_volume_permissions_and_qualification(self):
        for arg in ('settle 64', 'portfolio', 'history 1'):
            opts = command(self.root, self.root, arg.split())
            self.assertIn('--volume-retry', opts)
            self.assertEqual('--wal-index' in opts, arg.startswith('settle'))
            self.assertIn(('rw' if arg.startswith('settle') else 'r')+':/data='+str(self.root), opts)
        for n in (0, 65):
            with self.assertRaises(RuntimeError):
                self.invoke('settle '+str(n))
        for count in (0, 5):
            with self.assertRaises(ValueError):
                check_output(f'writers 2 commits 2 2 busy_retries {count}\nposted 512 replays 0\n'
                             'entries 512 due_cents 96535 db_bytes 1073741824\n', 64)


if __name__ == '__main__':
    unittest.main()
