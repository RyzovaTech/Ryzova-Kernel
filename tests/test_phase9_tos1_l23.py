# SPDX-License-Identifier: GPL-3.0-only
"""Large disk boundary, bounded cache, scheduling and checkpoint regressions."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l23_store import create, inspect, seed, MAP, META, PAGE, PAGES, SIZE
from compact_linux_l23 import command, file_hash, sample
from compact_linux_l22_store import populate
sys.path.insert(0, str(FIX))
import tos1_l23_office as office


class Volume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner = cls.root/'runner'
        cls.probe = cls.root/'probe'
        parts = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, '-pthread', *(CORE/(s+'.c') for s in parts), FIX/'tos1_l21_fault.c',
                '-Wl,--wrap=fsync', '-Wl,--wrap=pwrite', '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l23_volume.c',
                '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def job(self, action='test', expected=0, fault='',
            options=('--store-mib', '576', '--volume', '--volume-cache')):
        rights = 'r' if action == 'scan' else 'rw'
        args = [self.runner, '-r', '--vm-cow', '16777216', '--job-locks', '--store-lock',
                '/data', *options, '-M', f'{rights}:/data={self.store}', self.probe, action]
        p = sp.run(args, timeout=100, capture_output=True, env=dict(os.environ, L21_FAULT=fault))
        self.assertEqual(p.returncode, expected, p.stderr)
        self.assertNotIn(b'Sanitizer', p.stderr)
        if expected:
            self.assertNotIn(b'COMPACT_VOLUME', p.stderr)
        else:
            self.assertIn(b'status=0 exited=1 exit=0 ', p.stderr)
        return p

    def test_truncate_slot_reuse_partial_write_and_cache(self):
        log = self.job().stderr
        self.assertIn(b'cache_bytes=524288', log)
        self.assertRegex(log, rb'hits=[1-9]')
        self.assertEqual(inspect(self.image), (3, {}))

    def test_last_packed_page_above_four_gib_preserves_synced_copy(self):
        self.assertIn(b'exit=17 ', self.job('crash', 2).stderr)
        with self.image.open('rb') as f:
            f.seek(META)
            bank = f.read(META)
            self.assertEqual(struct.unpack_from('<I', bank, 12), (1,))
            self.assertEqual(bank[MAP+PAGES-1], 0x55)
            # Last byte of the stable copy. The uncommitted copy contains Y.
            self.assertGreater(SIZE-PAGE-1, 2**32)
            f.seek(SIZE-PAGE-1)
            self.assertEqual(f.read(1), b'X')
            f.seek(SIZE-1)
            self.assertEqual(f.read(1), b'Y')
        with self.assertRaises(ValueError):
            inspect(self.image, self.store/'export')

    def test_invalid_packed_selector_with_good_crc_and_bad_geometry(self):
        with self.image.open('r+b') as f:
            bank = bytearray(f.read(META))
            bank[MAP+PAGES-1] |= 0xc0
            struct.pack_into('<I', bank, META-4, zlib.crc32(bank[:-4]))
            f.seek(0)
            f.write(bank)
        with self.assertRaisesRegex(ValueError, 'no valid'):
            inspect(self.image)
        self.job(expected=75)
        with self.image.open('r+b') as f:
            f.truncate(SIZE-512)
        self.job(expected=75)
        with self.assertRaisesRegex(ValueError, 'size'):
            inspect(self.image)

    def test_publication_faults_never_promote_partial_pages(self):
        for fault in ('data', 'before', 'tear'):
            self.job(expected=2, fault=fault)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(expected=2, fault='lost')
        with self.image.open('rb') as f:
            f.seek(META+12)
            self.assertEqual(struct.unpack('<I', f.read(4)), (1,))

    def test_profile_and_cache_must_be_explicit(self):
        for opts in (('--volume-cache',), ('--store-mib', '576'),
                     ('--store-mib', '160', '--volume', '--volume-cache'),
                     ('--store-mib', '576', '--volume', '--volume-cache', '--volume-cache'),
                     ('--store-mib', '512', '--volume')):
            self.job(expected=64, options=opts)
        self.job(expected=75, options=('--store-mib', '160', '--volume'))
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.assertRaises(ValueError):
            seed(self.store/'bad', 128)

    def test_full_real_databases_match_with_and_without_cache(self):
        for mib in (256, 512):
            with self.subTest(mib=mib):
                self.image.unlink()
                db = self.store/'seed'
                count = seed(db, mib)
                self.assertGreater(count, mib*120)
                self.assertEqual(db.stat().st_size, mib*1048576)
                create(self.image, db)
                expected = (sample(db)+'\n').encode()
                size, sha = db.stat().st_size, file_hash(db)
                db.unlink()
                cached = self.job('scan')
                plain = self.job('scan', options=('--store-mib', '576', '--volume'))
                self.assertEqual(cached.stdout, expected)
                self.assertEqual(plain.stdout, expected)
                self.assertIn(f'reads={32*mib} writes=0 hits=32'.encode(), cached.stderr)
                self.assertIn(f'reads={32*mib+32} writes=0 hits=0'.encode(), plain.stderr)
                self.assertEqual(inspect(self.image), (0, {'trade.db': (size, sha)}))


class Office(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root/'trade.db'
        self.orders = self.root/'orders'
        self.payments = self.root/'payments'
        self.orders.write_text('S1,1,1,2\nS2,2,3,1\nS3,1,2,1\n')
        self.payments.write_text('P1,1,100\nP2,2,20\n')
        populate(self.db, 4, indexed=True)

    def invoke(self, line):
        out = io.StringIO()
        with redirect_stdout(out):
            office.run(str(self.db), line.split(), self.orders, self.payments)
        return out.getvalue()

    def test_uneven_queues_snapshot_deferral_drain_and_retry(self):
        text = self.invoke('dispatch 1')
        self.assertIn('turns 3 sales 3 payments 2 replays 0', text)
        self.assertIn('passive 3 deferred 1 complete 2 drained', text)
        self.assertIn('entries 5 due_cents 287', text)
        self.assertFalse(Path(str(self.db)+'-wal').exists())
        sha = file_hash(self.db)
        self.assertIn('sales 0 payments 0 replays 5', self.invoke('dispatch 2'))
        self.assertEqual(sha, file_hash(self.db))
        self.assertIn('client 1 due_cents 204', self.invoke('statement 1'))

    def test_worker_failure_reaps_children_and_allows_prefix_retry(self):
        self.payments.write_text('P1,1,100\nP2,2,2000\n')
        with self.assertRaisesRegex(RuntimeError, 'worker'):
            self.invoke('dispatch 2')
        self.assertIn('entries 2 due_cents 305', self.invoke('status'))
        self.payments.write_text('P1,1,100\nP2,2,20\n')
        self.assertIn('sales 1 payments 2 replays 2', self.invoke('dispatch 2'))
        self.assertIn('entries 5 due_cents 287', self.invoke('status'))

    def test_reports_use_same_data_and_remain_read_only(self):
        sha = file_hash(self.db)
        self.assertEqual(self.invoke('window 1'), self.invoke('scan 1'))
        self.assertEqual(self.invoke('history 2'), self.invoke('scan 2'))
        self.assertIn('accounts invoices units cents', self.invoke('dashboard'))
        self.assertEqual(sha, file_hash(self.db))
        self.assertNotIn('--wal-index', command(self.root, self.root, ['dashboard']))
        self.assertIn('--wal-index', command(self.root, self.root, ['dispatch', '1']))
        self.assertNotIn('--volume-cache', command(self.root, self.root, ['status'], False))

    def test_invalid_inputs_rejected_before_posting(self):
        for arg in ('dispatch 65', 'dispatch 0', 'dispatch -1', 'history 513', 'dispatch'):
            with self.assertRaises(RuntimeError):
                self.invoke(arg)
        self.payments.write_text('X,1,100\n'*257)
        with self.assertRaisesRegex(RuntimeError, 'CSV limit'):
            self.invoke('dispatch 2')
        self.assertIn('entries 0 due_cents 0', self.invoke('status'))


if __name__ == '__main__':
    unittest.main()
