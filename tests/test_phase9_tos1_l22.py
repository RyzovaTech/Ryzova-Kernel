# SPDX-License-Identifier: GPL-3.0-only
"""Large volume grants, lease handoff, crash recovery and atomic wholesale posting."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l22_store import create, inspect, seed, PAGE, SIZE
from compact_linux_l22 import ORDERS, SAMPLE, WORKERS, command, validate, wal_layout
sys.path.insert(0, str(FIX))
import tos1_l22_trade as trade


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
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l22_volume.c',
                '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def argv(self, *extra, action='test', options=('--store-mib', '160', '--volume')):
        return [self.runner, '-r', '--vm-cow', '1000000', '--job-locks', '--store-lock', '/data',
                *options, *extra, '-M', f'rw:/data={self.store}', self.probe, action]

    def job(self, code, fault='', **kwargs):
        p = sp.run(self.argv(**kwargs), capture_output=True, timeout=45,
                   env=dict(os.environ, L21_FAULT=fault))
        self.assertEqual(p.returncode, code, p.stderr)
        self.assertNotIn(b'Sanitizer', p.stderr)
        if code:
            self.assertNotIn(b'COMPACT_VOLUME', p.stderr)
        else:
            self.assertIn(b'status=0 exited=1 exit=0 ', p.stderr)
        return p.stderr

    def test_high_offsets_truncate_holes_and_restart(self):
        self.assertIn(b'generation=3 ', self.job(0))
        self.assertEqual(inspect(self.image), (3, {}))
        self.assertIn(b'exit=17 ', self.job(2, action='crash'))
        generation, files = inspect(self.image)
        self.assertEqual(generation, 5)
        data = files['large']
        self.assertEqual(len(data), 160*1048576)
        self.assertEqual(data[128*1048576-2:128*1048576+2], b'\0ab\0')
        self.assertEqual(data[-2:], b'\0c')

    def test_lease_waiter_loads_the_owners_new_generation(self):
        fifo = self.store/'input'
        os.mkfifo(fifo)
        # The first launcher acquires the volume before opening its input.
        with sp.Popen(self.argv('-i', fifo), stderr=sp.PIPE) as owner:
            try:
                until = time.monotonic()+10
                while True:
                    try:
                        writer = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError:
                        if owner.poll() is not None or time.monotonic() > until:
                            self.fail('launcher failed to open input')
                        time.sleep(.01)
                try:
                    self.job(75)
                    with sp.Popen(self.argv('--volume-wait'), stderr=sp.PIPE) as waiter:
                        try:
                            with self.assertRaises(sp.TimeoutExpired):
                                waiter.wait(timeout=.25)
                        finally:
                            os.close(writer)
                            writer = None
                        log = waiter.communicate(timeout=30)[1]
                        self.assertEqual(waiter.returncode, 0, log)
                        self.assertRegex(log, rb'COMPACT_VOLUME generation=6 .*waits=[1-9]')
                finally:
                    if writer is not None:
                        os.close(writer)
                log = owner.communicate(timeout=30)[1]
                self.assertEqual(owner.returncode, 0, log)
                self.assertIn(b'generation=3 ', log)
            finally:
                if owner.poll() is None:
                    owner.kill()
        self.assertEqual(inspect(self.image), (6, {}))

    def test_torn_bank_and_failed_flush(self):
        for fault in ('before', 'tear'):
            self.job(2, fault)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(0)
        self.assertEqual(inspect(self.image), (3, {}))

    def test_geometry_and_explicit_grants(self):
        for opts in (('--store-mib', '160'), ('--volume-wait',),
                     ('--store-mib', '160', '--volume', '--volume-wait', '--volume-wait'),
                     ('--store-mib', '128', '--volume')):
            self.job(64, options=opts)
        self.job(75, options=('--store-mib', '16', '--volume'))
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.image.open('r+b') as f:
            f.truncate(SIZE-PAGE)
        self.job(75)
        with self.assertRaises(ValueError):
            inspect(self.image)

    def test_populated_sizes_last_page_read_and_sparse_reuse(self):
        for mib in (64, 128):
            self.image.unlink()
            db = self.store/str(mib)
            count = seed(db, mib)
            self.assertGreater(count, mib*100)
            self.assertEqual(db.stat().st_size, mib*1048576)
            create(self.image, db)
            self.job(0, action='seed')
            self.assertEqual(inspect(self.image), (3, {'trade.db': db.read_bytes()}))


class Wholesale(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root/'trade.db'
        self.csv = self.root/'orders.csv'
        self.csv.write_bytes(SAMPLE)
        self.count = seed(self.db, 64)

    def invoke(self, line):
        output = io.StringIO()
        with redirect_stdout(output):
            trade.run(str(self.db), line.split(), self.csv)
        return output.getvalue()

    def test_torn_tail_recovered_by_next_import_and_idempotent_retry(self):
        p = sp.run([sys.executable, '-c', 'import sys,tos1_l22_trade as t; '
                    't.run(sys.argv[1],["crash"],None)', self.db], cwd=FIX,
                   capture_output=True, timeout=45)
        self.assertEqual(p.returncode, 17, p.stderr)
        self.assertIn(b'writers 3 busy 2 snapshot 9998 current 9991', p.stdout)
        Path(str(self.db)+'-shm').unlink()  # all three processes have exited
        wal = Path(str(self.db)+'-wal')
        self.assertGreater(wal_layout(wal.read_bytes())['uncommitted'], 1)
        with wal.open('r+b') as f:
            f.truncate(wal.stat().st_size-19)
        with self.assertRaisesRegex(RuntimeError, 'recover'):
            self.invoke('report')
        result = self.invoke('import')
        self.assertIn('auto-recovered', result)
        self.assertIn('posted 128 replays 0', result)
        self.assertFalse(wal.exists())
        self.assertIn('posted 0 replays 128', self.invoke('import'))
        self.assertIn(f'archive {self.count} ', self.invoke('report'))
        validate(self.db, WORKERS+ORDERS, self.count)

    def test_conflicts_overselling_and_overpayment_roll_back(self):
        self.invoke('sell ref1 1 2 3')
        for bad in ('ref1,1,2,4', 'ref3,1,2,10000'):
            self.csv.write_text('ref2,1,2,1\n'+bad+'\n')
            with self.assertRaises(RuntimeError):
                self.invoke('import')
        with self.assertRaisesRegex(RuntimeError, 'payment'):
            self.invoke('pay pay1 1 307')
        self.invoke('pay pay1 1 200')
        self.assertIn('posted 0 replays 1', self.invoke('pay pay1 1 200'))
        self.assertIn('client 1 due_cents 106', self.invoke('statement 1'))
        validate(self.db, [('ref1', 1, 2, 3), ('pay1', 1, 0, 200)], self.count)

    def test_failed_reconciliation_retains_hot_wal(self):
        db = sqlite3.connect(self.db)
        db.execute('UPDATE accounts SET due=1 WHERE client=1')
        db.commit()
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
        db.close()
        Path(str(self.db)+'-shm').unlink(missing_ok=True)
        wal = Path(str(self.db)+'-wal')
        saved = wal.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'unbalanced'):
            self.invoke('import')
        self.assertEqual(wal.read_bytes(), saved)

    def test_fail_closed_inputs_and_grants(self):
        with patch.object(trade, 'sync', side_effect=OSError):
            with self.assertRaises(OSError):
                self.invoke('import')
        for bad in ('sell x 0 1 1', 'pay a 1 -1', 'sell x 1 1 10001', 'sell . 1 1 1'):
            with self.assertRaises(RuntimeError):
                self.invoke(bad)
        self.csv.write_bytes(SAMPLE*3)
        with self.assertRaisesRegex(RuntimeError, 'CSV limit'):
            self.invoke('import')
        validate(self.db, [], self.count)
        for name in ('import', 'status', 'report', 'statement'):
            args = command(self.root, self.root, [name])
            self.assertIn('--volume-wait', args)
            writable = name in ('import', 'status')
            self.assertEqual('--wal-index' in args, writable)
            self.assertIn(('rw' if writable else 'r')+':/data='+str(self.root), args)


if __name__ == '__main__':
    unittest.main()
