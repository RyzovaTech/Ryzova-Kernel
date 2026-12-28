# SPDX-License-Identifier: GPL-3.0-only
"""Copy-on-write volumes, lost acknowledgements and SQLite inventory workloads."""
from contextlib import redirect_stdout
import fcntl
import io
import os
from pathlib import Path
import sqlite3
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_volume import create, inspect, META, SIZE
from compact_linux_l21 import command, frames, validate, SAMPLE
sys.path.insert(0, str(FIX))
import tos1_l21_stock as stock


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
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l21_volume.c',
                '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def job(self, action='test', exitcode=0, fault='', options=('--store-mib', '16', '--volume')):
        rights = 'r' if action == 'read' else 'rw'
        args = [self.runner, '-r', '--vm-cow', '1000000', '--job-locks', '--store-lock', '/data',
                *options, '-M', f'{rights}:/data={self.store}', self.probe, action]
        p = sp.run(args, capture_output=True, timeout=60, env=dict(os.environ, L21_FAULT=fault))
        self.assertEqual(p.returncode, exitcode, p.stderr)
        self.assertNotIn(b'Sanitizer', p.stderr)
        if not exitcode:
            self.assertIn(b'status=0 exited=1 exit=0 ', p.stderr)
            self.assertIn(b'storage=image', p.stderr)
        else:
            self.assertNotIn(b'COMPACT_VOLUME', p.stderr)
        return p.stderr

    def test_overwrite_boundary_sparse_truncate_and_unlinked_descriptor(self):
        self.assertIn(b'barriers=3', self.job())
        self.assertEqual(inspect(self.image), (2, {'test': b'ok'}))

    def test_crash_preserves_synced_bytes_and_excludes_unsynced_overwrite(self):
        self.assertIn(b'exit=17 ', self.job('crash', 2))
        self.assertEqual(inspect(self.image), (1, {'test': bytes(4095)+b'AB'}))
        self.assertIn(b'barriers=0', self.job('read'))

    def test_publication_failures_and_lost_response(self):
        for fault in ('data', 'before', 'tear'):
            with self.subTest(fault=fault):
                self.assertIn(b'status=0 exited=1 exit=', self.job(exitcode=2, fault=fault))
                self.assertEqual(inspect(self.image), (0, {}))
        self.job(exitcode=2, fault='lost')
        self.assertEqual(inspect(self.image), (1, {'test': bytes(4095)+b'AB'}))
        self.job('read')

    def test_torn_header_does_not_replace_last_good_generation(self):
        self.job()
        self.job(exitcode=2, fault='tear')
        self.assertEqual(inspect(self.image), (2, {'test': b'ok'}))
        self.job('crash', 2)
        self.job('read')

    def test_exclusion_and_rejection_of_invalid_or_aliased_images(self):
        with self.image.open('rb') as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            self.job(exitcode=75)
        with self.assertRaises(FileExistsError):
            create(self.image)
        backup = self.store/'original'
        self.image.rename(backup)
        self.image.symlink_to(backup)
        self.job(exitcode=75)
        self.image.unlink()
        os.link(backup, self.image)
        self.job(exitcode=75)
        self.image.unlink()
        with self.image.open('wb') as f:
            f.truncate(SIZE-1)
        self.job(exitcode=75)
        with self.image.open('r+b') as f:
            f.truncate(SIZE)
        self.job(exitcode=75)
        self.assertEqual(inspect(backup), (0, {}))
        with self.image.open('rb') as f:
            self.assertEqual(f.read(2*META), bytes(2*META))

    def test_explicit_grants_only(self):
        for opts in (('--volume',), ('--store-mib', '8', '--volume'),
                     ('--store-mib', '16', '--volume', '--volume')):
            self.job(exitcode=64, options=opts)
        for value in ('016', '9', '15', '17', '16x', '32'):
            self.job(exitcode=64, options=('--store-mib', value, '--volume'))


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root/'stock.db'
        self.csv = self.root/'order.csv'

    def invoke(self, line):
        output = io.StringIO()
        with redirect_stdout(output):
            stock.run(str(self.db), line.split(), self.csv)
        return output.getvalue()

    def test_concurrent_writers_and_interrupted_transaction(self):
        self.invoke('init')
        code = 'import tos1_l21_stock as s,sys;s.run(sys.argv[1],["crash"])'
        p = sp.run([sys.executable, '-c', code, str(self.db)], cwd=FIX,
                   capture_output=True, timeout=45)
        self.assertEqual(p.returncode, 17, p.stderr)
        self.assertIn(b'writers 2 busy 2 commits 2', p.stdout)
        wal = self.root/'stock.db-wal'
        self.assertGreater(frames(wal.read_bytes())['uncommitted'], 16)
        # Tear the last uncommitted frame. Both acknowledged orders must survive.
        with wal.open('r+b') as f:
            f.truncate(wal.stat().st_size-37)
        (self.root/'stock.db-shm').unlink()
        with self.assertRaises(FileExistsError):
            self.invoke('audit')
        self.assertIn('units 1638408', self.invoke('recover'))
        self.assertFalse(wal.exists())
        self.assertIn('replay', self.invoke('ship ship-1 1 7'))
        validate(self.db.read_bytes(), [('in-1', 1, 1, 15), ('ship-1', 1, 1, -7)])

    def test_atomic_dispatch_conflict_and_report(self):
        self.invoke('init')
        self.csv.write_bytes(b'1,20\n2,101\n')
        with self.assertRaisesRegex(RuntimeError, 'insufficient'):
            self.invoke('dispatch A')
        validate(self.db.read_bytes(), [])
        self.csv.write_bytes(SAMPLE)
        self.assertIn('posted', self.invoke('dispatch A'))
        self.assertIn('replay', self.invoke('dispatch A'))
        with self.assertRaisesRegex(RuntimeError, 'conflict'):
            self.invoke('ship A 1 90')
        self.assertIn('1,10,90', self.invoke('reorder'))
        self.assertIn('sku 1 qty 10', self.invoke('history 1'))
        self.invoke('receive restock 1 90')
        self.assertIn('qty 100', self.invoke('show 1'))
        self.assertIn('audit ok', self.invoke('audit'))
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE stock SET qty=qty+1 WHERE sku=2')
        db.close()
        with self.assertRaisesRegex(RuntimeError, 'inventory mismatch'):
            self.invoke('audit')

    def test_durability_preflight_and_bounded_inputs(self):
        with patch.object(stock.os, 'fsync', side_effect=OSError('no barrier')):
            with self.assertRaisesRegex(OSError, 'no barrier'):
                self.invoke('init')
        self.assertFalse(self.db.exists())
        for data in (b'', b'1,0\n', b'2,-1\n', b'1,1\n'*257, b'1,'+b'7'*64):
            self.csv.write_bytes(data)
            with self.assertRaises(RuntimeError):
                stock.dispatch(self.csv)
        for value in ('+1', '-1', '2.5', '0', '16385'):
            with self.assertRaises(RuntimeError):
                stock.number(value, stock.ROWS)

    def test_volume_launch_options(self):
        for cmd in ('cut', 'init', 'audit', 'dispatch', 'recover'):
            opts = command(self.root, Path('/dev/sd01'), [cmd])
            self.assertIn('--volume', opts)
            self.assertNotIn('--hjfs-sync', opts)
            self.assertEqual('--wal-index' in opts, cmd != 'audit')
            self.assertIn(('r' if cmd == 'audit' else 'rw')+':/data=/dev/sd01', opts)


if __name__ == '__main__':
    unittest.main()
