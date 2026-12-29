# SPDX-License-Identifier: GPL-3.0-only
"""V5 storage boundaries, four competing writers and recovery."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import sqlite3
import struct
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l22_store import MAP, PAGE, populate
from compact_linux_l23 import file_hash
from compact_linux_l25 import check_output, command
from compact_linux_l25_check import scan, terminal
from compact_linux_l25_store import V5, create, inspect
sys.path.insert(0, str(FIX))
import tos1_l23_office as office
with patch.dict(sys.modules, office=office):
    import tos1_l24_firm as firm
    with patch.dict(sys.modules, firm=firm):
        import tos1_l25_hub as hub


class Store(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.runner, cls.probe = cls.root/'runner', cls.root/'probe'
        names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, '-pthread', *(CORE/(s+'.c') for s in names), FIX/'tos1_l21_fault.c',
                '-Wl,--wrap=fsync', '-Wl,--wrap=pwrite', '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, '-DL25', FIX/'compact_process_start.S',
                FIX/'tos1_l23_volume.c', '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def job(self, expected=0, fault='', action='test', size='2304'):
        cmd = [self.runner, '-B', '134217728', '-r', '--vm-cow', '16777216',
               '--job-locks', '--store-lock', '/data', '--store-mib', size,
               '--volume', '--volume-cache', '--volume-retry',
               '-M', 'rw:/data='+str(self.store), self.probe, action]
        p = sp.run(cmd, timeout=60, capture_output=True, env=dict(os.environ, L21_FAULT=fault))
        self.assertEqual(p.returncode, expected, p.stderr)
        self.assertNotIn(b'Sanitizer', p.stderr)
        if not expected:
            self.assertIn(b'status=0 exited=1 exit=0 ', p.stderr)
        else:
            self.assertNotIn(b'COMPACT_VOLUME', p.stderr)

    def test_fourth_cow_slot_and_owner_handoff(self):
        path = self.root/'slots'
        sp.run(['cc', *SAN, '-I', CORE, FIX/'tos1_l25_slots.c', CORE/'memory.c',
                '-o', path], check=True)
        sp.run([path], check=True, timeout=15)

    def test_high_offsets_and_corrupt_selector(self):
        self.job(2, action='crash')
        self.assertEqual(inspect(self.image)[0], 1)
        with self.image.open('r+b') as f:
            f.seek(V5.size-PAGE-1)
            self.assertEqual(f.read(1), b'X')
            f.seek(V5.size-1)
            self.assertEqual(f.read(1), b'Y')
            f.seek(V5.meta)
            bank = bytearray(f.read(V5.meta))
            index = MAP+V5.pages-1
            self.assertGreater(index, 65536)
            self.assertEqual(bank[index], 0x55)
            bank[index] |= 0xc0
            struct.pack_into('<I', bank, V5.meta-4, zlib.crc32(bank[:-4]))
            f.seek(V5.meta)
            f.write(bank)
        self.assertEqual(inspect(self.image), (0, {}))
        self.job()
        self.assertEqual(inspect(self.image), (3, {}))

    def test_publication_faults(self):
        for failure in ('data', 'before', 'v5head', 'v5tail'):
            self.job(2, failure)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(2, 'lost')
        self.assertEqual(inspect(self.image)[0], 1)

    def test_wrong_size_and_profile(self):
        self.assertEqual(self.image.stat().st_size, 19327614976)
        self.job(75, size='1152')
        self.job(64, size='2048')
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.image.open('r+b') as f:
            f.truncate(V5.size-512)
        self.job(75)
        with self.assertRaisesRegex(ValueError, 'size'):
            inspect(self.image)


class Hub(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root/'trade.db'
        self.pending = self.root/'trade.db.pending'
        self.orders = self.root/'orders'
        self.payments = self.root/'payments'
        self.orders.write_text(''.join(f'S{i},1,1,2\n' for i in range(9)))
        self.payments.write_text(''.join(f'P{i},1,100\n' for i in range(9)))
        populate(self.db, 4, indexed=True)

    def invoke(self, line):
        output = io.StringIO()
        with redirect_stdout(output):
            hub.run(str(self.db), line.split(), self.orders, self.payments)
        return output.getvalue()

    def test_uneven_queues_collisions_and_replay(self):
        text = self.invoke('settle 1')
        self.assertRegex(text, r'writers 4 commits 3 2 2 2 busy_retries \d+ [1-7] [1-7] [1-7]')
        self.assertIn('posted 18 replays 0\nentries 18 due_cents 918', text)
        sha = file_hash(self.db)
        self.assertIn('posted 0 replays 18', self.invoke('settle 64'))
        self.assertEqual(self.invoke('brief 1'), self.invoke('history 1')+self.invoke('statement 1'))
        self.assertEqual(file_hash(self.db), sha)
        self.assertFalse(self.pending.exists())
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT qty FROM stock WHERE sku=1').fetchone(), (9982,))

    def test_resume_without_csv_after_prefix_commit(self):
        # Drop the acknowledgement after one commit and close the connections.
        original = hub.commit

        def interrupt(db, batch):
            original(db, batch)
            raise OSError('lost acknowledgement')

        with patch.object(hub, 'commit', interrupt), self.assertRaisesRegex(OSError, 'lost'):
            self.invoke('settle 1')
        self.assertTrue(self.pending.exists())
        with self.assertRaisesRegex(RuntimeError, 'different batch'):
            self.invoke('settle 2')
        self.payments.unlink()
        self.orders.unlink()
        with self.assertRaisesRegex(RuntimeError, 'recover'):
            self.invoke('portfolio')
        text = self.invoke('status')
        self.assertIn('resumed pending batch', text)
        self.assertIn('posted 16 replays 2\nentries 18 due_cents 918', text)
        self.assertFalse(self.pending.exists())
        self.assertNotIn('resumed', self.invoke('status'))
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)

    def test_bad_request_retained(self):
        sha = file_hash(self.db)
        data = hub.encode(self.orders.read_bytes(), self.payments.read_bytes(), 2)
        self.pending.write_bytes(data[:-1])
        with self.assertRaisesRegex(RuntimeError, 'checksum'):
            self.invoke('status')
        self.assertEqual(self.pending.read_bytes(), data[:-1])
        self.assertEqual(file_hash(self.db), sha)

    def test_no_durable_intent_for_unfulfillable_input(self):
        sha = file_hash(self.db)
        good = self.orders.read_text()
        for bad in ('S0,1,1,10000', 'S1,1,1,2', 'P0,1,1,2', 'S0,2,1,2', 'S0,1,1,0'):
            self.orders.write_text(good.replace('S0,1,1,2', bad))
            with self.assertRaises(RuntimeError):
                self.invoke('settle 1')
            self.assertFalse(self.pending.exists())
            self.assertEqual(file_hash(self.db), sha)
        self.orders.write_text(good)
        self.invoke('settle 64')
        self.orders.write_text(good.replace('S0,1,1,2', 'S0,1,1,3'))
        with self.assertRaisesRegex(RuntimeError, 'reference conflict'):
            self.invoke('settle 64')
        self.assertFalse(self.pending.exists())

    def test_partial_spawn_reaps_children(self):
        fork = os.fork
        attempts = []

        def fail_third():
            attempts.append(1)
            if len(attempts) == 3:
                raise OSError('process limit')
            return fork()

        with patch.object(os, 'fork', fail_third), self.assertRaisesRegex(OSError, 'process limit'):
            self.invoke('settle 2')
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)
        self.assertIn('posted 18 replays 0', self.invoke('status'))

    def test_only_busy_at_begin_is_retryable(self):
        with sqlite3.connect(self.db, isolation_level=None) as owner, \
                sqlite3.connect(self.db, isolation_level=None, timeout=0) as other:
            owner.execute('BEGIN IMMEDIATE')
            self.assertEqual(hub.attempt(other, ([], [])), hub.BUSY)
            with self.assertRaises(sqlite3.OperationalError):
                hub.attempt(owner, ([], []))
            owner.rollback()
            with patch.object(firm, 'apply_batch', side_effect=sqlite3.OperationalError('I/O')):
                with self.assertRaisesRegex(sqlite3.OperationalError, 'I/O'):
                    hub.attempt(other, ([], []))
            self.assertFalse(other.in_transaction)

    def test_profile_and_diagnostics(self):
        for mode in ('status', 'cut', 'settle', 'brief', 'portfolio'):
            args = command(self.root, self.root, [mode])
            self.assertIn('2304', args)
            self.assertIn('134217728', args)
            self.assertEqual('--wal-index' in args, mode in ('status', 'cut', 'settle'))
        text = ('writers 4 commits 1 1 1 1 busy_retries 0 1 2 3\nposted 384 replays 128\n'
                'entries 512 due_cents 96600 db_bytes 2147483648\n')
        check_output(text, 64, 128)
        for bad in ('0 0 2 3', '0 1 2 4'):
            with self.assertRaises(ValueError):
                check_output(text.replace('0 1 2 3', bad), 64, 128)

    def test_reject_incomplete_guest_evidence(self):
        with self.assertRaises(ValueError):
            scan('pages 65536 sample 89640316', {})
        with self.assertRaises(ValueError):
            terminal('interrupted after first commit', 'auto-recovered', {})


if __name__ == '__main__':
    unittest.main()
