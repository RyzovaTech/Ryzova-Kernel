# SPDX-License-Identifier: GPL-3.0-only
"""V6 bank faults, eight COW peers and restartable branch transactions."""
from contextlib import closing, redirect_stdout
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
from test_phase9_tos1_l25 import firm, hub, office
from compact_linux_l22_store import MAP, PAGE, populate
from compact_linux_l23 import file_hash
from compact_linux_l26 import check_output, command
from compact_linux_l26_check import loss, restart, scan
from compact_linux_l26_store import V6, create, inspect, packed
with patch.dict(sys.modules, office=office, firm=firm, hub=hub):
    import tos1_l26_branch as branch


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
        sp.run(['cc', *FLAGS, *WARN, '-DL26', FIX/'compact_process_start.S',
                FIX/'tos1_l23_volume.c', '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def job(self, expected=0, fault='', action='test', size='4608'):
        cmd = [self.runner, '-B', '67108864', '-r', '--vm-cow', '16777216',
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

    def test_eighth_cow_slot_and_owner_handoff(self):
        path = self.root/'slots'
        sp.run(['cc', *SAN, '-DL26', '-I', CORE, FIX/'tos1_l25_slots.c', CORE/'memory.c',
                '-o', path], check=True)
        sp.run([path], check=True, timeout=15)

    def test_high_word_and_corrupt_selector(self):
        self.job(2, action='crash')
        with self.image.open('r+b') as f:
            gen, raw, items = packed.directory(f, V6)
            self.assertEqual((gen, items), (1, {'large': (3, 4608*1048576)}))
            f.seek(V6.size-PAGE-1)
            self.assertEqual(f.read(1), b'X')
            f.seek(V6.size-1)
            self.assertEqual(f.read(1), b'Y')
            for index in (64+3*128+68, MAP+V6.pages-1):
                bank = bytearray(raw)
                bank[index] |= 0xc0
                struct.pack_into('<I', bank, V6.meta-4, zlib.crc32(bank[:-4]))
                f.seek(V6.meta)
                f.write(bank)
                f.flush()
                self.assertEqual(inspect(self.image), (0, {}))
        self.job()
        self.assertEqual(inspect(self.image), (3, {}))

    def test_torn_publication_and_lost_flush_ack(self):
        for failure in ('data', 'before', 'v6-0', 'v6-1', 'v6-2', 'v6-3'):
            self.job(2, failure)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(2, 'lost')
        with self.image.open('rb') as src:
            self.assertEqual(packed.directory(src, V6)[0], 1)

    def test_wrong_size_and_profile(self):
        self.assertEqual(self.image.stat().st_size, 38655229952)
        self.job(75, size='2304')
        self.job(64, size='4096')
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.image.open('r+b') as f:
            f.truncate(V6.size-512)
        self.job(75)
        with self.assertRaisesRegex(ValueError, 'size'):
            inspect(self.image)


class Branch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root/'trade.db'
        self.pending = self.root/'trade.db.pending'
        self.orders = self.root/'orders'
        self.payments = self.root/'payments'
        self.orders.write_text(''.join(f'S{i},1,1,2\n' for i in range(17)))
        self.payments.write_text(''.join(f'P{i},1,100\n' for i in range(17)))
        self.count = populate(self.db, 8, indexed=True)

    def invoke(self, line):
        output = io.StringIO()
        with redirect_stdout(output):
            branch.run(str(self.db), line.split(), self.orders, self.payments)
        return output.getvalue()

    def test_uneven_and_repeated(self):
        text = self.invoke('settle 1')
        self.assertIn('writers 8 commits 3 2 2 2 2 2 2 2 busy_retries 0 1 1 1 1 1 1 1', text)
        self.assertIn('posted 34 replays 0\nentries 34 due_cents 1734', text)
        sha = file_hash(self.db)
        self.assertIn('posted 0 replays 34', self.invoke('settle 32'))
        self.assertEqual(self.invoke('brief 1'), self.invoke('history 1')+self.invoke('statement 1'))
        self.assertEqual(file_hash(self.db), sha)
        self.assertFalse(self.pending.exists())
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT qty FROM stock WHERE sku=1').fetchone(), (9966,))
            row = db.execute('SELECT count(distinct client),count(*),sum(qty),sum(total) '
                             'FROM archive').fetchone()
        self.assertEqual(self.invoke('dashboard'), 'accounts invoices units cents '+
                         ' '.join(map(str, row))+'\n')

    def test_lost_ack_resumes_without_csv(self):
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
            self.invoke('brief 1')
        text = self.invoke('start 1')
        self.assertIn('resumed pending batch', text)
        self.assertIn('posted 32 replays 2\nentries 34 due_cents 1734', text)
        self.assertTrue(text.endswith(self.invoke('brief 1')))
        self.assertFalse(self.pending.exists())
        self.assertNotIn('resumed', self.invoke('start 1'))
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)

    def test_invalid_request_and_checksum(self):
        sha = file_hash(self.db)
        for line in ('settle 33', 'blackout 32', 'settle 0'):
            with self.assertRaises(RuntimeError):
                self.invoke(line)
        orders, cash = self.orders.read_bytes(), self.payments.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'eight pairs'):
            branch.decode(hub.encode(b''.join(orders.splitlines(True)[:7]),
                                     b''.join(cash.splitlines(True)[:7]), 1))
        self.assertFalse(self.pending.exists())
        data = hub.encode(orders, cash, 2)
        self.pending.write_bytes(data[:-1])
        with self.assertRaisesRegex(RuntimeError, 'checksum'):
            self.invoke('start 1')
        self.assertEqual(self.pending.read_bytes(), data[:-1])
        self.assertEqual(file_hash(self.db), sha)

    def test_partial_fork_failure(self):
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
        self.assertIn('posted 34 replays 0', self.invoke('start 1'))

    def test_incomplete_guest_evidence(self):
        with self.assertRaises(ValueError):
            scan('pages 131072 sample ce31f29d', {})
        with self.assertRaises(ValueError):
            restart('auto-recovered', {})
        cut = ('Ryzova Kernel RYZOVA-L26 geometry 75498496 512 binding sd0 virtio\n'
               'rc /usr/glenda/l26/branch.rc blackout 16\nPOWER WINDOW OPEN\nQEMU killed -9')
        cache = dict(sectors_per_sync=[64, 512], flush=2, fua=0, sectors_saved=576,
                     discarded_offsets=[], discarded_bytes=0, discarded_sectors=0)
        with self.assertRaisesRegex(ValueError, 'discarded'):
            loss(cut, cache, {}, {})

    def test_profile_and_diagnostics(self):
        for mode in ('status', 'blackout', 'settle', 'start', 'brief', 'portfolio'):
            args = command(self.root, self.root, [mode])
            self.assertIn('4608', args)
            self.assertIn('67108864', args)
            self.assertEqual('--wal-index' in args, mode not in ('brief', 'portfolio'))
        text = ('writers 8 commits 1 1 1 1 1 1 1 1 busy_retries 0 1 1 1 1 1 1 1\n'
                'posted 512 replays 0\nentries 512 due_cents 96600 db_bytes 4294967296\n')
        check_output(text, 32)
        for bad in ('0 0 1', '0 1 2'):
            with self.assertRaises(ValueError):
                check_output(text.replace('0 1 1', bad), 32)


if __name__ == '__main__':
    unittest.main()
