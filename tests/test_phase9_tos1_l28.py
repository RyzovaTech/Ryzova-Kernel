# SPDX-License-Identifier: GPL-3.0-only
"""V8 bank faults, 32 COW peers and restartable regional transactions."""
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
from compact_linux_l28 import check_output, command
from compact_linux_l28_check import loss, restart, scan, writers
from compact_linux_l28_store import V8, create, inspect, packed
from test_phase9_tos1_l26 import branch
from test_phase9_tos1_l27 import district
with patch.dict(sys.modules, office=office, firm=firm, hub=hub, branch=branch, district=district):
    import tos1_l28_region as region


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
        sp.run(['cc', *FLAGS, *WARN, '-DL28', FIX/'compact_process_start.S',
                FIX/'tos1_l23_volume.c', '-o', cls.probe], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.image = self.store/'volume.img'
        create(self.image)

    def job(self, expected=0, fault='', action='test', size='18432'):
        cmd = [self.runner, '-B', '33554432', '-r', '--vm-cow', '16777216',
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

    def test_thirty_second_cow_slot_and_owner_handoff(self):
        path = self.root/'slots'
        sp.run(['cc', *SAN, '-DL28', '-I', CORE, FIX/'tos1_l25_slots.c', CORE/'memory.c',
                '-o', path], check=True)
        sp.run([path], check=True, timeout=15)

    def test_high_word_and_corrupt_selector(self):
        self.job(2, action='crash')
        with self.image.open('r+b') as f:
            gen, raw, items = packed.directory(f, V8)
            self.assertEqual((gen, items), (1, {'large': (3, 18432*1048576)}))
            f.seek(V8.size-4*V8.pages*PAGE-1)
            self.assertEqual(f.read(1), b'X')
            f.seek(V8.size-1)
            self.assertEqual(f.read(1), b'Y')
            for index in (64+3*128+68, MAP+V8.pages-1):
                bank = bytearray(raw)
                bank[index] |= 0xc0
                struct.pack_into('<I', bank, V8.meta-4, zlib.crc32(bank[:-4]))
                f.seek(V8.meta)
                f.write(bank)
                f.flush()
                self.assertEqual(inspect(self.image), (0, {}))
        self.job()
        self.assertEqual(inspect(self.image), (3, {}))

    def test_torn_publication_and_lost_flush_ack(self):
        for failure in ('data', 'before', *(f'v8-{i}' for i in range(10))):
            self.job(2, failure)
            self.assertEqual(inspect(self.image), (0, {}))
        self.job(2, 'lost')
        with self.image.open('rb') as src:
            self.assertEqual(packed.directory(src, V8)[0], 1)

    def test_adjacent_pages_and_offline_export(self):
        self.image.unlink()
        seed = self.store/'seed'
        seed.write_bytes(b'a'*PAGE+b'b'*PAGE+b'c'*PAGE)
        create(self.image, seed)
        with self.image.open('rb') as src:
            src.seek(V8.offset(0, 1))
            self.assertEqual(src.read(3*PAGE), seed.read_bytes())
        exported = self.store/'export'
        self.assertEqual(inspect(self.image, exported)[0], 0)
        self.assertEqual(exported.read_bytes(), seed.read_bytes())

    def test_wrong_size_and_profile(self):
        self.assertEqual(self.image.stat().st_size, 154620133376)
        self.job(75, size='9216')
        self.job(64, size='4096')
        with self.assertRaises(FileExistsError):
            create(self.image)
        with self.image.open('r+b') as f:
            f.truncate(V8.size-512)
        self.job(75)
        with self.assertRaisesRegex(ValueError, 'size'):
            inspect(self.image)


class Region(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root/'trade.db'
        self.pending = self.root/'trade.db.pending'
        self.orders = self.root/'orders'
        self.payments = self.root/'payments'
        self.orders.write_text(''.join(f'S{i},1,1,2\n' for i in range(33)))
        self.payments.write_text(''.join(f'P{i},1,100\n' for i in range(33)))
        self.count = populate(self.db, 8, indexed=True, rollup=True)

    def invoke(self, line):
        output = io.StringIO()
        with redirect_stdout(output):
            region.run(str(self.db), line.split(), self.orders, self.payments)
        return output.getvalue()

    def test_uneven_and_repeated(self):
        text = self.invoke('settle 1')
        self.assertIn('writers 32 commits 2'+' 1'*31+' busy_retries 0'+' 1'*31, text)
        self.assertIn('posted 66 replays 0\nentries 66 due_cents 3366', text)
        sha = file_hash(self.db)
        self.assertIn('posted 0 replays 66', self.invoke('settle 8'))
        self.assertEqual(self.invoke('brief 1'), self.invoke('history 1')+self.invoke('statement 1'))
        self.assertEqual(file_hash(self.db), sha)
        self.assertFalse(self.pending.exists())
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT qty FROM stock WHERE sku=1').fetchone(), (9934,))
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
        with patch.object(os, 'fork', side_effect=AssertionError('recovery forked')):
            text = self.invoke('start 1')
        self.assertIn('auto-recovered pending batch', text)
        self.assertIn('posted 64 replays 2\nentries 66 due_cents 3366', text)
        self.assertTrue(text.endswith(self.invoke('brief 1')))
        self.assertFalse(self.pending.exists())
        self.assertNotIn('auto-recovered', self.invoke('start 1'))
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)

    def test_invalid_request_and_checksum(self):
        sha = file_hash(self.db)
        for line in ('settle 9', 'blackout 32', 'settle 0'):
            with self.assertRaises(RuntimeError):
                self.invoke(line)
        orders, cash = self.orders.read_bytes(), self.payments.read_bytes()
        with self.assertRaisesRegex(RuntimeError, '32 pairs'):
            region.queues_for(hub.encode(b''.join(orders.splitlines(True)[:31]),
                                     b''.join(cash.splitlines(True)[:31]), 1))
        self.assertFalse(self.pending.exists())
        data = hub.encode(orders, cash, 2)
        self.pending.write_bytes(data[:-1])
        with self.assertRaisesRegex(RuntimeError, 'checksum'):
            self.invoke('start 1')
        self.assertEqual(self.pending.read_bytes(), data[:-1])
        self.assertEqual(file_hash(self.db), sha)

    def test_interruption_after_recovery_commit(self):
        data = hub.encode(self.orders.read_bytes(), self.payments.read_bytes(), 1)
        self.pending.write_bytes(data)
        with patch.object(region, 'finish', side_effect=OSError('interrupted')):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.invoke('status')
        self.assertEqual(self.pending.read_bytes(), data)
        # Discard only the volatile index on this stopped test database.
        Path(str(self.db)+'-shm').unlink(missing_ok=True)
        self.assertIn('posted 0 replays 66', self.invoke('status'))
        self.assertFalse(self.pending.exists())

    def test_partial_pair_fails_closed(self):
        self.pending.write_bytes(hub.encode(self.orders.read_bytes(), self.payments.read_bytes(), 1))
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("INSERT INTO entries VALUES('S0',1,1,2,202)")
            db.execute("UPDATE accounts SET due=202 WHERE client=1")
            db.execute("UPDATE stock SET qty=9998 WHERE sku=1")
            db.commit()
        with self.assertRaisesRegex(RuntimeError, 'partial pair'):
            self.invoke('status')
        self.assertTrue(self.pending.exists())
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM entries').fetchone(), (1,))

    def test_history_and_totals_frozen(self):
        with closing(sqlite3.connect(self.db)) as db:
            for table in ('archive', 'settled'):
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'immutable'):
                    db.execute('UPDATE '+table+' SET client=1')
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'immutable'):
                    db.execute('DELETE FROM '+table)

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
        self.assertIn('posted 66 replays 0', self.invoke('start 1'))

    def test_incomplete_guest_evidence(self):
        with self.assertRaises(ValueError):
            scan('pages 524288 sample 9cdec825', {})
        with self.assertRaises(ValueError):
            restart('auto-recovered', {})
        cut = ('Ryzova Kernel RYZOVA-L28 geometry 301992448 512 binding sd0 virtio\n'
               'rc /usr/glenda/l28/region.rc blackout 8\nwriters 32 busy 31 committed 16\nPOWER WINDOW OPEN\nQEMU killed -9')
        cache = dict(sectors_per_sync=[64, 512], flush=2, fua=0, sectors_saved=576,
                     discarded_offsets=[], discarded_bytes=0, discarded_sectors=0)
        with self.assertRaisesRegex(ValueError, 'discarded'):
            loss(cut, cache, {}, {})
        cache.update(discarded_offsets=list(range(V8.offset(V8.pages, 1),
                                                  V8.offset(V8.pages, 1)+PAGE, 512)),
                     discarded_bytes=PAGE, discarded_sectors=PAGE//512)
        with self.assertRaisesRegex(ValueError, 'discarded WAL'):
            loss(cut, cache, {'slots': {'trade.db-wal': (2, PAGE)}}, {})

    def test_bad_inventory_cannot_clear_intent(self):
        self.pending.write_bytes(hub.encode(self.orders.read_bytes(), self.payments.read_bytes(), 2))
        for change in ('qty=9999', 'qty=10000,price=1'):
            with closing(sqlite3.connect(self.db)) as db:
                db.execute('UPDATE stock SET '+change+' WHERE sku=4096')
                db.commit()
            with self.assertRaisesRegex(RuntimeError, 'stock'):
                self.invoke('start 1')
            self.assertTrue(self.pending.exists())

    def test_portfolio_and_routes(self):
        self.invoke('settle 8')
        result = self.invoke('portfolio')
        output = io.StringIO()
        with redirect_stdout(output):
            firm.portfolio(str(self.db))
        self.assertEqual(result, output.getvalue())
        with self.assertRaisesRegex(RuntimeError, 'subtree'):
            region.route([], 2, 4)
        with self.assertRaisesRegex(RuntimeError, 'invalid route'):
            region.route([], 0, 32)

    def test_profile_and_diagnostics(self):
        for mode in ('status', 'blackout', 'settle', 'start', 'brief', 'portfolio'):
            args = command(self.root, self.root, [mode])
            self.assertIn('18432', args)
            self.assertIn('33554432', args)
            self.assertEqual('--wal-index' in args, mode not in ('brief', 'portfolio'))
        text = ('writers 32 commits'+' 1'*32+' busy_retries 0'+' 1'*31+'\n'
                'posted 512 replays 0\nentries 512 due_cents 96600 db_bytes 17179869184\n')
        check_output(text, 8)
        transcript = ('Ryzova Kernel RYZOVA-L28 geometry 301992448 512 binding sd0 virtio\n'
                      'rc /usr/glenda/l28/region.rc settle 8 && echo RUN_OK\n'+text+
                      'COMPACT_LINUX_RESULT status=0 exited=1 exit=0 forks=31 peak=32 '
                      'arena_peak=1073741824 span=33554432 storage=virtio-scsi waits=0 '
                      'writes=1 cache_bytes=524288\nRUN_OK\n')
        self.assertEqual(writers(transcript)['peak'], 32)
        with self.assertRaises(ValueError):
            writers(transcript.replace('forks=31', 'forks=15'))
        for bad in ('0 0 1', '0 1 2'):
            with self.assertRaises(ValueError):
                check_output(text.replace('0 1 1', bad), 8)


if __name__ == '__main__':
    unittest.main()
