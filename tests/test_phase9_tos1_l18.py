# SPDX-License-Identifier: GPL-3.0-only
"""Job-local record locks, offline environment verification and grant policy."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, WARN, SAN
from compact_linux_l18 import command
from compact_linux_wheels import resolve


class RecordLocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir/'runner'
        cls.job = cls.dir/'locks'
        parts = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE/(item+'.c') for item in parts),
                FIX/'tos1_l18_nosync.c', '-Wl,--wrap=fsync', '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l18_locks.c',
                '-o', cls.job], check=True)
        cls.data = cls.dir/'data'
        cls.data.mkdir()
        (cls.data/'base').write_bytes(b'x'*16)
        os.link(cls.data/'base', cls.data/'alias')

    def launch(self, mode, *, native=True, enabled=True):
        expected = b'locks OK\n' if enabled else b''
        reexec = mode in ('x', 'y')
        if native:
            host = sp.run([self.job, mode, self.data/'base', self.job if reexec else self.data/'alias'],
                          capture_output=True, timeout=10)
            self.assertEqual((host.returncode, host.stdout), (0, expected), host.stderr)
        options = ['--job-locks'] if enabled else []
        if reexec:
            options.extend(['-x', f'/bin/check={self.job}'])
        job = sp.run([self.runner, '-r', '--vm-cow', '1000000', *options,
                      '-M', f'rw:/data={self.data}', self.job, mode, '/data/base',
                      '/bin/check' if reexec else '/data/alias'],
                     capture_output=True, timeout=30)
        self.assertEqual((job.returncode, job.stdout), (0, expected), job.stderr)
        self.assertIn(b'status=0 exited=1 exit=0 ', job.stderr)
        self.assertNotIn(b'Sanitizer', job.stderr)
        self.assertNotIn(b'runtime error:', job.stderr)

    def test_linux_shared_readers_split_merge_and_eof(self):
        self.launch('r')

    def test_linux_alias_close_dup2_and_exit(self):
        self.launch('a')

    def test_linux_invalid_inputs_leave_no_locks(self):
        self.launch('e')

    def test_linux_exec_retains_locks_except_close_on_exec(self):
        self.launch('x')
        self.launch('y')

    def test_table_limit_and_atomic_failed_split(self):
        self.launch('f', native=False)

    def test_native_style_sync_refusal(self):
        self.launch('s', native=False)

    def test_revocation(self):
        self.launch('v', native=False)

    def test_opt_in_only(self):
        self.launch('d', native=False, enabled=False)
        for flags in (['--job-locks'], ['-i', self.dir/'missing', '--job-locks'],
                      ['--job-locks', '--job-locks', '-M', f'rw:/data={self.data}']):
            run = sp.run([self.runner, '-r', *flags, self.job], capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 64, run.stderr)


class Environments(unittest.TestCase):
    def test_multiple_roots_reconsider_transitive_dependencies(self):
        catalog = {'one': {'1': (['two>=1'], {})},
                   'two': {'1': ([], {}), '2': ([], {})},
                   'three': {'1': (['two!=2'], {})}}
        self.assertEqual(resolve(catalog, ['one', 'three']),
                         {'one': '1', 'two': '1', 'three': '1'})
        for bad in ([], ['one']*9, ['one', 'two==2', 'three']):
            with self.assertRaises(ValueError):
                resolve(catalog, bad)

    def test_reuse_rejects_changed_added_missing_and_symlinked_files(self):
        spec = importlib.util.spec_from_file_location('env18', FIX/'tos1_l18_environment.py')
        env = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(env)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            site = root/'site'
            site.mkdir()
            target = site/'one.py'
            source = b'x=1\n'
            target.write_bytes(source)
            (root/'environment.json').write_text(json.dumps({
                'files': {'one.py': hashlib.sha256(source).hexdigest()}}))
            self.assertEqual(env.verify(root, site), 1)
            extra = site/'two.py'
            extra.write_bytes(source)
            with self.assertRaises(ValueError):
                env.verify(root, site)
            extra.unlink()
            target.write_bytes(b'x=2\n')
            with self.assertRaises(ValueError):
                env.verify(root, site)
            target.unlink()
            with self.assertRaises(ValueError):
                env.verify(root, site)
            (root/'other').write_bytes(source)
            target.symlink_to(root/'other')
            with self.assertRaises(ValueError):
                env.verify(root, site)

    def test_reuse_and_report_grants(self):
        root = Path('/example')
        for stage in ('reuse', 'report'):
            args = command(stage, root, root)
            self.assertFalse(any(a.startswith('rw:') or a.startswith('r:/wheels=') for a in args))
            self.assertIn('r:/store=/example/store', args)
            self.assertNotIn('/lib/zlib.so=/example/zlib.so', args)
        self.assertIn('r:/data=/example/data', command('report', root, root))
        self.assertIn('--job-locks', command('recover', root, root))


if __name__ == '__main__':
    unittest.main()
