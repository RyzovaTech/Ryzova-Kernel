# SPDX-License-Identifier: GPL-3.0-only
"""Sparse fork, atomic exec, SSE2 and offline locked dependency selection."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l15 import wheel
from compact_linux_wheels import install

VM = ('--vm-fork', '536870912')
MIB = 1024 * 1024


class ForkApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir / 'runner'
        cls.job = cls.dir / 'job'
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE / (name+'.c') for name in sources),
                '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX / 'compact_process_start.S', FIX / 'tos1_l16_vm.c',
                '-o', cls.job], check=True)

    def assembly(self, body):
        path = self.dir / 'asm'
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', path], check=True,
               input='.global _start\n.text\n_start:\n' + body + '\n', text=True)
        return path

    def launch(self, *args, rc=0):
        run = sp.run([self.runner, '-r', *args], capture_output=True, timeout=30)
        self.assertEqual(run.returncode, rc, run.stderr)
        self.assertNotIn(b'Sanitizer', run.stderr)
        self.assertNotIn(b'runtime error:', run.stderr)
        if rc == 0:
            self.assertIn(b'status=0 exited=1 exit=0 ', run.stderr)
        return run

    def test_private_and_shared_snapshot_exec_and_rollback(self):
        child = self.assembly('mov $60,%eax; mov $42,%edi; syscall')
        bad = self.dir / 'bad'
        bad.write_bytes(b'not an ELF')
        stats = self.launch(*VM, '-x', f'/bin/child={child}', '-x', f'/bin/bad={bad}',
                            self.job, 's').stderr
        self.assertIn(b'forks=2 execs=1 ', stats)
        self.assertIn(b'arena_peak=1610612736 ', stats)
        self.assertGreater(int(re.search(rb'mapped_peak=(\d+)', stats)[1]), 448*MIB)
        self.assertTrue(0 < int(re.search(rb'copied_pages=(\d+)', stats)[1]) < 128)

    def test_cap_and_profile_isolation(self):
        stats = self.launch('-B', str(64*MIB+4095), *VM, self.job, 'l').stderr
        self.assertIn(b'span=67108864 ', stats)
        self.launch(*VM, '-B', str(512*MIB+1), self.job, rc=64)
        self.launch('--vm', VM[1], '-B', str(256*MIB+1), self.job, rc=64)
        self.launch(*VM, '--vm', VM[1], self.job, rc=64)

    def test_fences_and_qword_shifts(self):
        lanes = (0xfedcba9876543210, 0x1234567800000001)
        for op in ('psllq', 'psrlq'):
            for count in (0, 8, 63, 64, 255):
                with self.subTest(op=op, count=count):
                    job = self.assembly(f'''
                        lfence; mfence; sfence
                        movdqu values(%rip), %xmm0
                        {op} ${count}, %xmm0
                        movdqu %xmm0, (%rsp)
                        mov $1,%eax; mov $1,%edi; mov %rsp,%rsi; mov $16,%edx; syscall
                        mov $60,%eax; xor %edi,%edi; syscall
                    values: .quad {lanes[0]}, {lanes[1]}''')
                    expected = [(v << count) % (1 << 64) if op == 'psllq' else v >> count
                                for v in lanes]
                    self.assertEqual(self.launch(*VM, job).stdout, struct.pack('<QQ', *expected))

    def test_invalid_fences(self):
        for data in ('0xf0,0x0f,0xae,0xf0', '0x0f,0xae,0xf1'):
            job = self.assembly(f'.byte {data}\nmov $60,%eax; xor %edi,%edi; syscall')
            self.launch(*VM, job, rc=2)


class LockedPackages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lock = self.root / 'lock'
        self.site = self.root / 'site'

    def make(self, name, version, deps=(), corrupt=False, size=4):
        dist = name + '-' + version
        meta = f'Name: {name}\nVersion: {version}\n' + ''.join(
            f'Requires-Dist: {d}\n' for d in deps)
        wheel(self.root, dist, {
            name + '.py': b'x' * size,
            dist + '.dist-info/METADATA': meta.encode(),
            dist + '.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'
        })
        path = self.root / (dist + '-py3-none-any.whl')
        with zipfile.ZipFile(path) as z:
            data = {n: z.read(n) for n in z.namelist()}
        if corrupt:
            data[name + '.py'] = b'edit'
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            for n, value in data.items():
                z.writestr(n, value)
        return hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n'

    def reject(self, message, root='app'):
        with self.assertRaisesRegex(ValueError, message):
            install(self.lock, self.site, root)
        self.assertFalse(self.site.exists())
        self.assertFalse((self.root / 'site.installing').exists())

    def test_backtrack_cycle_and_diamond(self):
        self.lock.write_text(self.make('app', '1', ('dep>=1,<3', 'extra')) +
                             self.make('dep', '1.2', ('app==1',)) +
                             self.make('dep', '2') + self.make('extra', '3', ('dep!=2',)))
        self.reject('unsupported member', None)
        self.assertEqual(install(self.lock, self.site, 'app==1.0'),
                         ['app==1', 'dep==1.2', 'extra==3'])
        self.assertFalse((self.site / 'dep-2.dist-info').exists())
        self.assertTrue((self.site / 'dep-1.2.dist-info/RECORD').is_file())

    def test_unsatisfied_and_unsupported(self):
        self.lock.write_text(self.make('app', '1', ('dep>1',)) + self.make('dep', '1'))
        self.reject('no compatible')
        self.reject('unsupported version constraint', 'app~=1')

    def test_deflate_limits_and_record(self):
        self.lock.write_text(self.make('app', '1', corrupt=True))
        self.reject('bad RECORD hash')
        self.lock.write_text(self.make('app', '1', size=65537))
        self.reject('unsupported member')


if __name__ == '__main__':
    unittest.main()
