# SPDX-License-Identifier: GPL-3.0-only
"""Opt-in Linux application profile. No CPython checkout or network needed."""
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN, native

APP = ('--app', '536870912')
LARGE = ('--large', '134217728')
MIB = 1024 * 1024


class PythonJobs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir / 'runner'
        cls.job = cls.dir / 'job'
        cls.big = cls.dir / 'big'
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE / (name+'.c') for name in sources),
                '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX / 'compact_process_start.S', FIX / 'tos1_l14_jobs.c',
                '-o', cls.job], check=True)
        shutil.copyfile(cls.job, cls.big)
        with cls.big.open('ab') as stream:
            stream.truncate(4 * MIB + 1)

    def assembly(self, body):
        path = self.dir / 'asm'
        asm = '.global _start\n.text\n_start:\n' + body + '\nxor %edi,%edi\nmov $60,%eax\nsyscall\n'
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', path], input=asm.encode(), check=True)
        return path

    def check(self, *args, rc=0, status=0, code=0, output=b''):
        run = sp.run([self.runner, '-r', *args], capture_output=True, timeout=15)
        self.assertEqual((run.returncode, run.stdout), (rc, output), run.stderr)
        self.assertNotIn(b'Sanitizer', run.stderr)
        self.assertNotIn(b'runtime error:', run.stderr)
        if status is not None:
            expected = f'status={status} exited={int(status == 0)} exit={code} '
            self.assertIn(expected.encode(), run.stderr)
        return run.stderr

    def test_exact_budget_and_conflicting_modes(self):
        spin = self.assembly('jmp _start')
        for bad in ('0', '', '-1', '1x', ' 8', '+3', '536870913', '9'*80):
            self.check('--app', bad, spin, rc=64, status=None)
        for args in [(*APP, *APP), (*APP, *LARGE), (*LARGE, *APP), ('-b', '1', *APP)]:
            self.check(*args, spin, rc=64, status=None)
        for count in (1, 63, 64, 65, 1025):
            error = self.check('--app', str(count), spin, rc=2, status=4)
            self.assertIn(f'steps={count} '.encode(), error)

    def test_address_limit_remap_reuse_and_aggregate(self):
        for budget, span in [(72*MIB+123, 24*MIB), (144*MIB, 48*MIB)]:
            stats = self.check(*APP, '-B', str(budget), self.job, 'm')
            self.assertIn(f'arena_peak={span} '.encode(), stats)
            m = re.search(rb'span=(\d+) mapped_peak=(\d+) unmapped=(\d+)', stats)
            self.assertEqual(int(m[1]), span)
            self.assertTrue(20*MIB < int(m[2]) < 22*MIB)
            self.assertEqual(int(m[3]), 61*MIB)
        self.check(*APP, '-B', str(16*MIB-1), self.job, 'm', rc=2, status=1)
        trivial = self.assembly('nop')
        self.assertIn(b'span=16777216 ', self.check(*APP, '-B', str(16*MIB), trivial))
        self.assertNotIn(b'COMPACT_APP_STATS', self.check(*LARGE, trivial))

    def test_large_interpreter_requires_separate_executable_grant(self):
        child = self.assembly('nop')
        grant = '/bin/child=' + str(child)
        stats = self.check(*APP, '-x', grant, self.big, 'e')
        self.assertIn(b'execs=1 ', stats)
        self.assertIn(b'arena_peak=100663296 ', stats)
        self.check(*APP, self.big, 'e', rc=2, code=2)
        self.check(*APP, '-x', '/bin/child', self.big, 'e', rc=65, status=None)
        self.check(*LARGE, '-x', grant, self.big, 'e', rc=65, status=None)
        self.check(*APP, '-x', '/bin/child=' + str(self.big), self.big, 'e',
                   rc=65, status=None)

    def test_directory_grants_advance_past_partial_reads(self):
        files = self.dir / 'lib'
        files.mkdir()
        for i in range(128):
            (files / str(i)).touch()
        read = ('-M', 'r:/lib=' + str(files))
        self.check(*APP, *read, self.job, 'd')
        self.check(*LARGE, *read, self.job, 'd', rc=2, code=75)
        self.check(*APP, '-M', 'rw:/lib=' + str(files), self.job, 'd', rc=2, code=75)
        (files / 'overflow').touch()
        self.check(*APP, *read, self.job, 'd', rc=2, code=75)

    def test_transfers_match_linux_and_each_legacy_stop(self):
        exe = self.assembly("""
            mov $7,%r8d
            push %r8
            push %rsp
            pop %rsp
            pop %r10
            call fill
            jmp print
        fill:
            lea -128(%rsp),%r9
            mov %r10,8(%r9,%r8,2)
            mov 8(%r9,%r8,2),%r11d
            mov %r11,0(%r9)
            mov number(%rip),%rax
            mov %rax,8(%r9)
            ret
        number: .quad 31
        print:
            mov %r9,%rsi
            mov $16,%edx
            mov $1,%edi
            mov $1,%eax
            syscall
        """)
        data = bytes([7]) + bytes(7) + bytes([31]) + bytes(7)
        self.assertEqual(native([exe]), (0, data, b''))
        stats = self.check(*APP, exe, output=data)
        steps = int(re.search(rb'steps=(\d+)', stats)[1])
        for n in range(1, steps+1):
            # Both profiles reserve the same stack at this arena budget.
            args = ['-B', str(48*MIB)]
            def run(mode):
                return sp.run([self.runner, '-r', *args, mode, str(n), exe],
                              capture_output=True, timeout=10)
            legacy, app = run('--large'), run('--app')
            self.assertEqual(legacy.returncode, 2 if n < steps else 0)
            self.assertEqual((app.returncode, app.stdout, app.stderr.splitlines()[:2]),
                             (legacy.returncode, legacy.stdout, legacy.stderr.splitlines()), n)

    def test_transfer_faults_and_cross_page_instructions(self):
        for op in ('mov (%rax),%rdx', 'mov %rax,(%rax)', 'mov %rax,%rsp\nret',
                   'mov %rax,%rsp\npush %rbp', 'mov %rax,%rsp\ncall _start'):
            exe = self.assembly('xor %eax,%eax\n' + op)
            fast = self.check(*APP, exe, rc=2, status=2)
            old = self.check(*LARGE, exe, rc=2, status=2)
            self.assertEqual(fast.splitlines()[0], old.splitlines()[0])
        self.check(*APP, self.assembly('jmp test\n.balign 4096\n.space 4095\ntest: mov (%rsp),%r10'))


if __name__ == '__main__':
    unittest.main()
