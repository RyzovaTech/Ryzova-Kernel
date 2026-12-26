# SPDX-License-Identifier: GPL-3.0-only
"""Large static application jobs, read-only imports and arithmetic."""
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN, native

LARGE = ('--large', '134217728')
OK = b'large TLS stack OK\n'


class LargeLinuxJobs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir / 'runner'
        cls.cpu = cls.dir / 'cpu'
        cls.app = cls.dir / 'app'
        cls.mount = cls.dir / 'files'
        cls.mount.mkdir()
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE / (name+'.c') for name in sources),
                '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, FIX / 'tos1_l13_cpu.S', '-o', cls.cpu], check=True)
        if os.environ.get('COMPACT_MUSL_DIR'):
            cc = Path(os.environ['COMPACT_MUSL_DIR']).resolve() / 'install/bin/musl-gcc'
            sp.run([cc, '-O2', '-static', '-no-pie', '-Wl,--build-id=none', '-s', *WARN,
                    FIX / 'tos1_l13_large.c', '-o', cls.app], check=True)

    def check(self, *args, rc=0, status=0, output=b'', data=b''):
        proc = sp.run([self.runner, '-r', *args], input=data, timeout=20, capture_output=True)
        self.assertEqual(proc.returncode, rc, proc.stderr)
        self.assertEqual(proc.stdout, output, proc.stderr)
        self.assertNotIn(b'Sanitizer', proc.stderr)
        self.assertNotIn(b'runtime error:', proc.stderr)
        if status is not None:
            self.assertIn(f'COMPACT_JOBS_RESULT status={status} '.encode(), proc.stderr)
        return proc.stderr

    def assemble(self, body):
        path = self.dir / 'asm'
        asm = '.global _start\n.text\n_start:\n' + body + '\nxor %edi,%edi\nmov $60,%eax\nsyscall\n'
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', path], input=asm.encode(), check=True)
        return path

    def test_strict_decimal_and_unambiguous_limits(self):
        for opt in [('-b', '16777217'), (*LARGE, '-b', '1'), ('-b', '1', *LARGE),
                    (*LARGE, *LARGE), ('-b', '1', '-b', '1')]:
            with self.subTest(opt=opt):
                self.check(*opt, self.cpu, rc=64, status=None)
        for bad in ('0', '', '1z', ' 99', '134217729', '+1', '-1', '4294967297', '9'*80):
            with self.subTest(bad=bad):
                self.check('--large', bad, self.cpu, rc=64, status=None)

    def test_step_stop_and_legacy_ceiling(self):
        spin = self.assemble('jmp _start')
        msg = self.check('--large', '339', spin, rc=2, status=4)
        self.assertIn(b'steps=339 ', msg)
        self.check('-b', '16777216', self.assemble('nop'))

    def test_scalar_packed_and_pc53_match_native(self):
        code, output, error = native([self.cpu])
        self.assertEqual((code, len(output), error), (0, 160, b''))
        self.check(*LARGE, self.cpu, output=output)
        self.check(self.cpu, rc=2, status=3)

    def test_console_explicit_canonical_input_eof_and_no_read_ahead(self):
        echo = self.assemble("""
            mov %rsp,%rsi
            sub $32,%rsi
            xor %eax,%eax
            xor %edi,%edi
            mov $32,%edx
            syscall
            mov %eax,%edx
            mov $1,%edi
            mov $1,%eax
            syscall
        """)
        self.check('--console', echo, rc=64, status=None)
        self.check(*LARGE, '--console', '--console', echo, rc=64, status=None)
        self.check(*LARGE, '--console', echo, data=b'line\n', output=b'line\r\n')
        self.check(*LARGE, '--console', echo, data=b'last', output=b'last')
        self.check(*LARGE, '--console', echo)
        with tempfile.TemporaryFile() as stream:
            stream.write(b'1\nnext\n')
            stream.seek(0)
            p = sp.run([self.runner, *LARGE, '--console', echo], stdin=stream,
                       capture_output=True, timeout=5)
            self.assertEqual((p.returncode, p.stdout), (0, b'1\r\n'), p.stderr)
            self.assertEqual(stream.read(), b'next\n')

    def test_large_stack_preserves_guard_in_buffered_jobs(self):
        self.check(*LARGE, self.assemble('movb $1,-131072(%rsp)'))
        self.check(*LARGE, self.assemble('movb $1,-524288(%rsp)'), rc=2, status=2)

    def test_invalid_memory_and_control_modes(self):
        for body, status in [('movss -1,%xmm0', 2), ('stmxcsr _start', 2),
                             ('paddd 1(%rsp),%xmm0', 2), ('ldmxcsr (%rsp)', 3),
                             ('push $0x007f\nfldcw (%rsp)', 3)]:
            with self.subTest(body=body):
                self.check(*LARGE, self.assemble(body), rc=2, status=status)

    @unittest.skipUnless(os.environ.get('COMPACT_MUSL_DIR'), 'requires pinned musl')
    def test_real_large_tls_and_guarded_stack(self):
        self.assertGreater(self.app.stat().st_size, 4*1024*1024)
        self.assertEqual(native([self.app]), (0, OK, b''))
        self.check(*LARGE, self.app, output=OK)
        self.check('-b', '16777216', self.app, rc=2, status=2)
        denied = sp.run([self.runner, '--demand', '1', self.app], capture_output=True, timeout=20)
        self.assertEqual(denied.returncode, 65, denied.stderr)
        self.assertIn(b'status=1 ', denied.stderr)

    @unittest.skipUnless(os.environ.get('COMPACT_MUSL_DIR'), 'requires pinned musl')
    def test_tls_bounds_and_dynamic_headers_fail_before_execution(self):
        data = self.app.read_bytes()
        phoff, = struct.unpack_from('<Q', data, 32)
        count, = struct.unpack_from('<H', data, 56)
        headers = [phoff+56*i for i in range(count)]
        tls = next(i for i in headers if struct.unpack_from('<I', data, i)[0] == 7)
        second = next(i for i in headers if struct.unpack_from('<I', data, i)[0] not in (1, 7))
        sample = self.dir / 'mutated'
        for off, fmt, value in [(0, 'I', 2), (0, 'I', 3), (4, 'I', 7), (8, 'Q', 0),
                                (16, 'Q', 0), (32, 'Q', 1048577), (40, 'Q', 0),
                                (40, 'Q', 1048577), (48, 'Q', 3), (48, 'Q', 8192),
                                (second-tls, '56s', data[tls:tls+56])]:
            with self.subTest(off=off, value=value):
                block = bytearray(data)
                struct.pack_into('<'+fmt, block, tls+off, value)
                sample.write_bytes(block)
                self.assertIn(b'steps=0 ', self.check(*LARGE, sample, rc=2, status=1))

    @unittest.skipUnless(os.environ.get('COMPACT_MUSL_DIR'), 'requires pinned musl')
    def test_bounded_read_only_mount_and_short_reads(self):
        path = self.mount / 'payload'
        path.write_bytes(b'X'*90000 + b'Y')
        self.assertEqual(native([self.app, path]), (0, OK, b''))
        self.check(*LARGE, '-M', f'r:/data={self.mount}', self.app, '/data/payload', output=OK)
        err = self.check(*LARGE, '-M', f'rw:/data={self.mount}', self.app, '/data/payload', rc=2)
        self.assertIn(b'exit=3 ', err)
        self.assertEqual(path.read_bytes(), b'X'*90000 + b'Y')
        path.write_bytes(b'x'*1048577)
        err = self.check(*LARGE, '-M', f'r:/data={self.mount}', self.app, '/data/payload', rc=2)
        self.assertIn(b'exit=3 ', err)


if __name__ == '__main__':
    unittest.main()
