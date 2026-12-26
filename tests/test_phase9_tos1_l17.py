# SPDX-License-Identifier: GPL-3.0-only
"""Test the COW interpreter, its independent snapshots and the CLI policy."""
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l17 import command

MIB = 1024 * 1024
VM = ('--vm-cow', '536870912')


class CowApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir / 'runner'
        cls.job = cls.dir / 'cow'
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE / (name+'.c') for name in sources),
                '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l17_vm.c',
                '-o', cls.job], check=True)

    def launch(self, *args, rc=0):
        run = sp.run([self.runner, '-r', *args], capture_output=True, timeout=40)
        self.assertEqual(run.returncode, rc, run.stderr)
        self.assertNotIn(b'Sanitizer', run.stderr)
        self.assertNotIn(b'runtime error:', run.stderr)
        if not rc:
            self.assertIn(b'status=0 exited=1 exit=0 ', run.stderr)
        return run

    def test_borrowed_reads_and_first_write(self):
        result = self.launch(*VM, self.job, 's')
        self.assertEqual(result.stdout, bytes([2]))
        stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', result.stderr.decode())}
        self.assertEqual(stats['span'], 1024*MIB)
        self.assertEqual(stats['arena_peak'], 2048*MIB)
        self.assertGreater(stats['mapped_peak'], 896*MIB)
        self.assertEqual(stats['forks'], 1)
        self.assertGreater(stats['shared_pages'], 8192)
        self.assertEqual(stats['copied_pages'], 0)
        self.assertTrue(2 <= stats['write_copies'] < 12)
        self.assertLess(stats['read_copies'], 8)
        self.assertGreaterEqual(stats['discarded'], 16384)

    def test_limits_and_legacy_modes(self):
        self.launch(*VM, '-B', str(64*MIB+4095), self.job, 'l')
        for profile, limit in (('--vm', 256), ('--vm-fork', 512), ('--vm-cow', 1024)):
            self.launch(profile, VM[1], '-B', str(limit*MIB+1), self.job, rc=64)
        self.launch(*VM, '--vm-fork', VM[1], self.job, rc=64)
        self.launch('--vm-cow', '536870913', self.job, rc=64)

    def test_nested_fork_file_mirrors_and_exec_rollback(self):
        nested = self.dir/'nested'
        child = self.dir/'child'
        bad = self.dir/'bad'
        sp.run(['cc', *FLAGS, *WARN, FIX/'compact_process_start.S', FIX/'tos1_l16_vm.c',
                '-o', nested], check=True)
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', child],
               input=b'.global _start\n.text\n_start:\nmov $60,%eax; mov $42,%edi; syscall\n',
               check=True)
        bad.write_bytes(b'not an ELF')
        stats = self.launch(*VM, '-B', str(512*MIB), '-x', f'/bin/child={child}',
                            '-x', f'/bin/bad={bad}', nested, 's').stderr
        self.assertIn(b'forks=2 execs=1 ', stats)
        self.assertIn(b'arena_peak=1610612736 ', stats)
        # One shared anonymous mirror at each fork, private pages on loan.
        self.assertIn(b'copied_pages=2\n', stats)
        self.assertGreater(int(re.search(rb'shared_pages=(\d+)', stats)[1]), 2)

    def test_peer_reuse_parent_exit_remap_and_protection(self):
        path = self.dir/'owners'
        sp.run(['cc', *SAN, '-I', CORE, FIX/'tos1_l17_owners.c', CORE/'memory.c',
                '-o', path], check=True)
        sp.run([path], check=True, timeout=15)

    def test_cold_image_and_bss_beyond_512_mib(self):
        path = self.dir/'large'
        asm = '''
.global _start
.text
_start:
    mov $57,%eax
    syscall
    test %rax,%rax
    js failed
    jz child
    mov %rax,%rdi
    mov %rsp,%rsi
    xor %edx,%edx
    xor %r10d,%r10d
    mov $61,%eax
    syscall
    test %rax,%rax
    js failed
    cmpl $0,(%rsp)
    jne failed
    mov last(%rip),%rdi
    or tail(%rip),%rdi
    sub $42,%rdi
    jmp finish
child:
    mov tail(%rip),%rdi
    sub $42,%rdi
    or last(%rip),%rdi
    movq $55,last(%rip)
    jmp finish
failed:
    mov $3,%edi
finish:
    mov $60,%eax
    syscall
.section .rodata
    .space 6291456
tail: .quad 42
.bss
    .space 805306368
last: .space 8
'''
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', path], input=asm.encode(), check=True)
        stats = self.launch(*VM, path).stderr
        self.assertIn(b'copied_pages=0 ', stats.replace(b'\n', b' '))
        self.assertTrue(0 < int(re.search(rb'file_bytes=(\d+)', stats)[1]) < 16384)
        self.assertIn(b'forks=1 execs=0 ', stats)
        self.launch('--vm-fork', VM[1], path, rc=2)

    def test_report_has_no_write_grant_or_granted_child(self):
        args = command('report', Path('/tmp/l17'), Path('/tmp'), Path('/tmp/busybox'))
        self.assertIn('r:/data=/tmp/data', args)
        self.assertIn('r:/store=/tmp/store', args)
        self.assertFalse(any('busybox' in arg or arg.startswith('rw:') for arg in args))
        self.assertNotIn('--fork-check', args)


if __name__ == '__main__':
    unittest.main()
