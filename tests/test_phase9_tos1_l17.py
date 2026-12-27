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
        sources = 'elf64 namespace syscall subset_vm memory process jobs jobs_probe'.split()
        sp.run(['cc', *SAN, '-c', *(CORE / (name+'.c') for name in sources)],
               cwd=cls.dir, check=True)
        objects = [cls.dir / (name+'.o') for name in sources]
        cls.scalar = cls.dir / 'scalar'
        for exe, flags in ((cls.runner, []), (cls.scalar, ['-DRYZ_K5_SCALAR'])):
            sp.run(['cc', *SAN, *flags, CORE/'cpu.c', *objects, '-o', exe], check=True)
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

    def test_legacy_memory_batches_match_scalar_decoder(self):
        # Force rel32 encodings in both directions, including an untaken
        # branch, a call across a window, and a backward branch in a loop.
        assembly = """
.global _start
.text
_start:
    mov $13,%ecx
    xor %edi,%edi
    lea -16(%rsp),%rsi
again:
    mov %rcx,(%rsi)
    mov (%rsi),%rax
    push %rax
    pop %r8
    cmp %rcx,%r8
    .byte 0x0f,0x85
    .long fail - . - 4
    dec %ecx
    .byte 0x0f,0x85
    .long again - . - 4
    call helper
    mov $0xffff8001,%eax
    mov %eax,(%rsi)
    movzbl %ah,%ebx
    cmp $128,%ebx
    jne fail
    movsbl %ah,%edi
    cmp $-128,%edi
    jne fail
    xor %edi,%edi
    movswq (%rsi),%r8
    cmp $-32767,%r8
    jne fail
    movzwl (%rsi),%r8d
    cmp $32769,%r8d
    jne fail
    movslq (%rsi),%r9
    cmp $-32767,%r9
    jne fail
    movzbl %r9b,%eax
    cmp $1,%eax
    .byte 0x0f,0x84
    .long finish - . - 4
fail:
    mov $1,%edi
finish:
    mov $60,%eax
    syscall
    .balign 128
helper:
    .byte 0xf3,0x0f,0x1e,0xfa
    mov $42,%eax
    ret
"""
        job = self.dir/'batch'
        for fault in (False, True):
            code = assembly.replace('lea -16(%rsp),%rsi', 'xor %esi,%esi') if fault else assembly
            sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', job], input=code.encode(), check=True)
            for limit in (1, 3, 4, 5, 10, 11, 63, 64, 65, 106, 108, 109, 117, 128, 160):
                with self.subTest(fault=fault, limit=limit):
                    results = []
                    for runner in (self.scalar, self.runner):
                        run = sp.run([runner, '-r', '-b', str(limit), job],
                                     capture_output=True, timeout=10)
                        self.assertIn(run.returncode, (0, 2), run.stderr)
                        self.assertNotIn(b'Sanitizer', run.stderr)
                        results.append((run.returncode, run.stdout, run.stderr))
                    self.assertEqual(*results)
                    if limit == 160:
                        self.assertIn(b'status=2 ' if fault else b'status=0 exited=1 exit=0 ',
                                      results[0][2])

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
