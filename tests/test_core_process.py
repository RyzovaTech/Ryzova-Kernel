# SPDX-License-Identifier: GPL-3.0-only
"""K4 lifecycle, K6 parallel admission and K7 load-aware scheduling."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from core_link import images as link_images
from core_demand import guest_images
from compact_windows_w2 import pe
import test_tos1_m14_dyld as dy


class ProcessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.d = d = Path(tmp.name)
        flags = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1', '-no-pie',
                 '-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        for unit in ('core_process', 'core_launch'):
            subprocess.run([*flags, ROOT/f'tests/fixtures/{unit}.c', '-o', d/unit], check=True)
        subprocess.run(['cc', '-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                        ROOT/'tests/fixtures/core_process.S', '-o', d/'app'], check=True)
        guest_images(d)
        link_images(d)
        (d/'plain-pe').write_bytes(pe(bytes.fromhex('31c0 c3')))
        (d/'secret ; $file').write_bytes((d/'app').read_bytes())
        (d/'share dir').mkdir()

    def invoke(self, name, *args, status=0):
        p = subprocess.run([self.d/name, *args], cwd=self.d, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, status, (args, p.stdout, p.stderr))
        return p

    def test_transitions_log_bounds_and_invalid_identifiers(self):
        self.invoke('core_process')

    def test_headless_argv_matches_foreground_exactly(self):
        for opts in (['--memory', '16', '--read-dir', 'share dir', 'secret ; $file',
                      '--stdin', 'arg with spaces', '', 'echo hidden'],
                     ['--memory', '32', '--env', 'NAME', 'private', 'plain-pe', '--stream'],
                     ['--paged', '1', 'app', 'one', 'two'],
                     ['--demand', '1', '--swap', '4', 'k3-elf', 'one', 'two'],
                     ['--demand', '1', '--dll', 'bridge.dll', '--dll', 'leaf.dll', 'client.exe'],
                     *[['--demand', '1', 'k3-'+kind] for kind in ('elf', 'pe', 'mach')]):
            expected = self.invoke('core_launch', 'auto', *opts).stdout
            for op in ('start', 'hold'):
                self.assertEqual(self.invoke('core_process', op, *opts).stdout, expected)

    def test_reject_interactive_and_invalid_requests(self):
        for opts in ([], ['missing'], ['--gui', 'app'], ['--capture', 'app'],
                     ['--tty', 'app'], ['--stdin', 'app'], ['--stream', 'plain-pe'],
                     ['--memory', '1', 'app'], ['--demand', '1', '--memory', '0', 'app']):
            r = self.invoke('core_process', 'start', *opts, status=1)
            self.assertFalse(r.stdout)
            self.assertTrue(r.stderr)

    def test_guest_fixture_output_and_failure(self):
        p = self.invoke('app')
        self.assertEqual(p.stdout, b'Q'*(17*4096))
        self.assertEqual(p.stderr, b'K4_STDERR\n')
        p = self.invoke('app', 'a', 'b', status=7)
        self.assertEqual((p.stdout, p.stderr), (b'', b''))

    def batch(self, *args, cpus=2, status=0):
        p = subprocess.run([self.d/'core_process', 'parallel', *args], cwd=self.d,
                           env=dict(os.environ, K6_CPUS=str(cpus)), capture_output=True, timeout=10)
        self.assertEqual(p.returncode, status, (args, p.stdout, p.stderr))
        if status:
            self.assertEqual(p.stdout, b'')
            self.assertTrue(p.stderr)
        return p.stdout.splitlines()

    def test_k6_mixed_images_dynamic_refill_and_order(self):
        groups = [['--demand', '1', 'k3-' + target] for target in ('elf', 'pe', 'mach')]
        rows = self.batch('--jobs', '8', '--pin', '--stats', '--budget', '2',
                          *groups[0], '::', *groups[1], '::', *groups[2])
        self.assertEqual(rows[0], b'2 2 2 1 1')
        self.assertEqual(rows[1::2], [b'linux 0 1', b'windows 1 1', b'macos 1 1'])
        for group, actual in zip(groups, rows[2::2]):
            self.assertEqual(actual, self.invoke('core_launch', 'auto', *group).stdout)

    def test_k11_swap_reservations_and_backfill(self):
        a = ['--swap', '2', '--demand', '1', 'k3-elf']
        b = ['--demand', '1', '--swap', '2', 'k3-pe']
        c = ['--demand', '1', '--swap', '1', 'k3-mach']
        rows = self.batch('--swap-budget', '2', *a, '::', *b)
        self.assertEqual(rows[0], b'2 1 1 0 0')
        self.assertEqual(rows[2], self.invoke('core_launch', 'auto', *a).stdout)
        rows = self.batch('--adaptive', '--budget', '2', '--swap-budget', '3',
                          *a, '::', *b, '::', *c)
        self.assertEqual(rows[0], b'2 2 2 0 0')
        self.assertEqual(rows[1::2], [b'1 0 linux 0 1', b'3 1 windows 0 1', b'2 0 macos 1 1'])
        for opts in [['--swap-budget', '1'], ['--swap-budget', '4113'],
                     ['--swap-budget', '0'], ['--swap-budget', '3']*2]:
            self.batch(*opts, *a, '::', *b, status=1)

    def test_k6_fifo_stays_inside_the_group_budget(self):
        rows = self.batch('--budget', '17', '--memory', '16', 'app', '::',
                          '--memory', '16', 'app', '::', '--paged', '1', 'app')
        self.assertEqual(rows[0], b'2 2 17 0 0')
        self.assertEqual(rows[1::2], [b'linux 0 16', b'linux 0 16', b'linux 1 1'])
        self.assertEqual(self.batch('--budget', '16', '--memory', '16', 'app',
                                    '::', '--paged', '1', 'app')[0], b'2 1 16 0 0')

    def test_k6_immutable_grants_and_literal_argv(self):
        a = ['--read-dir', 'share dir', 'app', 'a ; $word', '', '--jobs']
        b = ['--read-dir', '.', 'secret ; $file', 'two words']
        rows = self.batch(*a, '::', *b)
        self.assertEqual(rows[0], b'2 2 288 0 0')
        for args, actual in zip([a, b], rows[2::2]):
            self.assertEqual(actual, self.invoke('core_launch', 'auto', *args).stdout)

    def test_k18_parallel_profiles_keep_separate_arguments_and_budgets(self):
        (self.d/'amd18').write_bytes(dy.image(b'\xc3'))
        (self.d/'arm18').write_bytes(dy.image(dy.words(0xd65f03c0),arm=True))
        a = ['--mac-profile','posix','--demand','1','amd18','--graphics','']
        b = ['--demand','2','--mac-profile','graphics','--read-file','input','app','arm18']
        rows = self.batch('--budget','3',*a,'::',*b)
        for args, actual in zip([a,b], rows[2::2], strict=True):
            expected = self.invoke('core_launch','auto',*args).stdout
            self.assertEqual(actual, expected)
            self.assertEqual(self.invoke('core_process','hold',*args).stdout, expected)
        self.batch('--budget','1',*a,'::',*b,status=1)

    def test_k19_mix_private_windows_and_text_profiles(self):
        (self.d/'mac19').write_bytes(dy.image(b'\xc3'))
        mac = ['--demand','1','--mac-profile','text','mac19','--win-cow']
        win = ['--win-cow','data','secret ; $file','plain-pe','-output-dir','where']
        rows = self.batch(*mac,'::',*win)
        for args, vector in zip([mac,win],rows[2::2],strict=True):
            self.assertEqual(vector,self.invoke('core_launch','auto',*args).stdout)
            self.assertEqual(vector,self.invoke('core_process','hold',*args).stdout)
        self.batch('--budget','1',*mac,'::',*win,status=1)

    def test_k20_parallel_settings_remain_job_local(self):
        a = ['--win-env','නම','මල🚀','--win-cow','data','app','plain-pe']
        b = ['--win-env','නම','second','--win-env','Frame','0','plain-pe']
        rows = self.batch(*a,'::',*b,'::','plain-pe')
        for args, vector in zip((a,b,['plain-pe']),rows[2::2],strict=True):
            self.assertEqual(vector,self.invoke('core_launch','auto',*args).stdout)
            self.assertEqual(vector,self.invoke('core_process','hold',*args).stdout)

    def test_k21_child_scope_ends_at_job_boundary(self):
        child = ['--win-child','child.exe','plain-pe']
        data = ['--win-child-input','data','secret ; $file']
        jobs = [[*child,*data,'plain-pe'],['plain-pe'],[*child,'plain-pe']]
        rows = self.batch(*jobs[0],'::',*jobs[1],'::',*jobs[2])
        for args, vector in zip(jobs,rows[2::2],strict=True):
            self.assertEqual(vector,self.invoke('core_launch','auto',*args).stdout)
            self.assertEqual(vector,self.invoke('core_process','hold',*args).stdout)
        self.batch(*jobs[0],'::',*data,'plain-pe',status=1)

    def test_k22_display_stays_foreground_only(self):
        (self.d/'desk22').write_bytes(dy.image(b'\xc3'))
        args = ['--demand','1','--mac-profile','desktop','desk22']
        self.invoke('core_process','hold',*args)
        for flag in ('--capture','--tty','--gui'):
            for op in ('start','hold'):
                self.invoke('core_process',op,flag,*args,status=1)
            self.batch('app','::',flag,*args,status=1)
            self.batch('--adaptive',flag,*args,'::','app',status=1)

    def test_k23_workspace_cannot_run_in_a_job_or_batch(self):
        (self.d/'desk23').write_bytes(dy.image(b'\xc3'))
        args = ['--demand','1','--mac-workspace','32','32','desk23','desk23']
        for flag in ('--gui','--tty','--capture'):
            self.invoke('core_launch','auto',flag,*args)
            for op in ('start','hold'):
                self.invoke('core_process',op,flag,*args,status=1)
            self.batch('app','::',flag,*args,status=1)
            self.batch('--adaptive',flag,*args,'::','app',status=1)

    def test_k24_shell_cannot_run_in_a_job_or_batch(self):
        (self.d/'desk24').write_bytes(dy.image(b'\xc3'))
        (self.d/'apps24').write_text('app\tlk.desk\tNotes\t-\t-\tdesk24\n')
        args = ['--demand','1','--mac-shell','480','320','apps24','state24']
        for flag in ('--gui','--tty','--capture'):
            self.invoke('core_launch','auto',flag,*args)
            for op in ('start','hold'):
                self.invoke('core_process',op,flag,*args,status=1)
            self.batch('app','::',flag,*args,status=1)
            self.batch('--adaptive',flag,*args,'::','app',status=1)
        self.assertFalse((self.d/'state24').exists())

    def test_k6_width_fallback_and_queue_limit(self):
        args = ['app', '::']*15 + ['app']
        self.assertEqual(self.batch(*args, cpus=0)[0], b'1 1 144 0 0')
        self.assertEqual(self.batch(*args, cpus=32)[0], b'4 4 576 0 0')
        self.assertEqual(self.batch('--jobs', '16', *args, cpus=32)[0], b'16 16 2304 0 0')
        self.batch('--pin', *args, cpus=0, status=1)
        self.batch(*args, '::', 'app', status=1)

    def test_k6_whole_batch_rejected_before_admission(self):
        for opts in [[], ['app'], ['::', 'app'], ['app', '::'], ['app', '::', '::', 'app'],
                     ['app', '::', 'missing'], ['app', '::', '--stdin', 'app'],
                     ['app', '::', '--stream', 'plain-pe'], ['app', '::', '--gui', 'app'],
                     ['--budget', '15', '--memory', '16', 'app', '::', 'plain-pe'],
                     ['--budget', '1', '--demand', '1', 'k3-elf', '::', '--demand', '2', 'k3-pe']]:
            with self.subTest(opts=opts):
                self.batch(*opts, status=1)
        for flags in [['--jobs', '0'], ['--jobs', '17'], ['--jobs', '2x'], ['--budget', '4113'],
                      ['--stats', '--stats'], ['--pin', '--pin'], ['--jobs', '1', '--jobs', '1'],
                      ['--budget', '20', '--budget', '32']]:
            self.batch(*flags, 'app', '::', 'app', status=1)

    def test_k7_native_samples_and_reserve_rounding(self):
        stat = ''.join(f'  {i}  23 1 9 5 3 1  {load} 50 0   \n'
                       for i, load in enumerate((1001, 0, 0, 0)))
        swap = ('4294967296 memory\n4096 pagesize\n100 kernel\n256/262145 user\n'
                '0/64000 swap\n1024/262145 reclaim\n0/0/0 kernel malloc\n')

        def sample(cpu, memory):
            return self.invoke('core_process', 'capacity', cpu, memory).stdout.split()
        self.assertEqual(sample(stat, swap), b'4 1001 3 1023 129 894'.split())
        self.assertEqual(sample(stat, '8192 pagesize\n4096/4096 user\n'),
                         b'4 1001 3 0 16 0'.split())
        self.assertEqual(sample(stat, '4096 pagesize\n0/4294967295 user\n'),
                         b'4 1001 3 16777215 2097152 14680063'.split())
        for cpu in ['', stat.rstrip(), stat.replace('  1  ', '  2  ', 1),
                    stat.replace('1001', '4294967296'), stat.replace('1001', '-1')]:
            self.assertEqual(sample(cpu, swap)[:3], [b'0', b'0', b'1'])

    def test_k7_reject_ambiguous_memory_samples(self):
        for sample in ['', '4096 pagesize\n', '0/30 user\n', '4096 pagesize\n2/1 user\n',
                       '0 pagesize\n1/2 user\n', '4096 pagesize\n1/2 user',
                       '4096 pagesize\n0/0 user\n', '4097 pagesize\n1/2 user\n',
                       '4096 pagesize\n0/4294967296 user\n', '4096 pagesize\n-1/2 user\n',
                       '4096 pagesize\n1/2 user\n0/2 user\n',
                       '4096 pagesize\n4096 pagesize\n0/20 user\n']:
            with self.subTest(sample=sample):
                self.invoke('core_process', 'capacity', '', sample, status=1)

    def test_k7_pressure_shrink_recovery_and_bad_samples(self):
        self.invoke('core_process', 'pressure')
        self.batch('--adaptive', '--adaptive', 'app', '::', 'app', status=1)
        self.batch('--adaptive', '--pin', 'app', '::', 'app', cpus=0, status=1)
        self.assertEqual(self.batch('--adaptive', 'app', '::', 'app', cpus=0)[0],
                         b'1 1 144 0 0')

    def test_k7_one_bypass_then_wait_and_keep_argv(self):
        groups = [['--memory', '16', 'app', 'first'], ['--memory', '16', 'app', 'second'],
                  ['--demand', '1', 'k3-pe'], ['--demand', '1', 'k3-mach']]
        args = [word for group in groups for word in ['::', *group]][1:]
        rows = self.batch('--adaptive', '--pin', '--budget', '17', *args)
        self.assertEqual(rows[0], b'2 2 17 1 0')
        self.assertEqual(rows[1::2], [b'1 0 linux 0 16', b'3 1 linux 0 16',
                                      b'2 0 windows 1 1', b'4 0 macos 1 1'])
        for group, actual in zip(groups, rows[2::2]):
            self.assertEqual(actual, self.invoke('core_launch', 'auto', *group).stdout)

    def test_k7_every_passed_job_is_protected(self):
        rows = self.batch('--jobs', '4', '--budget', '18', '--adaptive',
                          '--memory', '16', 'app', '::', '--memory', '16', 'app',
                          '::', '--memory', '16', 'app', '::', '--demand', '1', 'k3-elf',
                          '::', '--demand', '1', 'k3-mach', cpus=4)
        self.assertEqual([r.split(b' ', 2)[:2] for r in rows[1::2]],
                         [[b'1', b'0'], [b'3', b'1'], [b'4', b'1'],
                          [b'2', b'0'], [b'5', b'0']])
