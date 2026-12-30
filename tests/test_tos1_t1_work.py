# SPDX-License-Identifier: GPL-3.0-only
"""TOS1-T1. Exercise the unmodified dispatcher in this tree's Unix build of rc."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from phase9_compact_native import fixtures
from work_v1 import integration_script


class WorkspaceShellCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        yacc = shutil.which('byacc') or shutil.which('yacc')
        if not yacc:
            raise unittest.SkipTest('building the repository rc requires byacc or yacc')
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.bin = Path(build.name)
        src = shutil.copytree(ROOT / 'sys/src/cmd/rc', cls.bin / 'src')
        subprocess.run(['make', '-Bs', 'YACC=' + yacc], cwd=src, check=True)
        cls.rc = [src / 'rc', '-m', src / 'rcmain.unix']
        cls.work = cls.bin / 'ryzwork'
        subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                        ROOT / 'sys/src/cmd/ryzwork/ryzwork.c', '-o', cls.work], check=True)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.project = self.home / "David's files; $literal * [1]"
        self.project.mkdir()
        self.records = self.home / '.ryz-work'
        self.env = {'home': str(self.home), 'project': str(self.project),
                    'dispatcher': str(ROOT / 'rc/lib/ryz-env'), 'helper': str(self.work)}

    def shell(self, commands, ok=True):
        # Bind the guest's absolute command name to the real host helper.
        setup = """
            # Unix fork already copies the environment. Native isolation is checked in QEMU.
            fn rfork { ~ $#* 1 && ~ $1 e }
            fn /amd64/bin/ryzwork { $helper $* }
            fn state { pwd; echo $ryzworkflow $ryzenv; echo $prompt(1) }
            . $dispatcher || exit source
        """
        # K1 routes work run through a guest-only exec. On trees that have
        # K1, use its actual argv oracle and the same host jobs executable.
        oracle = ROOT / 'tests/fixtures/core_launch.c'
        if 'runner' in self.env and oracle.is_file():
            probe = self.bin / 'launch-argv'
            subprocess.run(['cc', '-std=c11', '-O1', oracle, '-o', probe], check=True)
            relay = self.bin / 'launch-jobs.py'
            relay.write_text(r"""import os, subprocess, sys
probe, runner, *request = sys.argv[1:]
args = subprocess.check_output([probe, *request], timeout=5).split(b'\0')
if (args[:5] != [b'/amd64/bin/compact-linux', b'--drive', b'-r', b'-b', b'16777216']
        or args[6:] != [b'two words', b'', b'']):
    raise SystemExit('unexpected work run arguments')
os.execv(runner, [runner, *args[2:-1]])
""")
            self.env.update(hostpython=sys.executable, argvprobe=str(probe), jobsrelay=str(relay))
            setup += """
                fn /amd64/bin/ryzwork {
                    if(~ $1 launch){
                        ~ $ryzworkflow windows && ~ $ryzenv linux || exit context
                        shift
                        $hostpython $jobsrelay $argvprobe $runner $*
                    }
                    if not $helper $*
                }
            """
        p = subprocess.run(self.rc, input=setup + commands + '\n', cwd=self.home,
                           env=self.env, text=True, capture_output=True, timeout=10)
        self.assertEqual(p.returncode == 0, ok, (commands, p.stdout, p.stderr))
        return p


class WorkspaceShellTests(WorkspaceShellCase):
    def test_guest_pipeline_parses_in_rc(self):
        # Parse without running the guest-only tools or opening a network path.
        body = '\n'.join(integration_script('http://10.0.2.2:8080'))
        body += '\n' + (ROOT / 'tests/tos1_k4_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k5_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k6_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k7_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k16_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k17_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k18_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k19_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k20_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k21_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k22_guest.rc').read_text()
        body += '\n' + (ROOT / 'tests/tos1_k23_guest.rc').read_text()
        p = self.shell('fn guestproof {\n' + body + '\n}\necho parsed')
        self.assertEqual((p.stdout, p.stderr), ('parsed\n', ''))

    def test_recovery_waits_for_target_shutdown_before_success(self):
        # Real rc functions, with local files standing in for hjfs services.
        restore = (ROOT / 'rc/bin/ryzrestore').read_text()
        functions = restore[restore.index('fn opentarget {'):restore.index('\nopentarget\n')]
        setup = functions.replace('/srv/', './') + """
            root=mock
            fn unmount { ~ $1 mock && grep -s '^sync$' ryz-target.cmd }
            fn /bin/ryzpkg {
                ~ $"* recovery-sync && ! test -e ryz-target && ! test -e ryz-target.cmd || exit order
                echo flush >>trace
                ~ $allow yes
            }
            allow=yes
        """
        cmd = self.home/'ryz-target.cmd'
        srv = self.home/'ryz-target'
        trace = self.home/'trace'
        for first, last in [(cmd, srv), (srv, cmd)]:
            cmd.write_text('')
            srv.touch()
            script = f"""
                fn sleep {{
                    grep -s '^halt$' ryz-target.cmd || test -e once || exit missing
                    echo poll >>trace
                    if(test -e once) rm {last.name}
                    if not {{ rm {first.name}; echo yes >once }}
                }}
            """
            self.shell(setup+script+"checkpoint\nexit ''")
            self.assertEqual(trace.read_text().splitlines(), ['poll', 'poll', 'flush'])
            self.assertFalse(cmd.exists() or srv.exists())
            trace.unlink()
            (self.home/'once').unlink()
        cmd.touch()
        srv.touch()
        self.shell(setup+"fn sleep { echo poll >>trace }\ncheckpoint\nexit ''", ok=False)
        self.assertEqual(trace.read_text().splitlines(), ['poll']*10)
        self.assertEqual(cmd.read_text(), 'sync\nhalt\n')
        trace.unlink()
        self.shell(setup+"""
            fn sleep { rm ryz-target ryz-target.cmd }
            allow=no
            checkpoint
            exit ''
        """, ok=False)
        self.assertEqual(trace.read_text().splitlines(), ['flush'])

    def test_recovery_cancels_on_first_ready_record(self):
        from s11_s12 import scenario
        stages = dict(scenario('http://10.0.2.2:8080', 'first'))
        setup = """
            pin=fixture
            fn sleep { echo sleep >>trace }
            fn rpc {
                echo $1 >>trace
                switch($1){
                case launch
                    ~ $2 3
                case output
                    if(test -e polled) echo $ready
                    if not { echo yes >polled; echo NOT-ALIVE }
                case cancel
                    ~ $2 3 && ~ $allow yes
                }
            }
        """
        for ready, allow, success, expected in [
            ('ALIVE', 'yes', True, ['launch', 'output', 'sleep', 'output', 'cancel']),
            ('ALIVE', 'no', False, ['launch', 'output', 'sleep', 'output', 'cancel']),
            ('NOT-ALIVE', 'yes', False, ['launch'] + ['output', 'sleep'] * 10),
        ]:
            with self.subTest(ready=ready, allow=allow):
                (self.home / 'polled').unlink(missing_ok=True)
                trace = self.home / 'trace'
                trace.write_text('')
                self.env.update(ready=ready, allow=allow)
                self.shell(setup + stages['ACTIVE'], ok=success)
                self.assertEqual(trace.read_text().splitlines(), expected)

    def test_background_job_dispatch(self):
        result = self.shell("""
            fn /amd64/bin/ryzwork {
                ~ $#* 7 && ~ $1 proc && ~ $2 start && ~ $3 --memory && ~ $4 16 &&
                    ~ $5 'demo app' && ~ $6 'literal ; dollar $' && ~ $7 '' || exit argv
                echo 1234
            }
            ryz proc start --memory 16 'demo app' 'literal ; dollar $' ''
        """)
        self.assertEqual(result.stdout, '1234\n')
        self.assertIn('ryz proc start', self.shell('ryz help proc').stdout)

    def test_parallel_dispatch_preserves_group_arguments(self):
        result = self.shell("""
            fn /amd64/bin/ryzwork {
                ~ $#* 9 && ~ $1 proc && ~ $2 parallel && ~ $3 --jobs && ~ $4 2 &&
                    ~ $5 'demo app' && ~ $6 'a ; $b' && ~ $7 :: && ~ $8 next && ~ $9 '' || exit argv
                echo passed
            }
            ryz proc parallel --jobs 2 'demo app' 'a ; $b' :: next ''
        """)
        self.assertEqual(result.stdout, 'passed\n')
        help_text = self.shell('ryz help proc').stdout
        self.assertIn('ryz proc parallel [--adaptive]', help_text)
        self.assertIn('ryz proc capacity', help_text)

    def test_bare_and_scripted_list(self):
        self.assertEqual(self.shell('ryz work list').stdout, '')
        empty = self.shell('ryz work')
        self.assertEqual(len(empty.stdout.splitlines()), 1)
        self.assertIn('ryz work save NAME', empty.stdout)
        self.assertEqual(empty.stderr, '')
        self.shell('ryz work save david && ryz work save studio')
        names = subprocess.check_output([self.work, 'list'], env=self.env, text=True)
        self.assertCountEqual(names.splitlines(), ['david', 'studio'])
        self.assertEqual(self.shell('ryz work list').stdout, names)
        shown = self.shell('ryz work').stdout
        self.assertTrue(shown.startswith(names))
        self.assertEqual(len(shown.splitlines()), 3)
        self.assertIn('ryz work NAME', shown[len(names):])
        help_text = self.shell('ryz help work').stdout
        self.assertIn('ryz work [NAME]', help_text)
        self.assertIn('ryz work use NAME', help_text)

    def test_switch_repeatedly_in_one_shell(self):
        p = self.shell("""
            cd $project && ryz env trans linux windows && ryz work save david || exit save
            cd $home && ryz env trans macos linux && ryz work save studio || exit save
            ryz work show david || exit show
            ryzcontext=sentinel
            for(name in david studio david studio){
                ryz work $name || exit switchfailed
                state
            }
            ~ $ryzcontext sentinel
        """)
        self.assertEqual(p.stderr, '')
        david = f'{self.project}\nlinux windows\nryz[linux->windows]> \n'
        studio = f'{self.home}\nmacos linux\nryz[macos->linux]> \n'
        self.assertEqual(p.stdout, f'linux\nwindows\n{self.project}\n' + (david + studio) * 2)

    def test_switch_through_the_command_translator(self):
        self.env['translator'] = str(ROOT / 'rc/lib/ryz-translate.awk')
        p = self.shell("""
            fn /bin/awk { /usr/bin/awk $1 $2 $3 $translator }
            cd $project && ryz env trans windows linux && ryz work save david || exit save
            cd $home && ryz env macos || exit setup
            ryz cmd 'ryz work david' && state
        """)
        self.assertEqual(p.stdout, f'{self.project}\nwindows linux\nryz[windows->linux]> \n')

    def test_subcommands_win_and_use_can_select_their_names(self):
        self.shell("""
            cd $project && ryz env trans windows macos || exit setup
            for(name in list probe save show use run) ryz work save $name || exit save
        """)
        for name in ('list', 'probe', 'save', 'show', 'use', 'run'):
            with self.subTest(name=name):
                restored = self.shell(f'ryz work use {name} && state')
                self.assertEqual(restored.stdout, f'{self.project}\nwindows macos\nryz[windows->macos]> \n')
                if name in ('save', 'show', 'use', 'run'):
                    self.assertIn('ryz work', self.shell('ryz work ' + name, ok=False).stderr)
        self.assertIn('list\n', self.shell('ryz work list').stdout)
        # The host helper rejects the native-only probe. Check exact forwarding.
        probe = self.shell("""
            fn /amd64/bin/ryzwork { echo $*; $helper $* }
            ryz work probe
        """, ok=False)
        self.assertEqual(probe.stdout, 'probe\n')

    def test_rejections_preserve_state(self):
        self.shell('cd $project && ryz env trans windows linux && ryz work save gone')
        self.project.rmdir()
        (self.records / 'broken').write_text(f'RW1\nwindows\nlinux\n{self.records}\nextra\n')
        (self.records / 'unreadable').symlink_to(self.records / 'gone')
        for name in ('nowhere', 'broken', 'gone', 'unreadable', '../outside'):
            with self.subTest(name=name):
                p = self.shell(f"""
                    ryz env trans linux macos && state
                    if(ryz work {name}) exit unexpected
                    state
                """)
                self.assertIn(str(self.project) if name == 'gone' else name, p.stderr)
                self.assertEqual(p.stdout, f'{self.home}\nlinux macos\nryz[linux->macos]> \n' * 2)

    def test_inaccessible_store_is_not_an_empty_list(self):
        self.records.mkdir()
        self.records.chmod(0o755)
        p = self.shell('ryz work', ok=False)
        self.assertEqual(p.stdout, '')
        self.assertIn('cannot list', p.stderr)

    def test_run_is_scoped(self):
        runner = self.bin / 'jobs'
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        subprocess.run(['cc', '-std=c11', '-O1',
                        *(ROOT / 'ryzova/compat/linux' / (s + '.c') for s in sources),
                        '-o', runner], check=True)
        self.env['runner'] = str(runner)
        tag = '1' * 40
        (self.project / 'app').write_bytes(fixtures(tag)['hello'])
        # Only the native guest can exec a launch plan. Capture the actual
        # K1 argv vector, then run the same ELF through the host jobs CLI.
        vector = self.bin / 'core-vector'
        subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                        ROOT / 'tests/fixtures/core_launch.c', '-o', vector], check=True)
        relay = self.bin / 'run-k1.py'
        relay.write_text("""import os
import subprocess
import sys

vector, runner, *request = sys.argv[1:]
args = subprocess.check_output([vector, *request], timeout=5).split(bytes(1))
if args[:2] != [b'/amd64/bin/compact-linux', b'--drive']:
    raise SystemExit('unexpected interpreter')
if args[2:5] != [b'-r', b'-b', b'16777216'] or len(args) != 9:
    raise SystemExit('unexpected Linux launch profile')
if args[6:] != [b'two words', b'', b'']:
    raise SystemExit('lost argument boundary')
os.execv(runner, [runner, *args[2:-1]])
""")
        self.env.update(python=sys.executable, relay=str(relay), vector=str(vector))
        p = self.shell("""
            fn /amd64/bin/ryzwork {
                if(~ $1 launch){
                    ~ $ryzworkflow windows && ~ $ryzenv linux || exit context
                    shift
                    $python $relay $vector $runner $*
                }
                if not $helper $*
            }
            cd $project && ryz env trans windows linux && ryz work save david || exit save
            cd $home && ryz env trans linux macos && state
            ryz work run david ./app 'two words' '' || exit run
            state
        """)
        caller = f'{self.home}\nlinux macos\nryz[linux->macos]> \n'
        self.assertEqual(p.stdout, caller + f'FLEX_COMPACT_{tag}\n' + caller)
        self.assertIn('COMPACT_JOBS_RESULT status=0 exited=1 exit=0', p.stderr)
