# SPDX-License-Identifier: GPL-3.0-only
"""Exercise three upstream amd64 jq executables through one guest rc session."""
import functools
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

from compact_grant_checks import guest_checks
from work_v1 import guest_checks as work_checks, integration_checks
from work_gui import guest_checks as gui_checks
from work_native_gui import guest_checks as native_gui_checks
from compact_mapping_fixture import writable_code
from compact_baseline import app_drive_receipt
from compact_c1_jq_contract import INPUT, QUERY_ARGS, QUERY_STDOUT, RELEASE
from compact_c1_linux_jq import SHA as ELF_SHA
from compact_macos_m8_jq import TARGETS
from compact_windows_w7_jq import EXTRA_INPUTS, SHA as PE_SHA
from compact_windows_w7_native import jq_case, JQ_ARGS
from compact_windows_w7_trace import import_names
from compact_windows_w6_native import session, summarize_warm

IMAGES = {'linux': ('jq-linux-amd64', ELF_SHA),
          'windows': ('jq-windows-amd64.exe', PE_SHA),
          'macos': (TARGETS['x86_64'][0], TARGETS['x86_64'][2])}
CASES = {'valid': INPUT, 'invalid': EXTRA_INPUTS['invalid']}
ROOT = '/tmp/u1-share'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main(image):
    out = Path('artifacts/phase3').resolve()
    bundle = out / 'u1-reference'
    bundle.mkdir(exist_ok=True)
    script = ['. /rc/lib/ryz-env', f'cd {ROOT}', f"q='{QUERY_ARGS[1]}'"]
    windows = jq_case(dict(exit_code=0, stdout_hex='', stderr_hex=''), JQ_ARGS, root=ROOT)
    script += ['fn u1jq {', 'switch($ryzenv){', 'case linux',
               f"ryz app drive linux --read-dir {ROOT} /tmp/u1-linux -c $q /home/share/input.json",
               'case windows', f"ryz run -stdio {windows['args']} /tmp/u1-windows",
               'case macos', f'ryz app drive macintosh --read-file input.json {ROOT}/input.json /tmp/u1-macos -c $q input.json',
               '}', '}']
    jq_setup = script.copy()
    with tempfile.TemporaryDirectory() as temp:
        files = Path(temp)
        (files / 'ext-sum').write_bytes(Path('tests/fixtures/ext-sum').read_bytes())
        saved_ids = files / 'saved-ids'
        subprocess.run(['cc', '-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                        'tests/fixtures/compact_saved_ids.S', '-o', saved_ids], check=True)
        subprocess.run([saved_ids], timeout=10, check=True)
        (files / "cancel.c").write_bytes(Path("tests/fixtures/compact_lifecycle.c").read_bytes())
        for target, (asset, sha) in IMAGES.items():
            with urlopen(f'{RELEASE}/{asset}', timeout=60) as response:
                data = response.read(4 * 1024 * 1024)
            if digest(data) != sha:
                raise ValueError(f'{target}: upstream binary digest mismatch')
            (files / target).write_bytes(data)
        sources = subprocess.check_output(['git', 'ls-files', 'ryzova/compat/windows',
                                           'ryzova/compat/macos'], text=True).splitlines()
        with tarfile.open(files / 'src.tgz', 'w:gz') as archive:
            for path in sources:
                archive.add(path, arcname=path.removeprefix('ryzova/compat/'), recursive=False)
        handler = functools.partial(SimpleHTTPRequestHandler, directory=temp)
        with ThreadingHTTPServer(('127.0.0.1', 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f'http://10.0.2.2:{server.server_port}'
            commands = ['ip/ipconfig -d ether /net/ether0; webfs',
                        f'mkdir /tmp/u1-src && cd /tmp/u1-src && hget {url}/src.tgz >/tmp/u1.tgz && tar xzf /tmp/u1.tgz',
                        '@{cd windows && mk install} && @{cd macos && rc m8_build.rc} && echo U1_LOADERS_READY',
                        f'mkdir {ROOT}']
            commands.append(f'hget {url}/cancel.c >/tmp/cancel.c && cd /tmp && 6c cancel.c && 6l -o cancel cancel.6 || exit compile')
            script.extend([f'hget {url}/saved-ids >/tmp/saved-ids || exit fixture',
                           f'sha1sum -2 256 /tmp/saved-ids | grep {digest(saved_ids.read_bytes())} || exit digest',
                           'ryz app drive linux /tmp/saved-ids && echo C7_SAVED_IDS_OK || exit savedids'])
            script.extend(gui_checks(files, url, out / 'w10'))
            script.extend(native_gui_checks(files, url, out / 'w11', bundle))
            script.extend(work_checks(files, url, saved_ids.read_bytes()))
            script.extend(integration_checks(files, url, out))
            for target in IMAGES:
                commands.append(f'hget {url}/{target} >/tmp/u1-{target}; sha1sum -2 256 /tmp/u1-{target}')
            # Reuse the guest with all three launchers installed to probe the
            # exact binaries returned by the preceding developer build session.
            for target in IMAGES:
                export = out / 'terminal-builds' / target
                name = 'app.exe' if target == 'windows' else 'app'
                data = (export / name).read_bytes()
                # Use the exact valid fixture as the control for each rejection.
                runtime = {'linux': 'compact-linux', 'windows': 'compact-windows',
                           'macos': 'compact-macos-m8'}[target]
                argv_output = b'two words\n\nend\n'
                if target == 'windows':
                    argv_output = argv_output.replace(b'\n', b'\r\n')
                script.extend([
                    f"/tmp/cancel /amd64/bin/{runtime} /tmp/built-{target} || exit cancel",
                    f"ryz app drive auto /tmp/built-{target} 'two words' '' end >/tmp/c3-out &",
                    'c3pid=$apid; wait $c3pid',
                    f'sha1sum -2 256 /tmp/c3-out | grep {digest(argv_output)} || exit argv',
                    f'echo C3_LIFECYCLE_{target}',
                    f"ryz inspect /tmp/built-{target} >/tmp/work-info && grep 'target={target}' /tmp/work-info || exit inspect",
                    f"ryz open /tmp/built-{target} 'two words' '' end >/tmp/work-out || exit launch",
                    f'cmp /tmp/c3-out /tmp/work-out && echo WORK_OPEN_{target} || exit arguments',
                ])
                wx = f'c2-wx-{target}'
                (files / wx).write_bytes(writable_code(target, data))
                commands.append(f'hget {url}/{wx} >/tmp/{wx} || exit fixture')
                # The enclosing native process exits after the rejected launch.
                # Check its /proc entry and run the pristine control in this boot.
                script.extend([
                    'rm -f /tmp/c2-denied',
                    f"@{{if(ryz app drive auto /tmp/{wx} >/tmp/c2-out >[2]/tmp/c2-err) exit accepted; if not echo denied >/tmp/c2-denied}} &",
                    'c2pid=$apid; wait $c2pid',
                    'test -s /tmp/c2-denied || exit accepted',
                    'if(test -s /tmp/c2-out) exit output',
                    'if(test -d /proc/^$c2pid) exit process',
                    f'ryz app drive auto /tmp/built-{target} >/tmp/c2-control || exit recovery',
                    f'test -s /tmp/c2-control && echo C2_RECOVERED_{target}',
                ])
                prefix, diagnostic = {
                    'linux': (4, 'truncated ELF64 header'),
                    'windows': (4, 'truncated Windows DOS header'),
                    'macos': (4, 'truncated Mach-O64 header'),
                }[target]
                rejected = [('short', data[:prefix], diagnostic)]
                if target == 'linux':
                    rejected.append(('cpu', data[:18] + bytes([183, 0]) + data[20:],
                                     'unsupported ELF machine'))
                elif target == 'macos':
                    rejected.append(('cpu', data[:4] + bytes(4) + data[8:], 'unsupported Mach-O CPU'))
                for kind, contents, reason in rejected:
                    fixture = f'c1-{target}-{kind}'
                    (files / fixture).write_bytes(contents)
                    commands.append(f'hget {url}/{fixture} >/tmp/{fixture} || exit fixture')
                    script.extend([
                        f'if(ryz app drive auto /tmp/{fixture} >/tmp/c1-out >[2]/tmp/c1-err) exit accepted',
                        f"! test -s /tmp/c1-out && grep '{reason}' /tmp/c1-err || exit diagnostic",
                        f'echo C1_OK_{target}_{kind}',
                    ])
                if target == 'windows':
                    pe = int.from_bytes(data[60:64], 'little')
                    if data[pe:pe+6] != b'PE\0\0\x64\x86':
                        raise ValueError('expected AMD64 reference PE')
                    (files / 'wrong-machine').write_bytes(data[:pe+4] + b'\x64\xaa' + data[pe+6:])
                    missing = re.sub(rb'(?i)kernel32\.dll\x00', b'T5ABSENT.dll\x00', data)
                    imports = import_names(missing)
                    for fixture in ('wrong-machine', 'missing-import'):
                        commands.append(f'hget {url}/{fixture} >/tmp/{fixture} || exit fixture')
                    (files / 'missing-import').write_bytes(missing)
                (files / ('built-' + target)).write_bytes(data)
                commands.append(f'hget {url}/built-{target} >/tmp/built-{target}; sha1sum -2 256 /tmp/built-{target}')
            # Link an ordinary ELF with an explicit interpreter dependency.
            subprocess.run(['cc', '-nostdlib', '-fPIE', '-pie', '-Wl,-e,main',
                            '-Wl,--dynamic-linker=/lib/c4-missing.so', '-x', 'c', '-',
                            '-o', str(files / 'c4-linux')], input=b'int main(void){return 0;}', check=True)
            mac = (files / 'built-macos').read_bytes()
            library = b'/usr/lib/libSystem.B.dylib'
            if library not in mac:
                raise ValueError('reference Mach-O lacks libSystem load command')
            (files / 'c4-macos').write_bytes(mac.replace(library, b'/usr/lib/libAbsent.B.dylib'))
            for target, dependency in [('linux', 'missing Linux interpreter grant: /lib/c4-missing.so'),
                                       ('macos', 'unsupported Mach-O library: /usr/lib/libAbsent.B.dylib')]:
                commands.append(f'hget {url}/c4-{target} >/tmp/c4-{target} || exit fixture')
                script.extend([
                    f'if(ryz app drive auto /tmp/c4-{target} >/tmp/c4-out >[2]/tmp/c4-err) exit accepted',
                    f"! test -s /tmp/c4-out && grep '{dependency}' /tmp/c4-err && echo C4_DEP_{target}",
                ])
            for case, data in CASES.items():
                (files / case).write_bytes(data)
                script.append(f'hget {url}/{case} >input.json || exit input')
                for target in IMAGES:
                    label = f'{case}_{target}'
                    script += [f'ryz env {target} || exit env', f'echo U1_{label}_BEGIN',
                               'u1jq >/tmp/u1.out >[2]/tmp/u1.err',
                               'echo U1_STATUS $status', 'sha1sum -2 256 /tmp/u1.out input.json']
                    if target == 'linux':
                        script += ["grep '^COMPACT_LINUX_RESULT ' /tmp/u1.err",
                                   "grep -v '^COMPACT_(LINUX_RESULT|JOBS_STATS|RESOURCE_STATS) ' /tmp/u1.err >/tmp/u1.stderr"]
                    else:
                        script.append('cp /tmp/u1.err /tmp/u1.stderr')
                    script.extend(['sha1sum -2 256 /tmp/u1.stderr', f'echo U1_{label}_END'])
            for target in IMAGES:
                launch = f'ryz app drive auto /tmp/built-{target}'
                script += [f'ryz env {target}', f'echo U2_{target}_BEGIN',
                           f'{launch} >/tmp/u2.out >[2]/tmp/u2.err',
                           'echo U2_STATUS $status', 'cat /tmp/u2.err',
                           'sha1sum -2 256 /tmp/u2.out', f'echo U2_{target}_END']
            arg_output = b'two words\r\na"b\r\n\r\nend\\\r\n'
            script += [
                """ryz app drive windows /tmp/built-windows 'two words' 'a"b' '' 'end\\' >/tmp/t5-args || exit argv""",
                'sha1sum -2 256 /tmp/t5-args',
                "if(ryz app drive windows /tmp/built-linux >[2]/tmp/t5-error) exit accepted",
                "if(ryz app drive windows /tmp/wrong-machine >[2]/tmp/t5-machine) exit accepted",
                "cat /tmp/t5-machine",
                "if(ryz app drive windows /tmp/missing-import >[2]/tmp/t5-import) exit accepted",
                "cat /tmp/t5-import",
                "grep 'expected Windows PE' /tmp/t5-error && echo T5_FORMAT_OK",
            ]
            script += [
                'ryz env trans macintosh windows || exit profile',
                'ryz app drive auto /tmp/built-linux >/tmp/t5-background >[2]/tmp/t5-bgerr &',
                'wait $apid',
                'cmp /tmp/t5-background /tmp/u2.out && ~ $ryzworkflow macos && ~ $ryzenv windows && echo T5_WAIT_OK',
                "if(ryz app drive auto input.json) exit accepted; if not echo T5_UNKNOWN_OK",
                "if(ryz app drive linux /tmp/built-windows >[2]/tmp/t5-elf) exit accepted",
                "grep 'expected Linux ELF executable' /tmp/t5-elf && echo T5_ELF_OK",
                "if(ryz app drive macintosh /tmp/built-linux >[2]/tmp/t5-macho) exit accepted",
                "grep 'expected 64-bit little-endian Mach-O' /tmp/t5-macho && echo T5_MACHO_OK",
                "if(ryz app drive windows --read-file input.json input.json /tmp/built-windows) exit accepted; if not echo T5_GRANT_OK",
                f'ryz app drive windows --read-dir {ROOT} /tmp/built-windows >/tmp/t5-win-grant && echo T5_WINDOWS_GRANT_OK',
            ]
            script += [
                'ryz start || exit session',
                'mkdir /tmp/t8b && cd /tmp/t8b || exit setup',
                """echo '#include <stdio.h>' >main.c && echo 'int main(void){puts("first");return 0;}' >>main.c""",
                'ryz build && cp build/native/app original.app || exit baseline',
                "echo 'int main(void){return ; @}' >main.c",
                "if(ryz build >badbuild.out >[2]badbuild.err) exit accepted",
                "cmp original.app build/native/app && ryz run | grep '^first$' || exit lostbuild",
                """echo '#include <stdio.h>' >main.c && echo 'int main(void){puts("recovered");return 0;}' >>main.c""",
                "ryz build && ryz run | grep '^recovered$' && echo T8B_BUILD_OK",
                'ryz env trans macintosh windows || exit profile',
                'if(ryz app drive windows /tmp/built-linux >wrong.out >[2]wrong.err) exit accepted',
                "! test -s wrong.out && grep 'expected Windows PE' wrong.err || exit format",
                'ryz app drive windows /tmp/built-windows >good.out && cmp good.out /tmp/t5-win-grant && echo T8B_FORMAT_OK',
                f'hget {url}/valid >input.json || exit input',
                f"sha1sum -2 256 input.json | grep {digest(INPUT)} || exit fixture",
                'if(ryz app drive linux /tmp/u1-linux -c $q /home/share/input.json >denied.out >[2]denied.err) exit exposed',
                "! test -s denied.out && grep 'Could not open file /home/share/input.json' denied.err || exit denial",
                'ryz app drive linux --read-dir /tmp/t8b /tmp/u1-linux -c $q /home/share/input.json >allowed.out || exit grant',
                f"sha1sum -2 256 allowed.out | grep {digest(QUERY_STDOUT)} && echo T8B_GRANT_OK",
                "~ $ryzsession active && ~ $ryzworkflow macos && ~ $ryzenv windows && ryz stop && echo T8B_SESSION_OK",
            ]
            script.append(f'hget {url}/valid >/tmp/c5-source || exit fixture')
            script.extend(guest_checks())
            script.extend([
                'mkdir /tmp/c9-handlers || exit setup',
                'mkdir /rc/lib/ryz-adapters || exit registry',
                'bind /tmp/c9-handlers /rc/lib/ryz-adapters || exit registry',
                f'hget {url}/ext-sum >/tmp/c9-handlers/ext-sum || exit install',
                "echo RZSUM1 >/tmp/c9-image; echo 17 >>/tmp/c9-image; echo 25 >>/tmp/c9-image",
                "ryz app drive ext-sum /tmp/c9-image >/tmp/c9-out || exit adapter",
                "echo 42 >/tmp/c9-expected; cmp /tmp/c9-out /tmp/c9-expected || exit result",
                "echo invalid >>/tmp/c9-image",
                "if(ryz app drive ext-sum /tmp/c9-image) exit accepted",
                "unmount /rc/lib/ryz-adapters || exit unmount",
                "echo RZSUM1 >/tmp/c9-image; echo 7 >>/tmp/c9-image",
                "if(ryz app drive ext-sum /tmp/c9-image) exit registered",
                "echo C9_ADAPTER_OK",
            ])
            from s8_lifecycle import commands as lifecycle_commands
            script.extend(lifecycle_commands(files, url))
            (files / 'exercise.rc').write_text('\n'.join(script) + '\n')
            commands.append(f'hget {url}/exercise.rc >/tmp/u1.rc && rc /tmp/u1.rc')
            (files / 'q9-expected').write_bytes(QUERY_STDOUT)
            (files / 'q9-jq.rc').write_text('\n'.join(jq_setup + [
                'ryz env $1 || exit env',
                'u1jq >/tmp/q9-jq.out >[2]/tmp/q9-jq.err || exit jq',
                "if(~ $1 linux){grep -s '^COMPACT_LINUX_RESULT status=0 exited=1 exit=0 ' /tmp/q9-jq.err || exit status}",
                'cmp /tmp/q9-jq.out /tmp/q9-expected || exit mismatch',
                'cmp input.json /tmp/q9-valid || exit mutation',
            ]) + '\n')
            # Untimed by the qualification suite. Isolate shell setup and image read
            # costs in the same guest, without subtracting them from measured trials.
            (files / 'q9-setup.rc').write_text('\n'.join(jq_setup + ['ryz env $1 || exit env']) + '\n')
            # Sample a separate Linux invocation after every timed workload.
            # Use the same read-only grant and instruction limit as ryz app drive.
            (files / 'q9-profile.rc').write_text('\n'.join([
                f'cd {ROOT} || exit workspace',
                f"q='{QUERY_ARGS[1]}'",
                'echo Q9_PROFILE_BEGIN',
                f"/amd64/bin/compact-linux --drive -r -b 16777216 -M 'r:/home/share={ROOT}' "
                '/tmp/u1-linux -c $q /home/share/input.json >/tmp/q9-prof.out >[2]/tmp/q9-prof.err &',
                'worker=$apid',
                'sleep 1',
                'if(echo profile >/proc/$worker/ctl){',
                '    sleep 2',
                '    tprof $worker || echo Q9_TPROF_UNAVAILABLE',
                '}',
                'wait $worker',
                "grep -s '^COMPACT_LINUX_RESULT status=0 exited=1 exit=0 ' /tmp/q9-prof.err || exit status",
                'cmp /tmp/q9-prof.out /tmp/q9-expected || exit mismatch',
                'cmp input.json /tmp/q9-valid || exit mutation',
                'echo Q9_PROFILE_END',
            ]) + '\n')
            # Profile the macOS loader in a separate invocation after timed trials.
            (files / 'q9-macos-profile.rc').write_text('\n'.join([
                f'cd {ROOT} || exit workspace',
                f"q='{QUERY_ARGS[1]}'",
                'echo Q9_MACOS_PROFILE_BEGIN',
                f'/amd64/bin/compact-macos-m8 --run --read-only input.json {ROOT}/input.json '
                '/tmp/u1-macos -- jq -c $q input.json >/tmp/q9-mac-prof.out &',
                'worker=$apid',
                'sleep 1',
                'if(echo profile >/proc/$worker/ctl){sleep 2; tprof $worker || echo Q9_TPROF_UNAVAILABLE}',
                'wait $worker',
                'cmp /tmp/q9-mac-prof.out /tmp/q9-expected || exit mismatch',
                'cmp input.json /tmp/q9-valid || exit mutation',
                'echo Q9_MACOS_PROFILE_END',
            ]) + '\n')
            labels = {}
            required = {2: 'U1_LOADERS_READY', len(commands)-1: 'S9_DIAGNOSTICS_OK',
                        len(commands): 'Q9_JQ_READY'}
            commands.append(f'hget {url}/q9-jq.rc >/tmp/q9-jq.rc && hget {url}/q9-expected >/tmp/q9-expected && '
                            f'hget {url}/valid >/tmp/q9-valid && cp /tmp/q9-valid {ROOT}/input.json && echo Q9_JQ_READY')
            required[len(commands)] = 'Q9_SETUP_READY'
            commands.append(f'hget {url}/q9-setup.rc >/tmp/q9-setup.rc && echo Q9_SETUP_READY')
            samples = out / 'u1-jq-samples.jsonl'
            if samples.exists():
                raise ValueError('archive previous Q9 samples before running')
            # Collect diagnostics before warm-up so a slow guest cannot hide them.
            # They are never included in or subtracted from the 30 timed trials.
            for target in IMAGES:
                for kind, probe in [('setup', f'rc /tmp/q9-setup.rc {target}'),
                                    ('read', f'cat /tmp/u1-{target} >/dev/null'),
                                    ('guest-time', f'time rc /tmp/q9-jq.rc {target} >/tmp/q9-time.out >[2]/tmp/q9-time.err && cat /tmp/q9-time.out /tmp/q9-time.err')]:
                    stage = len(commands)
                    labels[stage] = f'diagnostic-{target}-{kind}'
                    required[stage] = f'Q9_PROBE_OK_{stage}'
                    commands.append(f'{probe} && echo {required[stage]}')
            for iteration in range(31):
                for profile in ('control', *IMAGES):
                    stage = len(commands)
                    labels[stage] = ('warmup-' if iteration == 0 else '') + profile
                    required[stage] = f'Q9_JQ_OK_{stage}'
                    command = 'echo ok >/dev/null' if profile == 'control' else f'rc /tmp/q9-jq.rc {profile}'
                    commands.append(f'{command} && echo {required[stage]}')
            stage = len(commands)
            labels[stage] = 'diagnostic-linux-tprof'
            required[stage] = 'Q9_PROFILE_END'
            commands.append(f'hget {url}/q9-profile.rc >/tmp/q9-profile.rc && rc /tmp/q9-profile.rc')
            stage = len(commands)
            labels[stage] = 'diagnostic-macos-tprof'
            required[stage] = 'Q9_MACOS_PROFILE_END'
            commands.append(f'hget {url}/q9-macos-profile.rc >/tmp/mp.rc && rc /tmp/mp.rc')
            try:
                log = session(image, commands, out, 'u1-jq', 360, required=required, trial_labels=labels)
                profile = log.replace(b'\r', b'').split(b'\nQ9_PROFILE_BEGIN\n')[-1].split(b'\nQ9_PROFILE_END')[0]
                if b'Q9_PROFILE_BEGIN' in log and len(profile) < 65536:
                    (out / 'q9-linux-tprof.txt').write_bytes(profile)
                    print(profile.decode(errors='replace'), flush=True)
                mac_profile = log.replace(b'\r', b'').split(b'\nQ9_MACOS_PROFILE_BEGIN\n')[-1].split(b'\nQ9_MACOS_PROFILE_END')[0]
                (out / 'q9-macos-tprof.txt').write_bytes(mac_profile)
                print(mac_profile.decode(errors='replace'), flush=True)
                # Preserve the benchmark verdict while validating the same guest transcript.
                budget_failure = None
                try:
                    summarize_warm(samples, labels, IMAGES)
                except ValueError as error:
                    if not str(error).startswith("Q9 budget exceeded "):
                        raise
                    budget_failure = error
                    print(error, flush=True)
            finally:
                server.shutdown()
    for marker in ['W11_RETURN_OK', *(f'W11_API_{t}' for t in IMAGES),
                   'W10_RETURN_OK', *(f'W10_GUI_{t}' for t in IMAGES),
                   'WORK_SPACE_OK', 'WORK_FAT_OK', 'WORK_ENV_OK', 'WORK_LINK_OK', 'WORK_PAGES_OK', 'WORK_SEGMENTS_OK', *(f'WORK_OPEN_{t}' for t in IMAGES),
                   'Q5_SDK_MACHINE_OK', 'S7_DENIED', 'S9_DIAGNOSTICS_OK', *(f'S8_CASE_{i}' for i in range(1, 8))]:
        if not re.search(rb'(?m)^' + marker.encode() + rb'\r?$', log):
            raise ValueError('missing control protocol evidence: ' + marker)
    for marker in ('K1_LINUX_OK', 'K1_WINDOWS_OK', 'K1_MACOS_OK', 'K1_RETURN_OK',
                   'TOS1_T3_COMMANDS_OK', 'TOS1_T5_GUIDE_OK', 'TOS1_T6_SEARCH_OK',
                   'TOS1_T7_CHAINS_OK', 'TOS1_T8_FILES_OK',
                   'K13_HOME_OK', 'K11_PE_OK', 'K13_DENIED_OK', 'K12_PIPE_OK', 'K13_STREAM_OK', 'K2_MEMORY_OK', 'K13_RETURN_OK', 'K3_DEMAND_OK', 'K9_LINK_OK', 'K10_INSPECT_OK',
                   'K4_JOBS_OK', 'K4_CONTROL_OK', 'K4_CAPTURE_OK', 'K4_RETURN_OK',
                   'K5_LOADERS_OK', 'K5_PAGING_OK', 'K5_RETURN_OK',
                   'K5_L7_OK', 'K5_L8_OK', 'K5_L9_OK', 'K5_L10_OK', 'K5_L11_OK',
                   'K5_W10_OK', 'K5_M11_OK',
                   'K6_PARALLEL_OK', 'K6_BUDGET_OK', 'K6_ORDER_OK', 'K6_RECOVERY_OK',
                   'K7_CAPACITY_OK', 'K7_ADAPTIVE_OK', 'K7_ORDER_OK', 'K7_RECOVERY_OK',
                   'K11_QUOTA_OK', 'K11_SWAP_OK', 'K12_LOOP_OK', 'K13_DELAY_OK', 'K13_BUNDLE_OK',
                   'K14_GNU_OK', 'K14_REFAULT_OK', 'K15_GNU_OK', 'K15_CHAIN_OK',
                   'K16_L20_OK', 'K16_W24_OK', 'K16_M26_OK', 'K16_H20_OK',
                   'K17_M27_OK', 'K17_W25_OK', 'K17_L20_OK', 'K17_H22_OK',
                   'K18_REFUSAL_OK', 'K18_ARM_OK', 'K18_INTEL_OK', 'K18_FILE_OK', 'K18_PARALLEL_OK',
                   'K18_W26_OK', 'K18_L21_OK', 'K18_H23_OK',
                   'K19_REFUSAL_OK', 'K19_M28_OK', 'K19_W27_OK', 'K19_PROOF_OK',
                   'K19_L22_OK', 'K19_H24_OK',
                   'K20_REFUSAL_OK', 'K20_M29_OK', 'K20_W28_OK', 'K20_PROOF_OK',
                   'K20_L23_OK', 'K20_H25_OK',
                   'K21_REFUSAL_OK', 'K21_M31_OK', 'K21_W29_OK', 'K21_PROOF_OK',
                   'K21_L24_OK', 'K21_H28_OK',
                   'K22_PLAN_OK', 'K22_POINTER_OK', 'K22_REFUSAL_OK', 'K22_UTF8_OK', 'K22_PAD_OK',
                   'K23_REFUSAL_OK', 'K23_PLAN_OK', 'K23_CLOSED_OK',
                   'K23_IPC_OK', 'K23_MIXED_OK', 'K23_FOUR_OK',
                   'K24_REFUSAL_OK', 'K24_PLAN_OK', 'K24_OPEN_OK',
                   'K24_RESTORE_OK', 'K24_VOLATILE_OK'):
        if not re.search(rb'(?m)^' + marker.encode() + rb'\r?$', log):
            raise ValueError('missing combined launch evidence: ' + marker)
    if not re.search(rb'(?m)^C9_ADAPTER_OK\r?$', log):
        raise ValueError('missing namespace adapter execution evidence')
    if not re.search(rb'(?m)^C7_SAVED_IDS_OK\r?$', log):
        raise ValueError('missing Linux saved UID guest result')
    for target in IMAGES:
        if not re.search(rf'(?m)^C3_LIFECYCLE_{target}\r?$'.encode(), log):
            raise ValueError(f'{target}: incomplete launch cancellation and recovery')
        if not re.search(rf'(?m)^C2_RECOVERED_{target}\r?$'.encode(), log):
            raise ValueError(f'{target}: missing mapping rejection and recovery evidence')
    for target, kind in [('linux', 'short'), ('windows', 'short'), ('macos', 'short'),
                         ('linux', 'cpu'), ('macos', 'cpu')]:
        if not re.search(rf'(?m)^C1_OK_{target}_{kind}\r?$'.encode(), log):
            raise ValueError(f'{target}: missing {kind} rejection evidence')
    for target in ('linux', 'macos'):
        if not re.search(rf'(?m)^C4_DEP_{target}\r?$'.encode(), log):
            raise ValueError(f'{target}: missing dependency diagnostic')
    if not re.search(rb'(?m)^' + digest(arg_output).encode() + rb'\s+/tmp/t5-args\r?$', log):
        raise ValueError('Windows guest argv output mismatch')
    if not re.search(rb'(?m)^T5_FORMAT_OK\r?$', log):
        raise ValueError('missing Windows format rejection')
    if not re.search(rb'unsupported PE machine 0xaa64: expected AMD64\r?$', log, re.M):
        raise ValueError('missing ARM64 machine diagnostic')
    stop = re.search(rb'unimplemented Windows import T5ABSENT\.dll!(\w+) \(slot (\d+)\)\r?$', log, re.M)
    if not stop or not 1 <= int(stop[2]) <= len(imports):
        raise ValueError('missing named import diagnostic')
    entry = imports[int(stop[2])-1]
    if (entry['module'], entry['symbol']) != ('T5ABSENT.dll', stop[1].decode()):
        raise ValueError('reported import differs from PE import table')
    for marker in ('WAIT', 'UNKNOWN', 'ELF', 'MACHO', 'GRANT', 'WINDOWS_GRANT'):
        if not re.search(rf'(?m)^T5_{marker}_OK\r?$'.encode(), log):
            raise ValueError(f'missing app drive evidence for {marker}')
    for marker in ('BUILD', 'FORMAT', 'GRANT', 'SESSION'):
        if not re.search(rf'(?m)^T8B_{marker}_OK\r?$'.encode(), log):
            raise ValueError(f'missing same-session recovery evidence for {marker}')
    for backend in ('local', '9p'):
        for target in IMAGES:
            if not re.search(rf'(?m)^C5_GRANT_{backend}_{target}\r?$'.encode(), log):
                raise ValueError(f'{backend}/{target}: incomplete filesystem grant evidence')
    report = {}
    for target, (asset, sha) in IMAGES.items():
        if not re.search(rb'(?m)^' + sha.encode() + rb'\s+/tmp/u1-' + target.encode() + rb'\r?$', log):
            raise ValueError(f'{target}: guest executable mismatch')
        cases = {}
        for case, data in CASES.items():
            label = f'U1_{case}_{target}'.encode()
            section = re.search(rb'(?ms)^' + label + rb'_BEGIN\r?\n(.*?)^' + label + rb'_END\r?$', log)
            if not section:
                raise ValueError(f'{label}: missing guest execution')
            lines = section[1].replace(b'\r', b'').decode().splitlines()
            hashes = dict((path, sha) for line in lines if (m := re.fullmatch(r'([0-9a-f]{64})\s+(\S+)', line))
                          for sha, path in [m.groups()])
            if hashes.get('input.json') != digest(data):
                raise ValueError(f'{label}: workspace input changed')
            code = 0 if case == 'valid' else 5
            status = next(line for line in lines if line.startswith('U1_STATUS')).strip()
            if target == 'linux':
                ok = (status == 'U1_STATUS' if code == 0 else status.endswith(f'guest exit {code}')) and any(re.match(rf'COMPACT_LINUX_RESULT status=0 exited=1 exit={code} ', line) for line in lines)
            else:
                ok = status == 'U1_STATUS' if code == 0 else status.endswith(f': guest exit {code}')
            if not ok:
                raise ValueError(f'{label}: unexpected completion: {lines}')
            cases[case] = dict(input_hex=data.hex(), exit_code=code, stdout=hashes['/tmp/u1.out'],
                               stderr=hashes['/tmp/u1.stderr'])
        report[target] = dict(asset=asset, sha256=sha, cases=cases)
    observations = {}
    for target in IMAGES:
        export = out / 'terminal-builds' / target
        binary = export / ('app.exe' if target == 'windows' else 'app')
        receipt = app_drive_receipt(target, log, binary.read_bytes(), (export / 'expected.txt').read_bytes())
        if receipt['binary_sha256'] != (export / 'digest.txt').read_text().strip():
            raise ValueError(f'{target}: fixture differs from build receipt')
        observations[target] = receipt
    (out / 'u2-guest.json').write_text(json.dumps(observations, indent=2))
    (bundle / 'portable.json').write_text(json.dumps(observations, indent=2))
    print('U2 guest observations:', observations)
    (bundle / 'guest.json').write_text(json.dumps(report, indent=2))
    (bundle / 'q9_reference.py').write_bytes(Path('scripts/q9_reference.py').read_bytes())
    (bundle / 'work_native_reference.py').write_bytes(Path('scripts/work_native_reference.py').read_bytes())
    (bundle / 'reference.py').write_bytes(Path('scripts/u1_jq_reference.py').read_bytes())

    if budget_failure is not None:
        raise budget_failure


if __name__ == '__main__':
    main(Path(sys.argv[1]))
