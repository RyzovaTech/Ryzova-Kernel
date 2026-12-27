# SPDX-License-Identifier: GPL-3.0-only
"""Replay the exact Mac-built parent/helper pair in a private guest filesystem."""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m23_probe.c')
OUTPUT = {'files': b'Ryzova23\n', 'process': b'parentchild\n'}


def verify(arch, directory, proof):
    pair = [(directory/name).read_bytes() for name in ('vfs23', 'helper23')]
    for image in pair:
        if not (32 < len(image) < 1 << 20 and
                struct.unpack_from('<II4xI', image) == (0xfeedfacf, CPUS[arch], 2)):
            raise ValueError(f'{arch} M23 image')
    if (b'_posix_spawn' not in pair[0] or b'_openat' not in pair[0] or
            b'_getppid' not in pair[1] or
            proof != dict(parent=digest(pair[0]), helper=digest(pair[1]),
                          source=digest(SOURCE.read_bytes()),
                          runs={k: dict(code=0, stdout=v.hex(), stderr='') for k, v in OUTPUT.items()})):
        raise ValueError(f'{arch} M23 reference')
    return pair


def capture(arch, out):
    parent, helper = [(out/name).resolve() for name in ('vfs23', 'helper23')]
    for path, flags in ((parent, []), (helper, ['-DRYZ_HELPER'])):
        subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0',
                        '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                        '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                        *flags, SOURCE, '-o', path], check=True, timeout=60)
    runs = {}
    for key in OUTPUT:
        with tempfile.TemporaryDirectory() as cwd:
            shutil.copy(helper, Path(cwd)/'helper')
            run = subprocess.run([parent, key], cwd=cwd, input=b'', capture_output=True, timeout=10)
            runs[key] = dict(code=run.returncode, stdout=run.stdout.hex(), stderr=run.stderr.hex())
    proof = dict(parent=digest(parent.read_bytes()), helper=digest(helper.read_bytes()),
                 source=digest(SOURCE.read_bytes()), runs=runs)
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    expected, cases = {}, {}
    commands.append('v23=($m --demand 1 --posix --vfs --child helper)')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        for stem, data in zip(('p23', 'h23'), verify(arch, directory, ref['vfs_probe'])):
            name = stem+'-'+arch
            (output/name).write_bytes(data)
            path = '/tmp/'+name
            commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
            expected[path] = digest(data)
        for key, stdout in OUTPUT.items():
            name = key+'23-'+arch
            path = '/tmp/'+name
            marker = 'TOS1_M23_OK_'+name
            markers[len(commands)] = marker
            launch = f'$v23 /tmp/h23-{arch} /tmp/p23-{arch} -- probe {key} >{path}.out >[2]/tmp/e23'
            commands.append(f'if({launch}) echo {marker}; if not cat /tmp/e23')
            commands.append(f'cat /tmp/e23; sha1sum -2 256 {path}.out')
            expected[path+'.out'] = digest(stdout)
            cases[name] = arch
    return expected, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M23 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M23_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M23 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        keys = ['M23_VFS', 'M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES']
        if arch == 'arm64':
            keys.append('M21_RUN')
        for key in keys:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if len(rows) != 1:
                raise ValueError(f'M23 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M23 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        process = name.startswith('process')
        if (stats['reason'] != 'ok' or stats['status'] or stats['code'] or stats['remaining']
                or stats['blocks_left'] or stats['live_blocks'] or stats['errors'] != 1
                or stats['creates'] != 2 or stats['deleted'] != 2
                or not 0 < stats['peak'] <= stats['charged'] <= 256
                or stats.get('cpu', 'x86_64') != arch or not stats['services']
                or stats['renames'] != int(not process) or stats['blocks_peak'] != (1 if process else 2)
                or stats['spawned'] != int(process) or stats['waited'] != int(process)
                or not (0 < stats['child_peak'] <= 256 if process else stats['child_peak'] == 0)):
            raise ValueError(f'M23 execution mismatch for {name}')
        results[name] = stats
    return dict(sha256=expected, cases=results)
