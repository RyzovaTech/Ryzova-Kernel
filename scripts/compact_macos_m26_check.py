# SPDX-License-Identifier: GPL-3.0-only
"""Compile the same Foundation program on each Mac and verify native guest results."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m26_probe.m')
OUTPUT = {'bridge': b'CF+Foundation\n', 'plist': b'BinaryPlist\n'}


def verify(arch, directory, proof):
    image = (directory/'foundation26').read_bytes()
    expected = {k: dict(code=0, stdout=v.hex(), stderr='') for k, v in OUTPUT.items()}
    if not (32 < len(image) < 1 << 20 and
            struct.unpack_from('<II4xI', image) == (0xfeedfacf, CPUS[arch], 2)):
        raise ValueError(f'{arch} M26 image')
    if (not all(key in image for key in (b'Foundation.framework/', b'CoreFoundation.framework/',
            b'_objc_msgSend', b'_CFStringCreateWithCString', b'_CFPropertyListCreateWithData',
            b'_OBJC_CLASS_$_NSPropertyListSerialization')) or
            proof != dict(image=digest(image), source=digest(SOURCE.read_bytes()), cases=expected)):
        raise ValueError(f'{arch} M26 reference')
    return image


def capture(arch, out):
    path = (out/'foundation26').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fblocks',
                    '-fno-objc-arc', '-fno-objc-exceptions', '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-framework', 'Foundation', '-framework',
                    'CoreFoundation', '-lobjc', '-o', path], check=True, timeout=60)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()), cases={})
    for key in OUTPUT:
        with tempfile.TemporaryDirectory() as work:
            run = subprocess.run([path, key], cwd=work, input=b'', capture_output=True, timeout=15)
        proof['cases'][key] = dict(code=run.returncode, stdout=run.stdout.hex(), stderr=run.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    expected, cases = {}, {}
    commands.append('f26=($m --demand 1 --posix --vfs --ipc --dispatch --foundation)')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_foundation'])
        name = 'foundation26-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        expected[exe] = digest(data)
        for key, stdout in OUTPUT.items():
            name = key+'26-'+arch
            path = '/tmp/'+name
            marker = 'TOS1_M26_OK_'+name
            markers[len(commands)] = marker
            launch = f'$f26 {exe} -- probe {key} >{path}.out >[2]/tmp/e26'
            commands.append(f'if({launch}) echo {marker}; if not cat /tmp/e26')
            commands.append(f'cat /tmp/e26; sha1sum -2 256 {path}.out')
            expected[path+'.out'] = digest(stdout)
            cases[name] = arch
    return expected, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M26 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M26_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M26 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        keys = ['M26_FOUNDATION', 'M25_DISPATCH', 'M24_MACH', 'M24_XPC', 'M23_VFS', 'M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES']
        keys.append('M21_RUN')
        for key in keys:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if len(rows) != 1:
                raise ValueError(f'M26 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M26 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        plist = name.startswith('plist')
        zeros = ('status', 'code', 'remaining', 'blocks_left', 'live_blocks', 'errors',
                 'ports_left', 'pending', 'dropped', 'objects_left', 'reclaimed', 'queued',
                 'held', 'owned', 'deferred')
        if (stats['reason'] != 'ok' or any(stats[k] for k in zeros)
                or not 0 < stats['peak'] <= stats['charged'] <= 256
                or stats['cpu'] != arch or stats['objc'] != 1 or stats['frameworks'] != 2
                or not stats['cf_calls'] or not stats['ns_messages'] or not stats['literals']
                or stats['pools'] != stats['drains'] or stats['pools'] != (1 if plist else 2)
                or stats['invoked'] != stats['completed'] or stats['completed'] != int(not plist)
                or stats['encoded'] != int(plist) or stats['decoded'] != int(plist)
                or stats['file_ops'] != 2*plist or stats['output'] != len(OUTPUT['plist' if plist else 'bridge'])):
            raise ValueError(f'M26 execution mismatch for {name}')
        results[name] = stats
    return dict(sha256=expected, cases=results)
