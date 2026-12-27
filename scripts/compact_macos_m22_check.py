# SPDX-License-Identifier: GPL-3.0-only
"""Mac libSystem references and native paged POSIX qualification."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest, LIBRARY, OUTPUT as LINKED
from compact_macos_m21_check import CPUS, verify as verify_linked

SOURCE = Path(__file__).with_name('compact_macos_m22_probe.c')
NAME = 'posix22'
ALIAS = 'sample.bin'
DATA = b'TOS1'.ljust(4093, b'.') + b'Ryzova22'
STDIN = b'Ryzova7\n'
STDOUT = b'TOS1Ryzova22' + STDIN


def verify(arch, directory, proof):
    image = (directory/NAME).read_bytes()
    if (not 32 <= len(image) <= 1 << 20 or
            struct.unpack_from('<II4xI', image) != (0xfeedfacf, CPUS[arch], 2) or
            not all(key in image for key in (b'_readv', b'_writev', b'_realloc', b'_pread')) or
            proof != dict(executable=digest(image), source=digest(SOURCE.read_bytes()),
                          file=digest(DATA), stdin=digest(STDIN), exit_code=0,
                          stdout_hex=STDOUT.hex(), stderr_hex='')):
        raise ValueError(f'{arch} M22 Mac reference mismatch')
    return image


def capture(arch, out):
    exe = (out/NAME).resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror', SOURCE,
                    '-o', exe], check=True, timeout=60)
    with tempfile.TemporaryDirectory() as cwd:
        (Path(cwd)/ALIAS).write_bytes(DATA)
        run = subprocess.run([exe, ALIAS, 'TOS1'], cwd=cwd, input=STDIN, capture_output=True, timeout=10)
    proof = dict(executable=digest(exe.read_bytes()), source=digest(SOURCE.read_bytes()),
                 file=digest(DATA), stdin=digest(STDIN), exit_code=run.returncode,
                 stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    expected, cases = {}, {}

    def fetch(name, data):
        (output/name).write_bytes(data)
        path = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        expected[path] = digest(data)
        return path

    def launch(key, args, stdout):
        prefix = '/tmp/'+key
        marker = 'TOS1_M22_OK_'+key
        markers[len(commands)] = marker
        command = f'$m --demand 1 --posix {args} >{prefix}.out >[2]{prefix}.err'
        commands.append(f'if({command}) echo {marker}; if not cat {prefix}.err')
        commands.append(f'cat {prefix}.err; sha1sum -2 256 {prefix}.out')
        expected[prefix+'.out'] = digest(stdout)
        cases[key] = len(stdout)

    data = fetch('sample22', DATA)
    stdin = fetch('input22', STDIN)
    # Leave room for the session's stage marker in the guest console
    # line buffer. rc expands this list after the complete line arrives.
    commands.append(f'm22grant=(--stdin --read-only {ALIAS} {data})')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        exe = fetch('posix22-'+arch, verify(arch, directory, ref['posix_probe']))
        launch('file22-'+arch, f'$m22grant {exe} -- probe {ALIAS} TOS1 <{stdin}', STDOUT)
        fd = (directory/'fd-probe').read_bytes()
        if digest(fd) != ref['fd_probe']['sha256']:
            raise ValueError('M22 M7 input mismatch')
        pipe = fetch('pipe22-'+arch, fd)
        launch('alias22-'+arch, f'--stdin {pipe} -- fd-probe <{stdin}', STDIN)
        # M14 and M21 already staged these bytes in this guest session.
        lib, app = '/tmp/d14-'+arch+'.lib', '/tmp/large21-'+arch
        expected[lib] = digest((directory/LIBRARY).read_bytes())
        expected[app] = digest(verify_linked(arch, directory, ref['paged_objc']))
        launch('objc22-'+arch, f'--objc --dylib {lib} {app} -- app', LINKED)
    return expected, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M22 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, size in cases.items():
        marker = ('TOS1_M22_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M22 missing or duplicate {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        for key in ('M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES', 'M21_RUN'):
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if key == 'M21_RUN' and not rows and name.endswith('x86_64') and not name.startswith('objc'):
                continue
            if len(rows) != 1:
                raise ValueError(f'M22 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M22 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        if (stats['reason'] != 'ok' or stats['status'] or stats['code'] or stats['remaining']
                or stats['output'] != size or stats['live_blocks'] or not stats['services']
                or not 0 < stats['peak'] <= stats['charged'] <= 256 or
                stats.get('cpu', 'x86_64') != name.split('-')[1]):
            raise ValueError(f'M22 execution mismatch for {name}')
        if name.startswith('file22'):
            if (stats['input'] != 24 or stats['opens'] != 2 or stats['allocs'] != 3 or
                    stats['peak_blocks'] != 2 or stats['errors'] != 1 or stats['services'] < 18):
                raise ValueError('M22 file/heap coverage')
        elif name.startswith('alias22'):
            if stats['pipe_bytes'] != 16 or stats['input'] != 8 or stats['errors'] != 1:
                raise ValueError('M22 descriptor coverage')
        elif stats['messages'] != 1 or stats['libs'] != 1 or stats['errors'] or stats['mapped'] <= 8 << 20:
            raise ValueError('M22 Objective-C integration')
        results[name] = stats
    return dict(sha256=expected, cases=results)
