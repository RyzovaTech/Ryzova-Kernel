# SPDX-License-Identifier: GPL-3.0-only
"""Compare an Intel Mac launch with demand paging in source-built Ryzova."""
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from compact_macos_m14_dyld import digest, LIBRARY, OUTPUT

SOURCE = Path(__file__).with_name('compact_macos_m20_probe.c')
LARGE = 'm20-large'


def verify(directory, receipt):
    image = (directory/LARGE).read_bytes()
    if not (8 << 20) < len(image) < (9 << 20) or struct.unpack_from('<II4xI', image) != (
            0xfeedfacf, 0x01000007, 2):
        raise ValueError('expected a large Intel Mach-O executable')
    if receipt != dict(executable=digest(image), library=digest((directory/LIBRARY).read_bytes()),
                       source=digest(SOURCE.read_bytes()), exit_code=0, size=len(image),
                       stdout_hex=OUTPUT.hex(), stderr_hex=''):
        raise ValueError('M20 Mac output, exit or input provenance mismatch')
    return image


def capture(out):
    # The M14 reference capture has already compiled the shared library.
    lib, exe = (out/LIBRARY).resolve(), (out/LARGE).resolve()
    subprocess.run(['clang', '-arch', 'x86_64', '-mmacosx-version-min=13.0', '-Os', '-fno-builtin',
                    '-fno-stack-protector', '-Wall', '-Wextra', '-Werror', SOURCE, lib,
                    '-Wl,-rpath,@loader_path', '-o', exe], check=True, timeout=60)
    run = subprocess.run([exe], input=b'', capture_output=True, timeout=10)
    receipt = dict(executable=digest(exe.read_bytes()), library=digest(lib.read_bytes()),
                   source=digest(SOURCE.read_bytes()), exit_code=run.returncode, size=exe.stat().st_size,
                   stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    verify(out, receipt)
    return receipt


def guest_checks(commands, markers, output, url, references):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
    from test_tos1_m20_demand import pressure
    ref = references/'macos-m8-jq-x86_64'
    receipt = json.loads((ref/'reference.json').read_text())['demand_probe']
    app, libs = pressure()
    swap_app, swap_libs = pressure(pages=768, dense=True)
    if libs != swap_libs:
        raise ValueError('M20 pressure cases must share the same private libraries')
    private = ' '.join(f'--dylib /tmp/m20-dirty{i}' for i in range(1, 5))
    expected = {}
    for name, files, args, stdout in [
            (LARGE, [verify(ref, receipt)], '--dylib /tmp/d14-x86_64.lib', OUTPUT),
            ('m20-dirty', [app, *libs], private, b''),
            ('m20-swap', [swap_app], '--swap 4 '+private, b'')]:
        for i, data in enumerate(files):
            item = name+str(i)
            (output/item).write_bytes(data)
            path = '/tmp/'+item
            commands.append(f'hget {url}/{item} >{path} && sha1sum -2 256 {path}')
            expected[path] = digest(data)
        marker = 'TOS1_M20_OK_'+name
        markers[len(commands)] = marker
        target = '/tmp/'+name
        launch = f'$m --demand 1 {args} {target}0 >{target}.out >[2]{target}.err'
        commands.append(f'if({launch}) echo {marker}; if not cat {target}.err')
        commands.append(f'cat {target}.err; sha1sum -2 256 {target}.out')
        expected[target+'.out'] = digest(stdout)
    return receipt, expected


def guest_receipt(run, checks, digest_line):
    receipt, expected = checks
    expected['/tmp/d14-x86_64.lib'] = receipt['library']
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M20 digest mismatch for {path}')
    results = {}
    lines = run.splitlines()
    for name in (LARGE, 'm20-dirty', 'm20-swap'):
        marker = ('TOS1_M20_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'{name} missing unique M20 guest completion')
        start = lines.index(marker)+1
        end = next(i for i in range(start, len(lines)) if lines[i].endswith(('/tmp/'+name+'.out').encode())
                   and re.match(b'^[0-9a-f]{64}', lines[i]))
        stats = {}
        swap = name == 'm20-swap'
        prefixes = [b'M20_LINK ', b'M20_IO ', b'M20_PAGES ']
        if swap:
            prefixes.append(b'K11_SWAP ')
        elif any(line.startswith(b'K11_SWAP ') for line in lines[start:end]):
            raise ValueError('M20 unexpected backing store')
        for prefix in prefixes:
            report, = [line for line in lines[start:end] if line.startswith(prefix)]
            stats.update({k: int(v) if v.isdigit() else v for k, v in
                          re.findall(r'(\w+)=([\w-]+)', report.decode('ascii'))})
        if (stats['reason'], stats['status'], stats['code'], stats['remaining']) != ('ok', 0, 0, 0) or not (
                0 < stats['peak'] <= stats['charged'] <= 256 and stats['steps'] > 0 and
                stats['mapped'] > ((3 if swap else 8) << 20) and
                0 < stats['fetched'] + stats['metadata'] < 128 << 10):
            raise ValueError(f'M20 execution or page budget mismatch for {name}')
        if name == LARGE:
            if stats['files'] <= receipt['size'] or (stats['libs'], stats['binds'], stats['applied']) != (1, 2, 2):
                raise ValueError('M20 Mac dylib was not paged and bound')
        elif ((stats['libs'], stats['binds'], stats['rebases'], stats['lazy'], stats['resolved']) !=
              (4, 4, 1, 1, 1) or stats['evicted'] <= (768 if swap else 2048) or
              stats['restored'] <= (256 if swap else 1024) or stats['applied'] <= 5):
            raise ValueError('M20 expected dirty restores, lazy resolution and clean replay')
        if swap and not (stats['quota_pages'] == 1024 and 0 < stats['peak_slots'] <= 1024 and
                         stats['reads'] > 256 and stats['writes'] > 256 and
                         stats['error'] == stats['remaining_slots'] == 0):
            raise ValueError('M20 K11 disk round trip or cleanup failed')
        results[name] = stats
    return dict(architecture='x86_64', launcher='--demand 1 --dylib', mac=receipt, sha256=expected, cases=results)
