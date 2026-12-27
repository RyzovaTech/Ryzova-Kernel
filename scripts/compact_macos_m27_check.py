# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check two complete RGBA buffers and stable interior vector samples."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m27_probe.c')
CASES = ('bitmap', 'paths', 'image')


def expected(name):
    if name == 'paths':
        colors = dict(k='000000ff', w='ffffffff', r='ff0000ff', g='00ff00ff', y='ffff00ff')
        return bytes.fromhex(''.join(colors[c] for c in 'kwkw'+'rkrk'+'gkky'+'ykkk'))
    def pixel(x, y):
        if name == 'image':
            return 'ff00ffff' if 6 <= x < 14 and 2 <= y < 16 else '00ffffff'
        if 1 <= x < 5 and 20 <= y < 23:
            return '00000000'
        if x >= 25 and y < 4:
            return '00ff00ff'
        if 8 <= x < 20 and 4 <= y < 16:
            return '80007fff'
        return '0000ffff'
    return bytes.fromhex(''.join(pixel(x, y) for y in reversed(range(24)) for x in range(32)))


def verify(arch, directory, proof):
    image = (directory/'graphics27').read_bytes()
    if not (32 < len(image) < 1 << 20 and
            struct.unpack_from('<II4xI', image) == (0xfeedfacf, CPUS[arch], 2)
            and all(s in image for s in (b'CoreGraphics.framework/', b'_CGBitmapContextCreate',
                                         b'_CGContextDrawImage', b'_CGContextAddCurveToPoint'))
            and proof['source'] == digest(SOURCE.read_bytes()) and proof['image'] == digest(image)):
        raise ValueError(f'{arch} M27 image')
    for name in CASES:
        data = (directory/(name+'27.rgba')).read_bytes()
        if data != expected(name) or (
                proof['cases'][name] != dict(code=0, sha256=digest(data), stderr='')):
            raise ValueError(f'{arch} M27 {name} pixels')
    return image


def capture(arch, out):
    path = (out/'graphics27').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror', SOURCE,
                    '-framework', 'CoreGraphics', '-framework', 'CoreFoundation',
                    '-o', path], check=True, timeout=60)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()), cases={})
    for name in CASES:
        with tempfile.TemporaryDirectory() as work:
            run = subprocess.run([path, name], cwd=work, input=b'', capture_output=True, timeout=15)
        (out/(name+'27.rgba')).write_bytes(run.stdout)
        proof['cases'][name] = dict(code=run.returncode, sha256=digest(run.stdout), stderr=run.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    hashes, cases = {}, {}
    commands.append('f27=($m --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics)')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_graphics'])
        name = 'graphics27-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        hashes[exe] = digest(data)
        for key in CASES:
            stdout = expected(key)
            name = key+'27-'+arch
            path = '/tmp/'+name
            marker = 'TOS1_M27_OK_'+name
            markers[len(commands)] = marker
            launch = f'$f27 {exe} -- probe {key} >{path}.out >[2]/tmp/e27'
            commands.append(f'if({launch}) echo {marker}; if not cat /tmp/e27')
            commands.append(f'cat /tmp/e27; sha1sum -2 256 {path}.out')
            hashes[path+'.out'] = digest(stdout)
            cases[name] = arch
    return hashes, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M27 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M27_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M27 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        keys = ['M27_GRAPHICS', 'M26_FOUNDATION', 'M25_DISPATCH', 'M24_MACH', 'M24_XPC', 'M23_VFS', 'M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES']
        keys.append('M21_RUN')
        for key in keys:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if len(rows) != 1:
                raise ValueError(f'M27 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M27 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        which = name.split('27-')[0]
        counters = dict(bitmap=(4, 1, 1, 0, 0, 0, 952), paths=(5, 0, 0, 2, 0, 0, 1104),
                        image=(4, 0, 0, 0, 1, 1, 1180))
        selected = ('draws', 'clips', 'saves', 'curves', 'snapshots', 'blits', 'pixels')
        zeros = ('status', 'code', 'remaining', 'blocks_left', 'live_blocks', 'errors',
                 'ports_left', 'pending', 'dropped', 'objects_left', 'queued',
                 'held', 'owned', 'deferred', 'cg_live', 'cg_left', 'cg_depth')
        if (stats['reason'] != 'ok' or any(stats[k] for k in zeros)
                or not 0 < stats['peak'] <= stats['charged'] <= 256
                or stats['cpu'] != arch or stats['frameworks'] != 2
                or not 0 < stats['cg_bytes'] <= 16*1024*1024
                or not 0 < stats['cg_work'] <= 64*1024*1024
                or stats['cg_calls'] != dict(bitmap=20, paths=33, image=24)[which]
                or stats['cf_calls'] != (0 if which == 'paths' else 4)
                or stats['saves'] != stats['restores']
                or tuple(stats[k] for k in selected) != counters[which]
                or stats['output'] != (64 if which == 'paths' else 3072)):
            raise ValueError(f'M27 execution mismatch for {name}')
        results[name] = stats
    return dict(sha256=expected, cases=results)
