# SPDX-License-Identifier: GPL-3.0-only
"""Capture a Mac model-tree bitmap and verify both Ryzova replays."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m29_probe.m')
OUTPUT = (bytes(8) + bytes.fromhex('000000ff')*4 + bytes(8))*4
OPTS = '--demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation'


def verify(arch, directory, proof):
    app = (directory/'layer29').read_bytes()
    data = (directory/'layer29.bin').read_bytes()
    if not (32 < len(app) < 1 << 20 and
            struct.unpack_from('<II4xI',app) == (0xfeedfacf, CPUS[arch], 2) and
            all(tag in app for tag in (b'QuartzCore.framework/', b'_OBJC_CLASS_$_CALayer',
                b'_OBJC_CLASS_$_CABasicAnimation', b'renderInContext:', b'addAnimation:forKey:'))):
        raise ValueError(f'{arch} M29 image')
    if data != OUTPUT or proof != dict(image=digest(app), source=digest(SOURCE.read_bytes()),
                                       bitmap=digest(OUTPUT), code=0, stderr=''):
        raise ValueError(f'{arch} M29 model render mismatch')
    return app


def capture(arch, out):
    path = (out/'layer29').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fblocks',
                    '-fno-objc-arc', '-fno-objc-exceptions', '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-framework', 'Foundation', '-framework', 'CoreGraphics',
                    '-framework', 'QuartzCore', '-lobjc', '-o', path], check=True, timeout=60)
    with tempfile.TemporaryDirectory() as temp:
        p = subprocess.run([path], cwd=temp, input=b'', capture_output=True, timeout=15)
    (out/'layer29.bin').write_bytes(p.stdout)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()),
                 bitmap=digest(p.stdout), code=p.returncode, stderr=p.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    hashes = {}
    commands.append(f'f29=($m {OPTS})')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_animation'])
        name = 'layer29-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        hashes[exe] = digest(data)
        marker = 'TOS1_M29_OK_'+name
        markers[len(commands)] = marker
        commands.append(f'if($f29 {exe} -- probe >{exe}.out >[2]/tmp/e29) echo {marker}; if not cat /tmp/e29')
        commands.append(f'cat /tmp/e29; sha1sum -2 256 {exe}.out')
        hashes[exe+'.out'] = digest(OUTPUT)
    return hashes


def check_stats(arch, stats):
    zeros = ('status','code','remaining','blocks_left','live_blocks','errors',
             'ports_left','pending','dropped','objects_left','queued','held','owned',
             'deferred','cg_live','cg_left','cg_depth','text_left','ca_depth','ca_live','ca_windows')
    if (stats['reason'] != 'ok' or any(stats[k] for k in zeros) or stats['cpu'] != arch
            or not 0 < stats['peak'] <= stats['charged'] <= 256 or stats['output'] != len(OUTPUT)
            or stats['ca_commits'] != 1 or stats['ca_layers'] != 2 or stats['ca_renders'] != 1
            or stats['ca_tracks'] != 1 or stats['ca_samples'] or stats['ca_presents']
            or stats['ca_changed'] != 16 or stats['ca_rows'] != 4):
        raise ValueError(f'M29 execution mismatch for {arch}')


def guest_receipt(run, hashes, digest_line):
    for path, value in hashes.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M29 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for arch in CPUS:
        name = 'layer29-'+arch
        marker = ('TOS1_M29_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M29 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i,line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(hashes[path].encode())]
        stats = {}
        for key in ('M29_ANIMATION','M28_TEXT','M27_GRAPHICS','M26_FOUNDATION','M25_DISPATCH',
                    'M24_MACH','M24_XPC','M23_VFS','M22_POSIX','M21_RUN','M20_LINK','M20_IO','M20_PAGES'):
            row, = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            for k,v in re.findall(r'(\w+)=([\w-]+)',row.decode('ascii')):
                if k in stats:
                    raise ValueError(f'M29 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        check_stats(arch, stats)
        results[name] = stats
    return dict(sha256=hashes, cases=results)
