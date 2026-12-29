# SPDX-License-Identifier: GPL-3.0-only
"""Capture a Mac NSView geometry sample and verify both Ryzova replays."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m30_probe.m')
OUTPUT = struct.pack('<6d', 8, 6, 36, 12, 2, 2)
OPTS = '--demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation --appkit'


def verify(arch, directory, proof):
    app = (directory/'view30').read_bytes()
    data = (directory/'view30.bin').read_bytes()
    if not (32 < len(app) < 1 << 20 and
            struct.unpack_from('<II4xI',app) == (0xfeedfacf, CPUS[arch], 2) and
            all(tag in app for tag in (b'AppKit.framework/', b'_OBJC_CLASS_$_NSView',
                b'initWithFrame:', b'addSubview:', b'hitTest:', b'convertPoint:fromView:'))):
        raise ValueError(f'{arch} M30 image')
    if data != OUTPUT or proof != dict(image=digest(app), source=digest(SOURCE.read_bytes()),
                                       geometry=digest(OUTPUT), code=0, stderr=''):
        raise ValueError(f'{arch} M30 view geometry mismatch')
    return app


def capture(arch, out):
    path = (out/'view30').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fblocks',
                    '-fno-objc-arc', '-fno-objc-exceptions', '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-framework', 'Foundation', '-framework', 'AppKit', '-lobjc', '-o', path], check=True, timeout=60)
    with tempfile.TemporaryDirectory() as temp:
        p = subprocess.run([path], cwd=temp, input=b'', capture_output=True, timeout=15)
    (out/'view30.bin').write_bytes(p.stdout)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()),
                 geometry=digest(p.stdout), code=p.returncode, stderr=p.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    hashes = {}
    commands.append(f'f30=($m {OPTS})')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_appkit'])
        name = 'view30-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        hashes[exe] = digest(data)
        marker = 'TOS1_M30_OK_'+name
        markers[len(commands)] = marker
        commands.append(f'if($f30 {exe} -- probe >{exe}.out >[2]/tmp/e30) echo {marker}; if not cat /tmp/e30')
        commands.append(f'cat /tmp/e30; sha1sum -2 256 {exe}.out')
        hashes[exe+'.out'] = digest(OUTPUT)
    return hashes


def check_stats(arch, stats):
    zeros = ('status','code','remaining','blocks_left','live_blocks','errors',
             'ports_left','pending','dropped','objects_left','queued','held','owned',
             'deferred','cg_live','cg_left','cg_depth','text_left','ca_depth','ca_live','ca_windows','ui_views','ui_windows','ui_pending','ui_events','ui_paints')
    if (stats['reason'] != 'ok' or any(stats[k] for k in zeros) or stats['cpu'] != arch
            or not 0 < stats['peak'] <= stats['charged'] <= 256 or stats['output'] != len(OUTPUT)
            or stats['ca_layers'] != 2 or stats['ui_peak'] != 2 or stats['ui_layout'] != 4
            or stats['ui_calls'] < 10):
        raise ValueError(f'M30 execution mismatch for {arch}')


def guest_receipt(run, hashes, digest_line):
    for path, value in hashes.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M30 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for arch in CPUS:
        name = 'view30-'+arch
        marker = ('TOS1_M30_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M30 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i,line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(hashes[path].encode())]
        stats = {}
        for key in ('M30_APPKIT','M29_ANIMATION','M28_TEXT','M27_GRAPHICS','M26_FOUNDATION','M25_DISPATCH',
                    'M24_MACH','M24_XPC','M23_VFS','M22_POSIX','M21_RUN','M20_LINK','M20_IO','M20_PAGES'):
            row, = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            for k,v in re.findall(r'(\w+)=([\w-]+)',row.decode('ascii')):
                if k in stats:
                    raise ValueError(f'M30 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        check_stats(arch, stats)
        results[name] = stats
    return dict(sha256=hashes, cases=results)
