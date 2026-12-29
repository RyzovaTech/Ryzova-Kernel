# SPDX-License-Identifier: GPL-3.0-only
"""Capture a Mac local Quartz event sample and verify both Ryzova replays."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m31_probe.c')
OUTPUT = struct.pack('<4Q2d', 10, 12, 1<<17, 1, 17, 29)
OPTS = '--demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation --appkit --desktop'


def verify(arch, directory, proof):
    app = (directory/'event31').read_bytes()
    data = (directory/'event31.bin').read_bytes()
    if not (32 < len(app) < 1 << 20 and
            struct.unpack_from('<II4xI',app) == (0xfeedfacf, CPUS[arch], 2) and
            all(tag in app for tag in (b'CoreGraphics.framework/', b'_CGEventCreateKeyboardEvent',
                b'_CGEventCreateMouseEvent', b'_CGEventGetLocation', b'_CGEventGetIntegerValueField'))):
        raise ValueError(f'{arch} M31 image')
    if data != OUTPUT or proof != dict(image=digest(app), source=digest(SOURCE.read_bytes()),
                                       events=digest(OUTPUT), code=0, stderr=''):
        raise ValueError(f'{arch} M31 event mismatch')
    return app


def capture(arch, out):
    path = (out/'event31').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fblocks',
                    '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-framework', 'CoreFoundation', '-framework', 'CoreGraphics', '-o', path], check=True, timeout=60)
    with tempfile.TemporaryDirectory() as temp:
        p = subprocess.run([path], cwd=temp, input=b'', capture_output=True, timeout=15)
    (out/'event31.bin').write_bytes(p.stdout)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()),
                 events=digest(p.stdout), code=p.returncode, stderr=p.stderr.hex())
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    hashes = {}
    commands.append(f'f31=($m {OPTS})')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_desktop'])
        name = 'event31-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        hashes[exe] = digest(data)
        marker = 'TOS1_M31_OK_'+name
        markers[len(commands)] = marker
        commands.append(f'if($f31 {exe} -- probe >{exe}.out >[2]/tmp/e31) echo {marker}; if not cat /tmp/e31')
        commands.append(f'cat /tmp/e31; sha1sum -2 256 {exe}.out')
        hashes[exe+'.out'] = digest(OUTPUT)
    # The display fixture exercises the real renderer and a full mouse round-trip.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
    try:
        from test_tos1_m30_appkit import Desk
    finally:
        sys.path.pop(0)
    app = scene(Desk).image()
    for name,data in [('ws31',app),('ws31.keys',KEYS)]:
        (output/name).write_bytes(data)
        commands.append(f'hget {url}/{name} >/tmp/{name} && sha1sum -2 256 /tmp/{name}')
        hashes['/tmp/'+name] = digest(data)
    commands.append(f'w31=(/amd64/bin/ryzgui capture $m -G {OPTS})')
    markers[len(commands)] = 'TOS1_M31_CAPTURE_OK'
    commands.append('if($w31 /tmp/ws31 -- probe </tmp/ws31.keys >/tmp/ws31.ppm) echo TOS1_M31_CAPTURE_OK')
    commands.append('sha1sum -2 256 /tmp/ws31.ppm')
    hashes['/tmp/ws31.ppm'] = digest(frame(True))
    return hashes


def check_stats(arch, stats):
    zeros = ('status','code','remaining','blocks_left','live_blocks','errors',
             'ports_left','pending','dropped','objects_left','queued','held','owned',
             'deferred','cg_live','cg_left','cg_depth','text_left','ca_depth','ca_live','ca_windows','ui_views','ui_windows','ui_pending','ui_events','ui_paints','ws_frames','ws_events','ws_native','ws_packets','ws_bytes')
    if (stats['reason'] != 'ok' or any(stats[k] for k in zeros) or stats['cpu'] != arch
            or not 0 < stats['peak'] <= stats['charged'] <= 256 or stats['output'] != len(OUTPUT)
            or stats['ws_calls'] != 10):
        raise ValueError(f'M31 execution mismatch for {arch}')


def guest_receipt(run, hashes, digest_line):
    for path, value in hashes.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M31 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for arch in CPUS:
        name = 'event31-'+arch
        marker = ('TOS1_M31_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M31 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i,line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(hashes[path].encode())]
        stats = {}
        for key in ('M31_DESKTOP','M30_APPKIT','M29_ANIMATION','M28_TEXT','M27_GRAPHICS','M26_FOUNDATION','M25_DISPATCH',
                    'M24_MACH','M24_XPC','M23_VFS','M22_POSIX','M21_RUN','M20_LINK','M20_IO','M20_PAGES'):
            row, = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            for k,v in re.findall(r'(\w+)=([\w-]+)',row.decode('ascii')):
                if k in stats:
                    raise ValueError(f'M31 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        check_stats(arch, stats)
        results[name] = stats
    for line in (b'TOS1_M31_CAPTURE_OK', b'W10_CAPTURE frames=3 size=192x128'):
        if lines.count(line)!=1:
            raise ValueError('M31 native display receipt missing')
    return dict(sha256=hashes, cases=results, display=dict(frames=3, width=192, height=128))


# Column 10, row 16 on the W10 capture grid is inside red and outside blue.
KEYS = b'\x1b[<0;10;16M\x1b[<0;10;16m'


def scene(Desk):
    a = Desk(8192).app().call('ryz_ws_open',192,128,0x112233).check(1)
    a.window(1,2,(8,8,88,60)).nscolor(2,'red')
    a.window(3,4,(60,20,80,80)).nscolor(4,'blue')
    for t,ok in enumerate((1,1,0)):
        a.fp(t/10).call('ryz_ws_step').check(ok)
    return a.msg(1,'isKeyWindow').check(1).msg(3,'close').msg(1,'close').end()


def frame(front):
    rgb=bytearray(bytes.fromhex('112233')*(192*128))
    red=(8,8,88,60,bytes.fromhex('ff0000'))
    blue=(60,20,80,80,bytes.fromhex('0000ff'))
    for x,y,w,h,color in ((blue,red) if front else (red,blue)):
        for row in range(y,y+h):
            off=3*((127-row)*192+x)
            rgb[off:off+3*w]=color*w
    return b'P6\n192 128\n255\n'+rgb
