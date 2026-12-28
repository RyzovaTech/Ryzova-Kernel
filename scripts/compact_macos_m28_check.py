# SPDX-License-Identifier: GPL-3.0-only
"""Compare real Mac glyph IDs, advancements and interior bitmap samples."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS
from compact_macos_m28_font import face

SOURCE = Path(__file__).with_name('compact_macos_m28_probe.c')
CASES = ('glyphs','line')


def expected(name):
    prefix = struct.pack('<3H6d',2,3,4,24,0,12,0,24,0) if name=='glyphs' else b''
    return prefix+b''.join(bytes([0,0,0,255*int(bit)]) for bit in '010111010110')


def verify(arch,directory,proof):
    app = (directory/'text28').read_bytes()
    if (not 32<len(app)<1<<20 or struct.unpack_from('<II4xI',app)!=(0xfeedfacf,CPUS[arch],2)
            or not all(tag in app for tag in (b'CoreText.framework/',b'_CTLineDraw',b'_CTFontDrawGlyphs',face()))
            or proof['image']!=digest(app) or proof['font']!=digest(face())
            or proof['source']!=digest(SOURCE.read_bytes())):
        raise ValueError(f'{arch} M28 image')
    for name in CASES:
        data = (directory/(name+'28.bin')).read_bytes()
        if data!=expected(name) or proof['cases'][name]!=dict(sha256=digest(data),code=0,stderr=''):
            raise ValueError(f'{arch} M28 {name} mismatch {data.hex()}')
    return app


def capture(arch,out):
    path = (out/'text28').resolve()
    with tempfile.TemporaryDirectory() as temp:
        (Path(temp)/'m28_face.h').write_text('static const unsigned char face[]={' +
                                           ','.join(map(str,face()))+'};\n')
        subprocess.run(['clang','-arch',arch,'-mmacosx-version-min=13.0','-O0','-fno-modules',
                        '-fno-builtin','-fno-stack-protector','-U_FORTIFY_SOURCE','-D_FORTIFY_SOURCE=0',
                        '-Wall','-Wextra','-Werror','-I',temp,SOURCE,'-framework','CoreText',
                        '-framework','CoreGraphics','-framework','CoreFoundation','-o',path],
                       check=True,timeout=60)
        proof = dict(image=digest(path.read_bytes()),font=digest(face()),
                     source=digest(SOURCE.read_bytes()),cases={})
        for name in CASES:
            p = subprocess.run([path,name],cwd=temp,input=b'',capture_output=True,timeout=15)
            (out/(name+'28.bin')).write_bytes(p.stdout)
            proof['cases'][name] = dict(code=p.returncode,sha256=digest(p.stdout),stderr=p.stderr.hex())
    verify(arch,out,proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    hashes, cases = {}, {}
    commands.append('f28=($m --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text)')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['paged_text'])
        name = 'text28-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        hashes[exe] = digest(data)
        for key in CASES:
            stdout = expected(key)
            name = key+'28-'+arch
            path = '/tmp/'+name
            marker = 'TOS1_M28_OK_'+name
            markers[len(commands)] = marker
            launch = f'$f28 {exe} -- probe {key} >{path}.out >[2]/tmp/e28'
            commands.append(f'if({launch}) echo {marker}; if not cat /tmp/e28')
            commands.append(f'cat /tmp/e28; sha1sum -2 256 {path}.out')
            hashes[path+'.out'] = digest(stdout)
            cases[name] = arch
    return hashes, cases


def guest_receipt(run, checks, digest_line):
    hashes, cases = checks
    for path, value in hashes.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M28 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M28_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M28 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(hashes[path].encode())]
        stats = {}
        keys = ['M28_TEXT', 'M27_GRAPHICS', 'M26_FOUNDATION', 'M25_DISPATCH', 'M24_MACH', 'M24_XPC', 'M23_VFS', 'M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES']
        keys.append('M21_RUN')
        for key in keys:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if len(rows) != 1:
                raise ValueError(f'M28 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M28 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        which = name.split('28-')[0]
        zeros = ('status','code','remaining','blocks_left','live_blocks','errors',
                 'ports_left','pending','dropped','objects_left','queued','held','owned',
                 'deferred','cg_live','cg_left','cg_depth','text_missing','text_left')
        if (stats['reason'] != 'ok' or any(stats[k] for k in zeros)
                or not 0 < stats['peak'] <= stats['charged'] <= 256
                or stats['cpu'] != arch or stats['frameworks'] != 3
                or not 0 < stats['cg_bytes'] <= 16*1024*1024
                or not 0 < stats['cg_work'] <= 64*1024*1024
                or not 0 < stats['text_work'] <= 16*1024*1024
                or not 0 < stats['text_bytes'] <= 8*1024*1024
                or stats['text_files'] != 1 or stats['text_fonts'] != 1
                or stats['text_lines'] != int(which=='line')
                or stats['text_mapped'] != 3 or stats['text_drawn'] != 3
                or stats['text_contours'] != 4 or stats['draws'] != 3
                or stats['cg_calls'] != 6 or stats['text_calls'] != (15 if which=='line' else 10)
                or stats['cf_calls'] != (10 if which=='line' else 1)
                or stats['pixels'] != 704 or stats['output'] != len(expected(which))):
            raise ValueError(f'M28 execution mismatch for {name}')
        results[name] = stats
    return dict(sha256=hashes, cases=results)
