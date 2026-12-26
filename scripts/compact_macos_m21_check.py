# SPDX-License-Identifier: GPL-3.0-only
"""Build and replay linked, file-backed Objective-C probes for both CPUs."""
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from compact_macos_m14_dyld import digest, LIBRARY, OUTPUT
from compact_macos_m15_objc import OUTPUT as METHODS

SOURCE = Path(__file__).with_name('compact_macos_m21_probe.m')
NAME = 'm21-large'
CPUS = {'arm64': 0x0100000c, 'x86_64': 0x01000007}


def verify(arch, directory, receipt):
    image = (directory/NAME).read_bytes()
    if (not (8 << 20) < len(image) < (9 << 20) or
            struct.unpack_from('<II4xI', image) != (0xfeedfacf, CPUS[arch], 2) or
            b'__objc_classlist' not in image or b'@rpath/libRyzova14.dylib' not in image or
            receipt != dict(executable=digest(image), library=digest((directory/LIBRARY).read_bytes()),
                            source=digest(SOURCE.read_bytes()), size=len(image), exit_code=0,
                            stdout_hex=OUTPUT.hex(), stderr_hex='')):
        raise ValueError(f'{arch} M21 Mac reference mismatch')
    return image


def capture(arch, out):
    lib, exe = (out/LIBRARY).resolve(), (out/NAME).resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-Os', '-fno-builtin',
                    '-fno-objc-arc', '-fno-objc-exceptions', '-fno-stack-protector',
                    '-Wall', '-Wextra', '-Werror', SOURCE, lib, '-lobjc',
                    '-Wl,-rpath,@loader_path', '-o', exe], check=True, timeout=60)
    run = subprocess.run([exe], input=b'', capture_output=True, timeout=10)
    receipt = dict(executable=digest(exe.read_bytes()), library=digest(lib.read_bytes()),
                   source=digest(SOURCE.read_bytes()), size=exe.stat().st_size, exit_code=run.returncode,
                   stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    verify(arch, out, receipt)
    return receipt


def guest_checks(commands, markers, output, url, references):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
    from test_tos1_m21_paged import pressure_pair
    expected, cases = {}, {}

    def fetch(name, data):
        (output/name).write_bytes(data)
        path = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        expected[path] = digest(data)
        return path

    def launch(key, arch, args, stdout):
        prefix = '/tmp/'+key
        marker = 'TOS1_M21_OK_'+key
        markers[len(commands)] = marker
        command = f'$m --demand 1 {args} >{prefix}.out >[2]{prefix}.err'
        commands.append(f'if({command}) echo {marker}; if not cat {prefix}.err')
        commands.append(f'cat {prefix}.err; sha1sum -2 256 {prefix}.out')
        expected[prefix+'.out'] = digest(stdout)
        cases[key] = arch

    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        proof = ref['paged_objc']
        image = verify(arch, directory, proof)
        app = fetch('large21-'+arch, image)
        lib = '/tmp/d14-'+arch+'.lib'
        method = '/tmp/oc15-'+arch
        expected[lib] = proof['library']
        expected[method] = ref['objc_probe']['executable']
        launch('linked21-'+arch, arch, f'--objc --dylib {lib} {app}', OUTPUT)
        launch('methods21-'+arch, arch, '--objc '+method, METHODS)
    app, lib = pressure_pair()
    target = fetch('pressure21', app)
    library = fetch('pressure21.lib', lib)
    launch('swap21-arm64', 'arm64', f'--swap 4 --objc --dylib {library} {target}', b'')
    return expected, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M21 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M21_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M21 missing or duplicate {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        swap = name.startswith('swap21')
        for key in ['M21_RUN', 'M20_LINK', 'M20_IO', 'M20_PAGES', 'K11_SWAP']:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if key == 'K11_SWAP' and not swap and not rows:
                continue
            if len(rows) != 1 or (key == 'K11_SWAP' and not swap):
                raise ValueError(f'M21 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                stats[k] = int(v) if v.isdigit() else v
        if (stats['cpu'] != arch or stats['page'] != (16384 if arch == 'arm64' else 4096)
                or stats['reason'] != 'ok' or stats['objc'] != 1 or not stats['messages']
                or stats['remaining'] or stats['status'] or stats['code']
                or not 0 < stats['peak'] <= stats['charged'] <= 256):
            raise ValueError(f'M21 execution mismatch for {name}')
        if name.startswith('methods21'):
            if stats['classes'] != 2 or stats['messages'] < 8:
                raise ValueError('M21 method coverage')
        elif stats['mapped'] <= 8 << 20 or stats['libs'] != 1 or not (
                0 < stats['fetched']+stats['metadata'] < 256 << 10):
            raise ValueError('M21 image budget')
        elif swap:
            if (not stats['writes'] or not stats['reads'] or stats['remaining_slots']
                    or stats['error'] or stats['messages'] != 2):
                raise ValueError('M21 swap or private IMP mismatch')
        elif stats['classes'] != 1 or stats['files'] <= 8 << 20:
            raise ValueError('M21 linked class coverage')
        results[name] = stats
    return dict(sha256=expected, cases=results)
