# SPDX-License-Identifier: GPL-3.0-only
"""Source-built guest checks. Use the same Mach-O filter bytes as the host tests."""
import hashlib
from pathlib import Path
import struct
import sys


def guest_checks(commands, markers, output, url):
    # Fixture generators are test-only. Import here, never on the Mac runners
    # (their sparse checkouts contain scripts but no tests).
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
    from test_tos1_m19_foundations import filter_pair
    expected = {}
    for arch in ('x86_64', 'arm64'):
        name = 'filter19-'+arch
        app, library = filter_pair(arch == 'arm64')
        prefix = '/tmp/'+name
        for suffix, data in (('', app), ('.lib', library), ('.in', struct.pack('<I', 41))):
            (output/(name+suffix)).write_bytes(data)
            target = prefix+suffix
            commands.append(f'hget {url}/{name}{suffix} >{target} && sha1sum -2 256 {target}')
            expected[target] = hashlib.sha256(data).hexdigest()
        marker = 'TOS1_M19_OK_'+arch
        markers[len(commands)] = marker
        launch = (f'$m --objc --dylib {prefix}.lib --stdin {prefix} -- filter '
                  f'<{prefix}.in >{prefix}.out >[2]{prefix}.err')
        commands.append(f'if({launch}) echo {marker}; if not cat {prefix}.err')
        commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
        expected[prefix+'.out'] = hashlib.sha256(struct.pack('<I', 42)).hexdigest()
        expected[prefix+'.err'] = hashlib.sha256(b'').hexdigest()
    return expected


def guest_receipt(run, expected, digest_line):
    for arch in ('x86_64', 'arm64'):
        if run.splitlines().count(('TOS1_M19_OK_'+arch).encode()) != 1:
            raise ValueError(f'{arch}: expected one successful M19 filter')
        for suffix in ('', '.lib', '.in', '.out', '.err'):
            path = '/tmp/filter19-'+arch+suffix
            if path not in expected or digest_line(run, path) != expected[path]:
                raise ValueError(f'{arch}: M19 digest mismatch for {path}')
    return dict(sha256=expected, launcher='--objc --dylib FILE --stdin',
                input_u32=41, output_u32=42, synthetic=True)
