# SPDX-License-Identifier: GPL-3.0-only
"""Replay a local Mach/XPC workload and a guest-only interprocess broker workload."""
import json
from pathlib import Path
import re
import struct
import subprocess

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m24_probe.c')
OUTPUT = {'local': b'Mach+XPC\n', 'broker': b'RyzovaIPC\n'}


def verify(arch, directory, proof):
    image = (directory/'ipc24').read_bytes()
    if not (32 < len(image) < 1 << 20 and
            struct.unpack_from('<II4xI', image) == (0xfeedfacf, CPUS[arch], 2)):
        raise ValueError(f'{arch} M24 image')
    if (not all(key in image for key in (b'_mach_msg', b'_mach_port_allocate',
            b'_xpc_dictionary_create', b'_xpc_connection_send_message_with_reply_sync',
            b'_bootstrap_look_up', b'_posix_spawn')) or
            proof != dict(image=digest(image), source=digest(SOURCE.read_bytes()),
                          local=dict(code=0, stdout=OUTPUT['local'].hex(), stderr=''))):
        raise ValueError(f'{arch} M24 reference')
    return image


def capture(arch, out):
    path = (out/'ipc24').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    '-Wno-deprecated-declarations', SOURCE, '-o', path], check=True, timeout=60)
    run = subprocess.run([path, 'local'], input=b'', capture_output=True, timeout=10)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()),
                 local=dict(code=run.returncode, stdout=run.stdout.hex(), stderr=run.stderr.hex()))
    if run.returncode or run.stderr:
        raise ValueError(f'{arch} M24 local probe failed: {proof["local"]}')
    verify(arch, out, proof)
    return proof


def guest_checks(commands, markers, output, url, references):
    expected, cases = {}, {}
    commands.append('i24=($m --demand 1 --posix --vfs --ipc --child peer)')
    for arch in CPUS:
        directory = references/f'macos-m8-jq-{arch}'
        ref = json.loads((directory/'reference.json').read_text())
        data = verify(arch, directory, ref['ipc_probe'])
        name = 'ipc24-'+arch
        (output/name).write_bytes(data)
        exe = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{exe} && sha1sum -2 256 {exe}')
        expected[exe] = digest(data)
        for key, stdout in OUTPUT.items():
            name = key+'24-'+arch
            path = '/tmp/'+name
            marker = 'TOS1_M24_OK_'+name
            markers[len(commands)] = marker
            launch = f'$i24 {exe} {exe} -- probe {key} >{path}.out >[2]/tmp/e24'
            commands.append(f'if({launch}) echo {marker}; if not cat /tmp/e24')
            commands.append(f'cat /tmp/e24; sha1sum -2 256 {path}.out')
            expected[path+'.out'] = digest(stdout)
            cases[name] = arch
    return expected, cases


def guest_receipt(run, checks, digest_line):
    expected, cases = checks
    for path, value in expected.items():
        if digest_line(run, path) != value:
            raise ValueError(f'M24 digest mismatch for {path}')
    lines = run.splitlines()
    results = {}
    for name, arch in cases.items():
        marker = ('TOS1_M24_OK_'+name).encode()
        if lines.count(marker) != 1:
            raise ValueError(f'M24 marker mismatch for {name}')
        start = lines.index(marker)+1
        path = '/tmp/'+name+'.out'
        end, = [i for i, line in enumerate(lines) if line.endswith(path.encode()) and
                line.startswith(expected[path].encode())]
        stats = {}
        keys = ['M24_MACH', 'M24_XPC', 'M23_VFS', 'M22_POSIX', 'M20_LINK', 'M20_IO', 'M20_PAGES']
        if arch == 'arm64':
            keys.append('M21_RUN')
        for key in keys:
            rows = [line for line in lines[start:end] if line.startswith((key+' ').encode())]
            if len(rows) != 1:
                raise ValueError(f'M24 unexpected {key} count')
            for k, v in re.findall(r'(\w+)=([\w-]+)', rows[0].decode('ascii')):
                if k in stats:
                    raise ValueError(f'M24 repeated field {k}')
                stats[k] = int(v) if v.isdigit() else v
        broker = name.startswith('broker')
        zeros = ('status', 'code', 'remaining', 'blocks_left', 'live_blocks', 'errors',
                 'ports_left', 'pending', 'dropped', 'objects_left', 'reclaimed')
        if (stats['reason'] != 'ok' or any(stats[k] for k in zeros)
                or not 0 < stats['peak'] <= stats['charged'] <= 256
                or stats.get('cpu', 'x86_64') != arch or not stats['services']
                or stats['sent'] != stats['received'] or stats['sent'] != (1 if broker else 2)
                or stats['ports_peak'] != (1 if broker else 2) or stats['queue_peak'] != 1
                or stats['lookups'] != int(broker) or stats['replies'] != 2*broker
                or stats['requests'] != stats['replies'] or not stats['objects_peak']
                or stats['spawned'] != int(broker) or stats['waited'] != int(broker)
                or not (0 < stats['child_peak'] <= 256 if broker else stats['child_peak'] == 0)):
            raise ValueError(f'M24 execution mismatch for {name}')
        results[name] = stats
    return dict(sha256=expected, cases=results)
