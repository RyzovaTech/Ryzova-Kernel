# SPDX-License-Identifier: GPL-3.0-only
"""Build and check the freestanding Objective-C reference on each Mac."""
import hashlib
from pathlib import Path
import struct
import subprocess

NAME = 'objc-probe'
SOURCE = Path(__file__).with_name('compact_macos_m15_probe.m')
OUTPUT = b'Ryzova15\n'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(arch, directory, receipt):
    program = (directory/NAME).read_bytes()
    cpu = {'arm64': 0x0100000c, 'x86_64': 0x01000007}[arch]
    if (not 32 <= len(program) <= 4*1024*1024 or
            struct.unpack_from('<II4xI', program) != (0xfeedfacf, cpu, 2) or
            b'/usr/lib/libobjc.A.dylib\0' not in program or
            b'__objc_classlist' not in program or
            receipt != dict(executable=digest(program), source=digest(SOURCE.read_bytes()),
                            exit_code=0, stdout_hex=OUTPUT.hex(), stderr_hex='')):
        raise ValueError(f'{arch}: Objective-C probe or result differs {receipt}')
    return program


def capture(arch, directory):
    exe = (directory/NAME).resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-Os',
                    '-fno-builtin', '-fno-objc-arc', '-fno-objc-exceptions',
                    '-fno-stack-protector', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-lobjc', '-o', exe], check=True, timeout=60)
    run = subprocess.run([exe], input=b'', capture_output=True, timeout=10)
    receipt = dict(executable=digest(exe.read_bytes()), source=digest(SOURCE.read_bytes()),
                   exit_code=run.returncode, stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    verify(arch, directory, receipt)
    return receipt


def guest_checks(commands, markers, output, url, references, receipts):
    for arch, receipt in receipts.items():
        name = f'oc15-{arch}'
        (output/name).write_bytes(verify(arch, references/f'macos-m8-jq-{arch}', receipt))
        prefix = '/tmp/'+name
        commands.append(f'hget {url}/{name} >{prefix} && sha1sum -2 256 {prefix}')
        marker = 'TOS1_M15_OK_'+arch
        markers[len(commands)] = marker
        launch = f'$m --objc {prefix} -- probe >{prefix}.out >[2]{prefix}.err'
        commands.append(f'if({launch}) echo {marker}; if not cat {prefix}.err')
        commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')


def guest_receipt(run, receipts, digest_line):
    if set(receipts) != {'x86_64', 'arm64'}:
        raise ValueError('expected both Objective-C references')
    for arch, receipt in receipts.items():
        prefix = f'/tmp/oc15-{arch}'
        if run.splitlines().count(('TOS1_M15_OK_'+arch).encode()) != 1:
            raise ValueError(f'{arch}: missing or repeated guest Objective-C result')
        for suffix, expected in (('', receipt['executable']), ('.out', digest(OUTPUT)),
                                 ('.err', digest(b''))):
            if digest_line(run, prefix+suffix) != expected:
                raise ValueError(f'{arch}: guest Objective-C digest mismatch for {prefix+suffix}')
    return dict(architectures=receipts, launcher='--objc')
