# SPDX-License-Identifier: GPL-3.0-only
"""Compile the same Foundation program on each Mac and verify native guest results."""
from pathlib import Path
import struct
import subprocess
import tempfile

from compact_macos_m14_dyld import digest
from compact_macos_m21_check import CPUS

SOURCE = Path(__file__).with_name('compact_macos_m26_probe.m')
OUTPUT = {'bridge': b'CF+Foundation\n', 'plist': b'BinaryPlist\n'}


def verify(arch, directory, proof):
    image = (directory/'foundation26').read_bytes()
    expected = {k: dict(code=0, stdout=v.hex(), stderr='') for k, v in OUTPUT.items()}
    if not (32 < len(image) < 1 << 20 and
            struct.unpack_from('<II4xI', image) == (0xfeedfacf, CPUS[arch], 2)):
        raise ValueError(f'{arch} M26 image')
    if (not all(key in image for key in (b'Foundation.framework/', b'CoreFoundation.framework/',
            b'_objc_msgSend', b'_CFStringCreateWithCString', b'_CFPropertyListCreateWithData',
            b'_OBJC_CLASS_$_NSPropertyListSerialization')) or
            proof != dict(image=digest(image), source=digest(SOURCE.read_bytes()), cases=expected)):
        raise ValueError(f'{arch} M26 reference')
    return image


def capture(arch, out):
    path = (out/'foundation26').resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-O0', '-fblocks',
                    '-fno-objc-arc', '-fno-objc-exceptions', '-fno-modules',
                    '-fno-builtin', '-fno-stack-protector', '-U_FORTIFY_SOURCE',
                    '-D_FORTIFY_SOURCE=0', '-Wall', '-Wextra', '-Werror',
                    SOURCE, '-framework', 'Foundation', '-framework',
                    'CoreFoundation', '-lobjc', '-o', path], check=True, timeout=60)
    proof = dict(image=digest(path.read_bytes()), source=digest(SOURCE.read_bytes()), cases={})
    for key in OUTPUT:
        with tempfile.TemporaryDirectory() as work:
            run = subprocess.run([path, key], cwd=work, input=b'', capture_output=True, timeout=15)
        proof['cases'][key] = dict(code=run.returncode, stdout=run.stdout.hex(), stderr=run.stderr.hex())
    verify(arch, out, proof)
    return proof
