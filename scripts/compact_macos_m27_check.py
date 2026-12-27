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
        if len(data) != (64 if name == 'paths' else 3072) or len(set(data)) < 2 or (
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
