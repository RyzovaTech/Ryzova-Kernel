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
