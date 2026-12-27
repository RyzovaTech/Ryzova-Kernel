# SPDX-License-Identifier: GPL-3.0-only
"""Build four small, offline workloads for the same source-built pc64 guest."""
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
from phase9_process import FLAGS
from compact_windows_w24_outputs import EXPECTED, fixture
from test_tos1_m26_foundation import Kit, DATA, UTF8, save, load


def foundation():
    # A supplementary character occupies two UTF-16 code units. Verify
    # the count in the guest and check the exact UTF-8 bytes outside it.
    text = 'මල🚀'.encode()
    app = save(Kit(text+b'\0length\0').call('CFStringCreateWithCString', 0, DATA, UTF8))
    app.call('CFStringGetLength', None).check(4)
    app.call('sel_registerName', DATA+len(text)+1)
    app.code.extend(b'\x4c\x89\xe7\x48\x89\xc6')  # Receiver in R12, selector in RAX.
    app.call('objc_msgSend').check(4)
    load(app).call('CFStringGetCString', None, DATA+64, len(text)+1, UTF8).check(1)
    app.call('write', 1, DATA+64, len(text))
    load(app).call('CFRelease', None)
    return app.image(), text


def build(archive):
    with tempfile.TemporaryDirectory() as temp, tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as out:
        work = Path(temp)
        subprocess.run(['cc', *FLAGS, 'tests/fixtures/compact_process_start.S',
                        'tests/fixtures/tos1_l20_store.c', '-o', work/'store20'],
                       cwd=ROOT, check=True)
        out.add(work/'store20', 'store20')
        program, output = foundation()
        for name, data in [('write24.exe', fixture()), ('expected24', EXPECTED),
                           ('cf26', program), ('expected26', output)]:
            (work/name).write_bytes(data)
            out.add(work/name, name)
        # Keep the H20 lab and its two relative build dependencies private
        # to /tmp. Never install the broker or enable a raw USB profile.
        paths = subprocess.check_output(['git', 'ls-files', 'examples/driver-sandbox',
                                         'sys/src/cmd/nusb/lib', 'sys/src/9/port/ryzovadrvmatch.*'],
                                        cwd=ROOT, text=True).splitlines()
        for path in map(Path, paths):
            if path.name == 'mkfile' or path.suffix in ('.c', '.h'):
                out.add(ROOT/path, str(path), recursive=False)


if __name__ == '__main__':
    build(sys.argv[1])
