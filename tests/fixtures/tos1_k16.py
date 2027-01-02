# SPDX-License-Identifier: GPL-3.0-only
"""Build the K16 through K24 offline workloads for the same source-built pc64 guest."""
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
from phase9_process import FLAGS
from tos1_k19 import inputs as inputs19
from tos1_k20 import inputs as inputs20
from tos1_k21 import inputs as inputs21
from tos1_k22 import inputs as inputs22
from tos1_k23 import inputs as inputs23
from tos1_k24 import inputs as inputs24
from compact_windows_w24_outputs import EXPECTED, fixture
from compact_windows_w25_results import fixture as copy_client, OUT, ERR
from compact_windows_w26_views import fixture as mapped_editor, INPUT, EXPECTED as EDITED, PATCH
from test_tos1_m27_graphics import Canvas, Graphics
from test_tos1_m22_posix import Client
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


def bitmap():
    # Two rows with four bytes of padding each. Clear the upper row and
    # paint the lower row red. Compare against bytes derived independently.
    app = Canvas(bytes(2048)+b'x'*24).start(2, 2, 12).paint(1, 0, 0, 1)
    app.rect('FillRect', 0, 0, 2, 1).rect('ClearRect', 0, 1, 2, 1)
    return app.finish(24).image(), bytes(8)+b'xxxx'+bytes.fromhex('ff0000ff')*2+b'xxxx'


def profile_reader():
    # Require one literal argument and a separately granted file.
    app = Client(b'frame\0').call('_NSGetArgc')
    app.code.extend(b'\x8b\x00')
    app.check(2).call('open', DATA, 0).check(3)
    app.call('read', 3, DATA+64, 24).check(24).call('close', 3).check(0)
    return app.call('write', 1, DATA+64, 24).check(24).image()


def build(archive):
    with tempfile.TemporaryDirectory() as temp, tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as out:
        work = Path(temp)
        for source, name in [('tos1_l20_store.c', 'store20'), ('tos1_k17_bitmap.c', 'bitmap17')]:
            subprocess.run(['cc', *FLAGS, 'tests/fixtures/compact_process_start.S',
                            'tests/fixtures/'+source, '-o', work/name], cwd=ROOT, check=True)
            out.add(work/name, name)
        for inputs in (inputs19, inputs20, inputs21, inputs22, inputs23, inputs24):
            for name in inputs(work):
                out.add(work/name, name)
        program, output = foundation()
        graphics, frame = bitmap()
        for name, data in [('write24.exe', fixture()), ('expected24', EXPECTED),
                           ('cf26', program), ('expected26', output), ('paint27', graphics),
                           ('frame27', frame), ('copy25.exe', copy_client()),
                           ('out25', OUT), ('err25', ERR), ('read18', profile_reader()),
                           ('edit26.exe', mapped_editor()), ('tail26', INPUT[len(frame):]),
                           ('edited26', frame+EDITED[len(frame):]), ('proof26', PATCH),
                           ('intel18', Graphics.radial_program((0.5,0.5,0,1.5,0.5,3), 2)),
                           ('arm18', Graphics.arm_radial_program()),
                           ('pixels18', bytes([0,64,128,191,255,255]))]:
            (work/name).write_bytes(data)
            out.add(work/name, name)
        # Keep the USB lab and its two relative build dependencies private
        # to /tmp. Never install the broker or enable a raw USB profile.
        paths = subprocess.check_output(['git', 'ls-files', 'examples/driver-sandbox',
                                         'sys/src/cmd/nusb/lib', 'sys/src/9/port/ryzovadrvmatch.*'],
                                        cwd=ROOT, text=True).splitlines()
        for path in map(Path, paths):
            if path.name == 'mkfile' or path.suffix in ('.c', '.h'):
                out.add(ROOT/path, str(path), recursive=False)


if __name__ == '__main__':
    build(sys.argv[1])
