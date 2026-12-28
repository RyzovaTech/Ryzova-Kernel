# SPDX-License-Identifier: GPL-3.0-only
"""Offline K19 inputs. The image itself must be rendered inside the guest."""
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
from phase9_process import FLAGS
from test_tos1_m28_text import Typography, Writer
from test_compact_windows_w27_cow import API, m, private, flush, unmap

HIGH = (1 << 32) + 65536
SIZE = 96*40*4
OFFSET = 4091
EDITS = (b'K19-red!', b'K19-ink!')


def sheet():
    app = Writer().start(96,40,ptr=0).font().paint(0,0,0,1)
    app.draw([2,3,4,5],[4,8,28,8,40,8,68,8])
    return app.bitmap(SIZE).image()


def editor(offset=HIGH):
    """Export both private views to stdout. No guest output files or host edits."""
    names = API + ('GetStdHandle',)
    c = private(offset=offset, length=SIZE)
    m.view(c, offset=offset, length=SIZE, access=1).emit('4889c5')  # RBP, second view
    for src, patch in zip(('488983', '488985'), EDITS):
        c.emit('48b8').emit(patch).emit(src).emit(m.dword(OFFSET))
    for index in range(2):
        if index:
            c.emit('4889eb')  # RBX = second view
        flush(c)
        c.emit('b9f5ffffff').invoke(names.index('GetStdHandle'))
        c.emit('4889c1 4889da 41b8').emit(m.dword(SIZE)).lea('r9',0x2620)
        m.stack(c,32,0).invoke(names.index('WriteFile'))
        unmap(c)
    payload = 'data\0'.encode('utf-16le').ljust(40,b'\0')
    return m.client(c.emit('31c0'),names,payload)


def inputs(work):
    for name, data in [('font19',sheet()), ('arm19',Typography.arm_metrics()),
                       ('widths19',struct.pack('<7d',12,0,6,0,12,0,30)),
                       ('views19.exe',editor()), ('views0.exe',editor(0))]:
        (work/name).write_bytes(data)
        yield name
    subprocess.run(['cc', *FLAGS, '-Wall', '-Wextra', '-Werror',
                    'tests/fixtures/compact_process_start.S', 'tests/fixtures/tos1_k19_proof.c',
                    '-o',work/'proof19'], cwd=ROOT, check=True)
    yield 'proof19'
