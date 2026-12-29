# SPDX-License-Identifier: GPL-3.0-only
"""Foreground desktop workloads for the combined pc64 boot."""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'),str(ROOT/'tests')]
import compact_macos_m31_check as m31
from test_tos1_m31_desktop import Desk, Session

TEXT = 'Aමල🚀!Z'
# Insert ල before the rocket. Up and down go to the start and end in M30.
EDIT = 'ම🚀\x1b[Dල\x1b[C!\x1b[AA\x1b[BZ'.encode()
DIRECT = TEXT.encode()+b'\x1b[D\x1b[C'*2


def field():
    a = Session(160,64).window(1,2,(0,0,160,64)).nscolor(2,'blue')
    a.view(3,2,(8,12,144,40),'NSTextField').msg(1,'makeFirstResponder:',3).check(1)
    return a


def pad():
    """An editable text field that stops on close or after 128 frames."""
    a = field()
    limit = a.put(struct.pack('<I',128))
    loop = len(a.code)
    a.fp(0).call('ryz_ws_step')
    a.code.extend(b'\x85\xc0\x74\x0c')  # test eax,eax / jz done
    a.rip(b'\xff\x0d',limit)  # dec dword [rip+limit]
    a.code.extend(b'\x0f\x85'+struct.pack('<i',loop-len(a.code)-6))  # jnz loop
    return a.drop(3).msg(1,'close').end().image()


def editor():
    a = field()
    for t in range(10):
        a.step(t/10)
    a.msg(3,'stringValue').stow(4).string(5,TEXT).msg(4,'isEqual:',5).check(1)
    # The last complete frame must precede a close reply.
    a.fp(1).call('ryz_ws_step').check(0)
    return a.drop(3,5).msg(1,'close').end().image()


def inputs(work):
    for name,data in [('click22',m31.scene(Desk).image()),('mouse22',m31.KEYS),
                      ('front22.ppm',m31.frame(True)),('type22',editor()),('pad22',pad()),
                      ('edit22',EDIT),('direct22',DIRECT)]:
        (work/name).write_bytes(data)
        yield name
