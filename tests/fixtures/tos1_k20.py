# SPDX-License-Identifier: GPL-3.0-only
"""Build a Mach-O animation, a Windows frame picker and a Linux verifier."""
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
from phase9_process import FLAGS
from test_tos1_m29_animation import BLUE, GREEN, Stage, TX
from test_compact_windows_w27_cow import API, m, private, unmap

SIZE = 32*16*4
LABEL = 'මල🚀'


def timeline():
    # Lower window fills the surface. An 8 by 8 tile moves 24 pixels in two seconds.
    a = Stage().start(32,16,ptr=0).layer(1,(0,0,32,16),BLUE).open(1,4)
    a.layer(2,(0,4,8,8),GREEN).open(2,5,1)
    a.msg(TX,'begin').fp(2).msg(TX,'setAnimationDuration:')
    a.fp(28,8).msg(2,'setPosition:').msg(TX,'commit')
    for t in (0,1,2):
        a.present(t).read(SIZE)
    return a.close(5,4).drop(1,2).done().image()


def picker():
    """Read two UTF-16 settings, then export a label and exactly one mapped frame."""
    names = API+('GetStdHandle','GetEnvironmentVariableW')
    c = private(length=3*SIZE)  # RBX points at the first frame.
    errors = []

    def fail_if(op):
        c.emit(op)
        errors.append(len(c.bytes))
        c.emit('00000000')

    def setting(key, buf, units):
        c.lea('rcx',key).lea('rdx',buf).emit('41b8').emit(m.dword(units+1))
        c.invoke(names.index('GetEnvironmentVariableW')).emit('3d').emit(m.dword(units))
        fail_if('0f85')  # jne, including missing and oversized values

    def write(length, address=None):
        c.emit('b9f5ffffff').invoke(names.index('GetStdHandle')).emit('4889c1')
        if address is None:
            c.emit('4889ea')  # RDX = selected pixels in RBP
        else:
            c.lea('rdx',address)
        c.emit('41b8').emit(m.dword(length)).lea('r9',0x2690)
        m.stack(c,32,0).invoke(names.index('WriteFile')).emit('85c0')
        fail_if('0f84')

    c.emit('4885db')
    fail_if('0f84')
    setting(0x2620,0x2660,1)
    setting(0x2640,0x2670,4)
    c.rip('0fb705',0x2660).emit('83e830 83f802')  # unsigned (digit - '0') <= 2
    fail_if('0f87')
    c.emit('48c1e00b 488d2c03')  # frame offset = index * 2048
    write(8,0x2670)
    write(SIZE)
    unmap(c).emit('31c0 eb05')
    for at in errors:
        struct.pack_into('<i',c.bytes,at,len(c.bytes)-at-4)
    c.emit('b817000000')  # invalid input or incomplete export
    data = bytearray(160)
    for offset,text in [(0,'data'),(32,'ryz_frame'),(64,'නම')]:
        raw = text.encode('utf-16le')
        data[offset:offset+len(raw)] = raw
    return m.client(c,names,data)


def inputs(work):
    for name,data in [('motion20',timeline()),('pick20.exe',picker())]:
        (work/name).write_bytes(data)
        yield name
    subprocess.run(['cc',*FLAGS,'-Wall','-Wextra','-Werror',
                    'tests/fixtures/compact_process_start.S','tests/fixtures/tos1_k20_proof.c',
                    '-o',work/'proof20'],cwd=ROOT,check=True)
    yield 'proof20'
