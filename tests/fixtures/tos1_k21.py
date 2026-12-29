# SPDX-License-Identifier: GPL-3.0-only
"""Two desktop spaces and a PE parent requesting one readback through pipes."""
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'),str(ROOT/'tests')]
from phase9_process import FLAGS
from test_tos1_m31_desktop import Session, APP
from compact_windows_w29_children import (CMD, COUNT, EXIT, INPUT, KEY_PTR, NAME,
                                           Parent, pipe, wide)
import test_compact_windows_w21_files as files

FRAME = 8*4*4


def desktop():
    a = Session(8,4).window(1,2,(0,0,4,4)).nscolor(2,'blue')
    a.window(3,4,(4,0,4,4)).nscolor(4,'red')
    a.arg(7,3).arg(6,(2,)).call('ryz_ws_move').check(1)
    a.msg(APP,'keyWindow').same(1).step().pixels()
    a.call('ryz_ws_space',2).msg(APP,'keyWindow').same(3).step().pixels()
    return a.msg(3,'close').msg(1,'close').end().image()


def parent():
    p = Parent().put(NAME,wide('tile.exe')).put(CMD,wide('"tile.exe" -'))
    p.put(KEY_PTR,wide('RYZ_SPACE')).lea('rcx',KEY_PTR).lea('rdx',INPUT)
    p.emit('41b802000000').call('GetEnvironmentVariableW').expect(1)
    for i in range(3):
        p.channel(i)
    p.inherit(pipe(0,True),0).inherit(pipe(1),0).inherit(pipe(2),0)
    p.feed(2).close(pipe(0,True)).launch().collect(0,1,2)
    p.rip('8b05',EXIT).expect(0).eof(2).forward(1)
    return p.emit('31c0').finish()


def child():
    """One UTF-16 digit from stdin selects a frame in the child's own snapshot."""
    names = files.API+('GetStdHandle',)
    count, digit = 0x2680, 0x2690
    c = files.prologue()
    errors = []

    def require(op='0f84'):
        c.emit(op)
        errors.append(len(c.bytes))
        c.emit('00000000')

    def received(size):
        c.emit('85c0')
        require()
        c.rip('8b05',count).emit('3d').emit(files.dword(size))
        require('0f85')

    c.emit('b9f6ffffff').invoke(names.index('GetStdHandle')).emit('4889c7')
    files.read(c,2,digit,count)
    received(2)
    c.rip('0fb705',digit).emit('83e831 83f801')  # unsigned (digit - '1') <= 1
    require('0f87')
    files.open_file(c).emit('4889c7')
    files.read(c,2*FRAME+1,files.BUF,count)
    received(2*FRAME)
    c.emit('4889f9').invoke(names.index('CloseHandle')).emit('85c0')
    require()
    c.emit('b9f5ffffff').invoke(names.index('GetStdHandle')).emit('4889c1')
    c.rip('0fb705',digit).emit('83e831 48c1e007')  # 128 bytes per space
    c.lea('rdx',files.BUF).emit('4801c2 41b8').emit(files.dword(FRAME)).lea('r9',count)
    c.emit('48c744242000000000').invoke(names.index('WriteFile'))
    received(FRAME)
    c.emit('31c0 eb05')
    for at in errors:
        struct.pack_into('<i',c.bytes,at,len(c.bytes)-at-4)
    c.emit('b815000000')
    return files.client(c,names,wide('spaces').ljust(files.BUF-files.PATH+2*FRAME+1,b'\0'))


def inputs(work):
    for name,data in [('desk21',desktop()),('request21.exe',parent()),('tile21.exe',child())]:
        (work/name).write_bytes(data)
        yield name
    subprocess.run(['cc',*FLAGS,'-Wall','-Wextra','-Werror',
                    'tests/fixtures/compact_process_start.S','tests/fixtures/tos1_k21_proof.c',
                    '-o',work/'proof21'],cwd=ROOT,check=True)
    yield 'proof21'
