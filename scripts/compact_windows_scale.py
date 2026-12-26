# SPDX-License-Identifier: GPL-3.0-only
"""Build a Windows control and a paged client with delay imports and a private surface."""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

from compact_windows_w15_link import Program, image, patch

OUTPUT = b'W19 SCALE OK\n'
MASKS = ['-a', '0x80000c07', '-A', '7']
PIPE = MASKS+['-pipe']
USER = ('GetDesktopWindow','GetDC','ReleaseDC','PostMessageW','PeekMessageW')
GDI = ('SetPixel','GetPixel')
KERNEL = ('GetStdHandle','WriteFile','ExitProcess','CreatePipe','ReadFile','CloseHandle',
          'TlsAlloc','TlsSetValue','TlsFree')
DELAY_IAT = 0x2860


def client(advanced=False, raw=False):
    modules = [('KERNEL32.dll', KERNEL if advanced else KERNEL+('TlsGetValue',))]
    if advanced:
        modules += [('USER32.dll', USER), ('GDI32.dll', GDI)]
    index = [s for _, funcs in modules for s in (*funcs, None)]
    payload = bytearray(0x300)
    payload[:len(OUTPUT)] = b'W19 SCALE ..\n'
    code = Program().emit('4883ec38')
    failures = []

    def require_ok():
        code.emit('0f85')
        failures.append(len(code.bytes))
        code.emit('00000000')

    def call(name):
        if advanced and name == 'TlsGetValue':
            code.rip('ff15', DELAY_IAT)
        else:
            code.invoke(index.index(name))

    def write(address):
        code.lea('rdx', address).emit(b'\x41\xb8'+struct.pack('<I',len(OUTPUT)))
        code.lea('r9', 0x2650).emit('48c744242000000000')
        call('WriteFile')

    # Confirm GS:[0x60]->ImageBaseAddress before any API call.
    code.emit('65488b042560000000 488b4010').lea('rcx', 0).emit('4839c8')
    require_ok()
    call('TlsAlloc')
    code.emit('89c3 89c1 ba4f000000')
    call('TlsSetValue')
    for _ in range(2):
        code.emit('89d9')
        call('TlsGetValue')
        code.emit('83f84f')
        require_ok()
    code.rip('8805', 0x260a).emit('89d9')
    call('TlsFree')
    if advanced:
        # Dirty 80 sparse and 80 dense pages, then refault the first of each.
        for start, dense in ((0x10000,False),(0x10000000,True)):
            code.lea('rcx',start).emit('ba50000000 b84b000000')
            loop = len(code.bytes)
            code.emit('8901')
            if dense:
                code.emit('894110')
            code.emit('4881c100100000 ffca 75')
            code.emit(struct.pack('b',loop-len(code.bytes)-1))
        for offset in (0x10000,0x10000010):
            code.rip('8b05',offset).emit('83f84b')
            require_ok()
        call('GetDesktopWindow')
        code.emit('4889c3 4889c1 ba02010000 41b8850d0000 4531c9')
        call('PostMessageW')  # WM_CHAR with U+0D85
        code.lea('rcx',0x26a0).emit('31d2 4531c0 4531c9 48c744242001000000')
        call('PeekMessageW')
        code.rip('8b05',0x26b0).emit('3d850d0000')
        require_ok()
        code.emit('4889d9')
        call('GetDC')
        code.emit('4889c6 4889c1 ba07000000 41b809000000 41b94b123400')
        call('SetPixel')
        code.emit('4889f1 ba07000000 41b809000000')
        call('GetPixel')
        code.emit('3d4b123400')
        require_ok()
        code.rip('8805',0x260b).emit('4889d9 4889f2')
        call('ReleaseDC')
    else:
        code.emit('b04b').rip('8805',0x260b)
    code.lea('rcx',0x2630).lea('rdx',0x2638).emit('4531c0 4531c9')
    call('CreatePipe')
    code.rip('488b0d',0x2638)
    write(0x2600)
    code.rip('488b0d',0x2630).lea('rdx',0x2670)
    code.emit(b'\x41\xb8'+struct.pack('<I',len(OUTPUT))).lea('r9',0x2650)
    code.emit('48c744242000000000')
    call('ReadFile')
    for handle in (0x2630,0x2638):
        code.rip('488b0d',handle)
        call('CloseHandle')
    code.emit('b9f5ffffff')
    call('GetStdHandle')
    code.emit('4889c1')
    write(0x2670)
    code.emit('31c9')
    call('ExitProcess')
    for pos in failures:
        struct.pack_into('<i',code.bytes,pos,len(code.bytes)-pos-4)
    code.emit('b901000000')
    call('ExitProcess')
    if len(code.bytes)>1024:
        raise ValueError(len(code.bytes))
    if advanced:
        struct.pack_into('<8I',payload,0x200,1,0x2840,0,DELAY_IAT,0x2870,0,0,0)
        struct.pack_into('<16s',payload,0x240,b'kernel32.dll')
        struct.pack_into('<Q',payload,0x270,0x2880)
        struct.pack_into('<16s',payload,0x280,b'\0\0TlsGetValue')
        if raw:
            payload.extend(bytes(5<<20))
    exe=image(code.bytes,modules,payload)
    if advanced:
        exe=patch(exe,0x98+112+13*8,'II',0x2800,64)
        exe=patch(exe,0x98+56,'I',0x10050000)
        exe=patch(exe,0x188+40+8,'I',0x1004e000)
    return exe


def compiled():
    """Link a PE with a volatile value physically beyond the ordinary input cap."""
    source=Path(__file__).resolve().parents[1]/'tests/fixtures/windows_w19_scale_client.c'
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(['cc','-O2','-m64','-ffreestanding','-fno-asynchronous-unwind-tables',
                        '-fno-pic','-fno-ident','-fno-stack-protector','-fcf-protection=none',
                        '-c',source,'-o','client.o'],cwd=tmp,check=True)
        subprocess.run(['ld','-mi386pep','--disable-dynamicbase','--disable-reloc-section',
                        '--no-insert-timestamp','--strip-all','--subsystem','console',
                        '--entry','start','-o','client.exe','client.o'],cwd=tmp,check=True)
        return (Path(tmp)/'client.exe').read_bytes()


if __name__ == '__main__':
    if os.name!='nt' or platform.machine().lower()!='amd64':
        raise SystemExit('Windows x64 control only')
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'control.exe'
        path.write_bytes(client())
        result=subprocess.run([str(path)],capture_output=True,timeout=15,cwd=tmp)
        if (result.returncode,result.stdout,result.stderr)!=(0,OUTPUT,b''):
            raise ValueError(result)
        print(json.dumps(dict(source=os.environ.get('GITHUB_SHA'),system=platform.platform(),
                              sha256=hashlib.sha256(client()).hexdigest(),stdout=OUTPUT.decode(),exit_code=0)))
