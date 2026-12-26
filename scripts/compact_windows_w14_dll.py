# SPDX-License-Identifier: GPL-3.0-only
"""W14 reproducible AMD64 EXE/DLL pair and Windows reference."""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

from compact_windows_w2 import pe
from compact_windows_w3 import Code, imported_pe

BASE = 0x100000000
NAME = 'cwcalc14.dll'
OUTPUT = b'W14 DLL 42 73\n'
APIS = ('LoadLibraryExW', 'LoadLibraryA', 'GetModuleHandleW', 'GetModuleHandleA',
        'GetProcAddress', 'FreeLibrary', 'GetStdHandle', 'WriteFile', 'ExitProcess')
GRANTS = '-a 7 -g 2:0x60 -g 4:0x720'
CERT = struct.pack('<IHH8s', 16, 0x200, 2, b'opaque!!')


def patch(data, at, fmt, *values):
    result = bytearray(data)
    struct.pack_into('<'+fmt, result, at, *values)
    return bytes(result)


def certificate(data, offset=None):
    # Synthetic framing only. The eight opaque bytes are deliberately unsigned.
    return patch(data, 0x98+144, 'II', len(data) if offset is None else offset, len(CERT)) + CERT


def library():
    # Ordinal 7 adds two registers. Ordinal 8 reads a DLL-local constant.
    code = bytes.fromhex('8bc1 03c2 c3 909090 8b05') + struct.pack('<i', 0x2100-0x100e) + b'\xc3'
    data = bytearray(0x108)
    struct.pack_into('<IIHHIIIIIII', data, 0, 0, 0, 0, 0, 0x2050, 7, 2, 2, 0x2028, 0x2030, 0x2038)
    struct.pack_into('<IIIIHH', data, 40, 0x1000, 0x1008, 0x2060, 0x2070, 0, 1)
    data[80:93] = NAME.encode()+b'\0'
    data[96:100] = b'Add\0'
    data[112:118] = b'Value\0'
    struct.pack_into('<I', data, 0x100, 73)
    result = bytearray(pe(code, data))
    struct.pack_into('<H', result, 0x96, 0x2023)  # fixed-base executable DLL
    struct.pack_into('<I', result, 0x98+16, 0)   # no initializer
    struct.pack_into('<Q', result, 0x98+24, BASE)
    struct.pack_into('<II', result, 0x98+112, 0x2000, 0x80)
    struct.pack_into('<I', result, 0x188+40+36, 0x40000040)
    return bytes(result)


def client(stale=False):
    # Win64 shadow space, fifth argument and scratch. Keep the module handle
    # and last function address in nonvolatile registers across API calls.
    code = Code().emit('4883ec38')
    failures = []

    def expect(op, value='85c0'):
        code.emit(value).emit(op)
        failures.append(len(code.bytes))
        code.emit('00000000')

    def handle():
        expect('0f85', '4839d8')  # jne if rax != rbx

    code.lea('rcx', 0x2400).emit('31d2 4531c0').call('LoadLibraryExW', APIS)
    expect('0f84', '4885c0')
    code.emit('4889c3').lea('rcx', 0x2420).call('LoadLibraryA', APIS)
    handle()
    code.lea('rcx', 0x2400).call('GetModuleHandleW', APIS)
    handle()
    code.emit('4889d9').lea('rdx', 0x2430).call('GetProcAddress', APIS)
    expect('0f84', '4885c0')
    code.emit('b913000000 ba17000000 ffd0')
    expect('0f85', '83f82a')
    code.emit('4889d9').call('FreeLibrary', APIS)
    expect('0f84')
    code.lea('rcx', 0x2420).call('GetModuleHandleA', APIS)
    handle()
    code.emit('4889d9 ba08000000').call('GetProcAddress', APIS)
    expect('0f84', '4885c0')
    code.emit('4889c7 ffd0')
    expect('0f85', '83f849')
    code.emit('4889d9').call('FreeLibrary', APIS)
    expect('0f84')
    if stale:  # Only used in the interpreter's negative test.
        code.emit('ffd7')
    code.lea('rcx', 0x2420).call('GetModuleHandleA', APIS)
    expect('0f85', '4885c0')
    code.emit('b9f5ffffff').call('GetStdHandle', APIS).emit('4889c1')
    code.lea('rdx', 0x2440).emit(b'\x41\xb8'+struct.pack('<I', len(OUTPUT))).lea('r9', 0x2460)
    code.emit('48c744242000000000').call('WriteFile', APIS)
    expect('0f84')
    code.emit('31c9').call('ExitProcess', APIS)
    for at in failures:
        struct.pack_into('<i', code.bytes, at, len(code.bytes)-at-4)
    code.emit('b901000000').call('ExitProcess', APIS)
    payload = bytearray(128)
    payload[:24] = NAME.upper().encode('utf-16le')
    payload[32:44] = NAME.encode()
    payload[48:51] = b'Add'
    payload[64:64+len(OUTPUT)] = OUTPUT
    return imported_pe(code.bytes, APIS, payload)


def compiled_library():
    """Link the independent C implementation directly as a fixed PE DLL."""
    source = Path(__file__).resolve().parents[1]/'tests/fixtures/windows_w14_tos1_calc.c'
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path/'calc.def').write_text(f'LIBRARY {NAME}\nEXPORTS\n Add @7\n Value @8\n', encoding='ascii')
        subprocess.run(['cc', '-O2', '-m64', '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
                        '-ffreestanding', '-fno-pic', '-fno-ident', '-fcf-protection=none',
                        '-c', source, '-o', 'calc.o'], cwd=tmp, check=True)
        subprocess.run(['ld', '-mi386pep', '--dll', '--entry', '0', '--image-base', hex(BASE),
                        '--disable-dynamicbase', '--disable-reloc-section', '--no-insert-timestamp',
                        '--strip-all', '--subsystem', 'console', '-T', source.with_suffix('.ld'),
                        '-o', NAME, 'calc.o', 'calc.def'],
                       cwd=tmp, check=True)
        return (path/NAME).read_bytes()


def hashes():
    return {n: hashlib.sha256(data).hexdigest() for n, data in
            (('client.exe', client()), (NAME, library()))}


if __name__ == '__main__':
    if os.name != 'nt' or platform.machine().lower() != 'amd64':
        raise SystemExit('Windows x64 reference only')
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp)/'client.exe'
        exe.write_bytes(client())
        (Path(tmp)/NAME).write_bytes(library())
        run = subprocess.run([str(exe)], cwd=tmp, capture_output=True, timeout=15)
        if (run.returncode, run.stdout, run.stderr) != (0, OUTPUT, b''):
            raise ValueError((run.returncode, run.stdout, run.stderr))
        print(json.dumps(dict(sha256=hashes(), system=platform.platform(),
                              stdout=run.stdout.decode(), exit_code=run.returncode,
                              source=os.environ.get('GITHUB_SHA'))))
