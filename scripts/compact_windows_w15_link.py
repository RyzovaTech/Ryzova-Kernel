# SPDX-License-Identifier: GPL-3.0-only
"""Generate one portable AMD64 import test and one GNU-linked C application."""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

from compact_windows_w2 import ROOT, pe
from compact_windows_w3 import Code
from compact_windows_w14_dll import BASE, NAME, library, patch

SECOND = 'cwboost15.dll'
OTHER_BASE = 0x110000000
OUTPUT = b'W15 LINK OK\n'
GRANTS = '-a 7 -g 2:0x60 -g 4:0x220'
API = ('GetModuleHandleA', 'GetProcAddress', 'LoadLibraryA', 'FreeLibrary',
       'GetStdHandle', 'WriteFile', 'ExitProcess')
IMPORTS = ((NAME.upper(), ('Add', 8)), (SECOND, ('Boost', 8)), ('KERNEL32.dll', API))
ILT, IAT = 0x2100, 0x2200


def boost():
    # Same ordinal base as the first DLL. Its own ordinal 8 returns 'K'.
    blob = patch(library(), 0xb0, 'Q', OTHER_BASE)
    blob = patch(blob, 0x450, '16s', SECOND.encode())
    blob = patch(blob, 0x460, '16s', b'Boost')
    blob = patch(blob, 0x200, '4s', bytes.fromhex('8d0449 c3'))  # 3 * ecx
    return patch(blob, 0x500, 'I', 75)


def image(code, modules=IMPORTS, payload=b''):
    """Lay out an ordinary import directory, separate ILTs and contiguous IATs."""
    data = bytearray(0x600)
    slot, pos = 0, 0x300
    for index, (module, symbols) in enumerate(modules):
        struct.pack_into('<5I', data, 20*index, ILT+slot*8, 0, 0, 0x2000+pos, IAT+slot*8)
        name = module.encode('ascii')+b'\0'
        data[pos:pos+len(name)] = name
        pos = (pos+len(name)+1) & ~1
        for symbol in symbols:
            if isinstance(symbol, int):
                value = 1 << 63 | symbol
            else:
                # A hint is optional. Nonmatching hints must fall back to exact spelling.
                name = b'\0\0'+symbol.encode('ascii')+b'\0'
                value = 0x2000+pos
                data[pos:pos+len(name)] = name
                pos = (pos+len(name)+1) & ~1
            for table in (ILT, IAT):
                struct.pack_into('<Q', data, table-0x2000+slot*8, value)
            slot += 1
        slot += 1
    if slot > 32 or pos > 0x600 or len(modules) > 11:
        raise ValueError('fixture layout')
    data.extend(payload)
    blob = patch(pe(code, data), 0x98+120, 'II', 0x2000, 20*(len(modules)+1))
    return patch(blob, 0x98+208, 'II', IAT, 8*slot)


class Program(Code):
    def rip(self, op, rva):
        self.emit(op)
        return self.emit(struct.pack('<i', rva-0x1000-len(self.bytes)-4))

    def invoke(self, slot):
        return self.rip('ff15', IAT+8*slot)

    def api(self, name):
        return self.invoke(6+API.index(name))


def client():
    # Validate that explicit lookups see the same pinned, startup-bound DLLs.
    c = Program().emit('4883ec38')
    failures = []

    def require(op):
        c.emit(op)
        failures.append(len(c.bytes))
        c.emit('00000000')

    c.lea('rcx', 0x2620).api('GetModuleHandleA').emit('4885c0')
    require('0f84')
    c.emit('4889c3 4889c1').lea('rdx', 0x2660).api('GetProcAddress')
    c.rip('483b05', IAT+3*8)  # address of Boost
    require('0f85')
    c.lea('rcx', 0x2620).api('LoadLibraryA').emit('4839d8')
    require('0f85')
    c.emit('4889d9').api('FreeLibrary').emit('85c0')
    require('0f84')
    # Four live results form LINK. No success string is embedded in the PE.
    c.emit('b913000000 ba39000000').invoke(0).rip('8805', 0x2604)
    c.invoke(1).rip('8805', 0x2605)
    c.emit('b91a000000').invoke(3).rip('8805', 0x2606)
    c.invoke(4).rip('8805', 0x2607)
    c.emit('b9f5ffffff').api('GetStdHandle').emit('4889c1')
    c.lea('rdx', 0x2600).emit(b'\x41\xb8'+struct.pack('<I', len(OUTPUT))).lea('r9', 0x2680)
    c.emit('48c744242000000000').api('WriteFile').emit('85c0')
    require('0f84')
    c.emit('31c9').api('ExitProcess')
    for at in failures:
        struct.pack_into('<i', c.bytes, at, len(c.bytes)-at-4)
    c.emit('b901000000').api('ExitProcess')
    payload = bytearray(0x90)
    payload[:len(OUTPUT)] = b'W15 .... OK\n'
    payload[32:32+len(SECOND)] = SECOND.encode()
    payload[96:101] = b'Boost'
    return image(c.bytes, payload=payload)


def compiled():
    """Build both PE files from C using a real import archive, without PE edits."""
    fixtures = ROOT/'tests/fixtures'
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        for stem, src in [('calc', 'windows_w14_tos1_calc.c'), ('app', 'windows_w15_tos1_client.c')]:
            subprocess.run(['cc', '-O2', '-m64', '-ffreestanding', '-fno-asynchronous-unwind-tables',
                            '-fno-pic', '-fno-ident', '-fno-stack-protector', '-fcf-protection=none',
                            '-c', fixtures/src, '-o', stem+'.o'], cwd=tmp, check=True)
        (path/'calc.def').write_text(f'LIBRARY {NAME}\nEXPORTS\n Add @7\n Value @8\n', encoding='ascii')
        ld = ['ld', '-mi386pep', '--disable-dynamicbase', '--disable-reloc-section',
              '--no-insert-timestamp', '--strip-all', '--subsystem', 'console']
        subprocess.run(ld+['--dll', '--entry', '0', '--image-base', hex(BASE), '--out-implib',
                           'calc.lib', '-T', fixtures/'windows_w14_tos1_calc.ld', '-o', NAME,
                           'calc.o', 'calc.def'], cwd=tmp, check=True)
        subprocess.run(ld+['--entry', 'start', '--image-base', '0x140000000', '-o', 'app.exe',
                           'app.o', 'calc.lib'], cwd=tmp, check=True)
        return (path/'app.exe').read_bytes(), (path/NAME).read_bytes()


def files():
    return {'client.exe': client(), NAME: library(), SECOND: boost()}


def hashes():
    return {name: hashlib.sha256(data).hexdigest() for name, data in files().items()}


if __name__ == '__main__':
    if os.name != 'nt' or platform.machine().lower() != 'amd64':
        raise SystemExit('Windows x64 reference only')
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files().items():
            (Path(tmp)/name).write_bytes(data)
        run = subprocess.run([str(Path(tmp)/'client.exe')], cwd=tmp, capture_output=True, timeout=15)
        if (run.returncode, run.stdout, run.stderr) != (0, OUTPUT, b''):
            raise ValueError((run.returncode, run.stdout, run.stderr))
        print(json.dumps(dict(sha256=hashes(), system=platform.platform(), stdout=run.stdout.decode(),
                              exit_code=run.returncode, source=os.environ.get('GITHUB_SHA'))))
