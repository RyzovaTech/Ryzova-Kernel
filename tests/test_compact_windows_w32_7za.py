# SPDX-License-Identifier: GPL-3.0-only
"""Offline x64 PE tests for the paged services used by Windows 7za."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, image, PREFERRED, prologue
from compact_windows_w15_link import IAT

CRT = 'msvcrt.dll'
OLE = 'oleaut32.dll'
CHECK = '7402 0f0b'
VM = ('VirtualAlloc', 'VirtualFree', 'GetLastError', 'GlobalMemoryStatusEx')


def expect(c, n):
    return c.emit('3d').emit(struct.pack('<I', n)).emit(CHECK)


def region(size=4097, protection=4):
    return (prologue().emit('31c9 ba').emit(struct.pack('<I', size))
            .emit('41b800300000 41b9').emit(struct.pack('<I', protection)).invoke(0))


def release(c):
    return c.emit('4889f9 31d2 41b800800000').invoke(1)


class WindowsArchiveAPIs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name).resolve()
        cls.runner = cls.work/'scale'
        build(cls.runner)

    def check(self, blob, code=0, status='ok', options=(), args=(), out=b'', cli=True):
        exe = self.work/'sample.exe'
        exe.write_bytes(blob)
        cmd = [self.runner, *(['-cli'] if cli else []), *options, '-argv', exe, *args]
        p = subprocess.run(cmd, cwd=self.work, input=b'', capture_output=True, timeout=15)
        self.assertEqual((p.returncode, p.stdout), (code, out), p.stderr)
        self.assertIn(('status='+status+' ').encode(), p.stderr)
        self.assertEqual(exe.read_bytes(), blob)
        return p.stderr

    def test_crt_data_and_text_output(self):
        # Load the addresses of _fmode and the stdout FILE, not call tokens.
        c = prologue().rip('488b05', IAT).emit('c70000400000 8b00')
        expect(c, 0x4000).lea('rcx', 0x2600).rip('488b15', IAT+8).emit('4883c230')
        c.invoke(2).emit('31c0')
        self.check(client(c, ('_fmode', '_iob', 'fputs'), b'line\n\0', CRT), out=b'line\r\n')
        self.check(client(prologue().invoke(0), ('_iob',), dll=CRT), 6, 'memory-fault')

    def test_utf8_argument_and_environment(self):
        c = prologue().lea('rcx', 0x2600).lea('rdx', 0x2608).rip('4c8d05', 0x2610)
        c.emit('4531c9 48c744242000000000').invoke(0)
        expect(c.rip('8b05', 0x2600), 2)
        c.rip('488b05', 0x2608).emit('488b4808').lea('rdx', 0x2620).invoke(1)
        expect(c, 0).rip('488b05', 0x2610).emit('488b08').lea('rdx', 0x2660).invoke(1)
        arg = 'සිංහල notes.txt'
        data = (bytes(32)+arg.encode()).ljust(96, b'\0')+b'VALUE=42\0'
        self.check(client(c, ('__getmainargs', 'strcmp'), data, CRT),
                   args=(arg,), options=('-env', 'VALUE', '42'))

    def test_constructor_and_exit_callbacks(self):
        c = prologue().lea('rcx', 0x2600).lea('rdx', 0x2610).invoke(0)
        expect(c.rip('8b05', 0x2610), 1).lea('rcx', 0x1100).invoke(1)
        c.emit('31c9').invoke(2).emit('0f0b')
        c.emit(bytes(256-len(c.bytes))).rip('ff05', 0x2610).emit('c3')
        data = struct.pack('<QQI', 0, PREFERRED+0x1100, 0)
        blob = image(c.bytes, ((CRT, ('_initterm', '_onexit', 'exit')),), data)
        self.assertIn(b'CW_CRT callbacks=2 ', self.check(blob))

    def test_initializer_bounds_and_forged_return(self):
        for size, ptr, code, status in [(8, PREFERRED+0x2600, 6, 'memory-fault'),
                                         (4104, 0, 10, 'api-policy')]:
            c = prologue().lea('rcx', 0x2600).lea('rdx', 0x2600+size).invoke(0)
            self.check(client(c, ('_initterm',), struct.pack('<Q', ptr), CRT), code, status)
        c = prologue().emit('48b8000008ffffffFFFF ffd0')
        self.check(client(c, ('_initterm',), dll=CRT), 9, 'abi-violation')

    def test_msvcrt_overlap_and_invalid_free(self):
        c = prologue().lea('rcx', 0x2601).lea('rdx', 0x2600).emit('41b804000000').invoke(0)
        expect(c.rip('8b05', 0x2600), int.from_bytes(b'aabc', 'little')).emit('31c0')
        self.check(client(c, ('memmove',), b'abcde', CRT))
        self.check(client(prologue().lea('rcx', 0x2600).invoke(0), ('free',), b'abc', CRT),
                   10, 'api-policy')

    def test_automation_ordinal_and_embedded_nul(self):
        c = prologue().lea('rcx', 0x2600).emit('ba03000000').invoke(0).emit('4889c7 4889c1').invoke(1)
        expect(c, 3).emit('4889f9').invoke(2).emit('31c0')
        blob = client(c, (4, 7, 6), 'A\0B'.encode('utf-16le'), OLE)
        self.check(blob)
        self.check(blob, 2, 'unsupported-image', cli=False)
        for dll, ordinal in [(OLE, 99), (CRT, 4), ('KERNEL32.dll', 4)]:
            self.check(client(prologue(), (ordinal,), dll=dll), 2, 'unsupported-image')

    def test_variant_copy_owns_independent_string(self):
        c = prologue().lea('rcx', 0x2640).invoke(0).rip('488905', 0x2608)
        c.lea('rcx', 0x2620).lea('rdx', 0x2600).invoke(1)
        expect(c, 0).lea('rcx', 0x2600).invoke(2).rip('488b0d', 0x2628).invoke(3)
        expect(c, 2).lea('rcx', 0x2620).invoke(2)
        data = b'\x08'+bytes(63)+b'A\0B\0\0\0'
        self.check(client(c, (2, 10, 9, 7), data, OLE))

    def test_automation_length_prefix_cannot_escape_allocation(self):
        c = prologue().emit('31c9 ba02000000').invoke(0).emit('c740fc00010000 4889c1').invoke(1)
        self.check(client(c, (4, 7), dll=OLE), 10, 'api-policy')

    def test_virtual_pages_release_and_protection(self):
        c = region().emit('4889c7 8b87fc1f0000')
        expect(c, 0).emit('c70734120000')
        expect(release(c), 1).emit('31c0')
        self.assertIn(b'vm_peak=8192 vm_live=0 vm_work=8192', self.check(client(c, VM)))
        self.check(client(region().emit('8b8000200000'), VM), 6, 'memory-fault')
        self.check(client(release(region().emit('4889c7')).emit('8b07'), VM), 6, 'memory-fault')
        self.check(client(region().emit('c600c3 ffd0'), VM), 6, 'memory-fault')

    def test_virtual_caps_and_invalid_requests(self):
        for size, protection, err in [(0, 4, 87), (1, 0x40, 87), (16777217, 4, 8)]:
            c = expect(region(size, protection), 0).invoke(2)
            self.check(client(c, VM), err)
        self.check(client(region(), VM), 10, 'api-policy', ('-a', '0x0fffff7f'))
        c = region().emit('4889c7')
        expect(release(c), 1)
        expect(release(c), 0).invoke(2)
        self.assertIn(b'code=487 ', self.check(client(c, VM), 1))

    def test_dos_calendar_round_trip_and_invalid_dates(self):
        c = prologue()
        for year, day, success in [(2000, 29, 1), (2100, 29, 0), (2107, 28, 1)]:
            date = ((year-1980) << 9) | 64 | day
            c.emit('b9').emit(struct.pack('<I', date)).emit('ba01000000').rip('4c8d05', 0x2600).invoke(0)
            expect(c, success)
            if success:
                c.lea('rcx', 0x2600).lea('rdx', 0x2610).rip('4c8d05', 0x2612).invoke(1)
                expect(c.rip('8b05', 0x2610), date+65536)
        self.check(client(c.emit('31c0'), ('DosDateTimeToFileTime', 'FileTimeToDosDateTime'), bytes(32)))

    def test_private_archive_attributes(self):
        names = ('CreateFileW', 'CloseHandle', 'SetFileAttributesW',
                 'GetFileAttributesW', 'GetLastError')
        c = prologue().lea('rcx', 0x2600).emit('ba00000040 4531c0 4531c9')
        c.emit('48c744242002000000 48c744242800000000 48c744243000000000').invoke(0)
        expect(c.emit('4889c1').invoke(1), 1)
        # A marked Unix permission word is never exposed as Windows flags.
        for flags, expected in [(0x01808000, 0x80), (0x81a48020, 0x20),
                                (0x01800000, None), (0xa1ff8000, None),
                                (0x89ed8000, None), (0x01808400, None)]:
            c.lea('rcx', 0x2600).emit('ba').emit(struct.pack('<I', flags)).invoke(2)
            expect(c, int(expected is not None))
            if expected is None:
                expect(c.invoke(4), 50)
            expect(c.lea('rcx', 0x2600).invoke(3), expected or 0x20)
        self.check(client(c.emit('31c0'), names, 'dst\0'.encode('utf-16le')),
                   options=('-output-file', 'dst', 'result'))
        self.assertEqual((self.work/'result').read_bytes(), b'')

    def test_legacy_64_bit_seek_and_size(self):
        c = prologue().lea('rcx', 0x2600).emit('ba00000080 41b801000000 4531c9')
        c.emit('48c744242003000000 48c744242800000000 48c744243000000000').invoke(0)
        c.emit('4889c7 4889f9 31d2').invoke(1)
        expect(c, 3).emit('4889f9 ba06000000').rip('4c8d05', 0x2610).emit('4531c9').invoke(2)
        expect(c, 6)
        expect(c.rip('8b05', 0x2610), 1).emit('31c0')
        (self.work/'source').write_bytes(b'abc')
        data = 'src\0'.encode('utf-16le')+bytes(8)+struct.pack('<I', 1)
        self.check(client(c, ('CreateFileW', 'GetFileSize', 'SetFilePointer'), data),
                   options=('-input-file', 'src', 'source'))


if __name__ == '__main__':
    unittest.main()
