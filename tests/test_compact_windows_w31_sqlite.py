# SPDX-License-Identifier: GPL-3.0-only
"""Offline PE regressions for the APIs used by the stock SQLite tools."""
import datetime
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_compact_windows_w20_cli import build, client, patch, Program

API = ('CreateFileW', 'ReadFile', 'WriteFile', 'LockFileEx', 'UnlockFileEx', 'GetLastError',
       'CloseHandle', 'DuplicateHandle', 'FileTimeToSystemTime', 'GetTimeZoneInformation',
       'InitializeSRWLock', 'AcquireSRWLockExclusive', 'TryAcquireSRWLockExclusive',
       'ReleaseSRWLockExclusive', 'SetConsoleCtrlHandler', 'SystemTimeToTzSpecificLocalTime')
PATH, OV, BUF, COUNT, DUP = 0x2600, 0x2620, 0x2640, 0x2650, 0x2658
INPUT = ('-input-file', 'file', 'source')
OUTPUT = ('-output-file', 'file', 'result')
CHECK = '7402 0f0b'  # Fail at the first mismatched return value.
FIRST, SECOND = '4889f9', '4889f1'  # RDI and RSI to RCX.


def u32(n):
    return struct.pack('<I', n)


class Code(Program):
    def __init__(self, offset=0, event=0):
        super().__init__()
        self.emit('4883ec38')
        self.data = bytearray(256)
        self.data[:10] = 'file\0'.encode('utf-16le')
        struct.pack_into('<QQ', self.data, 48, offset, event)
        self.data[64:68] = b'WXYZ'

    def api(self, name):
        return self.invoke(API.index(name))

    def expect(self, n):
        return self.emit('3d').emit(u32(n)).emit(CHECK)

    def error(self, n):
        return self.expect(0).api('GetLastError').expect(n)

    def value(self, at, n):
        return self.rip('8b05', at).expect(n)

    def open(self, writable=False, second=False):
        self.lea('rcx', PATH).emit('ba').emit(u32(0xc0000000 if writable else 0x80000000))
        self.emit('41b803000000 4531c9 48c7442420').emit(u32(4 if writable else 3))
        self.emit('48c744242800000000 48c744243000000000').api('CreateFileW')
        return self.emit('4889c6' if second else '4889c7')

    def lock(self, flags=3, length=2, handle=FIRST, unlock=False):
        self.emit(handle).emit('ba').emit(u32(0 if unlock else flags))
        self.emit('41b8').emit(u32(length if unlock else 0))
        self.emit('41b9').emit(u32(0 if unlock else length)).rip('488d05', OV)
        if unlock:
            return self.emit('4889442420').api('UnlockFileEx')
        return self.emit('48c744242000000000 4889442428').api('LockFileEx')

    def io(self, write=False, handle=FIRST, at=OV, size=4):
        self.emit(handle).lea('rdx', BUF).emit('41b8').emit(u32(size)).lea('r9', COUNT)
        if at:
            self.rip('488d05', at)
        else:
            self.emit('31c0')
        return self.emit('4889442420').api('WriteFile' if write else 'ReadFile')

    def finish(self):
        return client(self.emit('31c0'), API, self.data)


class SQLiteAPIs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name).resolve()
        cls.runner = cls.work/'scale'
        build(cls.runner)

    def check(self, code, flags=INPUT, expected=0, status='ok', output=None, cli=True):
        exe = self.work/'client.exe'
        source = self.work/'source'
        dest = self.work/'result'
        dest.unlink(missing_ok=True)
        source.write_bytes(b'abcdef')
        exe.write_bytes(code.finish() if isinstance(code, Code) else code)
        cmd = [self.runner, *(['-cli'] if cli else []), *flags, '-argv', exe]
        p = subprocess.run(cmd, cwd=self.work, input=b'', capture_output=True, timeout=15)
        self.assertEqual((p.returncode, p.stdout), (expected, b''), p.stderr)
        self.assertIn(('status='+status+' ').encode(), p.stderr)
        self.assertEqual(source.read_bytes(), b'abcdef')
        self.assertEqual(dest.read_bytes() if dest.exists() else None, output)
        return p.stderr

    def test_msvc_iat_requires_exact_zero_readonly_tail(self):
        blob = bytearray(client(Program().emit('4883ec38 b9f5ffffff').invoke(0).emit('2d01000100'),
                                ('GetStdHandle',)))
        # Move the directory directly after two 8-byte zero slots.
        blob[0x620:0x648] = blob[0x400:0x428]
        struct.pack_into('<I', blob, 0x98+120, 0x2220)
        struct.pack_into('<I', blob, 0x98+212, 32)
        struct.pack_into('<I', blob, 0x188+40+36, 0x40000040)
        self.check(blob, ())
        self.check(blob, (), 1, 'bad-header', cli=False)
        for offset, value in [(0x61c, 1), (0x98+212, 24), (0x188+40+36, 0xc0000040)]:
            with self.subTest(offset=offset):
                self.assertIn(b'steps=0 ', self.check(patch(blob, offset, 'I', value), (), 1, 'bad-header'))

    def test_positioned_short_read_and_cursor(self):
        c = Code(3).open().io().expect(1).value(COUNT, 3).value(OV+8, 3)
        c.value(BUF, int.from_bytes(b'defZ', 'little')).io(at=0).expect(1).value(COUNT, 0)
        self.assertIn(b'reads=1 writes=0', self.check(c))

    def test_high_word_eof_and_invalid_event(self):
        self.check(Code(1 << 32).open().io().error(38).value(OV, 0xc0000011).value(COUNT, 0))
        self.check(Code(event=1).open().io().error(50).lock().error(50))
        self.check(Code(1 << 63).open().io().error(87))
        self.check(Code().open().io(at=0x1000), INPUT, 6, 'memory-fault')

    def test_positioned_write_hole_and_cursor(self):
        c = Code(2).open(True).io(True).expect(1).value(OV+8, 4).value(COUNT, 4)
        c.io(True, at=0, size=2).expect(1)
        self.check(c, OUTPUT, output=b'\0\0WXYZWX')

    def test_failed_positioned_write_discards_previous_bytes(self):
        c = Code().open(True).io(True, at=0).expect(1).io(True, at=0x1000)
        self.check(c, OUTPUT, 6, 'memory-fault')
        self.check(Code(1 << 32).open(True).io(True), OUTPUT, 3, 'bounds')

    def test_conflict_wrong_owner_and_exact_unlock(self):
        c = Code().open().open(second=True).lock().expect(1)
        c.lock(handle=SECOND).error(33).io(handle=SECOND, at=0).error(33)
        c.lock(unlock=True, handle=SECOND).error(158).lock(unlock=True, length=1).error(158)
        c.lock(unlock=True).expect(1).io(handle=SECOND).expect(1)
        self.assertIn(b'locks=1 unlocks=1', self.check(c))

    def test_shared_lock_denies_writes_including_owner(self):
        c = Code().open(True).open(True, True).lock(1).expect(1).lock(1, handle=SECOND).expect(1)
        c.io(True).error(33).io(True, SECOND, at=0).error(33)
        c.lock(unlock=True).expect(1).lock(unlock=True, handle=SECOND).expect(1).io(True).expect(1)
        self.check(c, OUTPUT, output=b'WXYZ')

    def test_lock_stack_releases_exclusive_first(self):
        c = Code().open().open(second=True).lock().expect(1).lock(1).expect(1)
        c.lock(unlock=True).expect(1).io(handle=SECOND).expect(1)
        c.lock(handle=SECOND).error(33).lock(unlock=True).expect(1).lock(handle=SECOND).expect(1)
        self.check(c)

    def test_duplicate_releases_on_last_close(self):
        c = Code().open().open(second=True).lock().expect(1)
        c.emit('48c7c1ffffffff 4889fa 4989c8').lea('r9', DUP)
        c.emit('48c744242000000000 48c744242800000000 48c744243002000000')
        c.api('DuplicateHandle').expect(1).emit(FIRST).api('CloseHandle').expect(1)
        c.io(handle=SECOND).error(33).rip('488b0d', DUP).api('CloseHandle').expect(1)
        c.io(handle=SECOND).expect(1)
        self.check(c)

    def test_invalid_lock_and_disjoint_high_range(self):
        c = Code(1 << 32).open().open(second=True).lock(7).error(87).lock(length=0).error(87)
        c.lock().expect(1).io(handle=SECOND, at=0).expect(1).lock(unlock=True).expect(1)
        self.check(c)

    def test_srw_try_registration_and_ownership(self):
        c = Code().lea('rcx', OV).api('InitializeSRWLock')
        c.lea('rcx', OV).api('AcquireSRWLockExclusive')
        c.lea('rcx', OV).api('TryAcquireSRWLockExclusive').expect(0)
        c.lea('rcx', OV).api('ReleaseSRWLockExclusive')
        c.lea('rcx', OV).api('TryAcquireSRWLockExclusive').expect(1)
        for add in (1, 0):
            c.lea('rcx', 0x1000).emit('ba').emit(u32(add)).api('SetConsoleCtrlHandler').expect(1)
        c.lea('rcx', 0x1000).emit('31d2').api('SetConsoleCtrlHandler').error(87)
        self.check(c, ())
        self.check(Code().lea('rcx', OV).api('ReleaseSRWLockExclusive'), (), 10, 'api-policy')
        self.check(Code().lea('rcx', OV).emit('ba01000000').api('SetConsoleCtrlHandler'),
                   (), 6, 'memory-fault')

    def test_locked_alu_requires_writable_memory_in_cli(self):
        c = Code().emit('b808000000').rip('f00905', COUNT).value(COUNT, 8)
        c.rip('f00105', COUNT).value(COUNT, 16)
        self.check(c, ())
        for op in ('f009c0', 'f00bc0', 'f039c0'):
            self.check(Code().emit(op), (), 7, 'unsupported-opcode')
        self.check(Code().rip('f00905', 0x1000), (), 6, 'memory-fault')
        from compact_windows_w2 import pe
        self.check(pe(bytes.fromhex('f00901 c3')), (), 7, 'unsupported-opcode', cli=False)

    def test_filetime_utc_leap_and_century_boundaries(self):
        for year, month, day in [(1601, 1, 1), (1900, 3, 1), (1970, 1, 1), (2000, 2, 29), (2400, 2, 29)]:
            dt = datetime.date(year, month, day)
            days = (dt-datetime.date(1601, 1, 1)).days
            c = Code()
            struct.pack_into('<Q', c.data, 32, (days*86400000+86399999)*10000)
            c.lea('rcx', OV).lea('rdx', BUF).api('FileTimeToSystemTime').expect(1)
            c.emit('31c9').lea('rdx', BUF).rip('4c8d05', OV).api('SystemTimeToTzSpecificLocalTime').expect(1)
            c.value(OV, year+(month << 16)).value(OV+4, dt.isoweekday()%7+(day << 16))
            c.value(OV+8, 23+(59 << 16)).value(OV+12, 59+(999 << 16))
            c.lea('rcx', OV).api('GetTimeZoneInformation').expect(0).value(OV, 0)
            self.check(c, ())


if __name__ == '__main__':
    unittest.main()
