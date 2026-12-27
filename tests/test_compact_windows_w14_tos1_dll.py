# SPDX-License-Identifier: GPL-3.0-only
"""End-to-end regression tests for W14. The probe uses production runtime sources."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from compact_windows_w14_dll import (CERT, Code, NAME, OUTPUT, certificate,
                                    client, compiled_library, imported_pe, library, patch, pe)

PROGRAM = client()
DLL = library()


def load_call(api, name=NAME, file=0, flags=0, then=''):
    names = (api, 'GetLastError')+((then,) if then else ())
    payload = name.encode('utf-16le' if api.endswith('W') else 'ascii')+bytes(16)
    c = Code().emit('4883ec28').lea('rcx', 0x2400)
    c.emit(b'\xba'+struct.pack('<I', file)+b'\x41\xb8'+struct.pack('<I', flags)).call(api, names)
    if then:
        c.emit('4889c1').call(then, names)
    c.emit('4883c428 c3')
    return imported_pe(c.bytes, names, payload)


class Dll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        d = Path(cls.temp.name)
        cls.probe, cls.exe, cls.dll = d/'probe', d/'client.exe', d/'source.bin'
        w = ROOT/'ryzova/compat/windows'
        sources = [w/(name+'.c') for name in ('api', 'loader', 'cpu', 'crt', 'files', 'sync_objects')]
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-pedantic', '-Wall', '-Wextra',
                        '-Werror', '-O1', '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-I', w, *sources, ROOT/'tests/fixtures/windows_w14_tos1_probe.c',
                        '-o', cls.probe], check=True)

    def run_pe(self, exe=PROGRAM, dll=DLL, mode='plain', fail=False):
        if exe is not None:
            self.exe.write_bytes(exe)
        if dll is not None:
            self.dll.write_bytes(dll)
        r = subprocess.run([self.probe, mode, self.exe, self.dll if dll is not None else '-'],
                           capture_output=True, timeout=10)
        self.assertEqual(r.returncode, int(fail), r.stderr)
        if fail:
            self.assertEqual(r.stdout, b'')
        return r.stdout, r.stderr.decode()

    def deny(self, message, **kwargs):
        _, reason = self.run_pe(fail=True, **kwargs)
        self.assertIn(message, reason)
        self.assertIn('steps=0', reason)

    def test_named_ordinal_and_final_unload(self):
        out, result = self.run_pe()
        self.assertEqual(out, OUTPUT)
        self.assertIn('code=0 error=126 refs=0', result)
        # Changing the DLL's own constant changes execution in the EXE.
        out, result = self.run_pe(dll=patch(DLL, 0x500, 'I', 74))
        self.assertEqual(out, b'')
        self.assertIn('code=1', result)

    def test_compiler_dll_and_empty_import_descriptor(self):
        self.assertEqual(self.run_pe(dll=compiled_library())[0], OUTPUT)
        # A null descriptor can be present. A non-null byte is a dependency.
        empty = patch(DLL, 0x98+120, 'II', 0x2080, 24)
        self.assertEqual(self.run_pe(dll=empty)[0], OUTPUT)
        self.deny('unsupported-image', dll=patch(empty, 0x497, 'B', 1))

    def test_no_dll_or_no_api_authority(self):
        self.deny('unsupported-image', dll=None)
        self.deny('api-policy', mode='deny')
        for name in ('LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW',
                     'FreeLibrary', 'GetModuleHandleW'):
            with self.subTest(name=name):
                self.deny('unsupported-image', exe=imported_pe(b'\xc3', (name,)), dll=None)

    def test_ansi_wide_and_null_flags(self):
        for name in ('LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW'):
            with self.subTest(name=name):
                _, result = self.run_pe(load_call(name, NAME.upper(), then='FreeLibrary'))
                self.assertIn('code=1 error=0 refs=0', result)
        for file, flags in ((1, 0), (0, 2)):
            _, result = self.run_pe(load_call('LoadLibraryExA', file=file, flags=flags))
            self.assertIn('code=0 error=87 refs=0', result)

    def test_no_path_search_or_unrelated_modules(self):
        for name in ('../'+NAME, 'C:\\'+NAME, 'source.bin', 'kernel32.dll', 'cwcalc14', 'ñ.dll', 'X'*64):
            with self.subTest(name=name):
                _, result = self.run_pe(load_call('LoadLibraryW', name))
                self.assertIn('code=0 error=126 refs=0', result)

    def test_bad_handle_wrong_case_and_ordinal_bounds(self):
        for before, after in ((b'Add\0', b'add\0'), (b'\xba\x08\0\0\0', b'\xba\x06\0\0\0'),
                              (b'\xba\x08\0\0\0', b'\xba\x09\0\0\0')):
            self.assertEqual(PROGRAM.count(before), 1)
            self.assertIn('code=1 error=127', self.run_pe(PROGRAM.replace(before, after))[1])
        _, result = self.run_pe(load_call('LoadLibraryA', 'absent.dll', then='FreeLibrary'))
        self.assertIn('code=0 error=6 refs=0', result)

    def test_call_after_last_free_and_clean_relaunch(self):
        _, result = self.run_pe(client(stale=True), fail=True)
        self.assertRegex(result, r'^memory-fault steps=[1-9].*refs=0')
        self.assertEqual(self.run_pe()[0], OUTPUT)

    def test_attachment_capacity_and_alias(self):
        for mode in ('short', 'alias'):
            self.deny('memory-fault', mode=mode)

    def test_image_boundaries_and_dll_role(self):
        for at, fmt, value in ((0x96, 'H', 0x22), (0xa8, 'I', 0x1000), (0xb0, 'Q', 0x140000000),
                               (0xb0, 'Q', 0x20000), (0x98+120, 'II', (0x2000, 40)),
                               (0x98+112, 'II', (0, 0)), (0x98+108, 'I', 0),
                               (0x188+40+36, 'I', 0xc0000040), (0x188+40+20, 'I', 512),
                               (0x188+24, 'I', 8), (0x188+8, 'I', 8), (0x188+40+8, 'I', 48)):
            with self.subTest(at=at, value=value):
                args = value if isinstance(value, tuple) else (value,)
                self.deny('steps=0', dll=patch(DLL, at, fmt, *args))
        self.deny('unsupported-image', exe=DLL, dll=None)
        self.deny('steps=0', dll=DLL[:-1])

    def test_directory_counts_spans_and_names(self):
        for offset, fmt, value in ((12, 'I', 0xffffffff), (16, 'I', 65535), (20, 'I', 65),
                                   (24, 'I', 65), (28, 'I', 0x207c), (32, 'I', 0x1fff),
                                   (36, 'I', 0xffffffff), (40, 'I', 0x2060), (40, 'I', 0),
                                   (40, 'I', 0x10ff), (48, 'I', 0x2070), (56, 'H', 2),
                                   (80, '13s', b'kernel32.dll\0'), (80, '13s', b'../a.dll\0'),
                                   (96, '32s', b'Z'*32)):
            with self.subTest(at=offset, value=value):
                self.deny('steps=0', dll=patch(DLL, 0x400+offset, fmt, value))
        # One name, two ordinals. The unnamed second slot is still callable.
        self.assertEqual(self.run_pe(dll=patch(DLL, 0x418, 'I', 1))[0], OUTPUT)

    def test_permissions_before_and_after_load(self):
        for code in ('c6050000000000', 'c605f90f000000', 'e9fb0f0000'):
            # Attempt writes to text or read-only data, or execute data.
            data = bytes.fromhex(code)
            _, result = self.run_pe(dll=patch(DLL, 512, str(len(data))+'s', data), fail=True)
            self.assertRegex(result, '^memory-fault steps=[1-9]')
        self.assertIn('refs=1', self.run_pe(load_call('LoadLibraryW'))[1])

    def test_opt_in_only_and_preserved_inputs(self):
        data = certificate(PROGRAM)
        self.deny('unsupported-image', exe=data)
        self.deny('invalid PE certificate range', mode='cert')
        self.assertEqual(self.run_pe(data, mode='cert')[0], OUTPUT)
        self.assertEqual(self.exe.read_bytes(), data)
        self.assertEqual(self.dll.read_bytes(), DLL)

    def test_sparse_certificate_at_eof(self):
        at = 1 << 30
        framed = certificate(PROGRAM, at)
        with self.exe.open('wb') as f:
            f.write(framed[:-len(CERT)])
            f.seek(at)
            f.write(CERT)
        self.deny('unsupported PE certificate directory', exe=None)
        out, result = self.run_pe(None, mode='cert')
        self.assertEqual(out, OUTPUT)
        self.assertIn(f'packed={len(framed)}', result)
        self.assertEqual(self.exe.stat().st_size, at+len(CERT))

    def test_framing_range_and_overlap(self):
        data = certificate(PROGRAM)
        for at, fmt, value in ((0x98+108, 'I', 4), (0x98+144, 'I', 0), (0x98+148, 'I', 0),
                               (-16, 'I', 0xffffffff), (-16, 'I', 8), (-12, 'H', 0x100),
                               (-10, 'H', 1), (0x98+144, 'I', 0xfffffff8)):
            with self.subTest(at=at, value=value):
                self.deny('steps=0', exe=patch(data, at, fmt, value), mode='cert')
        self.deny('PE section overlaps certificate', exe=certificate(PROGRAM[:-16]), mode='cert')
        for data in (data+b'0', data[:-1], certificate(PROGRAM+b'X'), certificate(PROGRAM)+CERT,
                     patch(PROGRAM, 0x98+144, 'II', len(PROGRAM), 65544)+bytes(65544)):
            self.deny('invalid PE certificate range', exe=data, mode='cert')

    def test_record_before_limit_and_independent_admission(self):
        # A valid container cannot override directory, subsystem or CPU rules.
        image = patch(PROGRAM, 0x98+112+13*8, 'II', 0x2100, 40)
        self.deny('unsupported-image', exe=certificate(image), mode='cert')
        image = patch(pe(b'\xc3'), 0x188+16, 'I', 4 << 20)
        data = certificate(image[:512]+bytes(4 << 20))
        self.deny('PE headers, sections and certificate exceed 4 MiB', exe=data, mode='cert')
        self.deny('unsupported WIN_CERTIFICATE record', exe=patch(data, -10, 'H', 3), mode='cert')


if __name__ == '__main__':
    unittest.main()
