# SPDX-License-Identifier: GPL-3.0-only
"""Strict startup linking with the production PE parser and AMD64 interpreter."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from compact_windows_w2 import PREFERRED
from compact_windows_w14_dll import BASE, NAME, certificate, library, patch
from compact_windows_w15_link import IAT, OUTPUT, SECOND, Program, boost, client, compiled, image

EXE, DLL, BOOST = client(), library(), boost()
BOTH = (DLL, BOOST)


def one(symbol=8, module=NAME):
    code = Program().emit('4883ec28').invoke(0).emit('4883c428 c3')
    return image(code.bytes, ((module, (symbol,)),))


def thunk(exe, value):
    # Mirror the first lookup value in the unbound address table.
    return patch(patch(exe, 0x500, 'Q', value), 0x600, 'Q', value)


def tls_client():
    # The EXE callback calls ordinal 8 and saves its return for the entry point.
    code = Program().rip('8b05', 0x2600).emit('c3')
    callback = PREFERRED+0x1000+len(code.bytes)
    code.emit('4883ec28').invoke(0).rip('8905', 0x2600).emit('4883c428 c3')
    exe = bytearray(image(code.bytes, ((NAME, (8,)),), bytes(16)))
    raw = len(exe)
    exe.extend(bytes(512))
    struct.pack_into('<H', exe, 0x86, 3)
    struct.pack_into('<I', exe, 0x98+56, 0x4000)
    struct.pack_into('<II', exe, 0x98+112+9*8, 0x3000, 40)
    struct.pack_into('<8sIIII12xI', exe, 0x188+80, b'.rdata', 56, 0x3000, 512, raw, 0x40000040)
    struct.pack_into('<QQQQIIQQ', exe, raw, 0, 0, PREFERRED+0x2608, PREFERRED+0x3028, 0, 0, callback, 0)
    return exe


class Link(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.probe = cls.root/'probe'
        runtime = ROOT/'ryzova/compat/windows'
        sources = [runtime/(name+'.c') for name in ('api', 'loader', 'cpu', 'crt', 'files', 'sync_objects')]
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-pedantic', '-Wall', '-Wextra',
                        '-Werror', '-O1', '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-I', runtime, *sources, ROOT/'tests/fixtures/windows_w15_tos1_probe.c',
                        '-o', cls.probe], check=True)

    def execute(self, exe=EXE, dlls=BOTH, mode='plain', status='ok', code=0, output=b'', entered=True):
        paths = []
        for i, blob in enumerate((exe, *dlls)):
            path = self.root/f'input{i}.bin'
            path.write_bytes(blob)
            paths.append(path)
        result = subprocess.run([self.probe, mode, *paths], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, int(status != 'ok'), result.stderr)
        self.assertEqual(result.stdout, output)
        steps = '[1-9][0-9]*' if entered else '0'
        self.assertRegex(result.stderr.decode(), rf'^{status} steps={steps} code={code} error=\d+ '
                         rf'active={int(entered)} bytes=\d+ imports=\d+\n$')
        return result.stderr

    def refuse(self, exe=EXE, dlls=BOTH, status='unsupported-image', mode='plain'):
        self.execute(exe, dlls, mode, status, entered=False)

    def test_two_modules_named_ordinal_and_dynamic_lookup(self):
        self.assertNotIn(OUTPUT, EXE)
        for order in (BOTH, BOTH[::-1]):
            receipt = self.execute(dlls=order, output=OUTPUT)
            self.assertIn(b'bytes=24576 imports=11', receipt)
        self.execute(dlls=(DLL, patch(BOOST, 0x500, 'I', 88)), output=b'W15 LINX OK\n')

    def test_linker_generated_c_client_through_import_library(self):
        exe, dll = compiled()
        self.assertIn(b'imports=2', self.execute(exe, (dll,), code=102))

    def test_exe_tls_callback_can_call_import_before_entry(self):
        self.execute(tls_client(), (DLL,), code=73)

    def test_four_imported_modules(self):
        modules, dlls = [], []
        code = Program().emit('4883ec28 31db')
        for i in range(4):
            name = f'calc{i}.dll'
            modules.append((name, ('Value',)))
            dll = patch(DLL, 0xb0, 'Q', BASE+i*65536)
            dll = patch(dll, 0x450, '16s', name.encode())
            dlls.append(patch(dll, 0x500, 'I', 1 << i))
            code.invoke(i*2).emit('01c3')
        code.emit('89d8 4883c428 c3')
        self.execute(image(code.bytes, modules), dlls[::-1], code=15)

    def test_borrowed_handle_cannot_release_startup_binding(self):
        code = Program().emit('4883ec28').lea('rcx', 0x2600).api('GetModuleHandleA')
        code.emit('4889c1').api('FreeLibrary').emit('85c0 7402 0f0b').invoke(4).emit('4883c428 c3')
        receipt = self.execute(image(code.bytes, payload=SECOND.encode()+b'\0'), code=75)
        self.assertIn(b'error=6 ', receipt)

    def test_case_hint_and_lookup_fallback(self):
        exe = one('Value', NAME.upper())
        hint = struct.unpack_from('<Q', exe, 0x500)[0]-0x2000+0x400
        self.execute(patch(exe, hint, 'H', 65535), (DLL,), code=73)
        self.execute(patch(exe, 0x400, 'I', 0), (DLL,), code=73)
        for symbol in ('value', 'Missing', 'GetProcAddress'):
            self.refuse(one(symbol), (DLL,))
        self.refuse(one('Value', './'+NAME), (DLL,))

    def test_ordinal_base_and_reserved_bits(self):
        self.execute(one(65535), (patch(DLL, 0x410, 'I', 65534),), code=73)
        self.execute(one(), (patch(DLL, 0x418, 'I', 0),), code=73)
        for ordinal in (0, 6, 9, 65535, 65536+8, (1 << 62)+8):
            self.refuse(one(ordinal), (DLL,))
        self.refuse(thunk(EXE, 1 << 32 | 0x2300))
        self.refuse(thunk(EXE, 0x2fff))

    def test_builtin_contracts_are_not_replaceable(self):
        self.refuse(image(b'\xc3', ((NAME, (8,)), ('kernel32.dll', (8,)))), (DLL,))
        self.refuse(dlls=(DLL, patch(BOOST, 0x450, '16s', b'KERNEL32.dll')))
        self.refuse(mode='deny', status='api-policy')

    def test_missing_unused_and_duplicate_grants(self):
        self.refuse(dlls=(), status='api-policy')
        self.refuse(dlls=(DLL,))
        self.refuse(one())
        self.refuse(dlls=(DLL, patch(BOOST, 0x450, '16s', NAME.upper().encode())))
        self.refuse(image(b'\xc3', ((NAME, (8,)), (NAME.upper(), ('Add',)))), (DLL,))

    def test_invalid_last_module_and_late_unresolved_symbol(self):
        self.refuse(dlls=(DLL, patch(BOOST, 0x428, 'I', 0x2060)), status='unsafe-mapping')
        self.refuse(dlls=(DLL, patch(BOOST, 0x98+16, 'I', 0x1000)))
        self.refuse(image(b'\xc3', ((NAME, (8,)), (SECOND, (8, 'Missing')))))
        self.execute(output=OUTPUT)

    def test_mapping_collisions_and_total_memory(self):
        for base in (BASE, PREFERRED, 0x20000):
            self.refuse(dlls=(DLL, patch(BOOST, 0xb0, 'Q', base)), status='unsafe-mapping')
        self.refuse(dlls=tuple(patch(dll, 0x98+56, 'I', 32 << 20) for dll in BOTH),
                    status='memory-fault')

    def test_unbound_table_validation(self):
        self.refuse(patch(EXE, 0x600, 'Q', BASE+0x1000), status='bad-header')
        self.refuse(patch(EXE, 0x404, 'I', 1))
        self.refuse(patch(EXE, 0x98+212, 'I', 8), status='bad-header')
        self.refuse(patch(EXE, 0x400, 'I', IAT+3*8), status='bad-header')

    def test_iat_and_dll_are_immutable_at_execution(self):
        for address in (PREFERRED+IAT, BASE+0x1000, BASE+0x2100):
            code = b'\x48\xb9'+struct.pack('<Q', address)+bytes.fromhex('31c0 8901 c3')
            self.execute(image(code), status='memory-fault')

    def test_snapshot_revalidation_and_backing(self):
        self.refuse(mode='short', status='memory-fault')
        self.refuse(mode='alias', status='memory-fault')
        self.refuse(mode='mutate', status='bad-header')
        self.execute(mode='corrupt', output=OUTPUT)

    def test_executable_input_profiles(self):
        self.execute(mode='sections', output=OUTPUT)
        self.refuse(certificate(EXE))
        self.execute(certificate(EXE), mode='cert', output=OUTPUT)

    def test_instruction_budget_in_dll(self):
        # A loop inside DLL code shares the caller's instruction counter.
        looping = patch(DLL, 0x208, '2s', b'\xeb\xfe')
        receipt = self.execute(one(), (looping,), mode='budget', status='instruction-budget')
        self.assertIn(b'steps=4 ', receipt)


if __name__ == '__main__':
    unittest.main()
