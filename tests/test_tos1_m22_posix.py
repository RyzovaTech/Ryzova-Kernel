# SPDX-License-Identifier: GPL-3.0-only
"""Small ABI programs plus replay of both genuine Mac reference sets."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
import compact_macos_m22_check as ref

DATA = (1 << 32) + 8192
NEG = (1 << 64) - 1


class Client:
    """Minimal x86-64 fixture. Each import is called via its real bind slot."""
    def __init__(self, data=b''):
        self.code = bytearray(b'\x55')
        self.data = data
        self.imports = []

    def call(self, name, *args):
        # None forwards RAX. All other arguments are exact 64-bit words.
        for i, value in enumerate(args):
            reg = [7, 6, 2, 1][i]
            if value is None:
                self.code.extend(bytes([0x48, 0x89, 0xc0+reg]))
            else:
                self.code.extend(bytes([0x48, 0xb8+reg])+struct.pack('<Q', value))
        key = (1, ('_'+name).encode())
        if key not in self.imports:
            self.imports.append(key)
        slot = 4096+8*self.imports.index(key)
        self.code.extend(b'\xff\x15'+struct.pack('<i', slot-dy.ENTRY-len(self.code)-6))
        return self

    def check(self, value):
        self.code.extend(b'\x48\x3d'+struct.pack('<i', value)+b'\x74\x07\xb8\x63\0\0\0\x5d\xc3')
        return self

    def errno(self, value):
        self.call('__error')
        self.code.extend(b'\x8b\x00')
        return self.check(value)

    def image(self):
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', data=self.data, needs=[dy.SYSTEM], imports=self.imports)


class Posix(DemandFixture):
    def run_cli(self, program, *opts, argv=('probe',), stdin=b'', output=b'', want=0,
                reason='ok', inspect=False, swap=False):
        path = self.root/'guest'
        if isinstance(program, Path):
            path = program
        else:
            path.write_bytes(program.image() if isinstance(program, Client) else program)
        args = [self.runner, '--demand', '1']
        if swap:
            args.extend(['--swap', '4'])
        if inspect:
            args.append('--inspect')
        args.extend(['--posix', *opts, path])
        if argv is not None:
            args.extend(['--', *argv])
        run = subprocess.run(args, input=stdin, capture_output=True, timeout=15)
        self.assertEqual((run.returncode, run.stdout), (want, output), run.stderr)
        if want == 64:
            return
        s = fields(run.stderr)
        self.assertEqual((s['reason'], s['remaining']), (reason, 0), run.stderr)
        self.assertLessEqual(s['charged'], 256)
        return s

    def test_entry_registers_and_exit(self):
        for arm in (True, False):
            app = dy.image(dy.words(0xd65f03c0) if arm else b'\x89\xf8\xc3', arm=arm)
            self.run_cli(app, argv=('name', '', 'x'), want=3)
            self.run_cli(dy.exe(arm, 1, b'_exit', [dy.SYSTEM]), want=41)
        self.run_cli(Client().call('exit', 260).call('write', 1, DATA, 1), want=4)
        app = dy.image(b'\xbf\x09\0\0\0\xff\x25'+dy.words(4096-dy.ENTRY-11),
                       needs=[dy.SYSTEM], imports=[(1, b'_exit')])
        self.run_cli(app, want=9)

    def test_explicit_mode_and_argv(self):
        c = Client().call('getprogname').call('puts', None)
        c.call('getenv', DATA).check(0).call('_NSGetArgc')
        c.code.extend(b'\x8b\x00')
        c.check(2)
        self.run_cli(c, argv=('dir/tool', '--stdin'), output=b'tool\n')
        self.launch(c.image(), want=65, reason='unresolved-symbol')
        for bad in [None, (), ('',), ('x',)*33]:
            self.run_cli(c, argv=bad, want=64)
        self.run_cli(c, argv=('x'*12288,), want=65, reason='posix-argv')

    def test_inspection_and_unknown_import(self):
        c = Client().call('open', DATA, 0)
        s = self.run_cli(c, '--read-only', 'x', self.root/'missing', inspect=True, argv=None, swap=True)
        self.assertEqual((s['services'], s['steps'], s['faults'], s['opens']), (0, 0, 0, 0))
        self.assertNotIn('quota_pages', s)
        self.run_cli(Client().call('unavailable'), want=65, reason='unresolved-symbol')

    def test_stdin_is_explicit_and_permissions_precede_io(self):
        c = Client().call('read', 0, DATA, 4).check(0)
        self.run_cli(c, stdin=b'test')
        c = Client().call('read', 0, 1 << 32, 4).check(-1).errno(14)
        c.call('read', 0, DATA, 4).check(4).call('write', 1, DATA, 4).check(4)
        self.run_cli(c, '--stdin', stdin=b'a\0bc', output=b'a\0bc')

    def test_readonly_grants_and_shared_offsets(self):
        src = self.root/'source'
        src.write_bytes(b'0123456789')
        c = Client(b'sample\0other\0')
        c.call('open', DATA+7, 0).check(-1).errno(2)
        c.call('open', DATA, 1).check(-1).errno(13)
        c.call('open', DATA, 0).check(3).call('dup2', 3, 7).check(7)
        c.call('open', DATA, 0).check(4).call('lseek', 7, NEG-2, 2).check(7)
        c.call('pread', 7, DATA, 2, 1).check(2).call('read', 3, DATA+2, 4).check(3)
        c.call('read', 4, DATA+5, 1).check(1).call('write', 1, DATA, 6)
        self.run_cli(c, '--read-only', 'sample', src, output=b'127890')
        self.assertEqual(src.read_bytes(), b'0123456789')
        for bad in ('..', 'x/y', '', 'a'*256):
            self.run_cli(c, '--read-only', bad, src, want=64)
        self.run_cli(c, '--read-only', 'x', self.root, want=65, reason='posix-grant')

    def test_sparse_64bit_offset(self):
        src = self.root/'sparse'
        with src.open('wb') as f:
            f.seek((1 << 32)+33)
            f.write(b'far')
        c = Client(b'asset\0').call('open', DATA, 0).check(3)
        c.call('pread', 3, DATA, 3, (1 << 32)+33).check(3)
        c.call('lseek', 3, NEG, 0).check(-1).errno(22).call('write', 1, DATA, 3)
        self.run_cli(c, '--read-only', 'asset', src, output=b'far')

    def test_pipe_alias_flags_eof_and_broken_pipe(self):
        c = Client(b'abcd').call('pipe', DATA+8).check(0)
        c.call('fcntl', 3, 0, 7).check(7).call('fcntl', 7, 4, 4).check(0)
        c.call('fcntl', 3, 3).check(4).call('fcntl', 3, 2, 1)
        c.call('fcntl', 7, 1).check(0).call('read', 7, DATA, 1).check(-1).errno(35)
        c.call('write', 4, DATA, 4).check(4).call('close', 4).call('read', 7, DATA+16, 8).check(4)
        c.call('read', 3, DATA, 1).check(0).call('write', 1, DATA+16, 4)
        self.run_cli(c, output=b'abcd')
        c = Client().call('pipe', DATA).call('close', 3).call('write', 4, DATA, 1).check(-1).errno(32)
        self.run_cli(c)

    def test_prevalidate_vectors_and_pipe_publication(self):
        c = Client(struct.pack('<4Q', DATA, 1, 0, 2))
        c.call('writev', 1, DATA, 2).check(-1).errno(14)
        c.call('pipe', 0).check(-1).errno(14).call('dup', 1).check(3)
        c.call('poll', 0, 0, 1).check(-1).errno(45).call('close', 16).check(-1).errno(9)
        self.run_cli(c)

    def test_bounded_strings_and_fortified_copy(self):
        c = Client(b'abcabc\0')
        c.call('strlen', DATA).check(6).call('strnlen', DATA, 4).check(4)
        c.call('strlcpy', DATA+16, DATA, 4).check(6).call('puts', DATA+16)
        c.call('strrchr', DATA, 98).call('puts', None).call('memchr', DATA, 120, 3).check(0)
        c.call('strdup', DATA).call('free', None)
        self.run_cli(c, output=b'abc\nbc\n')
        self.run_cli(Client().call('__memcpy_chk', DATA, DATA+8, 8, 7), want=65, reason='posix-service')

    def test_heap_reuse_and_quota(self):
        c = Client().call('malloc', 48)
        c.code.extend(b'\x49\x89\xc4')  # save pointer in r12
        c.call('memset', None, 1, 48).call('realloc', None, 8 << 20).check(0).errno(12)
        c.code.extend(b'\x4c\x89\xe0')
        c.call('free', None).call('calloc', 16, 3).call('memcmp', None, DATA, 48).check(0)
        c.call('calloc', NEG, 3).check(0).errno(12)
        self.run_cli(c)
        self.run_cli(Client().call('free', DATA), want=65, reason='posix-service')

    def test_large_paged_fill_and_cleanup(self):
        c = Client().call('malloc', 3 << 20).call('memset', None, 65, 3 << 20)
        c.code.extend(b'\x48\x05'+dy.words((3 << 20)-6))
        c.call('write', 1, None, 6).check(6)
        s = self.run_cli(c, output=b'AAAAAA', swap=True)
        self.assertGreater(s['evicted'], 500)
        self.assertEqual(s['remaining_slots'], 0)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        src = self.root/'source'
        src.write_bytes(ref.DATA)
        for arch in ref.CPUS:
            d = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            proof = json.loads((d/'reference.json').read_text())
            self.run_cli(d/'fd-probe', '--stdin', stdin=ref.STDIN, output=ref.STDIN)
            self.run_cli(d/'m21-large', '--objc', '--dylib', d/ref.LIBRARY, output=ref.LINKED)
            if 'posix_probe' not in proof:
                self.skipTest('reference predates M22')
            exe = ref.verify(arch, d, proof['posix_probe'])
            s = self.run_cli(exe, '--stdin', '--read-only', ref.ALIAS, src,
                             argv=('probe', ref.ALIAS, 'TOS1'), stdin=ref.STDIN, output=ref.STDOUT)
            self.assertEqual((s['opens'], s['input'], s['allocs'], s['live_blocks']), (2, 24, 3, 0))
            self.run_cli(exe, '--stdin', argv=('probe', ref.ALIAS, 'TOS1'), want=13)
        commands, markers = [], {}
        ref.guest_checks(commands, markers, self.root, 'http://10.0.2.2:8000',
                         Path(os.environ['MAC_M8_REFERENCES']))
        self.assertEqual(len(markers), 6)
        for command in commands:
            line = (command+'; echo CW6_STAGE_999\r').encode()
            self.assertLessEqual(len(line), 240, line)
