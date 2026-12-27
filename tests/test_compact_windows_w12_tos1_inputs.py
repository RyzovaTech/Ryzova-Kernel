# SPDX-License-Identifier: GPL-3.0-only
"""W12 snapshot admission, descriptor lifetime and Windows SIMD execution."""
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
sys.path.insert(0, str(FIXTURES))
from windows_w12_tos1_client import client, SAMPLE, MASKS, IMPORTS
from compact_windows_w2 import pe, PREFERRED
from compact_windows_w3 import build, execute


@unittest.skipUnless(platform.machine() == 'x86_64' and shutil.which('gcc') and shutil.which('ld'),
                     'requires AMD64 GCC and GNU ld')
class InputFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.probe = build(cls.work/'strict')
        cls.exe = cls.work/'client.exe'
        cls.exe.write_bytes(client())
        cls.source = cls.work/'source file'
        cls.hidden = cls.work/'other.txt'
        cls.hidden.write_bytes(b'not granted')

    def setUp(self):
        self.source.write_bytes(SAMPLE)

    def command(self, op='g', files=None, masks=MASKS):
        if files is None:
            files = [('a.txt', self.source)]
        args = [x for name, path in files for x in ('-input-file', name, path)]
        return [self.probe, *args, '-stream', '1024', self.exe, op+'.exe', 'N', 'v', '3',
                str(masks[0]), '262144', *map(str, masks[1:])]

    def result(self, cmd):
        with tempfile.TemporaryFile() as data:
            data.write(b'unread\n')
            data.seek(0)
            p = subprocess.run(cmd, stdin=data, cwd=self.work, capture_output=True, timeout=15)
            self.assertEqual(data.tell(), 0)
        self.assertEqual(p.stdout, b'')
        return p.returncode, p.stderr

    def ok(self, op='g', **kw):
        self.assertEqual(self.result(self.command(op, **kw)), (0, b''))

    def test_stat_open_handle_transfer_and_reuse(self):
        self.ok()
        self.assertEqual(self.source.read_bytes(), SAMPLE)

    def test_ungranted_sibling_escape_write_create_and_missing(self):
        self.ok('n')
        self.assertEqual(self.source.read_bytes(), SAMPLE)
        self.assertEqual(self.hidden.read_bytes(), b'not granted')

    def test_exclusive_win32_handle_blocks_crt_until_close(self):
        self.ok('s')

    def test_text_crlf_control_z_and_double_close(self):
        self.ok('t')

    def test_thirteen_descriptors_then_reuse(self):
        self.ok('e')

    def test_four_mib_file_read_budget_survives_reopen(self):
        self.source.write_bytes(b'X'*65536)
        self.ok('q')
        self.ok('q')

    def test_empty_file(self):
        self.source.write_bytes(b'')
        self.ok('z')

    def test_invalid_destination_stale_stream_and_recovery(self):
        for op in ('p', 'x'):
            self.assertEqual(self.result(self.command(op)), (1, b'Windows stopped: crt-contract\n'))
        self.ok()

    def test_reserved_traversal_absolute_and_non_ascii_names(self):
        for name in ('', 'con.txt', 'COM1', '../a', '..\\b', '/a', 'q:foo', 'a//b',
                     'a/.', 'a.txt ', 'abc.', 'සිංහල', 'a'*64, 'abc/../b', 'a:b'):
            with self.subTest(name=name):
                self.assertEqual(self.result(self.command(files=[(name, self.source)])),
                                 (65, b'Windows input: invalid input file name\n'))

    def test_case_separator_and_prefix_collisions_before_open(self):
        for a, b in [('A', 'a'), ('folder/a', 'Folder\\A'), ('a', 'A/b'), ('a/b', 'a')]:
            files = [(a, self.work/'missing'), (b, self.source)]
            self.assertEqual(self.result(self.command(files=files)),
                             (65, b'Windows input: ambiguous input file name\n'))

    def test_file_count_and_late_admission_failure(self):
        files = [('a.txt', self.source)]+[(str(i), self.source) for i in range(7)]
        self.ok(files=files)
        self.assertEqual(self.result(self.command(files=files+[('extra', self.source)])), (64, b''))
        files[-1] = ('missing', self.work/'absent')
        self.assertEqual(self.result(self.command(files=files)),
                         (65, b'Windows input: input file open failed\n'))
        self.ok()

    def test_host_source_kind_and_size(self):
        link = self.work/'link'
        link.symlink_to(self.source)
        fifo = self.work/'fifo'
        os.mkfifo(fifo)
        for path in (link, fifo, self.work):
            self.assertEqual(self.result(self.command(files=[('a.txt', path)]))[0], 65)
        self.source.write_bytes(bytes(65537))
        self.assertEqual(self.result(self.command()),
                         (65, b'Windows input: input file exceeds 65536 bytes\n'))

    def test_stream_required_and_batch_and_snapshot_rejected(self):
        cmd = self.command()
        for bad in [cmd[:4]+cmd[6:], [cmd[0], '-batch', '1', *cmd[1:]],
                    [cmd[0], '-stdin', *cmd[1:]], cmd[:2], cmd[:3], cmd[:4]]:
            self.assertEqual(self.result(bad), (64, b''))

    def test_all_six_new_imports_need_explicit_grants_before_open(self):
        for word, bit in [(3, 31)]+[(4, b) for b in range(5)]:
            masks = list(MASKS)
            masks[word] ^= 1 << bit
            cmd = self.command(files=[('a.txt', self.work/'absent')], masks=masks)
            self.assertEqual(self.result(cmd), (1, b'Windows admission: api-policy\n'))
        self.assertEqual(self.result(self.command(masks=(*MASKS[:4], 0x81f))), (64, b''))

    def test_wrong_import_contract(self):
        imports = dict(IMPORTS)
        imports['api-ms-win-crt-heap-l1-1-0.dll'] = imports.pop('api-ms-win-crt-math-l1-1-0.dll')
        exe = self.work/'wrong.exe'
        exe.write_bytes(client(imports))
        cmd = self.command()
        cmd[cmd.index(self.exe)] = exe
        self.assertEqual(self.result(cmd), (1, b'Windows admission: unsupported-image\n'))

    def simd(self, code):
        exe = self.work/'simd.exe'
        exe.write_bytes(pe(code, bytes(4088)+struct.pack('<Q', 0x11223344)))
        report = execute(self.probe, exe)
        return report['status'], report.get('exit_code')

    def test_movddup_register_alias_flags_and_high_lane(self):
        # Set carry, duplicate xmm0, return the high lane only if carry survived.
        code = bytes.fromhex('b8 2a000000 66 48 0f 6e c0 83 f8 2b f2 0f 12 c0 0f 12 c8 66 0f 7e c8 72 02 31 c0 c3')
        self.assertEqual(self.simd(code), (0, 42))

    def test_movddup_final_eight_bytes_and_cross_boundary_fault(self):
        suffix = bytes.fromhex('f2 0f 12 00 0f 12 c8 66 0f 7e c8 c3')
        address = PREFERRED+0x3000-8
        self.assertEqual(self.simd(b'\x48\xb8'+struct.pack('<Q', address)+suffix), (0, 0x11223344))
        self.assertEqual(self.simd(b'\x48\xb8'+struct.pack('<Q', address+1)+suffix)[0], 6)
        self.assertEqual(self.simd(bytes.fromhex('f0 f2 0f 12 c0 c3'))[0], 7)
