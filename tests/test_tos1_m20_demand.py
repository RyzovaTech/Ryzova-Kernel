# SPDX-License-Identifier: GPL-3.0-only
"""M20 guest programs use the same Mach-O layout on Linux and native Ryzova."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

import test_tos1_m14_dyld as dy
from compact_macos_m14_dyld import OUTPUT, verify

PAGE = 4096
BASE = 1 << 32
NAMES = [b'@rpath/lib'+bytes([c])+b'.dylib' for c in b'ABCD']
RET = b'\x31\xc0\xc3'


def segment(body, name):
    return next(i for t, i in dy.commands(body) if t == 25 and body[i+8:i+24].rstrip(b'\0') == name)


def info(body):
    return next(i for t, i in dy.commands(body) if t == 0x80000022)


def lazy(body):
    body = bytearray(body)
    off = info(body)
    body[off+32:off+40] = body[off+16:off+24]
    body[off+16:off+24] = bytes(8)
    return bytes(body)


def grow(body, pages):
    """Grow zero-fill without enlarging the file or moving its link metadata."""
    body = dy.changed(body, segment(body, b'__DATA')+32, 'Q', pages*PAGE)
    return dy.changed(body, segment(body, b'__LINKEDIT')+24, 'Q', BASE+(pages+2)*PAGE)


def pressure(pages=2048, dense=False):
    # Invoke the four-library chain before and after two sequential passes.
    # The leaf dereferences a slid pointer in __DATA to get its increment.
    # A lost dirty word or a missed refixup is observable inside the guest.
    code = bytearray(b'\x55')
    fail = []

    def rip(op, dest):
        code.extend(op)
        code.extend(struct.pack('<i', dest-dy.ENTRY-len(code)-4))

    def check():
        code.extend(b'\x75\0')
        fail.append(len(code)-1)

    def invoke():
        code.extend(b'\xbf'+dy.words(41))
        rip(b'\xff\x15', PAGE)
        code.extend(b'\x83\xf8\x2a')
        check()

    invoke()
    for reading in (False, True):
        rip(b'\x48\x8d\x35', 2*PAGE)  # lea rsi, [rip+data]
        code.extend(b'\xb9'+dy.words(pages))
        loop = len(code)
        if reading:
            code.extend(b'\x39\x0e')  # cmp [rsi], ecx
            check()
            if dense:
                code.extend(b'\x39\x4e\x40')  # cmp [rsi+64], ecx
                check()
        else:
            code.extend(b'\x89\x0e')  # mov [rsi], ecx
            if dense:
                # Two separated words cannot use K8's eight-byte window.
                code.extend(b'\x89\x4e\x40')
        code.extend(bytes.fromhex('48 81 c6 00100000 ff c9 75'))
        code.append((loop-len(code)-1) & 255)
    invoke()
    code.extend(b'\x5d'+RET)
    for pos in fail:
        code[pos] = len(code)-pos-1
    code.extend(b'\x5d\xb8'+dy.words(1)+b'\xc3')
    app = grow(lazy(dy.image(code, needs=NAMES[:1], imports=[(1, dy.STEP)])), pages)
    libs = [dy.image(dy.call(main=False), key, [nxt], [(1, dy.STEP)])
            for key, nxt in zip(NAMES, NAMES[1:])]
    leaf = b'\x48\x8b\x05'+dy.words(2*PAGE-dy.ENTRY-7)+b'\x8b\x00\x01\xf8\xc3'
    libs.append(dy.image(leaf, NAMES[-1], data=struct.pack('<QI', 2*PAGE+8, 1), rebase=True))
    return app, libs[::-1]


def fields(report):
    return {k: int(v) if v.isdigit() else v for k, v in
            re.findall(r'(\w+)=([\w-]+)', report.decode('ascii'))}


class DemandFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.runner = Path(temp.name)/'m20'
        root = dy.m1.ROOT/'ryzova/compat'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pedantic',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        *(root/'macos'/(s+'.c') for s in 'm20_runner m8_image m8_start m8_fma m8_heap'.split()),
                        *(root/'windows'/(s+'.c') for s in 'cpu loader api crt sync_objects files'.split()),
                        '-o', cls.runner], check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def launch(self, app, *libraries, want=0, output=b'', reason='ok', inspect=False, swap=None, objc=False):
        args = [self.runner, '--demand', '1']
        if swap is not None:
            args.extend(['--swap', str(swap)])
        args.append('--inspect' if inspect else '--link')
        if objc:
            args.append('--objc')
        for i, data in enumerate(libraries):
            p = self.root/f'library {i}'
            p.write_bytes(data)
            args.extend(['--dylib', p])
        if not isinstance(app, Path):
            path = self.root/'guest'
            path.write_bytes(app)
            app = path
        run = subprocess.run([*args, app], capture_output=True, timeout=15)
        self.assertEqual((run.returncode, run.stdout), (want, output), run.stderr)
        stats = fields(run.stderr)
        self.assertEqual((stats['reason'], stats['remaining']), (reason, 0), run.stderr)
        self.assertLessEqual(stats['charged'], 256)
        if inspect or reason not in ('ok', 'execution', 'lazy-symbol', 'memory', 'objc-service', 'objc-metadata'):
            self.assertEqual((stats['steps'], stats['faults'], stats['fetched']), (0, 0, 0))
        return stats, run.stderr


class Demand(DemandFixture):
    def test_k11_dense_pressure_and_quota_cleanup(self):
        app, libs = pressure(pages=768, dense=True)
        for inspect in (False, True):
            _, report = self.launch(app, *libs, inspect=inspect, **(
                dict(swap=4) if inspect else dict(want=65, reason='execution')))
            self.assertNotIn(b'K11_SWAP', report)
        short, _ = self.launch(app, *libs, want=65, reason='execution', swap=1)
        self.assertGreater(short['denied'], 0)
        self.assertEqual(short['remaining_slots'], 0)
        s, _ = self.launch(app, *libs, swap=4)
        self.assertEqual((s['remaining_slots'], s['error'], s['resolved']), (0, 0, 1))
        self.assertGreater(s['reads'], 256)
        self.assertGreater(s['writes'], 256)
        self.assertLessEqual(s['peak_slots'], s['quota_pages'])
        self.assertGreater(s['applied'], 5)

    def test_k11_standalone_route(self):
        from core_demand import macos
        path = self.root/'guest'
        path.write_bytes(macos(RET))
        run = subprocess.run([self.runner, '--demand', '1', '--swap', '1', path],
                             capture_output=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b'K3_PAGES', run.stderr)
        self.assertIn(b'K11_SWAP', run.stderr)
        self.assertNotIn(b'M20_', run.stderr)

    def test_dirty_restore_replay_and_reverse_order(self):
        app, libs = pressure()
        s, _ = self.launch(app, *libs)
        self.assertEqual((s['libs'], s['binds'], s['rebases'], s['lazy'], s['resolved']), (4, 4, 1, 1, 1))
        self.assertGreater(s['applied'], 5)
        self.assertEqual((s['charged'], s['code']), (256, 0))
        self.assertGreater(s['restored'], 1024)
        self.assertGreater(s['evicted'], 2048)
        self.assertGreater(s['mapped'], 8 << 20)
        self.assertLess(s['fetched'], 128 << 10)

    def test_large_file_only_touches_one_page(self):
        s, _ = self.launch(dy.image(RET, large=8 << 20))
        self.assertGreater(s['files'], 8 << 20)
        self.assertEqual(s['fetched'], PAGE)
        self.assertLess(s['metadata'], PAGE)

    def test_far_offset_file_backing(self):
        far = 120 << 30
        app = dy.image(b'\x8b\x05'+dy.words(2*PAGE-dy.ENTRY-6)+b'\xc3')
        app = dy.changed(app, segment(app, b'__DATA')+40, 'Q', far)
        app = dy.changed(app, segment(app, b'__LINKEDIT')+40, 'Q', far+PAGE)
        path = self.root/'sparse'
        with path.open('wb') as stream:
            stream.write(app[:2*PAGE])
            stream.seek(far)
            stream.write(dy.words(42))
            stream.seek(far+PAGE)
            stream.write(b'\0')
        s, _ = self.launch(path, want=42)
        self.assertEqual((s['files'], s['fetched']), (far+PAGE+1, 2*PAGE))

    def test_inspect_diamond_and_lazy(self):
        a, b, c, d = NAMES
        app = lazy(dy.image(dy.call(), needs=[a, b], imports=[(1, dy.STEP)]))
        libs = [dy.leaf(name=k, needs=[c]) for k in (a, b)] + [dy.leaf(name=c, needs=[d]), dy.leaf(name=d)]
        s, report = self.launch(app, *libs, inspect=True)
        self.assertEqual((s['edges'], s['lazy'], s['resolved']), (5, 1, 0))
        self.assertIn(b'kind=private provider=3 key='+c, report)
        self.launch(app, *libs, want=42)

    def test_lazy_materializes_on_first_pointer_page_fault(self):
        kw = dict(needs=[dy.LIB], imports=[(1, b'_absent')])
        self.launch(dy.image(RET, **kw), dy.leaf(), want=65, reason='unresolved-symbol')
        s, _ = self.launch(lazy(dy.image(RET, **kw)), dy.leaf())
        self.assertEqual((s['lazy'], s['resolved'], s['applied']), (1, 0, 0))
        s, _ = self.launch(lazy(dy.image(dy.call(), **kw)), dy.leaf(), want=65, reason='lazy-symbol')
        self.assertGreater(s['steps'], 0)

    def test_framework_report(self):
        key = b'/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit'
        s, report = self.launch(dy.image(RET, needs=[key]), want=65, reason='unsupported-framework', inspect=True)
        self.assertEqual(s['frameworks'], 1)
        self.assertIn(b'key='+key, report)

    def test_dependency_errors(self):
        app = dy.exe()
        for libs, reason in [
            ([], 'missing-library'), ([dy.leaf(version=1)], 'version'),
            ([dy.leaf(), dy.leaf()], 'duplicate-id'),
            ([dy.leaf(), dy.leaf(name=dy.NEXT)], 'unused-library'),
            ([dy.leaf(needs=[dy.LIB])], 'cycle'),
        ]:
            with self.subTest(reason=reason):
                self.launch(app, *libs, want=65, reason=reason)
        self.launch(dy.image(RET, needs=NAMES[:1]),
                    *(dy.leaf(name=k, needs=[n]) for k, n in zip(NAMES, NAMES[1:]+NAMES[:1])),
                    want=65, reason='cycle')
        self.launch(dy.image(RET, needs=[dy.LIB]*2), dy.leaf(), want=65, reason='duplicate-edge')
        self.launch(dy.exe(ordinal=1), dy.leaf(), want=65, reason='unresolved-symbol')

    def test_layout_read_only_and_ordinal(self):
        app = dy.exe()
        text = segment(app, b'__TEXT')
        data = segment(app, b'__DATA')
        for bad in (app[:-1], dy.exe(arm=True), dy.changed(app, text+60, 'I', 7),
                    dy.changed(app, data+40, 'Q', PAGE), dy.changed(app, data+24, 'Q', BASE+PAGE),
                    dy.changed(app, info(app)+16, 'I', 1)):
            self.launch(bad, dy.leaf(), want=65, reason='layout')
        self.launch(dy.exe(ordinal=3), dy.leaf(), want=65, reason='fixups')
        store = b'\x89\x05'+dy.words(PAGE-dy.ENTRY-6)+RET
        self.launch(dy.image(store), want=65, reason='execution')

    def test_rebase_and_export_bounds(self):
        self.launch(dy.exe(), dy.leaf(data=struct.pack('<Q', 3*PAGE), rebase=True),
                    want=65, reason='fixups')
        self.launch(dy.exe(), dy.leaf(trie=dy.TRIE[:8]), want=65, reason='layout')

    @unittest.skipUnless(os.environ.get('MAC_M8_REFERENCES'), 'Mac-built dyld pair unavailable')
    def test_darwin_chained_fixups(self):
        ref = Path(os.environ['MAC_M8_REFERENCES'])/'macos-m8-jq-x86_64'
        receipt = json.loads((ref/'reference.json').read_text())['dyld_probe']
        app, lib = verify('x86_64', ref, receipt)
        s, _ = self.launch(app, lib, output=OUTPUT)
        self.assertEqual((s['binds'], s['applied']), (2, 2))
        self.launch(dy.changed(app, PAGE, 'Q', (1 << 63)+9), lib, want=65, reason='fixups')

    @unittest.skipUnless(os.environ.get('MAC_M8_REFERENCES'), 'Intel Mac reference unavailable')
    def test_large_mac_built_executable(self):
        import compact_macos_m20_check as m20
        ref = Path(os.environ['MAC_M8_REFERENCES'])/'macos-m8-jq-x86_64'
        receipt = json.loads((ref/'reference.json').read_text())
        if 'demand_probe' not in receipt:
            self.skipTest('reference predates M20')
        app = m20.verify(ref, receipt['demand_probe'])
        s, _ = self.launch(app, (ref/m20.LIBRARY).read_bytes(), output=OUTPUT)
        self.assertEqual((s['binds'], s['applied']), (2, 2))
        self.assertGreater(s['mapped'], 8 << 20)
        self.assertLess(s['fetched']+s['metadata'], 128 << 10)

    def test_cross_page_read_and_zero_tail(self):
        code = b'\x8b\x05'+dy.words(3*PAGE-dy.ENTRY-8)+b'\xc3'
        data = bytearray(PAGE)
        data[-2:] = b'\x2a\0'
        app = grow(dy.image(code, data=data), 2)
        s, _ = self.launch(app, want=42)
        self.assertEqual((s['faults'], s['fetched']), (4, 2*PAGE))

    def test_duplicate_fixups_and_regular_stream(self):
        app = dy.image(dy.call(), needs=[dy.LIB], imports=[(1, dy.STEP)]*2)
        self.launch(app, dy.leaf(), want=42)
        off, size = struct.unpack_from('<II', app, info(app)+16)
        self.launch(dy.changed(app, off+size-3, 'B', 0), dy.leaf(), want=65, reason='fixups')
        self.launch(dy.changed(app, off+size-3, 'B', 7), dy.leaf(), want=65, reason='fixups')

    def test_bad_flags_and_legacy_route(self):
        path = self.root/'guest'
        path.write_bytes(dy.image(RET))
        for options in (['0', '--link'], ['1', '--dylib'], ['1', '--unknown']):
            run = subprocess.run([self.runner, '--demand', *options, path], capture_output=True)
            self.assertEqual(run.returncode, 64)
        run = subprocess.run([self.runner, '--demand', '1', path], capture_output=True)
        self.assertIn(b'K3_PAGES', run.stderr)
        self.assertNotIn(b'M20_', run.stderr)
