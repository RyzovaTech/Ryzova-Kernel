# SPDX-License-Identifier: GPL-3.0-only
"""M19. Both instruction sets execute the same Objective-C + private IMP filter."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m1_bundles as m1
from test_tos1_m7_fd import Program, DATA
from test_tos1_m12_multicore import ArmJob, words
import test_tos1_m14_dyld as dy
import test_tos1_m15_objc as oc
import compact_macos_m15_objc as objc
import compact_macos_m14_dyld as dyld

PRO = m1.ROOT / 'ryzova-foundations/compact-macos-pro'
SLAB = 65536


class Arm(ArmJob):
    def __init__(self):
        self.names, self.code = [], [0xaa1e03f3]  # save LR in X19

    def call(self, name, *args, want=None):
        super().call(name, *args)


def filter_pair(arm, private_imp=False, adjustment=0):
    """Read four bytes. Send bump: to a guest instance. Write the updated word.
    Use either a main-image tail branch through the linked slot, or a method
    registered directly at the private library's exported function entry.
    """
    base = 0x208000 if arm else DATA
    buf = base + 64
    p = Arm() if arm else Program()
    p.call('_objc_allocateClassPair', 0, base, 0, want=oc.ROOT)
    p.call('_sel_registerName', base+8, want=oc.SELECTOR)
    entry = (0x210400 if arm else 0x204400) if private_imp else oc.IMP
    p.call('_class_addMethod', oc.ROOT, oc.SELECTOR, entry+adjustment, base+16, want=1)
    p.call('_objc_registerClassPair', oc.ROOT)
    p.call('_class_createInstance', oc.ROOT, 0, want=oc.OBJECT)
    p.call('_read', 0, buf, 4, want=4)
    p.call('_objc_msgSend', oc.OBJECT, oc.SELECTOR, buf, want=None)
    p.call('_write', 1, buf, 4, want=4)
    p.call('_object_dispose', oc.OBJECT)
    imports = [(3 if n in ('_read', '_write') else 1, n.encode()) for n in p.names]
    index = len(imports)
    imports.append((2, dy.STEP))
    if arm:
        # Guest method forwards to the private export via the chained import.
        p.code.extend([0xd2800000, 0xaa1303fe, 0xd65f03c0])
        code = words(*p.code).ljust(oc.IMP-0x200400, b'\0')
        p.code = []
        p.move(16, 0x204000+8*index)
        code += words(*p.code, 0xf9400210, 0xd61f0200)
        body = words(0xb9400040, 0x11000400, 0xb9000040, 0xd65f03c0)
    else:
        code = (bytes(p.code)+bytes.fromhex('31c0 5d c3')).ljust(oc.IMP-0x200400, b'\x90')
        code += b'\xff\x25'+words(0x201000+8*index-oc.IMP-6)
        body = bytes.fromhex('8b02 83c001 8902 c3')
    data = b'Clip\0\0\0\0bump:\0\0\0I@:Q\0'
    app = dy.image(code, needs=(oc.LIB, dy.LIB, dy.SYSTEM), imports=imports, data=data, arm=arm)
    return app, dy.image(body, dy.LIB, arm=arm)


class Integrated(m1.BundleFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.media = cls.runner.with_name('m19-media')
        subprocess.run(['bash', m1.ROOT/'scripts/build_macos_m19.sh', cls.media,
                        '-fsanitize=undefined', '-fno-sanitize-recover=all'], check=True)

    def invoke(self, pair, data, expected, stdin=True, bundle=False, more=()):
        app, lib = pair
        self.exe.write_bytes(app)
        libpath = self.root/'lib Step.dylib'
        libpath.write_bytes(lib)
        args = [self.runner, '--objc', '--dylib', libpath, *more]
        if stdin:
            args.append('--stdin')
        run = subprocess.run([*args, self.app if bundle else self.exe, '--', 'filter'],
                             input=data, capture_output=True, timeout=10)
        if expected is None:
            self.assertEqual((run.returncode, run.stdout), (125, b''), run.stderr)
            self.assertTrue(run.stderr)
        else:
            self.assertEqual((run.returncode, run.stdout, run.stderr), (0, expected, b''))

    def test_private_import_and_exported_implementation(self):
        for arm in (False, True):
            for direct in (False, True):
                with self.subTest(arm=arm, direct=direct):
                    pair = filter_pair(arm, direct)
                    self.invoke(pair, words(41), words(42), bundle=True)
                    self.invoke(pair, words(0xffffffff).ljust(SLAB, b'x'), words(0))

    def test_explicit_snapshot_and_export_boundaries(self):
        for arm in (False, True):
            pair = filter_pair(arm)
            self.invoke(pair, words(1), None, stdin=False)
            self.invoke(pair, bytes(SLAB+1), None)
            self.invoke(filter_pair(arm, True, 4 if arm else 1), words(1), None)
            self.invoke((pair[0], filter_pair(not arm)[1]), words(1), None)
            self.invoke(pair, words(11), words(12))

    def test_four_ordinals_and_reversed_library_order(self):
        p = oc.ready()
        p.call('_step', 41, want=42)
        p.call('__dyld_image_count', want=3)
        p.call('_objc_msgSend', oc.OBJECT, oc.SELECTOR, 41, want=42)
        imports = [(4 if n == '_step' else 2 if n.startswith('__dyld') else 3, n.encode())
                   for n in p.names]
        template = oc.executable(p)
        app = dy.image(template[dy.ENTRY:0xe08], needs=[dy.NEXT, dy.SYSTEM, oc.LIB, dy.LIB],
                       imports=imports, data=bytes(p.data))
        other = self.root/'other'
        other.write_bytes(dy.image(bytes.fromhex('b809000000 c3'), dy.NEXT))
        self.invoke((app, dy.leaf()), b'', b'', stdin=False, more=('--dylib', other))
        self.invoke((app, dy.leaf()), b'', None)

    def test_inherited_cache_add_exchange_and_super(self):
        p = oc.ready()
        p.call('_objc_allocateClassPair', oc.ROOT, oc.SUB, 0, want=oc.CHILD)
        p.call('_objc_registerClassPair', oc.CHILD)
        child = oc.OBJECT+16
        p.call('_class_createInstance', oc.CHILD, 0, want=child)
        p.call('_objc_msgSend', child, oc.SELECTOR, 1, want=2)
        p.call('_class_addMethod', oc.CHILD, oc.SELECTOR, oc.IMP+4, oc.SIG, want=1)
        p.call('_objc_msgSend', child, oc.SELECTOR, 1, want=3)
        p.call('_method_exchangeImplementations', oc.METHOD, oc.METHOD+16)
        p.call('_objc_msgSend', child, oc.SELECTOR, 1, want=2)
        p.put(oc.PAIR, struct.pack('<QQ', child, oc.CHILD))
        p.call('_objc_msgSendSuper2', oc.PAIR, oc.SELECTOR, 1, want=3)
        p.call('_objc_msgSend', oc.OBJECT, oc.SELECTOR, 1, want=3)
        self.exe.write_bytes(oc.executable(p))
        run = subprocess.run([self.runner, '--objc', self.exe, '--', 'test'], capture_output=True, timeout=5)
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, b'', b''))

    def test_stdin_does_not_enable_other_profiles(self):
        for name in ('_pipe', '_mmap', '_pthread_create', '_dispatch_apply_f'):
            p = oc.ready()
            p.call(name, DATA, want=None)
            self.exe.write_bytes(oc.executable(p, {name}))
            run = subprocess.run([self.runner, '--objc', '--stdin', self.exe, '--', 'probe'],
                                 input=b'', capture_output=True, timeout=5)
            self.assertEqual((run.returncode, run.stdout), (125, b''), name)

    def media_job(self, pair, path, first, count, expected):
        self.exe.write_bytes(pair[0])
        lib = self.root/'media.dylib'
        lib.write_bytes(pair[1])
        run = subprocess.run([self.media, path, str(first), str(count), self.exe, lib],
                             capture_output=True, timeout=15)
        self.assertEqual((run.returncode, run.stdout), (125, b'') if expected is None else
                         (0, expected), run.stderr)

    def test_ordered_media_and_sparse_seeks(self):
        raw = self.root/'timeline.raw'
        first = 120 * 1024**3 // SLAB - 32
        with raw.open('wb') as stream:
            stream.seek(first*SLAB)
            for i in range(32):
                stream.write(words(2*i).ljust(SLAB, b'\x80'))
        for arm in (False, True):
            self.media_job(filter_pair(arm), raw, first, 32, words(*range(1, 64, 2)))
            self.media_job(filter_pair(arm, True), raw, first+31, 1, words(63))

    def test_bad_media_window_and_bad_image(self):
        path = self.root/'timeline.raw'
        path.write_bytes(bytes(SLAB))
        pair = filter_pair(False)
        for start, count in ((1, 1), (0, 2), (2**64-1, 1)):
            self.media_job(pair, path, start, count, None)
        self.media_job((bytes(32), pair[1]), path, 0, 1, None)
        self.media_job((pair[0], bytes(32)), path, 0, 1, None)
        path.write_bytes(bytes(SLAB-1))
        self.media_job(pair, path, 0, 1, None)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_compiled_images_together(self):
        raw = self.root/'timeline.raw'
        raw.write_bytes(bytes(3*SLAB))
        for arch in ('arm64', 'x86_64'):
            directory = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            receipt = json.loads((directory/'reference.json').read_text())
            app = objc.verify(arch, directory, receipt['objc_probe'])
            _, lib = dyld.verify(arch, directory, receipt['dyld_probe'])
            self.invoke((app, lib), b'', objc.OUTPUT)
            self.media_job((app, lib), raw, 0, 3, objc.OUTPUT*3)

    def test_native_receipt_requires_all_files_both_outputs_and_single_markers(self):
        import compact_macos_m19_check as check
        from compact_macos_m2_native import digest_line
        commands, markers = [], {}
        expected = check.guest_checks(commands, markers, self.root, 'http://localhost')
        self.assertEqual(len(commands), 10)
        lines = list(markers.values()) + [f'{v} {k}' for k, v in expected.items()]
        log = ('\n'.join(lines)+'\n').encode()
        self.assertEqual(check.guest_receipt(log, expected, digest_line)['output_u32'], 42)
        for bad in (log+log, log.replace(b'arm64', b'other'), log.replace(b'.lib', b'.old'),
                    log.replace(b'.out', b'.bad'), log.replace(b'.err', b'.missing')):
            with self.assertRaises(ValueError):
                check.guest_receipt(bad, expected, digest_line)

    def test_cache_invalidation_and_queue_barriers(self):
        binary = self.root/'queue'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all', '-O2', '-pthread',
                        Path(__file__).with_name('test_tos1_m19_queue.c'),
                        PRO/'m17/ryz_objc_gcd_m17.c', '-o', binary], check=True)
        subprocess.run([binary], check=True, timeout=10)
