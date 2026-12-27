# SPDX-License-Identifier: GPL-3.0-only
"""TOS1-M15. Dynamic runtime checks require no Darwin SDK or libobjc."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m1_bundles as m1
from test_tos1_m7_fd import Program, DATA
from test_tos1_m14_dyld import SYSTEM, ENTRY, image
from compact_macos_m8_loader_check import commands, changed
import compact_macos_m15_objc as objc

LIB = b'/usr/lib/libobjc.A.dylib'
ROOT, META, CHILD, METHOD = 0x22000, 0x22010, 0x22020, 0x23000
POOL, SELECTOR, TYPES, OBJECT = 0x601000, 0x601080, 0x601100, 0x60b000
STEP, SIG, SUB, PAIR = DATA+16, DATA+32, DATA+48, DATA+64
IMP = 0x200e00


def executable(p, system=()):
    code = bytes(p.code)+b'\x31\xc0\x5d\xc3'
    assert len(code) <= IMP-0x200000-ENTRY and len(p.names) <= 16
    # Two guest IMPs. Return the first explicit argument + 1 or + 2.
    code = code.ljust(IMP-0x200000-ENTRY, b'\x90')+bytes.fromhex('8d4201 c3 8d4202 c3')
    return image(code, needs=[LIB, SYSTEM], data=bytes(p.data),
                 imports=[(2 if n in system else 1, n.encode()) for n in p.names])


def pair():
    p = Program()
    p.put(DATA, b'Root\0')
    p.put(STEP, b'step:\0')
    p.put(SIG, b'I@:I\0')
    p.put(SUB, b'Child\0')
    p.call('_objc_allocateClassPair', 0, DATA, 0, want=ROOT)
    p.call('_sel_registerName', STEP, want=SELECTOR)
    return p


def ready():
    p = pair()
    p.call('_class_addMethod', ROOT, SELECTOR, IMP, SIG, want=1)
    p.call('_objc_registerClassPair', ROOT)
    p.call('_class_createInstance', ROOT, 0, want=OBJECT)
    return p


class ObjC(m1.BundleFixture):
    def check_image(self, data, output=b'', flags=('--objc',), bundle=False, reject=False):
        self.exe.write_bytes(data)
        result = subprocess.run([self.runner, *flags, self.app if bundle else self.exe, '--', 'probe'],
                                capture_output=True, timeout=5)
        if reject:
            self.assertEqual((result.returncode, result.stdout), (125, b''), result.stderr)
            self.assertTrue(result.stderr)
        else:
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, output, b''))

    def test_registration_and_identity(self):
        p = pair()
        p.call('_objc_getClass', DATA)
        p.call('_class_createInstance', ROOT, 0)
        p.call('_objc_allocateClassPair', 0, DATA, 0)
        p.call('_objc_allocateClassPair', ROOT, SUB, 0)
        p.call('_objc_registerClassPair', ROOT)
        p.call('_objc_lookUpClass', DATA, want=ROOT)
        p.call('_objc_getMetaClass', DATA, want=META)
        p.call('_class_getName', ROOT, want=POOL)
        p.call('_class_getInstanceSize', ROOT, want=8)
        p.call('_class_isMetaClass', ROOT)
        p.call('_class_isMetaClass', META, want=1)
        p.call('_class_getSuperclass', ROOT)
        p.call('_class_getSuperclass', META, want=ROOT)
        p.call('_object_getClass', META, want=META)
        p.call('_object_getClass', 0)
        p.call('_sel_getUid', STEP, want=SELECTOR)
        p.call('_sel_isEqual', SELECTOR, SELECTOR, want=1)
        p.call('_sel_getName', SELECTOR, want=SELECTOR)
        self.check_image(executable(p), bundle=True)

    def test_methods_introspection_and_hot_replacement(self):
        p = ready()
        p.call('_class_addMethod', ROOT, SELECTOR, IMP+4, SIG)
        p.call('_class_getMethodImplementation', ROOT, SELECTOR, want=IMP)
        p.call('_class_respondsToSelector', ROOT, SELECTOR, want=1)
        p.call('_class_getInstanceMethod', ROOT, SELECTOR, want=METHOD)
        p.call('_method_getImplementation', METHOD, want=IMP)
        p.call('_method_getName', METHOD, want=SELECTOR)
        p.call('_method_getTypeEncoding', METHOD, want=TYPES)
        p.call('_objc_msgSend', OBJECT, SELECTOR, 41, want=42)
        p.call('_method_setImplementation', METHOD, IMP+4, want=IMP)
        p.call('_objc_msgSend', OBJECT, SELECTOR, 40, want=42)
        p.call('_class_replaceMethod', ROOT, SELECTOR, IMP, SIG, want=IMP+4)
        p.call('_objc_msgSend', OBJECT, SELECTOR, 41, want=42)
        self.check_image(executable(p))

    def test_subclass_super_and_class_dispatch(self):
        p = ready()
        p.call('_class_addMethod', META, SELECTOR, IMP, SIG, want=1)
        p.call('_objc_allocateClassPair', ROOT, SUB, 0, want=CHILD)
        p.call('_objc_registerClassPair', CHILD)
        p.call('_class_getClassMethod', CHILD, SELECTOR, want=METHOD+16)
        p.call('_objc_msgSend', CHILD, SELECTOR, 4, want=5)
        p.call('_class_createInstance', CHILD, 0, want=OBJECT+16)
        p.call('_objc_msgSend', OBJECT+16, SELECTOR, 5, want=6)
        p.call('_class_replaceMethod', CHILD, SELECTOR, IMP+4, SIG)
        p.call('_objc_msgSend', OBJECT+16, SELECTOR, 5, want=7)
        p.put(PAIR, struct.pack('<QQ', OBJECT+16, CHILD))
        p.call('_objc_msgSendSuper2', PAIR, SELECTOR, 5, want=6)
        p.call('_objc_msgSend', OBJECT, SELECTOR, 5, want=6)
        p.call('_objc_msgSend', 0, SELECTOR, 5)
        self.check_image(executable(p))

    def test_dispose_zeroes_and_does_not_reuse_handles(self):
        p = ready()
        p.call('_object_dispose', OBJECT)
        p.call('_object_dispose', 0)
        p.call('_class_createInstance', ROOT, 0, want=OBJECT+16)
        for offset in range(0, 16, 4):
            p.code.extend(b'\xb8'+struct.pack('<I', OBJECT+offset))
            p.require(0, 'disposed instance', memory=True)
        self.check_image(executable(p))
        for op in ('_object_getClass', '_object_dispose', '_objc_msgSend'):
            p = ready()
            p.call('_object_dispose', OBJECT)
            p.call(op, OBJECT, SELECTOR, want=None)
            self.check_image(executable(p), reject=True)

    def test_invalid_receiver_super_selector_implementation_and_method(self):
        for op, args in (
            ('_objc_msgSend', (OBJECT+1, SELECTOR)), ('_objc_msgSend', (OBJECT, STEP)),
            ('_objc_msgSendSuper2', (0, SELECTOR)), ('_objc_msgSendSuper2', (PAIR, SELECTOR)),
            ('_objc_registerClassPair', (ROOT,)), ('_method_getName', (METHOD+1,)),
            ('_method_setImplementation', (METHOD, DATA)),
            ('_class_addMethod', (ROOT, SELECTOR, 0x10000, SIG)),
            ('_class_replaceMethod', (ROOT, SELECTOR, IMP+8, SIG)),
            ('_sel_getName', (STEP,)), ('_sel_registerName', (0,)),
            ('_sel_registerName', (DATA+4095,)), ('_objc_retain', (OBJECT,)),
        ):
            with self.subTest(op=op, args=args):
                p = ready()
                p.put(PAIR, struct.pack('<QQ', OBJECT, CHILD))
                p.put(DATA+4095, b'X')
                p.call(op, *args, want=None)
                self.check_image(executable(p), reject=True)

    def test_isa_corruption_and_unrecognized_selector(self):
        p = ready()
        p.code.extend(b'\xc7\x04\x25'+struct.pack('<II', OBJECT, CHILD))
        p.call('_objc_msgSend', OBJECT, SELECTOR, 1, want=None)
        self.check_image(executable(p), reject=True)
        p = ready()
        p.call('_sel_registerName', SUB, want=TYPES+128)
        p.call('_objc_msgSend', OBJECT, TYPES+128, want=None)
        self.check_image(executable(p), reject=True)

    def test_unsupported_types_and_arity(self):
        for encoding in (b'', b'I@:', b'I@:II', b'f@:d', b'{Pair=ii}@:i', b'I@?i', b'I@:v'):
            with self.subTest(encoding=encoding):
                p = pair()
                p.put(SIG, encoding+b'\0')
                p.call('_class_addMethod', ROOT, SELECTOR, IMP, SIG, want=None)
                self.check_image(executable(p), reject=True)

    def test_name_class_and_storage_limits(self):
        p = pair()
        p.put(SUB, b's'*128+b'\0')
        p.call('_sel_registerName', SUB, want=None)
        self.check_image(executable(p), reject=True)
        p = pair()
        for i in range(1, 17):
            addr = DATA+100+8*i
            p.put(addr, str(i).encode()+b'\0')
            p.call('_objc_allocateClassPair', 0, addr, 0, want=ROOT+32*i if i < 16 else 0)
        self.check_image(executable(p))
        p = ready()
        p.call('_class_createInstance', ROOT, 4089)
        for i in range(22):
            p.call('_class_createInstance', ROOT, 4088, want=OBJECT+16+4096*i if i < 21 else 0)
        self.check_image(executable(p))

    def test_runtime_heap_is_pinned(self):
        for op in ('_free', '_realloc'):
            p = ready()
            p.call(op, POOL, 1, want=None)
            self.check_image(executable(p, {op}), reject=True)

    def test_explicit_mode_and_library_ordinals(self):
        data = executable(ready())
        for flags in ((), ('--stdin',), ('--stream',)):
            self.check_image(data, flags=flags, reject=True)
        self.check_image(self.thin, reject=True)
        self.check_image(executable(ready(), {'_class_addMethod'}), reject=True)
        p = Program()
        p.call('_puts', DATA, want=None)
        self.check_image(executable(p), reject=True)
        self.check_image(data.replace(LIB, b'/tmp'+LIB[4:]), reject=True)

    def references(self):
        if not os.getenv('MAC_M8_REFERENCES'):
            self.skipTest('set MAC_M8_REFERENCES to the M15 Mac reference pair')
        for arch in ('x86_64', 'arm64'):
            directory = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            receipt = json.loads((directory/'reference.json').read_text())
            if 'objc_probe' not in receipt:
                self.skipTest('historical M8 reference without M15')
            yield arch, objc.verify(arch, directory, receipt['objc_probe'])

    def test_clang_images_direct_bundle_and_fat(self):
        for arch, data in self.references():
            with self.subTest(arch=arch):
                self.check_image(data, reject=True, flags=())
                for program in (data, m1.universal([data]), m1.universal([data], True)):
                    for bundle in (False, True):
                        self.check_image(program, objc.OUTPUT, bundle=bundle)

    def test_clang_metadata_rejections(self):
        for arch, data in self.references():
            sections = {}
            for kind, start in commands(data):
                if kind == 25:
                    for i in range(struct.unpack_from('<I', data, start+64)[0]):
                        header = start+72+80*i
                        name = data[header:header+16].rstrip(b'\0')
                        sections[name] = header, struct.unpack_from('<I', data, header+48)[0]
            header, classes = sections[b'__objc_classlist']
            _, selectors = sections[b'__objc_selrefs']
            # Preserve chained fixup next fields while redirecting individual pointers.
            root = struct.unpack_from('<I', data, classes)[0]
            child = struct.unpack_from('<I', data, classes+8)[0]
            ro = struct.unpack_from('<I', data, root+32)[0]
            methods = struct.unpack_from('<I', data, ro+32)[0]
            cases = dict(misaligned=changed(data, header+40, 'Q', 15),
                         duplicate=changed(data, classes+8, 'I', root),
                         cycle=changed(data, child+8, 'I', child),
                         metaclass=changed(data, root, 'I', root),
                         too_large=changed(data, ro+8, 'I', 4097),
                         malformed=changed(data, methods, 'I', 0),
                         overflow=changed(data, methods+4, 'I', 0xffffffff),
                         bad_selector=changed(data, selectors, 'I', 0),
                         category=data.replace(b'__objc_classrefs', b'__objc_catlist\0\0'))
            if arch == 'arm64':
                cases['relative'] = changed(data, methods+8, 'i', -4)
                cases['imp'] = changed(data, methods+16, 'i', 1)
            else:
                cases['imp'] = changed(data, methods+24, 'I', classes)
            for label, program in cases.items():
                with self.subTest(arch=arch, label=label):
                    self.check_image(program, reject=True)

    def test_guest_receipt_requires_both_outputs_and_unique_status(self):
        from compact_macos_m2_native import digest_line
        lines, receipts = [], {}
        for arch in ('x86_64', 'arm64'):
            receipts[arch] = dict(executable=objc.digest(arch.encode()))
            lines.append('TOS1_M15_OK_'+arch)
            for suffix, data in (('', arch.encode()), ('.out', objc.OUTPUT), ('.err', b'')):
                lines.append(f'{objc.digest(data)} /tmp/oc15-{arch}{suffix}')
        log = ('\n'.join(lines)+'\n').encode()
        self.assertEqual(objc.guest_receipt(log, receipts, digest_line)['launcher'], '--objc')
        for damaged in (log+log, log.replace(b'OK_arm64', b'FAIL_arm64'),
                        log.replace(objc.digest(objc.OUTPUT).encode(), b'a'*64),
                        log.replace(b'.err', b'.unknown'), log.replace(b'oc15-x86_64', b'bad')):
            with self.assertRaises(ValueError):
                objc.guest_receipt(damaged, receipts, digest_line)
        with self.assertRaises(ValueError):
            objc.guest_receipt(log, {}, digest_line)
