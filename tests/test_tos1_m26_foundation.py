# SPDX-License-Identifier: GPL-3.0-only
"""Exercise framework ordinals, shared CF/NS objects and cross-reader property lists."""
import datetime
import json
import os
from pathlib import Path
import plistlib
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m22_posix import Client, DATA
from test_tos1_m24_ipc import load, save
import compact_macos_m26_check as ref

CF = b'/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation'
NS = b'/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation'
OBJC = b'/usr/lib/libobjc.A.dylib'
UTF8 = 0x08000100
OPTIONS = ['--demand', '1', '--posix', '--vfs', '--ipc', '--dispatch', '--foundation']


class Kit(Client):
    """Generate small x86-64 programs with real two-level bindings."""
    def image(self):
        def provider(name):
            if name.startswith((b'_CF', b'_kCF')):
                return 1
            if name.startswith((b'_NS', b'_OBJC_')):
                return 2
            if name.startswith((b'_objc_', b'_sel_', b'_class_', b'_object_')):
                return 3
            return 4
        imports = [(provider(key), key) for _, key in self.imports]
        assert len(imports) <= 16
        return dy.image(self.code+b'\x31\xc0\x5d\xc3', needs=[CF, NS, OBJC, dy.SYSTEM],
                        imports=imports, data=self.data)

    def global_arg(self, name, reg):
        key = (1, ('_'+name).encode())
        if key not in self.imports:
            self.imports.append(key)
        slot = 4096+8*self.imports.index(key)
        self.code.extend(bytes([0x48, 0x8b, 5+8*reg])+dy.words(slot-dy.ENTRY-len(self.code)-7))
        return self

    def decode(self):
        save(self.call('CFDataCreate', 0, DATA, len(self.data)))
        self.code.extend(b'\x45\x31\xc0')  # no CFError slot
        return self.call('CFPropertyListCreateWithData', 0, None, 0, DATA+3500)


class Foundation(DemandFixture):
    def guest(self, program, expected=b'', reason='ok', options=OPTIONS, argv=('probe',)):
        path = self.root/'foundation'
        path.write_bytes(program.image() if isinstance(program, Client) else program)
        run = subprocess.run([self.runner, *options, path, '--', *argv], input=b'',
                             capture_output=True, timeout=12, cwd=self.root)
        self.assertEqual(run.returncode, 0 if reason == 'ok' else 65, run.stderr)
        if expected is not None:
            self.assertEqual(run.stdout, expected, run.stderr)
        s = fields(run.stderr)
        self.assertEqual((s['reason'], s['remaining']), (reason, 0), run.stderr)
        self.assertLessEqual(s['charged'], 256)
        if reason == 'ok':
            for k in ('owned', 'deferred', 'blocks_left', 'queued', 'held'):
                self.assertEqual(s[k], 0, run.stderr)
            self.assertEqual(s['pools'], s['drains'])
        return s, run.stdout

    def test_framework_boundary(self):
        self.guest(dy.image(b'\xc3', needs=[CF]), reason='unsupported-framework', options=OPTIONS[:-1])
        for dep in [NS.replace(b'Versions/C', b'Versions/X'), b'@rpath/Foundation.framework/Foundation',
                    b'/System/Library/Frameworks/AppKit.framework/AppKit']:
            self.guest(dy.image(b'\xc3', needs=[dep]), reason='unsupported-framework')
        for dep, key in [(NS, b'_objc_msgSend'), (CF, b'_CFMystery'), (dy.SYSTEM, b'_CFRelease'),
                         (OBJC, b'_CFEqual'), (NS, b'_OBJC_CLASS_$_Unsupported')]:
            self.guest(dy.image(b'\xc3', needs=[dep], imports=[(1, key)]), reason='unresolved-symbol')

    def test_cf_only_does_not_require_objc_library(self):
        c = Client().call('CFStringGetTypeID')
        app = dy.image(c.code+b'\x31\xc0\x5d\xc3', needs=[CF], imports=c.imports)
        self.assertEqual(self.guest(app)[0]['cf_calls'], 1)

    def test_unicode_and_short_destination(self):
        text = 'මල🚀'.encode()
        a = save(Kit(text+b'\0').call('CFStringCreateWithCString', 0, DATA, UTF8))
        a.call('CFStringGetLength', None).check(4)
        load(a).call('CFStringGetCharacterAtIndex', None, 2).check(0xd83d)
        load(a).call('CFStringGetCharacterAtIndex', None, 3).check(0xde80)
        load(a).call('CFStringGetCString', None, DATA+64, len(text), UTF8).check(0)
        load(a).call('CFStringGetCString', None, DATA+64, len(text)+1, UTF8).check(1)
        a.call('write', 1, DATA+64, len(text)+1)
        load(a).call('CFRelease', None)
        self.guest(a, text+b'\0')

    def test_invalid_utf8(self):
        for text in (b'\xc0\xaf', b'\xed\xa0\x80', b'\xf4\x90\x80\x80', b'\xc2'):
            self.guest(Kit(text+b'\0').call('CFStringCreateWithCString', 0, DATA, UTF8).check(0))

    def test_number_conversion_and_stale_references(self):
        a = save(Kit(b'\xf9').call('CFNumberCreate', 0, 1, DATA))
        a.call('CFNumberGetValue', None, 4, DATA+32).check(1)
        load(a).call('CFRetain', None).call('CFGetRetainCount', None).check(2)
        for _ in range(2):
            load(a).call('CFRelease', None)
        a.call('write', 1, DATA+32, 8)
        self.guest(a, (-7).to_bytes(8, 'little', signed=True))
        a.call('CFNumberCreate', 0, 1, DATA)
        load(a).call('CFRelease', None)
        self.guest(a, (-7).to_bytes(8, 'little', signed=True), reason='foundation-service')

    def test_pool_order_and_lifetime(self):
        a = save(Kit(b'hello\0').call('objc_autoreleasePoolPush'))
        save(a.call('objc_autoreleasePoolPush'), 1)
        save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 2)
        a.call('objc_autorelease', None).call('objc_retain', None)
        load(a, 1).call('objc_autoreleasePoolPop', None)
        load(a, 2).call('CFGetRetainCount', None).check(1)
        load(a, 2).call('objc_release', None)
        load(a).call('objc_autoreleasePoolPop', None)
        self.assertEqual(self.guest(a)[0]['drains'], 2)
        a = save(Kit().call('objc_autoreleasePoolPush')).call('objc_autoreleasePoolPush')
        self.guest(load(a).call('objc_autoreleasePoolPop', None), reason='foundation-service')

    def test_ns_class_and_message_on_cf_value(self):
        a = save(Kit(b'NSString\0length\0').call('objc_autoreleasePoolPush'))
        a.call('objc_getClass', DATA).call('NSStringFromClass', None)
        save(a, 1).call('CFStringGetLength', None).check(8)
        a.call('sel_registerName', DATA+9)
        a.code.extend(b'\x4c\x89\xef\x48\x89\xc6')  # receiver in R13, selector in RAX
        a.call('objc_msgSend')
        a.check(8)
        load(a).call('objc_autoreleasePoolPop', None)
        self.assertEqual(self.guest(a)[0]['ns_messages'], 1)

    def test_array_ownership(self):
        a = Kit(b'A\0').global_arg('kCFTypeArrayCallBacks', 2)
        save(a.call('CFArrayCreateMutable', 0, 0))
        save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 1)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xee')
        a.call('CFArrayAppendValue')
        load(a, 1).call('CFRelease', None)
        load(a).call('CFArrayGetValueAtIndex', None, 0).call('CFStringGetLength', None).check(1)
        load(a).call('CFArrayRemoveValueAtIndex', None, 0)
        load(a).call('CFArrayGetCount', None).check(0)
        load(a).call('CFRelease', None)
        self.guest(a)

    def test_array_cycle_and_bounds(self):
        for op in ('CFArrayAppendValue', 'CFArrayGetValueAtIndex'):
            a = Kit().global_arg('kCFTypeArrayCallBacks', 2).call('CFArrayCreateMutable', 0, 0)
            a.call(op, None, None if op == 'CFArrayAppendValue' else 0)
            self.guest(a, reason='foundation-service')

    def test_property_list_round_trip_with_independent_reader(self):
        value = {'සිංහල': ['abc', -7, 65536, True, False, b'a\0b', '🚀'],
                 'date': datetime.datetime(2003, 1, 2, 3, 4, 5), 'empty': {}}
        a = Kit(plistlib.dumps(value, fmt=plistlib.FMT_BINARY)).decode()
        save(a, 1)
        a.code.extend(b'\x45\x31\xc0')
        save(a.call('CFPropertyListCreateData', 0, None, 200, 0), 2)
        save(a.call('CFDataGetLength', None), 3)
        load(a, 2).call('CFDataGetBytePtr', None)
        a.code.extend(b'\x4c\x89\xfa')
        a.call('write', 1, None)
        for i in (0, 1, 2):
            load(a, i).call('CFRelease', None)
        s, encoded = self.guest(a, expected=None)
        self.assertEqual(plistlib.loads(encoded), value)
        self.assertEqual((s['encoded'], s['decoded']), (1, 1))

    def test_invalid_property_lists(self):
        valid = plistlib.dumps(['ok'], fmt=plistlib.FMT_BINARY)
        cycle = bytearray(valid)
        cycle[9] = 0
        for data in (valid[:30], valid[:-1], b'bplist00'+bytes(32), bytes(cycle),
                     plistlib.dumps([1.5], fmt=plistlib.FMT_BINARY)):
            a = Kit(data).decode().check(0)
            load(a).call('CFRelease', None)
            self.assertEqual(self.guest(a)[0]['decoded'], 0)

    def test_borrowed_reference_cannot_consume_collection_ownership(self):
        a = Kit(b'held\0').global_arg('kCFTypeArrayCallBacks', 2)
        save(a.call('CFArrayCreateMutable', 0, 0))
        save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 1)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xee')
        a.call('CFArrayAppendValue')
        for _ in range(2):
            load(a, 1).call('CFRelease', None)
        self.guest(a, reason='foundation-service')

    def test_overcommitted_autorelease(self):
        a = Kit(b'value\0').call('objc_autoreleasePoolPush')
        a.call('CFStringCreateWithCString', 0, DATA, UTF8)
        a.call('objc_autorelease', None).call('objc_autorelease', None)
        self.guest(a, reason='foundation-service')

    def test_cf_dictionary_replacement_by_equal_key(self):
        a = Kit(b'key\0one\0two\0').global_arg('kCFTypeDictionaryKeyCallBacks', 2)
        a.global_arg('kCFTypeDictionaryValueCallBacks', 1)
        save(a.call('CFDictionaryCreateMutable', 0, 0))
        for off in (4, 8):
            save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 1)
            save(a.call('CFStringCreateWithCString', 0, DATA+off, UTF8), 2)
            a.code.extend(b'\x4c\x89\xe7\x4c\x89\xee\x4c\x89\xf2')
            a.call('CFDictionarySetValue')
            for i in (1, 2):
                load(a, i).call('CFRelease', None)
        load(a).call('CFDictionaryGetCount', None).check(1)
        save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 1)
        a.code.extend(b'\x4c\x89\xe7\x4c\x89\xee')
        a.call('CFDictionaryGetValue').call('CFStringGetCStringPtr', None, UTF8)
        a.call('write', 1, None, 3)
        for i in (1, 0):
            load(a, i).call('CFRelease', None)
        self.guest(a, b'two')

    def test_singletons_are_shared(self):
        a = Kit().global_arg('kCFBooleanTrue', 7)
        a.code.extend(b'\x48\x8b\x3f')
        a.call('CFBooleanGetValue').check(1)
        a.global_arg('kCFBooleanFalse', 7)
        a.code.extend(b'\x48\x8b\x3f')
        self.guest(a.call('CFBooleanGetValue').check(0))

    def test_immutable_array_rejects_writes(self):
        a = Kit().global_arg('kCFTypeArrayCallBacks', 1).call('CFArrayCreate', 0, 0, 0)
        self.guest(a.call('CFArrayAppendValue', None, None), reason='foundation-service')

    def test_pool_and_container_quotas(self):
        a = Kit()
        for _ in range(17):
            a.call('objc_autoreleasePoolPush')
        self.assertEqual(self.guest(a, reason='foundation-service')[0]['pools'], 16)
        a = Kit(b'value\0').global_arg('kCFTypeArrayCallBacks', 2)
        save(a.call('CFArrayCreateMutable', 0, 0))
        save(a.call('CFStringCreateWithCString', 0, DATA, UTF8), 1)
        for _ in range(25):
            a.code.extend(b'\x4c\x89\xe7\x4c\x89\xee')
            a.call('CFArrayAppendValue')
        self.guest(a, reason='foundation-service')

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            directory = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((directory/'reference.json').read_text())
            if 'paged_foundation' not in proof:
                self.skipTest('reference predates M26')
            app = ref.verify(arch, directory, proof['paged_foundation'])
            for case, expected in ref.OUTPUT.items():
                s, _ = self.guest(app, expected, argv=('probe', case))
                self.assertEqual((s['frameworks'], s['decoded'], s['file_ops']),
                                 (2, int(case == 'plist'), 2*int(case == 'plist')))
                self.assertFalse((self.root/'m26-test.plist').exists())
        commands, markers = [], {}
        ref.guest_checks(commands, markers, self.root, 'http://10.0.2.2:8000', refs)
        self.assertEqual(len(markers), 4)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()), 240)
