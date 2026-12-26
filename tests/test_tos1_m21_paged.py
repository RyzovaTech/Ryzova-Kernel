# SPDX-License-Identifier: GPL-3.0-only
"""M21 ARM64 demand execution and shared guest Objective-C dispatch."""
import json
import os
from pathlib import Path
import struct
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m15_objc import LIB as OBJC
from test_tos1_m20_demand import BASE, DemandFixture, segment
import compact_macos_m14_dyld as dylib
import compact_macos_m15_objc as methods
import compact_macos_m21_check as linked

PAGE = 16384


def arm_bss(app, size=8 << 20):
    app = dy.changed(app, segment(app, b'__DATA')+32, 'Q', size)
    return dy.changed(app, segment(app, b'__LINKEDIT')+24, 'Q', BASE+2*PAGE+size)


def pressure_pair(adjust=0):
    """Install the library's exported IMP in a dynamic class and send twice.
    Keep the receiver and selector in X20/X21 across a 768-page write/read
    pass. Every pair straddles a 4 KiB boundary within or between 16 KiB
    Mach-O pages. The original data and call slots must survive eviction.
    """
    code = [0xaa1e03f3]  # mov x19,lr
    binds = [(2, dy.STEP)]
    fail = []

    def mov(rd, rn):
        code.append(0xaa0003e0 | (rn << 16) | rd)

    def imm(rd, n):
        code.append(0xd2800000 | n << 5 | rd)

    def data(rd, offset):
        code.extend([0x90000040 | rd, 0x91000000 | (offset << 10) | rd << 5 | rd])

    def call(name):
        code.extend([0x90000030, 0xf9400210 | len(binds) << 10, 0xd63f0200])
        binds.append((1, name.encode()))

    def check():
        fail.append(len(code))
        code.append(0x54000001)  # b.ne failed

    imm(0, 0)
    data(1, 0)
    imm(2, 0)
    call('_objc_allocateClassPair')
    mov(22, 0)
    data(0, 8)
    call('_sel_registerName')
    mov(21, 0)
    mov(0, 22)
    mov(1, 21)
    code.extend([0x90000030, 0xf9400202])  # x2 = private IMP, first chained slot
    if adjust:
        code.append(0x91000042 | (adjust << 10))
    data(3, 16)
    call('_class_addMethod')
    code.append(0xf100041f)  # cmp x0,1
    check()
    mov(0, 22)
    call('_objc_registerClassPair')
    mov(0, 22)
    imm(1, 0)
    call('_class_createInstance')
    mov(20, 0)

    def send():
        mov(0, 20)
        mov(1, 21)
        imm(2, 41)
        call('_objc_msgSend')
        code.append(0xf100a81f)  # cmp x0,42
        check()

    send()
    for reading in (False, True):
        data(0, 4088)
        imm(1, 768)
        loop = len(code)
        if reading:
            code.extend([0xa9400c02, 0xeb01005f])  # ldp x2,x3,[x0] / cmp x2,x1
            check()
            code.append(0xeb01007f)
            check()
        else:
            code.append(0xa9000401)  # stp x1,x1,[x0]
        code.extend([0x91400400, 0xf1000421])  # add x0,x0,4096 / subs x1,x1,1
        code.append(0x54000001 | ((loop-len(code)) & 0x7ffff) << 5)
    send()
    mov(0, 20)
    call('_object_dispose')
    code.extend([0xd2800000, 0xaa1303fe, 0xd65f03c0])
    for index in fail:
        code[index] |= (len(code)-index) << 5
    code.extend([0xd2800020, 0xaa1303fe, 0xd65f03c0])
    app = dy.image(dy.words(*code), needs=(OBJC, dy.LIB), imports=binds, arm=True,
                   data=b'Clip\0\0\0\0bump:\0\0\0I@:I\0')
    leaf = dy.image(dy.words(0x11000440, 0xd65f03c0), dy.LIB, arm=True)
    return arm_bss(app), leaf


def arm_chain(app):
    at = next(i for t, i in dy.commands(app) if t == 0x80000034)
    return struct.unpack_from('<I', app, at+8)[0]


class Paged(DemandFixture):
    def test_arm_private_binding(self):
        stats, _ = self.launch(dy.exe(arm=True), dy.leaf(arm=True), want=42)
        self.assertEqual((stats['cpu'], stats['page'], stats['applied']), ('arm64', PAGE, 1))

    def test_arm_pressure_and_evicted_imp(self):
        app, lib = pressure_pair()
        stats, _ = self.launch(app, lib, objc=True, swap=4)
        self.assertEqual((stats['messages'], stats['remaining_slots'], stats['error']), (2, 0, 0))
        self.assertGreater(stats['writes'], 256)
        self.assertGreater(stats['reads'], 256)
        self.assertGreater(stats['mapped'], 8 << 20)
        self.assertLess(stats['fetched'], 256 << 10)

    def test_no_automatic_backing(self):
        app, lib = pressure_pair()
        _, report = self.launch(app, lib, objc=True, want=65, reason='memory')
        self.assertNotIn(b'K11_SWAP', report)

    def test_imp_must_be_an_exact_export(self):
        self.launch(*pressure_pair(4), objc=True, want=65, reason='objc-service')

    def test_objc_requires_explicit_mode_and_provider(self):
        self.launch(*pressure_pair(), want=65, reason='unsupported-library')
        self.launch(dy.exe(True), dy.leaf(True), objc=True, want=65, reason='missing-objc')

    def test_arm_inspection_without_execution(self):
        stats, report = self.launch(*pressure_pair(), objc=True, inspect=True, swap=4)
        self.assertIn(b'kind=objc', report)
        self.assertNotIn(b'K11_SWAP', report)
        self.assertEqual((stats['calls'], stats['messages'], stats['steps']), (0, 0, 0))

    def test_alignment_and_mixed_cpu(self):
        app, lib = dy.exe(True), dy.leaf(True)
        self.launch(app, dy.leaf(), want=65, reason='layout')
        entry = next(i for t,i in dy.commands(app) if t == 0x80000028)
        for bad in (dy.changed(app, 8, 'I', 2), dy.changed(app, entry+8, 'Q', dy.ENTRY+1),
                    dy.changed(app, segment(app,b'__DATA')+24, 'Q', BASE+2*PAGE+4096)):
            self.launch(bad, lib, want=65, reason='layout')

    def test_four_kib_subpage_of_arm_chain(self):
        # Move the import to the last eight bytes of a 16 KiB chained page.
        code = dy.words(0xa9bf7bfd, 0xd2800520, 0xf0000030, 0xf947fe10,
                        0xd63f0200, 0xa8c17bfd, 0xd65f03c0)
        app = dy.image(code, needs=[dy.LIB], imports=[(1, dy.STEP)], arm=True)
        start = arm_chain(app)+28+24
        app = dy.changed(app, start+22, 'H', PAGE-8)
        app = dy.changed(app, 2*PAGE-8, 'Q', 1 << 63)
        self.launch(app, dy.leaf(True), want=42)
        for bad in (dy.changed(app,start+4,'H',4096), dy.changed(app,start+22,'H',PAGE),
                    dy.changed(app,2*PAGE-8,'Q',(1<<63)+(2<<51))):
            self.launch(bad, dy.leaf(True), want=65, reason='fixups')

    def test_readonly_and_permissions(self):
        # ADRP x16,__DATA_CONST then STR x0,[x16]
        app = dy.image(dy.words(0x90000030,0xf9000200,0xd65f03c0), arm=True)
        self.launch(app, want=65, reason='memory')
        app = dy.image(dy.words(0x90000030,0xd61f0200), arm=True)
        self.launch(app, want=65, reason='memory')

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_compiled_methods_and_libraries(self):
        for arch in linked.CPUS:
            folder = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            ref = json.loads((folder/'reference.json').read_text())
            app = methods.verify(arch, folder, ref['objc_probe'])
            exe, lib = dylib.verify(arch, folder, ref['dyld_probe'])
            self.launch(exe, lib, output=dylib.OUTPUT)
            stats, _ = self.launch(app, objc=True, output=methods.OUTPUT)
            self.assertEqual((stats['cpu'], stats['classes']), (arch, 2))
            self.assertGreaterEqual(stats['messages'], 8)
            self.launch(app, want=65, reason='layout')

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_large_linked_mac_programs(self):
        for arch in linked.CPUS:
            folder = Path(os.environ['MAC_M8_REFERENCES'])/f'macos-m8-jq-{arch}'
            ref = json.loads((folder/'reference.json').read_text())
            if 'paged_objc' not in ref:
                self.skipTest('reference predates M21')
            app = linked.verify(arch, folder, ref['paged_objc'])
            stats, _ = self.launch(app, (folder/linked.LIBRARY).read_bytes(), objc=True, output=linked.OUTPUT)
            self.assertEqual((stats['cpu'], stats['classes'], stats['libs']), (arch, 1, 1))
            self.assertGreater(stats['messages'], 0)
            self.assertGreater(stats['mapped'], 8 << 20)
            self.assertLess(stats['fetched']+stats['metadata'], 256 << 10)
