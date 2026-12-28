# SPDX-License-Identifier: GPL-3.0-only
"""M14 Mach-O fixtures. No host dynamic linker or Darwin SDK required."""
import struct
import subprocess
import unittest

import test_tos1_m1_bundles as m1
from test_tos1_m7_fd import Program, DATA
from test_tos1_m12_multicore import words
from compact_macos_m8_loader_check import commands, changed

ENTRY = 1024
LIB = b'@rpath/libStep.dylib'
NEXT = b'@rpath/libNext.dylib'
SYSTEM = b'/usr/lib/libSystem.B.dylib'
STEP = b'_step'
# Root edge "_step" -> terminal with regular flags, offset 1024.
TRIE = b'\0\1_step\0\x09\3\0\x80\x08\0'


def dylib_cmd(name, kind=12, version=0x10000):
    size = (25+len(name)+7) & ~7
    return (words(kind, size, 24, 0, version, version)+name).ljust(size, b'\0')


def image(code, identity=None, needs=(), imports=(), arm=False, trie=TRIE,
          data=b'', rebase=False, version=0x10000, large=0, segment_size=4096):
    """Build MH_EXECUTE or MH_DYLIB with classic Intel or chained ARM64 fixups."""
    page = 16384 if arm else segment_size
    assert page % 4096 == 0 and len(code)+ENTRY <= page
    private = identity is not None
    base = 0 if private else 1 << 32
    table = []
    if not private:
        table.append(struct.pack('<II16s4Q4I', 25, 72, b'__PAGEZERO', 0, base, 0, 0, 0, 0, 0, 0))
    slot = 1 if private else 2
    start = 3*page + large
    pointers = bytearray(page)
    link = bytearray()
    metadata = []
    if arm:
        count = 4 if private else 5
        header = 4 + 4*count
        names, records = bytearray(), bytearray()
        for i, (ordinal, key) in enumerate(imports):
            records.extend(words(ordinal+(len(names)<<9)))
            names.extend(key+b'\0')
            follow = 2 if i+1<len(imports) else 0
            struct.pack_into('<Q', pointers, 8*i, (1 << 63)+(follow << 51)+i)
        offsets = [0]*count
        if imports:
            offsets[slot] = header
        pos = 28+header+(24 if imports else 0)
        link.extend(words(0, 28, pos, pos+len(records), len(imports), 1, 0, count, *offsets))
        if imports:
            link.extend(struct.pack('<IHHQIHH', 24, page, 6, page, 0, 1, 0))
        link.extend(records+names)
        metadata.append(words(0x80000034, 16, start, len(link)))
        if private:
            metadata.append(words(0x80000033, 16, start+len(link), len(trie)))
            link.extend(trie)
        metadata.append(words(0x1d, 16, start+len(link), 12))
        link.extend(struct.pack('>III', 0xfade0cc0, 12, 0))
    else:
        reb = bytes([0x11, 0x20+slot+1, 0, 0x51, 0]) if rebase else b''
        binds = bytearray()
        for i, (ordinal, key) in enumerate(imports):
            binds.extend(bytes([0x10+ordinal, 0x40])+key+b'\0'+bytes([0x51, 0x70+slot]))
            offset = 8*i
            while offset >= 128:  # BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
                binds.append(128 | (offset & 127))
                offset >>= 7
            binds.extend([offset, 0x90, 0])
        link.extend(reb+binds)
        metadata.append(words(0x80000022, 48, start, len(reb), start+len(reb), len(binds),
                              0, 0, 0, 0, start+len(link), len(trie) if private else 0))
        link.extend(trie if private else b'\0')
    for name, off, size, rights in ((b'__TEXT', 0, page, 5), (b'__DATA_CONST', page, page, 3),
                                    (b'__DATA', 2*page, page+large, 3), (b'__LINKEDIT', start, len(link), 1)):
        section = b''
        if name == b'__TEXT':
            section = struct.pack('<16s16sQQ8I', b'__text', name, base+ENTRY, len(code),
                                  ENTRY, 2, 0, 0, 0x80000000, 0, 0, 0)
        table.append(struct.pack('<II16s4Q4I', 25, 72+len(section), name, base+off, size,
                                 off, size, rights, rights, bool(section),
                                 16 if name == b'__DATA_CONST' else 0)+section)
    table.extend(metadata)
    if private:
        table.append(dylib_cmd(identity, 13, version))
    else:
        table.extend((struct.pack('<III20s', 14, 32, 12, b'/usr/lib/dyld'),
                      struct.pack('<IIQQ', 0x80000028, 24, ENTRY, 0)))
    table.extend(dylib_cmd(key) for key in needs)
    load = b''.join(table)
    header = words(0xfeedfacf, 0x0100000c if arm else 0x01000007, 0 if arm else 3,
                   6 if private else 2, len(table), len(load), 0x85 if private else 0x200085, 0)
    assert len(header+load) <= ENTRY
    return ((header+load).ljust(ENTRY, b'\0')+code).ljust(page, b'\0')+pointers+data.ljust(page+large, b'\0')+link


def call(arm=False, main=True):
    # Set a main argument of 41, indirect call via the first slot, return the result.
    if arm:
        # STP FP,LR / MOV X0,#41 / ADRP X16,__DATA_CONST / LDR / BLR / LDP / RET
        return words(0xa9bf7bfd, 0xd2800520 if main else 0xd503201f, 0x90000030,
                     0xf9400210, 0xd63f0200, 0xa8c17bfd, 0xd65f03c0)
    prefix = b'\x55'+(b'\xbf'+words(41) if main else b'')
    return prefix+b'\xff\x15'+words(4096-ENTRY-len(prefix)-6)+b'\x5d\xc3'


def exe(arm=False, ordinal=2, key=STEP, needs=(SYSTEM, LIB)):
    return image(call(arm), needs=needs, imports=[(ordinal, key)], arm=arm)


def leaf(arm=False, name=LIB, **kw):
    code = words(0x11000400, 0xd65f03c0) if arm else bytes.fromhex('8d4701 c3')
    return image(code, name, arm=arm, **kw)


class Dyld(m1.BundleFixture):
    def linked(self, app, *libs, bundle=False, want=42, output=b'', error=None):
        self.exe.write_bytes(app)
        args = [self.runner]
        for i, lib in enumerate(libs):
            path = self.root/f'private {i}.dylib'
            if lib is not None:
                path.write_bytes(lib)
            args.extend(['--dylib', path])
        run = subprocess.run([*args, self.app if bundle else self.exe, '--', 'probe'],
                             capture_output=True, timeout=5)
        if error:
            self.assertEqual((run.returncode, run.stdout), (125, b''), run.stderr)
            self.assertIn(error, run.stderr)
        else:
            self.assertEqual((run.returncode, run.stdout, run.stderr), (want, output, b''))

    def test_execute_intel_classic(self):
        self.linked(exe(), leaf())

    def test_execute_arm64_chained(self):
        self.linked(exe(True), leaf(True))

    def test_two_level_order_and_duplicate_symbol(self):
        other = image(bytes.fromhex('b899000000 c3'), NEXT)
        app = exe(ordinal=3, needs=(NEXT, SYSTEM, LIB))
        self.linked(app, leaf(), other)
        self.linked(app, other, leaf())
        self.linked(exe(ordinal=1, needs=(NEXT, SYSTEM, LIB)), leaf(), other, want=153)

    def test_transitive_reversed_input_order(self):
        for arm in (False, True):
            bridge = image(call(arm, False), LIB, [NEXT], [(1, STEP)], arm)
            self.linked(exe(arm), leaf(arm, NEXT), bridge)

    def test_bundle_and_both_fat_widths(self):
        for wide in (False, True):
            self.linked(m1.universal([exe(True), exe()], wide),
                        m1.universal([leaf(True), leaf()], wide), bundle=True)

    def test_libsystem_service_from_dylib(self):
        # Library calls puts with a string in its own __DATA and returns 42.
        code = bytes.fromhex('55 488d3d')+words(8192-ENTRY-8)+b'\xff\x15'+words(4096-ENTRY-14)
        lib = image(code+bytes.fromhex('b82a000000 5d c3'), LIB, [SYSTEM], [(1, b'_puts')],
                    data=b'linked guest\0')
        self.linked(exe(), lib, output=b'linked guest\n')

    def test_local_data_rebase(self):
        code = b'\x48\x8b\x05'+words(8192-ENTRY-7)+bytes.fromhex('8b00 c3')
        lib = image(code, LIB, data=struct.pack('<QI', 8200, 42), rebase=True)
        self.linked(exe(), lib)

    def test_dlopen_dlsym_call_and_reference_count(self):
        p = Program()
        p.put(DATA, LIB+b'\0step\0missing\0')
        handle = 0x1f010
        p.call('__dyld_image_count', want=2)
        p.call('__dyld_get_image_header', 0, want=0x200000)
        p.call('__dyld_get_image_header', 1, want=0x204000)
        p.call('__dyld_get_image_vmaddr_slide', 1, want=0x204000)
        p.call('__dyld_get_image_name', 0, want=0xc00200)
        p.call('__dyld_get_image_name', 2, want=0)
        p.call('_dlopen', DATA, 2, want=handle)
        p.call('_dlopen', DATA, 6, want=handle)
        p.call('_dlclose', handle)
        p.call('_dlsym', handle, DATA+len(LIB)+1, want=0x204400)
        p.code.extend(b'\xbf'+words(41)+b'\xff\xd0')
        p.require(42, 'call dlsym result')
        p.call('_dlclose', handle)
        p.call('_dlsym', handle, DATA+len(LIB)+1, want=0)
        p.call('_dlerror', want=0x600e00)
        p.call('_dlerror', want=0)
        p.call('_dlclose', handle, want=-1)
        self.linked(p.image(), leaf(), want=0)

    def test_runtime_lookup_denials(self):
        p = Program()
        p.put(DATA, LIB+b'\0missing\0')
        p.put(DATA+100, b'/usr/lib/libSystem.B.dylib\0')
        p.call('_dlopen', DATA+100, 2, want=0)
        p.call('_dlopen', DATA, 1, want=0)
        p.call('_dlopen', DATA, 2, want=0x1f010)
        p.call('_dlsym', 0x1f010, DATA+len(LIB)+1, want=0)
        p.call('_dlsym', 0x12345, DATA+len(LIB)+1, want=0)
        self.linked(p.image(), leaf(), want=0)

    def test_no_implicit_grant(self):
        self.exe.write_bytes(exe())
        (self.macos/'libStep.dylib').write_bytes(leaf())
        self.assertEqual(self.launch(self.app, 'probe')[:2], (125, b''))

    def test_bad_identity_and_duplicate(self):
        self.linked(exe(), leaf(name=NEXT), error=b'missing library')
        self.linked(exe(), leaf(), leaf(), error=b'duplicate install')
        self.linked(exe(), leaf(version=0), error=b'version')
        self.linked(exe(), leaf(True), error=b'CPU mismatch')

    def test_missing_symbol_and_wrong_ordinal(self):
        for arm in (False, True):
            self.linked(exe(arm, key=b'_puts'), leaf(arm), error=b'unresolved symbol')
            self.linked(exe(arm, ordinal=3), leaf(arm), error=b'invalid fixup')

    def test_dependency_cycles(self):
        self.linked(exe(), leaf(needs=[LIB]), error=b'self dependency')
        self.linked(exe(), leaf(needs=[NEXT]), leaf(name=NEXT, needs=[LIB]), error=b'cyclic')
        self.linked(exe(), leaf(needs=[NEXT, NEXT]), leaf(name=NEXT), error=b'repeated dependency')

    def test_unsafe_install_names(self):
        for key in (b'/tmp/a.dylib', b'@rpath/../a.dylib', b'@rpath/.a.dylib', b'@rpath/a', b'@loader_path/a.dylib'):
            self.linked(exe(needs=[SYSTEM, key]), leaf(name=key), error=b'invalid Mach-O')

    def test_malformed_export_tries_then_recovery(self):
        for trie in [TRIE[:-1], TRIE[:8]+b'\0', TRIE[:8]+b'\xff'*6, TRIE[:10]+b'\x08'+TRIE[11:],
                     TRIE[:11]+b'\x80\x20\0', TRIE[:9]+b'\0\0', b'\0\2_a\0\x09_b\0\x09'+TRIE[9:]]:
            self.linked(exe(), leaf(trie=trie), error=b'export trie')
        self.linked(exe(), leaf())

    def test_permissions_and_image_kind(self):
        lib = leaf()
        text = next(pos for cmd, pos in commands(lib) if cmd == 25)
        self.linked(exe(), changed(lib, text+60, 'I', 7), error=b'invalid Mach-O')
        self.linked(exe(), exe(), error=b'invalid Mach-O')
        self.linked(leaf(), leaf(), error=b'invalid Mach-O')

    def test_guest_store_to_const_faults(self):
        bad = image(b'\xc7\x05'+words(4096-ENTRY-10, 1)+b'\xc3', LIB)
        self.linked(exe(), bad, error=b'execution stopped')

    def test_limit_and_bad_file(self):
        self.linked(exe(), None, error=b'cannot open')
        self.linked(exe(), leaf(large=4*1024*1024-16384), error=b'dyld:')


if __name__ == '__main__':
    unittest.main()
