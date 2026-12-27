# SPDX-License-Identifier: GPL-3.0-only
"""K3/K8/K9/K11/K13/K14/K15 AMD64 demand execution, with a hard host address-space ceiling."""
from pathlib import Path
import os
import plistlib
import re
import shutil
import resource
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import core_link as link
from core_demand import DATA, SIZE, entry, fat_header, guest_images, macos, swap_images, windows
from work_pages import build


def bound():
    resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))


class DemandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.d = d = Path(tmp.name)
        flags = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                 '-fsanitize=undefined', '-fno-sanitize-recover=all']
        for target, sources in [
                ('work', ['sys/src/cmd/ryzwork/ryzwork.c']),
                ('vector', ['tests/fixtures/core_launch.c']),
                ('pressure', ['tests/fixtures/core_pressure.c']),
                ('swap', ['tests/fixtures/core_demand_swap.c']),
                ('packed', ['tests/fixtures/core_demand_packed.c']),
                ('foreign', ['tests/fixtures/core_demand.c'] +
                 ['ryzova/compat/windows/'+s+'.c' for s in 'cpu loader api crt sync_objects files'.split()]),
                ('jobs', ['ryzova/compat/linux/'+s+'.c' for s in
                          'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()])]:
            subprocess.run([*flags, *(ROOT/s for s in sources), '-o', d/target], check=True)
        subprocess.run(['cc', '-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                        ROOT/'tests/fixtures/core_demand_linux.S', '-o', d/'anon'], check=True)
        guest_images(d)
        swap_images(d)

    def invoke(self, program, *args, status=0):
        r = subprocess.run([self.d/program, *args], cwd=self.d, capture_output=True, timeout=100,
                           preexec_fn=bound)
        self.assertEqual(r.returncode, status, (program, args, r.stdout, r.stderr))
        return r

    def receipt(self, result, mib, packed=True):
        fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', result.stderr.decode())}
        self.assertEqual(fields['status'], 0)
        self.assertGreater(fields['evictions'], 0)
        self.assertLessEqual(fields['peak_pages'], fields['charged_peak'])
        self.assertLessEqual(fields['charged_peak'], 256*mib)
        self.assertEqual(fields['remaining'], 0)
        if packed:
            self.assertGreater(fields['packed'], 0)
            self.assertGreater(fields['restored'], 0)
        return fields

    def test_pressure_short_read_and_split_store(self):
        self.invoke('pressure')

    def test_k11_dense_gib_fork_truncate_failure_and_cleanup(self):
        r = self.invoke('swap')
        self.assertEqual(r.stderr.count(b'error=1 remaining_slots=0'), 3)
        self.assertIn(b'quota_pages=262144', r.stderr)
        self.assertTrue(r.stderr.endswith(b'denied=0 error=0 remaining_slots=0\n'))

    def test_k11_three_formats_swap_quota_and_recovery(self):
        for kind, runner in [('elf', ['jobs', '--demand']), ('pe', ['foreign', 'pe']),
                             ('mach', ['foreign', 'mach'])]:
            with self.subTest(kind=kind):
                path = 'k11-' + kind
                opt = ['--memory', '1', '--swap', '2', '--demand', '1', path]
                plan = self.invoke('work', 'plan', 'auto', *opt)
                self.assertIn(b' swap_mib=2 ', plan.stdout)
                args = self.invoke('vector', 'auto', *opt).stdout.split(b'\0')
                self.assertEqual(args[1:], [b'--demand', b'1', b'--swap', b'2',
                                            ('./'+path).encode(), b''])
                off = self.invoke(*runner, '1', path, status=65)
                self.assertNotIn(b'K11_SWAP', off.stderr)
                full = self.invoke(*runner, '1', '--swap', '1', path, status=65)
                self.assertIn(b'quota_pages=256 peak_slots=256 ', full.stderr)
                self.assertRegex(full.stderr, rb'denied=[1-9]\d* error=0 remaining_slots=0')
                r = self.invoke(*runner, '1', '--swap', '2', path)
                fields = self.receipt(r, 1)
                self.assertEqual(fields['quota_pages'], 512)
                self.assertTrue(256 < fields['peak_slots'] <= 512)
                for counter in ['writes', 'reads', 'reused']:
                    self.assertGreater(fields[counter], 0)
                for counter in ['error', 'denied', 'remaining_slots']:
                    self.assertEqual(fields[counter], 0)
                self.assertEqual(r.stdout, b'WORK_TAGS_OK\n' if kind == 'elf' else b'')

    def test_k11_invalid_options_and_private_dll_route(self):
        for opts in [['--swap', '1'], ['--paged', '1', '--swap', '1'],
                     ['--demand', '1', '--swap', '1', '--swap', '1']]:
            self.invoke('work', 'plan', 'auto', *opts, 'k11-elf', status=1)
        for value in ['', '-1', '0', '4113', '99999', '2x']:
            opts = ['1', '--swap', value, 'k11-elf']
            self.invoke('work', 'plan', 'auto', '--demand', *opts, status=1)
            self.invoke('jobs', '--demand', *opts, status=64)
            self.invoke('foreign', 'mach', *opts, status=64)
        link.images(self.d)
        args = ['1', '--swap', '3', '--dll', 'bridge.dll', '--dll', 'leaf.dll', 'client.exe']
        self.invoke('work', 'plan', 'auto', '--demand', *args)
        r = self.invoke('foreign', 'pe', *args)
        self.assertIn(b'K9_LINK libs=2 imports=538 ', r.stderr)
        self.assertIn(b'K11_SWAP quota_pages=768 ', r.stderr)
        self.assertIn(b'error=0 remaining_slots=0', r.stderr)

    def test_k8_window_offsets_lifecycle_and_fixed_image_index(self):
        self.invoke('packed')

    def test_k8_131072_dirty_pages_in_four_mib(self):
        # 131072 old 32-byte records alone fill 4 MiB. Keep space for
        # live frames as well, and have the guest verify every word.
        build(self.d/'small-tags', 512)
        result = self.invoke('jobs', '--demand', '4', 'small-tags')
        self.assertEqual(result.stdout, b'WORK_TAGS_OK\n')
        self.assertGreater(self.receipt(result, 4)['restored'], 130000)
        code = entry(16384)
        for kind, make in [('pe', windows), ('mach', macos)]:
            with self.subTest(kind=kind):
                (self.d/'small-app').write_bytes(make(code))
                result = self.invoke('foreign', kind, '4', 'small-app')
                self.assertGreater(self.receipt(result, 4)['restored'], 130000)

    def check_forwarder(self, linker=None):
        link.linked_forwarder(self.d, linker)
        files = ['relay.dll', 'calc.dll', 'fwd.exe']
        before = [(self.d/name).read_bytes() for name in files]
        self.assertIn(b'calc.#1\0' if linker else b'CaLc.answer\0', before[0])
        for first, second in [('relay.dll', 'calc.dll'), ('calc.dll', 'relay.dll')]:
            args = ['1', '--dll', first, '--dll', second, 'fwd.exe']
            self.invoke('vector', 'auto', '--demand', *args)
            plan = self.invoke('work', 'plan', 'auto', '--demand', *args)
            self.assertIn(b' forwarders=on ', plan.stdout)
            self.assertNotIn(first.encode(), plan.stdout)
            run = self.invoke('foreign', 'pe', *args)
            self.assertIn(b'K15_FORWARD exports=1 forwarded=1 max_hops=1\n', run.stderr)
            self.assertIn(b'remaining=0 steps=%d code=0' % (8 if linker else 7), run.stderr)
        self.assertEqual(before, [(self.d/name).read_bytes() for name in files])

    def test_k15_gnu_name_forwarder(self):
        self.check_forwarder()

    def test_k15_llvm_ordinal_forwarder(self):
        linker = os.environ.get('LLD_LINK') or shutil.which('lld-link')
        if not linker:
            self.skipTest('set LLD_LINK to the LLVM lld-link executable')
        self.check_forwarder(os.path.abspath(linker))

    def test_k15_full_chain_refaults(self):
        from itertools import permutations
        link.forward_images(self.d)
        for order in permutations(['worker.dll', 'via.dll', 'front.dll', 'mid.dll']):
            args = ['1', *(arg for dll in order for arg in ('--dll', dll)), 'chain.exe']
            plan = self.invoke('work', 'plan', 'auto', '--memory', '1', '--demand', *args)
            self.assertIn(b'mode=demand-delay-rebased ', plan.stdout)
            self.assertIn(b' forwarders=on ', plan.stdout)
            result = self.invoke('foreign', 'pe', *args)
            fields = self.receipt(result, 1, packed=False)
            self.assertEqual((fields['exports'], fields['forwarded'], fields['max_hops']),
                             (539, 1272, 3))
            self.assertEqual((fields['ordinary'], fields['delayed']), (537, 735))
            self.assertEqual((fields['rebased'], fields['patches']), (1, 2048))
            self.assertEqual((fields['libs'], fields['charged_peak']), (4, 256))
            self.assertGreater(fields['evictions'], 1000)

    def denied_forwarder(self, *dlls):
        args = ['1', *(arg for dll in dlls for arg in ('--dll', dll)), 'api.exe']
        self.invoke('vector', 'auto', '--demand', *args, status=1)
        result = self.invoke('foreign', 'pe', *args, status=65)
        self.assertIn(b'peak_pages=0', result.stderr)
        self.assertIn(b'remaining=0 steps=0', result.stderr)
        self.assertNotIn(b'K15_FORWARD', result.stderr)

    def test_k15_invalid_forwarders_and_revalidation(self):
        (self.d/'api.exe').write_bytes(link.image(link.PREFERRED, dep='api.dll'))
        (self.d/'end.dll').write_bytes(link.movable('end.dll', base=0x1c0000000, answer=42))
        path = self.d/'api.dll'
        dlls = ['api.dll', 'end.dll']
        args = ['1', '--dll', dlls[0], '--dll', dlls[1], 'api.exe']
        good = link.forwarder(path.name, 0x180000000, ['END.func0000'])
        path.write_bytes(good)
        self.invoke('vector', 'auto', '--demand', *args)
        self.denied_forwarder(path.name)  # end.dll exists on disk, but was never granted
        for target in ('', 'end', '.func0000', 'end.', 'end..func0000', 'end.dll.func0000',
                       '../end.func0000', 'dir/end.func0000', 'x\\end.func0000', 'x:end.func0000',
                       'end.unknown', 'end.FUNC0000', 'api.func0000', 'os.func0000',
                       'end.#', 'end.#0', 'end.#01', 'end.#-1', 'end.#2', 'end.#+1',
                       'end.#1a', 'end.#65536', 'end.#4294967297', 'end.#1\n',
                       'end.'+'a'*96, 'a'*92+'.func0000'):
            with self.subTest(target=target):
                path.write_bytes(link.forwarder(path.name, 0x180000000, [target]))
                self.denied_forwarder(*dlls)
        # The NUL exists in the file, just outside the declared directory.
        short = bytearray(good)
        size, = struct.unpack_from('<I', short, link.OPT+116)
        struct.pack_into('<I', short, link.OPT+116, size-1)
        path.write_bytes(short)
        self.denied_forwarder(*dlls)
        path.write_bytes(good)
        self.invoke('foreign', 'pe', *args)

    def test_k15_cycles_and_dormant_exports(self):
        (self.d/'api.exe').write_bytes(link.image(link.PREFERRED, dep='api.dll', delayed=1))
        api, end = self.d/'api.dll', self.d/'end.dll'
        dlls = [api.name, end.name]
        end.write_bytes(link.image(0x1c0000000, end.name))
        # An unused forwarder alone cannot justify a spare grant.
        api.write_bytes(link.forwarder(api.name, 0x180000000, [None, 'end.#1']))
        self.denied_forwarder(*dlls)
        # Malformed dormant records and cycles through inactive exports fail too.
        api.write_bytes(link.forwarder(api.name, 0x180000000, ['end.#1', 'end.#2']))
        self.denied_forwarder(*dlls)
        api.write_bytes(link.forwarder(api.name, 0x180000000, ['end.#1']))
        for targets in (['api.#1'], [None, 'api.#1']):
            end.write_bytes(link.forwarder(end.name, 0x1c0000000, targets))
            self.denied_forwarder(*dlls)
        end.write_bytes(link.image(0x1c0000000, end.name, api.name))
        self.denied_forwarder(*dlls)
        end.write_bytes(link.movable(end.name, base=0x1c0000000, answer=42))
        run = self.invoke('foreign', 'pe', '1', '--dll', api.name, '--dll', end.name, 'api.exe')
        self.assertIn(b'exports=1 forwarded=2 max_hops=1', run.stderr)

    def test_k15_permuted_names_and_export_budget(self):
        (self.d/'api.exe').write_bytes(link.image(link.PREFERRED, dep='api.dll'))
        # Name 0 maps to ordinal 2. Selecting by name index would return 41.
        end = link.forwarder('end.dll', 0x1c0000000, [None, 'last.#1'])
        ordinals, = struct.unpack_from('<I', end, link.RAW+64+36)
        struct.pack_into('<2H', end, link.RAW+ordinals-link.DATA, 1, 0)
        (self.d/'end.dll').write_bytes(end)
        (self.d/'last.dll').write_bytes(link.movable('last.dll', base=0x240000000, answer=42))
        for count in (2045, 2046):
            api = link.forwarder('api.dll', 0x180000000, ['end.func0000']*count)
            (self.d/'api.dll').write_bytes(api)
            if count == 2045:
                run = self.invoke('foreign', 'pe', '1', '--dll', 'api.dll', '--dll',
                                  'end.dll', '--dll', 'last.dll', 'api.exe')
                self.assertIn(b'exports=2046 forwarded=1 max_hops=2', run.stderr)
            else:
                self.denied_forwarder('api.dll', 'end.dll', 'last.dll')

    def test_k14_gnu_base_collision_and_grant_order(self):
        link.gnu_pair(self.d)
        names = ['alpha.dll', 'beta.dll', 'pair.exe']
        images = [(self.d/n).read_bytes() for n in names]
        for data in images[:2]:
            opt = struct.unpack_from('<I', data, 60)[0]+24
            self.assertEqual(struct.unpack_from('<Q', data, opt+24)[0], 0x180000000)
        for a, b in [('alpha.dll', 'beta.dll'), ('beta.dll', 'alpha.dll')]:
            args = ['1', '--dll', a, '--dll', b, 'pair.exe']
            plan = self.invoke('work', 'plan', 'auto', '--demand', *args)
            self.assertIn(b'mode=demand-rebased ', plan.stdout)
            self.assertNotIn(a.encode(), plan.stdout)
            self.invoke('vector', 'auto', '--demand', *args)
            result = self.invoke('foreign', 'pe', *args)
            self.assertIn(b'K14_RELOC rebased=1 fixups=1 patches=1\n', result.stderr)
            self.assertIn(b'remaining=0 steps=14 code=0', result.stderr)
        self.assertEqual(images, [(self.d/n).read_bytes() for n in names])

    def test_k14_rebased_delay_handle_and_clean_refault(self):
        link.rebase_images(self.d)
        args = ['1', '--dll', 'shift.dll', '--dll', 'base.dll', 'rebase.exe']
        plan = self.invoke('work', 'plan', 'auto', '--memory', '1', '--demand', *args)
        self.assertIn(b'mode=demand-delay-rebased ', plan.stdout)
        result = self.invoke('foreign', 'pe', *args)
        fields = self.receipt(result, 1, packed=False)
        self.assertEqual((fields['rebased'], fields['fixups'], fields['patches']), (1, 1024, 2048))
        self.assertEqual((fields['ordinary'], fields['delayed']), (538, 735))
        self.assertGreater(fields['evictions'], 1000)
        self.assertEqual(fields['charged_peak'], 256)

    def test_k14_placement_reserves_all_preferences_before_fallback(self):
        # Both DLLs can move. Preserve base.dll's preferred span even if
        # shift.dll is granted first. Check the exact handle in guest code.
        preferred = 0x200000000
        next_base = preferred+((link.VIRTUAL+65535) & ~65535)
        path = self.d/'order.exe'
        for base, shift, handle, moved in [
                (preferred, 0x180000000, 0x180000000, 0),
                (preferred, link.PREFERRED, next_base, 1),
                (link.PREFERRED, link.PREFERRED, next_base, 2),
                (0x300000000, 0x300000000, preferred, 1)]:
            with self.subTest(base=base, shift=shift):
                (self.d/'base.dll').write_bytes(link.movable('base.dll', base=base))
                (self.d/'shift.dll').write_bytes(link.movable('shift.dll', 'base.dll', base=shift))
                path.write_bytes(link.image(link.PREFERRED, dep='shift.dll', delayed=2, provider=handle))
                for a, b in [('shift.dll', 'base.dll'), ('base.dll', 'shift.dll')]:
                    args = ['1', '--dll', a, '--dll', b, path.name]
                    self.invoke('vector', 'auto', '--demand', *args)
                    r = self.invoke('foreign', 'pe', *args)
                    expected = f'rebased={moved} fixups=2048 patches={1024*moved}\n'
                    self.assertIn(expected.encode(), r.stderr)

    def test_k14_swap_preserves_dirty_pointer_and_fixup_cap(self):
        path = self.d/'mutable.dll'
        client = link.image(link.PREFERRED, dep=path.name, pressure=True)
        # First result is 41. Subsequent calls must observe the cleared
        # pointer after swap-in and return 42 instead.
        self.assertEqual(client[524], 42)
        client[524] = 41
        (self.d/'writable.exe').write_bytes(client)
        args = ['1', '--swap', '2', '--dll', path.name, 'writable.exe']
        for n in (65537, 65536):
            path.write_bytes(link.movable(path.name, count=n, base=link.PREFERRED, dirty=True))
            if n == 65537:
                self.invoke('vector', 'auto', '--demand', *args, status=1)
                r = self.invoke('foreign', 'pe', *args, status=65)
                self.assertIn(b'peak_pages=0', r.stderr)
                self.assertIn(b'remaining=0 steps=0', r.stderr)
                continue
            self.invoke('vector', 'auto', '--demand', *args)
            fields = self.receipt(self.invoke('foreign', 'pe', *args), 1)
            self.assertEqual((fields['fixups'], fields['patches']), (65536, 1024))
            self.assertGreater(fields['writes'], 0)
            self.assertGreater(fields['reads'], 0)
            self.assertEqual(fields['remaining_slots'], 0)

    def test_k14_bad_relocations_fail_before_guest_and_recover(self):
        link.rebase_images(self.d)
        path = self.d/'shift.dll'
        good = path.read_bytes()
        args = ['1', '--dll', path.name, '--dll', 'base.dll', 'rebase.exe']
        self.invoke('vector', 'auto', '--demand', *args)

        def denied(data):
            path.write_bytes(data)
            self.invoke('vector', 'auto', '--demand', *args, status=1)
            r = self.invoke('foreign', 'pe', *args, status=65)
            self.assertIn(b'peak_pages=0', r.stderr)
            self.assertIn(b'remaining=0 steps=0', r.stderr)
            self.assertNotIn(b'K9_LINK', r.stderr)

        directory, length = struct.unpack_from('<II', good, link.OPT+152)
        raw = link.RAW-link.DATA
        rel = raw+directory
        slot = raw+link.SITES
        for pos, fmt, value in [
                (0x96, 'H', 0x2023), (link.OPT+152, 'II', (0, 0)),
                (link.OPT+152, 'I', directory+1), (link.OPT+156, 'I', length-4),
                (rel, 'I', link.SITES+1), (rel, 'I', 0x1000),
                (rel, 'I', 0xfffff000), (rel+4, 'I', 8), (rel+4, 'I', 14),
                (rel+4, 'I', length+4), (rel+8, 'H', 0x3000), (rel+8, 'H', 0xa001),
                (rel+10, 'H', 0xa000), (rel+12, 'H', 0), (rel+1032, 'I', link.SITES),
                (rel+1032, 'I', directory), (slot, 'Q', 0), (slot, 'Q', 0x180000001),
                (slot, 'Q', 0x180001fff), (slot, 'Q', 0x180000000+link.VIRTUAL),
                (slot, 'Q', 0xffffffffffffffff)]:
            with self.subTest(pos=pos, value=value):
                data = bytearray(good)
                struct.pack_into('<'+fmt, data, pos, *(value if isinstance(value, tuple) else [value]))
                denied(data)
        # A structurally valid internal pointer in an export record still
        # cannot be both linker metadata and a relocation site.
        data = bytearray(good)
        struct.pack_into('<I', data, link.OPT+156, 12)
        struct.pack_into('<IIHH', data, rel, link.DATA, 12, 0xa048, 0)
        struct.pack_into('<Q', data, link.RAW+72, 0x180001000)
        denied(data)
        path.write_bytes(good)
        self.invoke('foreign', 'pe', *args)

    def test_k13_mixed_private_delay_imports_and_refaults(self):
        link.images(self.d)
        path = self.d/'mixed.exe'
        before = path.read_bytes()
        args = ['1', '--swap', '2', '--dll', 'leaf.dll', '--dll', 'bridge.dll', path.name]
        info = self.invoke('work', 'inspect', '--large', path.name).stdout
        self.assertIn(b'imports=537 delay=735 ', info)
        plan = self.invoke('work', 'plan', 'auto', '--memory', '1', '--demand', *args)
        self.assertIn(b'mode=demand-delay', plan.stdout)
        self.assertNotIn(b'bridge.dll', plan.stdout)
        result = self.invoke('foreign', 'pe', *args)
        fields = self.receipt(result, 1, packed=False)
        # Also count the ordinary bridge -> leaf import.
        self.assertEqual((fields['ordinary'], fields['delayed'], fields['imports']), (538, 735, 1273))
        self.assertGreater(fields['evictions'], 1000)
        self.assertGreaterEqual(fields['patch_fills'], 6)  # handle and two IAT pages, twice
        self.assertLess(fields['metadata_bytes'], 128 << 10)
        self.assertEqual(fields['remaining_slots'], 0)
        self.assertEqual(path.read_bytes(), before)

    def test_k13_delay_rejections_and_combined_budget(self):
        link.images(self.d, pressure=False)
        path = self.d/'mixed.exe'
        original = path.read_bytes()
        args = ['--dll', 'leaf.dll', '--dll', 'bridge.dll', path.name]

        def denied(*argv):
            self.invoke('vector', 'auto', '--demand', '1', *argv, status=1)
            result = self.invoke('foreign', 'pe', '1', *argv, status=65)
            self.assertIn(b'peak_pages=0', result.stderr)
            self.assertIn(b'remaining=0 steps=0', result.stderr)

        denied(path.name)
        denied(*args[2:])
        d = link.RAW+256
        handle, slots, names = struct.unpack_from('<III', original, d+8)
        raw = link.RAW-link.DATA
        end = 8*link.DELAYED
        for offset, fmt, value in [
                (link.OPT+220, 'I', 32), (d, 'I', 0), (d+4, 'I', link.DATA+161),
                (d+8, 'I', slots), (d+8, 'I', link.IAT), (d+8, 'I', d+32-raw),
                (d+12, 'I', slots+1), (d+16, 'I', slots), (d+16, 'I', 0xfffffff8),
                (d+20, 'I', 1), (d+24, 'I', 1), (d+28, 'I', 1), (d+32, 'I', 1),
                (raw+handle, 'Q', 1), (raw+slots, 'Q', link.PREFERRED+link.DATA),
                (raw+slots, 'Q', 0), (raw+slots+end, 'Q', 1),
                (raw+names, 'Q', (1 << 63) | 65536), (raw+names, 'Q', handle),
                (raw+names+end, 'Q', 1), (0x188+40+36, 'I', 0x40000040)]:
            with self.subTest(offset=offset, value=value):
                data = bytearray(original)
                struct.pack_into('<'+fmt, data, offset, value)
                path.write_bytes(data)
                denied(*args)
        for count in (1511, 1510):
            path.write_bytes(link.image(link.PREFERRED, dep='bridge.dll', imports=537, delayed=count))
            if count == 1511:
                denied(*args)
            else:
                self.assertIn(b'imports=2048 ', self.invoke('foreign', 'pe', '1', *args).stderr)

    def test_k13_delay_only_and_unwind_bounds(self):
        link.images(self.d, pressure=False)
        path = self.d/'mixed.exe'
        data = bytearray(path.read_bytes())
        # Remove ordinary imports and the first call. Only the delay edge
        # makes bridge.dll and its transitive dependency reachable.
        for directory in (1, 12):
            struct.pack_into('<II', data, link.OPT+112+directory*8, 0, 0)
        data[516:522] = bytes.fromhex('b82a000000 90')
        struct.pack_into('<II', data, link.OPT+136, link.DATA+384, 12)
        struct.pack_into('<III', data, link.RAW+384, 0x1000, 0x1004, link.DATA+400)
        data[link.RAW+400] = 1
        args = ['--dll', 'bridge.dll', '--dll', 'leaf.dll', path.name]
        for offset, value in [(384, 0x1004), (388, link.DATA), (392, link.DATA+401),
                              (400, 9), (400, 0x501)]:
            bad = bytearray(data)
            struct.pack_into('<I', bad, link.RAW+offset, value)
            path.write_bytes(bad)
            self.invoke('vector', 'auto', '--demand', '1', *args, status=1)
            self.assertIn(b'steps=0', self.invoke('foreign', 'pe', '1', *args, status=65).stderr)
        path.write_bytes(data)
        self.invoke('vector', 'auto', '--demand', '1', *args)
        self.assertIn(b'ordinary=1 delayed=735 ', self.invoke('foreign', 'pe', '1', *args).stderr)
        self.invoke('foreign', 'pe', '1', path.name, status=65)

    def test_k13_lld_delay_helper(self):
        linker = os.environ.get('LLD_LINK') or shutil.which('lld-link')
        if not linker:
            self.skipTest('set LLD_LINK to the LLVM lld-link executable')
        link.lld_images(self.d, os.path.abspath(linker))
        args = ['--dll', 'real.dll', 'real.exe']
        self.invoke('vector', 'auto', '--demand', '1', *args)
        result = self.invoke('foreign', 'pe', '1', *args)
        self.assertIn(b'ordinary=0 delayed=1 patch_fills=2', result.stderr)
        self.assertIn(b'remaining=0 steps=8 code=0', result.stderr)

    def test_k13_two_delay_descriptors_and_duplicate(self):
        link.images(self.d, pressure=False)
        path = self.d/'mixed.exe'
        data = bytearray(path.read_bytes())
        # Add an independent ordinal reference to leaf.dll on a different
        # IAT page. The original bridge descriptor still binds all 735 slots.
        struct.pack_into('<I', data, link.OPT+220, 96)
        struct.pack_into('<8I', data, link.RAW+288, 1, link.DATA+192, link.DATA+512,
                         link.DATA+520, link.DATA+536, 0, 0, 0)
        data[link.RAW+192:link.RAW+201] = b'leaf.dll\0'
        struct.pack_into('<Q', data, link.RAW+520, link.PREFERRED+0x1000)
        struct.pack_into('<Q', data, link.RAW+536, (1 << 63) | 1)
        # Call both providers. The leaf returns 41, the bridge returns 42.
        code = bytearray(bytes.fromhex('4883ec28'))
        link.call(code, (link.DATA+520-link.IAT)//8)
        code.extend(bytes.fromhex('83f829 7401 cc'))
        slot, = struct.unpack_from('<I', data, link.RAW+268)
        link.call(code, (slot-link.IAT)//8)
        code.extend(bytes.fromhex('4883c428 83e82a c3'))
        data[512:512+len(code)] = code
        path.write_bytes(data)
        args = ['--dll', 'leaf.dll', '--dll', 'bridge.dll', path.name]
        self.invoke('vector', 'auto', '--demand', '1', *args)
        self.assertIn(b'ordinary=538 delayed=736 ', self.invoke('foreign', 'pe', '1', *args).stderr)
        for name in (b'BRIDGE.DLL\0', b'absent.dll\0'):
            data[link.RAW+192:link.RAW+192+len(name)] = name
            path.write_bytes(data)
            self.invoke('vector', 'auto', '--demand', '1', *args, status=1)
            self.assertIn(b'steps=0', self.invoke('foreign', 'pe', '1', *args, status=65).stderr)

    def test_k13_universal_prefers_amd64_and_revalidates(self):
        path = self.d/'universal'
        arm = bytearray((self.d/'k3-mach').read_bytes())
        struct.pack_into('<I', arm, 4, 0x0100000c)
        amd = (self.d/'k11-mach').read_bytes()
        head = struct.pack('>II', 0xcafebabf, 2)
        head += struct.pack('>IIQQII', 0x0100000c, 0, 4096, len(arm), 12, 0)
        head += fat_header(len(amd), 8192)[8:]
        data = bytearray(head.ljust(4096, b'\0')+arm+amd)
        path.write_bytes(data)
        args = ['1', '--swap', '2', path.name]
        self.invoke('vector', 'auto', '--demand', *args)
        fields = self.receipt(self.invoke('foreign', 'mach', *args), 1)
        self.assertGreater(fields['reads'], 0)
        self.assertEqual(fields['remaining_slots'], 0)
        # ARM only, duplicate CPU, overlapping slices, reserved field, mismatched header.
        for offset, value in [(7, 1), (43, 12), (54, 16), (71, 1), (8196, 12)]:
            bad = data[:]
            bad[offset] = value
            path.write_bytes(bad)
            self.invoke('vector', 'auto', '--demand', *args, status=1)
            self.invoke('foreign', 'mach', *args, status=65)

    def test_k13_sparse_universal_bundle_and_file_backing(self):
        app = self.d/'Large.app'
        program = app/'Contents/MacOS/Filter'
        program.parent.mkdir(parents=True)
        plist = app/'Contents/Info.plist'
        plist.write_bytes(plistlib.dumps({'CFBundleExecutable': program.name}))
        thin = (self.d/'k3-mach').read_bytes()
        opts = ['auto', '--memory', '1', '--demand', '1']
        program.write_bytes(thin)
        self.assertIn(b'mode=demand-bundle ', self.invoke('work', 'plan', *opts, app.name).stdout)
        self.receipt(self.invoke('foreign', 'mach', '1', app.name), 1)
        for wide, base in [(False, 4096), (True, 5 << 30)]:
            offset = 5 << 30 if wide else 4096
            with program.open('wb') as f:
                f.write(fat_header(SIZE+offset, base, wide))
                f.seek(base)
                f.write(macos(entry(1 << 20, from_file=True), offset))
                f.seek(base+offset+SIZE-(1 << 20))
                f.write(struct.pack('<I', 42))
                f.truncate(base+offset+SIZE)
            self.invoke('work', 'plan', 'auto', app.name, status=1)
            plan = self.invoke('work', 'plan', *opts, app.name)
            self.assertIn(b'mode=demand-bundle-universal ', plan.stdout)
            self.assertIn(b'mode=demand-universal ', self.invoke('work', 'plan', *opts, program).stdout)
            args = self.invoke('vector', *opts, app.name).stdout.split(b'\0')
            self.assertEqual(args[1:], [b'--demand', b'1', b'./Large.app', b''])
            self.receipt(self.invoke('foreign', 'mach', '1', app.name), 1, packed=False)
            # Keep the bytes in the container, exclude one from this slice.
            with program.open('r+b') as f:
                f.write(fat_header(SIZE+offset-1, base, wide))
            self.invoke('vector', *opts, app.name, status=1)
            self.invoke('foreign', 'mach', '1', app.name, status=65)
        program.write_bytes(fat_header(4096).ljust(4096, b'\0')+thin)
        self.invoke('vector', *opts, '--stdin', app.name, status=1)
        plist.write_bytes(plistlib.dumps({'CFBundleExecutable': '../Filter'}))
        self.invoke('vector', *opts, app.name, status=1)
        self.invoke('foreign', 'mach', '1', app.name, status=66)
        self.receipt(self.invoke('foreign', 'mach', '1', program), 1)

    def test_k9_gnu_linker(self):
        link.gnu_images(self.d)
        args = ['--dll', 'answer.dll', 'linked.exe']
        self.invoke('vector', 'auto', '--demand', '1', *args)
        result = self.invoke('foreign', 'pe', '1', *args)
        self.assertIn(b'K9_LINK libs=1 imports=1 ', result.stderr)
        self.assertIn(b'remaining=0 steps=7 code=0', result.stderr)

    def test_k9_large_sparse_chain_and_refault(self):
        link.images(self.d)
        args = ['--dll', 'leaf.dll', '--dll', 'bridge.dll', 'client.exe']
        opts = ['auto', '--memory', '1', '--demand', '1', *args]
        # Each actual file and virtual image is larger than our host AS ceiling.
        for name in args[1::2] + ['client.exe']:
            with (self.d/name).open('r+b') as file:
                file.seek(0x188+40+16)
                file.write(struct.pack('<I', link.VIRTUAL-link.DATA))
                file.truncate(link.RAW + link.VIRTUAL-link.DATA)
        plan = self.invoke('work', 'plan', *opts).stdout
        for token in (b'mode=demand-linked', b'libs=2', b'check=imports', b'scope=pages'):
            self.assertIn(token, plan)
        self.assertNotIn(b'leaf.dll', plan)
        self.assertEqual(self.invoke('vector', *opts).stdout.split(b'\0'),
                         [b'/amd64/bin/compact-windows', b'--demand', b'1',
                          b'--dll', b'leaf.dll', b'--dll', b'bridge.dll', b'./client.exe', b''])
        result = self.invoke('foreign', 'pe', '1', *args)
        fields = self.receipt(result, 1, packed=False)
        self.assertEqual((fields['libs'], fields['imports'], fields['code']), (2, 538, 0))
        self.assertLess(fields['metadata_bytes'], 128 << 10)
        self.assertGreater(fields['iat_fills'], 3)  # only three distinct IAT pages
        self.assertGreater(fields['evictions'], 1000)
        self.assertEqual(fields['charged_peak'], 256)

    def test_k9_dependency_admission_and_recovery(self):
        link.images(self.d)
        grants = ['--dll', 'bridge.dll', '--dll', 'leaf.dll']
        args = [*grants, 'client.exe']
        self.invoke('vector', 'auto', *args, status=1)
        for target in ('k3-elf', 'k3-mach', 'k3-pe'):
            self.invoke('vector', 'auto', '--demand', '1', *grants, target, status=1)
        self.invoke('foreign', 'mach', '1', *args, status=64)
        self.invoke('foreign', 'pe', '1', *grants, *grants, *args, status=64)

        def denied(*paths):
            self.invoke('vector', 'auto', '--demand', '1', *paths, status=1)
            r = self.invoke('foreign', 'pe', '1', *paths, status=65)
            self.assertIn(b'peak_pages=0', r.stderr)
            self.assertIn(b'remaining=0 steps=0', r.stderr)
            self.assertNotIn(b'K9_LINK', r.stderr)

        (self.d/'unused.dll').write_bytes(link.image(0x200000000, 'unused.dll'))
        for supplied in ([], grants[:2], grants[2:], grants+grants,
                         grants+['--dll', 'unused.dll'], grants+['--dll', 'missing.dll']):
            denied(*supplied, 'client.exe')
        for dep in ('bridge.dll', 'leaf.dll'):
            (self.d/'leaf.dll').write_bytes(link.image(0x1c0000000, 'leaf.dll', dep))
            denied(*args)
        link.images(self.d)
        # The launcher cannot authorize a later change to the supplied graph.
        self.invoke('vector', 'auto', '--demand', '1', *args)
        raw, opt = link.RAW, link.OPT
        first = raw + link.IAT-link.DATA
        for name, at, data in [
                ('client.exe', raw+160, b'../bad.dll\0'),
                ('client.exe', opt+112+13*8, struct.pack('<II', 0x2200, 64)),
                ('client.exe', opt+208, struct.pack('<I', 0xfffffff8)),
                ('client.exe', opt+212, struct.pack('<I', 8)),
                ('client.exe', raw, struct.pack('<I', link.IAT)),
                ('client.exe', raw+20, b'x'),
                ('client.exe', first, bytes(8)),
                ('client.exe', first+8*link.IMPORTS, b'x'),
                ('leaf.dll', opt+16, struct.pack('<I', 0x1000)),
                ('leaf.dll', opt+24, struct.pack('<Q', 0x180010000)),
                ('leaf.dll', raw+128, b'fake'),
                ('leaf.dll', raw+64+28, struct.pack('<I', link.VIRTUAL-8)),
                ('leaf.dll', 0x188+36, struct.pack('<I', 0xe0000020)),
                ('leaf.dll', first, struct.pack('<I', link.DATA+64)),
                ('leaf.dll', first, struct.pack('<I', link.DATA)),
                ('leaf.dll', first+4, b'unknown\0'),
                ('bridge.dll', raw+64+20, struct.pack('<I', 0xffffffff))]:
            with self.subTest(file=name, offset=at):
                path = self.d/name
                original = path.read_bytes()
                path.write_bytes(original[:at]+data+original[at+len(data):])
                try:
                    denied(*args)
                finally:
                    path.write_bytes(original)
        self.invoke('foreign', 'pe', '1', *args)

    def test_k9_import_budget_and_ordinal_validation(self):
        link.images(self.d, pressure=False)
        args = ['--dll', 'bridge.dll', '--dll', 'leaf.dll', 'client.exe']
        for count in (2047, 2048):
            (self.d/'bridge.dll').write_bytes(link.image(0x180000000, 'bridge.dll', 'leaf.dll',
                                                         exports=count))
            client = link.image(link.PREFERRED, dep='bridge.dll', imports=count)
            (self.d/'client.exe').write_bytes(client)
            if count == 2047:
                result = self.invoke('foreign', 'pe', '1', *args)
                self.assertIn(b'imports=2048 ', result.stderr)
                for table in (link.IAT, link.IAT+8*(count+1)):
                    struct.pack_into('<Q', client, link.RAW+table-link.DATA+8*(count-1),
                                     (1 << 63) | (1 << 16) | 1)
                (self.d/'client.exe').write_bytes(client)
            self.invoke('vector', 'auto', '--demand', '1', *args, status=1)
            self.assertIn(b'remaining=0 steps=0', self.invoke('foreign', 'pe', '1', *args,
                                                               status=65).stderr)

    def test_routing_and_sparse_recovery(self):
        for kind, name in [('elf', 'linux'), ('pe', 'windows'), ('mach', 'macos-m8')]:
            path = 'k3-'+kind
            opts = ['auto', '--memory', '1', '--demand', '1', path]
            self.assertIn(b'mode=demand', self.invoke('work', 'plan', *opts).stdout)
            self.assertEqual(self.invoke('vector', *opts).stdout.split(b'\0'),
                             [('/amd64/bin/compact-'+name).encode(), b'--demand', b'1',
                              ('./'+path).encode(), b''])
            r = (self.invoke('jobs', '--demand', '1', path) if kind=='elf'
                 else self.invoke('foreign', kind, '1', path))
            self.receipt(r, 1)
        for opts in (['--demand', '0'], ['--demand', '4113'], ['--demand', '1', '--paged', '1'],
                     ['--paged', '1', '--demand', '1'], ['--demand', '2', '--memory', '1'],
                     ['--demand', '1', '--stream'], ['--capture', '--demand', '1'],
                     ['--stdin', '--demand', '1'], ['--read-dir', '.', '--demand', '1']):
            for kind in ('elf', 'pe', 'mach'):
                self.invoke('vector', 'auto', *opts, 'k3-'+kind, status=1)
        self.invoke('vector', 'auto', '--demand', '1', 'k3-mach', 'arg', status=1)
        self.assertTrue(self.invoke('vector', 'auto', 'k3-elf', '--demand', '1').stdout.endswith(
            b'./k3-elf\0--demand\x001\0'))

    def test_all_1048576_linux_pages_tagged_and_read_in_reverse(self):
        build(self.d/'tags')
        result = self.invoke('jobs', '--demand', '48', 'tags')
        self.assertEqual(result.stdout, b'WORK_TAGS_OK\n')
        self.assertGreater(self.receipt(result, 48)['restored'], 1000000)

    def test_large_linux_anonymous_unmap_and_zeroed_reuse(self):
        self.invoke('jobs', '--paged', '1', 'anon', status=7)
        self.receipt(self.invoke('jobs', '--demand', '1', 'anon'), 1)

    def test_every_page_of_two_gibibyte_pe_and_mach(self):
        code = entry(4096)
        for kind, make in [('pe', windows), ('mach', macos)]:
            (self.d/'app').write_bytes(make(code))
            result = self.invoke('foreign', kind, '32', 'app')
            self.assertGreater(self.receipt(result, 32)['restored'], 500000)

    def test_file_backed_faults_above_32_bits(self):
        code = entry(4096, from_file=True)
        for kind, make, offset in [('pe', windows, 3 << 30), ('mach', macos, 5 << 30)]:
            with (self.d/'file').open('wb') as f:
                f.write(make(code, offset))
                for pos, value in [(0, 3), (SIZE//2, 10), (SIZE-4096, 29)]:
                    f.seek(offset+pos)
                    f.write(struct.pack('<I', value))
                f.truncate(offset+SIZE)
            self.invoke('work', 'plan', 'auto', '--demand', '1', 'file')
            fields = self.receipt(self.invoke('foreign', kind, '1', 'file'), 1, packed=False)
            self.assertGreaterEqual(fields['faults'], SIZE//4096)
            self.assertEqual(fields['packed'], 0)
            with (self.d/'file').open('r+b') as f:
                f.truncate(offset+SIZE-1)
            self.invoke('foreign', kind, '1', 'file', status=65)
            self.invoke('work', 'plan', 'auto', '--demand', '1', 'file', status=1)

    def test_refuse_unsafe_or_dynamic_images_before_faults(self):
        for kind, mutations in [
                ('pe', [(0x98+112, 1), (0x188+36, 0xe0000020), (0x188+40+12, 4096),
                        (0x98+16, 8192), (0x188+20, 0xfffffe00), (0x98+56, 0xffffffff)]),
                ('mach', [(24, 0x200000), (32+72, 0xc), (32+144+32, 0xffffffff),
                          (32+216+8, 4096), (32+144+60, 7), (32+72+8, 0)])]:
            for at, bad in mutations:
                data = bytearray((self.d/('k3-'+kind)).read_bytes())
                struct.pack_into('<I', data, at, bad)
                (self.d/'reject').write_bytes(data)
                self.invoke('work', 'plan', 'auto', '--demand', '1', 'reject', status=1)
                result = self.invoke('foreign', kind, '1', 'reject', status=65)
                self.assertIn(b'faults=0 ', result.stderr)

    def test_guest_fault_and_clean_next_launch(self):
        for kind, make in [('pe', windows), ('mach', macos)]:
            # Write into executable text, then attempt to execute a data page.
            for code in [b'\xc6\x05\xf9\xff\xff\xff\x00\xc3',
                         b'\x48\xb8'+struct.pack('<Q', DATA)+b'\xff\xe0']:
                (self.d/'fault').write_bytes(make(code))
                result = self.invoke('foreign', kind, '1', 'fault', status=65)
                self.assertIn(b'status=6 ', result.stderr)
                self.assertIn(b'remaining=0 ', result.stderr)
            self.receipt(self.invoke('foreign', kind, '1', 'k3-'+kind), 1)
