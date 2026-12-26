# SPDX-License-Identifier: GPL-3.0-only
"""Full jobs ABI with lazy pages and an offline pure Python installer."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase9_tos1_l9 import CORE, FIX, FLAGS, SAN, WARN
from compact_linux_l15 import wheel
from compact_linux_wheels import install, unpack

VM = ('--vm', '536870912')
MIB = 1024 * 1024


class DemandApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name).resolve()
        cls.runner = cls.dir / 'runner'
        cls.job = cls.dir / 'job'
        sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
        sp.run(['cc', *SAN, *(CORE / (name+'.c') for name in sources),
                '-o', cls.runner], check=True)
        sp.run(['cc', *FLAGS, *WARN, FIX / 'compact_process_start.S', FIX / 'tos1_l15_vm.c',
                '-o', cls.job], check=True)

    def launch(self, *args, rc=0, code=0):
        run = sp.run([self.runner, '-r', *args], capture_output=True, timeout=25)
        self.assertEqual(run.returncode, rc, run.stderr)
        self.assertNotIn(b'Sanitizer', run.stderr)
        self.assertNotIn(b'runtime error:', run.stderr)
        if rc == 0:
            self.assertIn(f'status=0 exited=1 exit={code} '.encode(), run.stderr)
        return run

    def test_move_protection_discard_and_sparse_reuse(self):
        stats = self.launch(*VM, self.job, 's').stderr
        self.assertIn(b'span=268435456 ', stats)
        self.assertGreater(int(re.search(rb'mapped_peak=(\d+)', stats)[1]), 224*MIB)
        self.assertLess(int(re.search(rb'peak_pages=(\d+)', stats)[1]), 256)
        self.assertGreaterEqual(int(re.search(rb'discarded=(\d+)', stats)[1]), 448)

    def test_discard_callback_never_spans_cold_pages(self):
        path = self.dir / 'retire'
        sp.run(['cc', *SAN, '-I', CORE, FIX / 'tos1_l15_retire.c', '-o', path], check=True)
        sp.run([path], check=True, timeout=10)

    def test_rejected_growth_preserves_old_mapping(self):
        stats = self.launch('-B', str(64*MIB+4095), *VM, self.job, 'l').stderr
        self.assertIn(b'span=67108864 ', stats)

    def test_budget_is_opt_in(self):
        for value in ('0', '-1', ' 8', '+3', '7x', '9'*80, str(256*MIB+1)):
            self.launch(*VM, '-B', value, self.job, rc=64)
        for mode in ('--large', '--app', '-b', '--vm'):
            self.launch(*VM, mode, '1', self.job, rc=64)
        self.launch('--app', '1', '-B', str(256*MIB), self.job, rc=64)
        self.launch('--vm', '536870913', self.job, rc=64)
        self.assertIn(b'steps=1 ', self.launch('--vm', '1', self.job, 's', rc=2).stderr)

    def test_sparse_load_and_bss_across_large_gaps(self):
        path = self.dir / 'big'
        asm = '''
.global _start
.text
_start:
    mov tail(%rip),%rdi
    sub $42,%rdi
    or last(%rip),%rdi
    mov $60,%eax
    syscall
.section .rodata
    .space 6291456
tail: .quad 42
.bss
    .space 134217728
last: .space 8
'''
        sp.run(['cc', *FLAGS, '-x', 'assembler', '-', '-o', path], input=asm.encode(), check=True)
        stats = self.launch(*VM, path).stderr
        read = int(re.search(rb'file_bytes=(\d+)', stats)[1])
        self.assertTrue(0 < read < 16384, stats)
        self.assertLess(int(re.search(rb'peak_pages=(\d+)', stats)[1]), 12)
        self.launch(*VM, '-B', str(64*MIB), path, rc=2)
        self.launch(*VM, '-x', '/bin/alias', path, rc=65)

    @unittest.skipUnless(os.environ.get('COMPACT_MUSL_DIR'), 'musl fixtures required')
    def test_guest_loader_grants_tls_and_bad_interp(self):
        musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
        loader = ('-x', '/lib/ld-musl-x86_64.so.1=' + str(musl/'musl-libc.so'))
        lib = ('-x', '/lib/libflex.so=' + str(musl/'libflex.so'))
        program = self.dir / 'dlopen'
        image = bytearray((musl/'dynamic-dlopen').read_bytes())
        image.extend(bytes(5*MIB))
        program.write_bytes(image)
        self.launch(*VM, program, rc=2)
        self.assertIn(b'libflex.so', self.launch(*VM, *loader, program, rc=2).stdout)
        result = self.launch(*VM, *loader, *lib, program)
        self.assertEqual(result.stdout, b'FLEX_DLOPEN_OK 29\n')
        self.assertRegex(result.stderr, rb'grants=[1-9]\d* ')
        phoff = struct.unpack_from('<Q', image, 32)[0]
        count = struct.unpack_from('<H', image, 56)[0]
        interp = next(i for i in range(phoff, phoff+56*count, 56)
                      if struct.unpack_from('<I', image, i)[0] == 3)
        offset = struct.unpack_from('<Q', image, interp+8)[0]
        for new in (4090, 8192):
            bad = image.copy()
            bad[new:new+64] = image[offset:offset+64]
            struct.pack_into('<Q', bad, interp+8, new)
            program.write_bytes(bad)
            self.launch(*VM, *loader, *lib, program, rc=2)
        image[offset+4] = 0
        program.write_bytes(image)
        self.launch(*VM, *loader, *lib, program, rc=2)


class OfflineWheels(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.lock = self.dir/'lock.txt'
        self.target = self.dir/'site'

    def make(self, name='demo', requires='', file='demo.py'):
        prefix = name + '-1.0.dist-info/'
        return wheel(self.dir, name+'-1.0', {
            file: b'value = 7\n',
            prefix+'METADATA': f'Name: {name}\nVersion: 1.0\n{requires}\n'.encode(),
            prefix+'WHEEL': b'Wheel-Version: 1.0\nTag: py3-none-any\nRoot-Is-Purelib: true\n',
        })

    def reject(self, lines, message):
        self.lock.write_text(lines)
        with self.assertRaisesRegex(ValueError, message):
            install(self.lock, self.target)
        self.assertFalse(self.target.exists())
        self.assertFalse((self.dir/'site.installing').exists())

    def test_dependency_set_and_fresh_destination(self):
        app = self.make(requires='Requires-Dist: dep==1.0')
        self.reject(app, 'dependency')
        self.reject(app+self.make('dep'), 'conflict')
        self.lock.write_text(app+self.make('dep', file='dep/__init__.py'))
        self.assertEqual(install(self.lock, self.target), ['demo==1.0', 'dep==1.0'])
        self.assertEqual((self.target/'dep/__init__.py').read_bytes(), b'value = 7\n')
        with self.assertRaisesRegex(ValueError, 'destination'):
            install(self.lock, self.target)

    def test_lock_record_identity_and_python(self):
        row = self.make()
        self.reject('0'*64+row[64:], 'digest')
        self.reject(row+row, 'identity')
        path = self.dir/row.split()[1]
        with zipfile.ZipFile(path) as archive:
            members = {n: archive.read(n) for n in archive.namelist()}
        members['demo.py'] = b'changed'
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        self.reject(hashlib.sha256(path.read_bytes()).hexdigest()+row[64:], 'RECORD')
        self.reject(self.make(requires='Requires-Python: >=99.0'), 'version mismatch')

    def test_archive_policy(self):
        for name in ('../x', '/tmp/x', 'a//x', 'a\\x', 'a/../x', 'a.pth', 'a.so', 'a.data/x'):
            self.reject(self.make(file=name), 'unsafe path|unsupported payload')
        path = self.dir/'bad.zip'
        for attr, kind in [(0o120777, 0), (0o100644, zipfile.ZIP_DEFLATED)]:
            with zipfile.ZipFile(path, 'w') as archive:
                info = zipfile.ZipInfo('file.py')
                info.external_attr = attr << 16
                archive.writestr(info, b'x', compress_type=kind)
            with self.assertRaisesRegex(ValueError, 'unsupported member'):
                unpack(path.read_bytes(), 'demo-1.0.dist-info')

    def test_failed_write_removes_staging(self):
        self.lock.write_text(self.make(file='a') + self.make('dep', file='a/file.py'))
        with self.assertRaises(OSError):
            install(self.lock, self.target)
        self.assertFalse(self.target.exists())
        self.assertFalse((self.dir/'site.installing').exists())


if __name__ == '__main__':
    unittest.main()
