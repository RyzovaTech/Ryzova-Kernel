# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the opt-in namespace through actual Mach-O bind slots."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m22_posix import Client, DATA, NEG
import compact_macos_m23_check as ref


def parent():
    return Client(b'./helper\0'.ljust(32, b'\0')+struct.pack('<QQ', DATA+64, 0)
                  +bytes(16)+b'arg\0')


def spawn(c, expect=0, actions=0, env=0):
    c.code.extend(b'\x49\xb8'+struct.pack('<Q', DATA+32)+b'\x49\xb9'+struct.pack('<Q', env))
    return c.call('posix_spawn', DATA+96, DATA, actions, 0).check(expect)


class Vfs(DemandFixture):
    def guest(self, c, *opts, helper=None, argv=('app',), want=0, output=b''):
        path = self.root/'parent'
        path.write_bytes(c.image() if isinstance(c, Client) else c)
        args = [self.runner, '--demand', '1', '--posix', '--vfs']
        if helper is not None:
            exe = self.root/'other'
            exe.write_bytes(helper)
            args.extend(['--child', 'helper', exe])
        run = subprocess.run([*args, *opts, path, '--', *argv], input=b'', capture_output=True, timeout=15)
        self.assertEqual((run.returncode, run.stdout), (want, output), run.stderr)
        s = fields(run.stderr)
        self.assertEqual((s['reason'], s['remaining'], s['blocks_left']), ('ok', 0, 0), run.stderr)
        self.assertLessEqual(max(s['child_peak'], s['charged']), 256)
        return s

    def test_opt_in_and_launch_reset(self):
        c = Client(b'new\0').call('mkdir', DATA, 0o755).check(0)
        for _ in range(2):
            self.assertEqual(self.guest(c)['creates'], 1)
        path = self.root/'parent'
        run = subprocess.run([self.runner, '--demand', '1', '--posix', path, '--', 'app'], capture_output=True)
        self.assertEqual((run.returncode, fields(run.stderr)['reason']), (65, 'unresolved-symbol'))

    def test_rename_and_unlink_keep_descriptions(self):
        c = Client(b'a\0b\0c\0')
        for i in range(2):
            c.call('open', DATA+2*i, 0x202, 0o600).check(3+i).call('write', 3+i, DATA+2*i, 1).check(1)
        c.call('rename', DATA, DATA+2).check(0).call('open', DATA+2, 0).check(5)
        c.call('unlink', DATA+2).check(0).call('open', DATA+2, 0x202, 0o600).check(6)
        c.call('write', 6, DATA+4, 1).check(1)
        for i in range(4):
            c.call('pread', 3+i, DATA+32+i, 1, 0).check(1)
        c.call('write', 1, DATA+32, 4).check(4)
        s = self.guest(c, output=b'abac')
        self.assertEqual((s['blocks_peak'], s['renames'], s['deleted']), (3, 1, 2))

    def test_sparse_and_truncate(self):
        off = (1 << 32)+4095
        c = Client(b'xy\0').call('open', DATA, 0x202, 0o600).check(3)
        c.call('pwrite', 3, DATA, 2, off).check(2).call('lseek', 3, 0, 1).check(0)
        c.call('pread', 3, DATA+8, 3, off-1).check(3)
        c.call('ftruncate', 3, off).check(0).call('truncate', DATA, off+2).check(0)
        c.call('pread', 3, DATA+11, 2, off).check(2)
        c.call('pwrite', 3, DATA, 1, 1 << 40).check(-1).errno(27)
        c.call('write', 1, DATA+8, 5)
        self.assertEqual(self.guest(c, output=b'\0xy\0\0')['blocks_peak'], 2)

    def test_quota_and_append(self):
        n = (2 << 20)+1
        c = Client(b'xyz\0').call('open', DATA, 0x20a, 0o600).check(3)
        c.call('malloc', n).call('write', 3, None, n).check(-1).errno(28)
        c.call('lseek', 3, 0, 2).check(0).call('write', 3, DATA, 2).check(2)
        c.call('dup', 3).check(4).call('lseek', 4, 0, 0).check(0)
        c.call('write', 4, DATA+2, 1).check(1).call('lseek', 3, 0, 1).check(3)
        c.call('pread', 3, DATA+16, 3, 0).check(3).call('write', 1, DATA+16, 3)
        self.assertEqual(self.guest(c, output=b'xyz')['blocks_peak'], 1)

    def test_directory_identity_and_paths(self):
        c = Client(b'a\0b\0a/b/c\0/../../a//./b\0')
        c.call('mkdirat', 0xfffffffe, DATA, 0o700).check(0)
        c.call('open', DATA, 0x100000).check(3).call('mkdirat', 3, DATA+2, 0o700).check(0)
        c.call('rename', DATA, DATA+4).check(-1).errno(22)
        c.call('chdir', DATA+10).check(0).call('getcwd', DATA+64, 4).check(0).errno(34)
        c.call('rename', DATA+10, DATA+10).check(0)
        c.call('getcwd', DATA+64, 32).call('puts', None).check(0)
        c.call('unlinkat', 3, DATA+2, 128).check(-1).errno(16)
        c.call('fchdir', 3).check(0).call('unlinkat', 3, DATA+2, 128).check(0)
        self.guest(c, output=b'/a/b\n')

    def test_permissions_paths_and_stat(self):
        c = Client(b'x\0x/y\0' + b'z'*256 + b'\0')
        c.call('umask', 0o277).check(0o22).call('open', DATA, 0x202, 0o666).check(3)
        c.call('access', DATA, 2).check(-1).errno(13)
        c.call('openat', 3, DATA, 0).check(-1).errno(20)
        c.call('open', DATA+2, 0).check(-1).errno(20)
        c.call('open', DATA+6, 0).check(-1).errno(63)
        c.call('open', DATA, 0xa02, 0o600).check(-1).errno(17)
        c.call('fstatat$INODE64', 0xfffffffe, DATA, DATA+512, 32).check(0)
        c.call('write', 1, DATA+516, 4)
        self.guest(c, output=struct.pack('<HH', 0o100400, 1))

    def test_read_only_alias(self):
        src = self.root/'input'
        src.write_bytes(b'abc')
        c = Client(b'/grant\0other\0').call('open', DATA, 0).check(3)
        c.call('truncate', DATA, 0).check(-1).errno(13).call('open', DATA, 1).check(-1).errno(13)
        c.call('unlink', DATA).check(-1).errno(13).call('rename', DATA, DATA+7).check(-1).errno(13)
        c.call('write', 3, DATA, 1).check(-1).errno(9)
        c.call('read', 3, DATA+32, 3).check(3).call('write', 1, DATA+32, 3)
        self.guest(c, '--read-only', 'grant', src, output=b'abc')
        self.assertEqual(src.read_bytes(), b'abc')

    def test_wait_status_and_bad_pointers(self):
        c = spawn(parent()).call('waitpid', 1001, 1, 0).check(-1).errno(14)
        c.call('waitpid', 1001, DATA+100, 1).check(1001).call('wait', 0).check(-1).errno(10)
        c.call('write', 1, DATA+96, 8)
        s = self.guest(c, helper=dy.image(b'\xb8'+dy.words(37)+b'\xc3'), output=struct.pack('<II', 1001, 37 << 8))
        self.assertEqual((s['spawned'], s['waited']), (1, 1))

    def test_child_argv_pipe_and_cloexec(self):
        child = Client(b'k\0').call('getppid').check(1000).call('getpid').check(1001)
        child.call('getprogname').call('puts', None).check(0)
        child.call('close', 5).check(-1).errno(9).call('write', 4, DATA, 1).check(1)
        c = parent().call('pipe', DATA+128).check(0).call('dup', 4).check(5)
        c.call('fcntl', 5, 2, 1).check(0)
        spawn(c).call('wait', DATA+100).check(1001).call('close', 5).check(0)
        c.call('read', 3, DATA+104, 1).check(1).call('write', 1, DATA+100, 5)
        self.guest(c, helper=child.image(), output=b'arg\n\0\0\0\0k')

    def test_child_grant_and_limits(self):
        self.guest(spawn(parent(), 2))
        self.guest(spawn(parent(), 8), helper=dy.image(dy.words(0xd65f03c0), arm=True))
        c = spawn(parent(), 45, actions=DATA)
        spawn(c, 45, env=DATA+32)
        for _ in range(8):
            spawn(c)
        spawn(c, 35)
        for i in range(8):
            c.call('waitpid', NEG, 0, 0).check(1001+i)
        self.assertEqual(self.guest(c, helper=dy.image(b'\x31\xc0\xc3'))['waited'], 8)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            d = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((d/'reference.json').read_text())
            if 'vfs_probe' not in proof:
                self.skipTest('reference predates M23')
            app, helper = ref.verify(arch, d, proof['vfs_probe'])
            for key, output in ref.OUTPUT.items():
                s = self.guest(app, helper=helper, argv=('probe', key), output=output)
                self.assertEqual(s['waited'], int(key == 'process'))
            self.guest(app, argv=('probe', 'process'), want=33)
        commands, markers = [], {}
        ref.guest_checks(commands, markers, self.root, 'http://10.0.2.2:8000', refs)
        self.assertEqual(len(markers), 4)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()), 240)
