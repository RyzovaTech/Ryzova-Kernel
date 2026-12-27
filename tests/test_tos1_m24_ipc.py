# SPDX-License-Identifier: GPL-3.0-only
"""Darwin IPC through Mach-O bind slots, including cross-task rights."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m22_posix import Client, DATA, NEG
from test_tos1_m23_vfs import parent, spawn
import compact_macos_m24_check as ref

TASK, BOOT, PORT = 0x103, 0x203, 0x1001
SEND, RECEIVE = 0x10000000, 0x10004000


def packet(bits=19, dest=PORT, reply=0, word=42):
    return struct.pack('<7I', bits, 28, dest, reply, 0, 24, word)


def msg(c, at, opts, send=0, size=0, port=0, timeout=0):
    c.code.extend(b'\x49\xb8'+struct.pack('<Q', port)+b'\x49\xb9'+struct.pack('<Q', timeout))
    return c.call('mach_msg', at, opts, send, size)


def allocate(c):
    return c.call('mach_port_allocate', TASK, 1, DATA+512).check(0).call(
        'mach_port_insert_right', TASK, PORT, PORT, 20).check(0)


def save(c, slot=0):
    # Hold a guest return value in a callee-saved register across calls.
    c.code.extend(bytes([0x49, 0x89, 0xc4+slot]))
    return c


def load(c, slot=0):
    c.code.extend(bytes([0x4c, 0x89, 0xe0+8*slot]))
    return c


class Ipc(DemandFixture):
    def guest(self, program, output=b'', helper=None, want=0, reason='ok', argv=('app',)):
        path = self.root/'app'
        path.write_bytes(program.image() if isinstance(program, Client) else program)
        args = [self.runner, '--demand', '1', '--posix', '--vfs', '--ipc']
        if helper is not None:
            other = self.root/'helper'
            other.write_bytes(helper)
            args.extend(['--child', 'helper', other])
        run = subprocess.run([*args, path, '--', *argv], input=b'', capture_output=True, timeout=12)
        self.assertEqual((run.returncode, run.stdout), (want, output), run.stderr)
        s = fields(run.stderr)
        self.assertEqual(s['reason'], reason, run.stderr)
        for key in ('objects_left', 'ports_left', 'pending', 'remaining', 'blocks_left'):
            self.assertEqual(s[key], 0)
        self.assertLessEqual(s['charged'], 256)
        return s

    def test_explicit_profile(self):
        c = Client().call('mach_task_self').check(TASK)
        self.guest(c)
        run = subprocess.run([self.runner, '--demand', '1', '--posix', '--vfs',
                              self.root/'app', '--', 'app'], capture_output=True, timeout=5)
        self.assertEqual((run.returncode, fields(run.stderr)['reason']), (65, 'unresolved-symbol'))

    def test_fifo_quota_and_move(self):
        c = allocate(Client(packet()+packet(17, word=99)))
        for _ in range(8):
            c.call('mach_msg_send', DATA).check(0)
        c.call('mach_msg_send', DATA+28).check(SEND+4)
        msg(c, DATA+128, 0x102, size=64, port=PORT).check(0)
        c.call('mach_msg_send', DATA+28).check(0).call('mach_msg_send', DATA).check(SEND+3)
        for _ in range(8):
            msg(c, DATA+128, 0x102, size=64, port=PORT).check(0)
            c.call('write', 1, DATA+152, 1)
        msg(c, DATA+128, 0x102, size=64, port=PORT).check(RECEIVE+3)
        s = self.guest(c, b'*'*7+b'c')
        self.assertEqual((s['queue_peak'], s['received'], s['dropped']), (8, 9, 0))

    def test_combined_and_send_once(self):
        c = allocate(Client(packet(19+(21 << 8), reply=PORT+1).ljust(64, bytes(1))+packet(18, PORT+2)))
        c.call('mach_reply_port').check(PORT+1)
        msg(c, DATA, 3, 28, 64, PORT).check(0)
        c.call('mach_msg_send', DATA+64).check(0)
        c.call('mach_msg_send', DATA+64).check(SEND+3)
        msg(c, DATA+128, 2, size=64, port=PORT+1).check(0)
        s = self.guest(c)
        self.assertEqual((s['sent'], s['received']), (2, 2))

    def test_receive_validation_and_large_retry(self):
        c = allocate(Client(packet())).call('mach_msg_send', DATA).check(0)
        msg(c, 1, 2, size=48, port=PORT).check(RECEIVE+8)
        msg(c, DATA+128, 6, size=24, port=PORT).check(RECEIVE+4)
        c.call('write', 1, DATA+132, 4)
        msg(c, DATA+128, 2, size=36, port=PORT).check(0)
        c.call('write', 1, DATA+152, 12)
        self.guest(c, struct.pack('<4I', 28, 42, 0, 8))

    def test_invalid_messages_and_teardown(self):
        c = allocate(Client(packet(0x80000013)+packet()))
        msg(c, DATA, 1, 28).check(SEND+16)
        msg(c, DATA, 1, 20).check(SEND+8)
        msg(c, DATA, 1, 4100).check(SEND+14)
        msg(c, DATA, 0x11, 28, timeout=1).check(SEND+19)
        msg(c, DATA+28, 1, 28).check(0)
        c.call('mach_port_destroy', TASK, PORT).check(0)
        c.call('mach_msg_send', DATA+28).check(SEND+3)
        c.call('mach_reply_port').check(PORT+1)
        self.assertEqual(self.guest(c)['dropped'], 1)

    def test_refcounts_and_types(self):
        c = allocate(Client()).call('mach_port_mod_refs', TASK, PORT, 0, 2).check(0)
        c.call('mach_port_get_refs', TASK, PORT, 0, DATA).check(0)
        c.call('mach_port_type', TASK, PORT, DATA+4).check(0)
        c.call('mach_port_deallocate', TASK, PORT).check(0)
        c.call('mach_port_mod_refs', TASK, PORT, 0, NEG-1).check(0)
        c.call('mach_port_deallocate', TASK, PORT).check(17)
        c.call('mach_port_mod_refs', TASK, PORT, 1, NEG).check(0)
        c.call('mach_port_type', TASK, PORT, DATA+8).check(15)
        c.call('write', 1, DATA, 8)
        self.guest(c, struct.pack('<II', 3, 0x30000))

    def test_child_needs_lookup_and_cannot_receive(self):
        c = allocate(parent())
        c.call('bootstrap_register', BOOT, DATA+64, PORT).check(0)
        c.call('bootstrap_register', BOOT, DATA+64, PORT).check(1101)
        child = Client(packet()+b'arg\0')
        child.call('mach_msg_send', DATA).check(SEND+3)
        child.call('bootstrap_look_up', BOOT, DATA+28, DATA+64).check(0)
        msg(child, DATA+128, 2, size=64, port=PORT).check(RECEIVE+2)
        child.call('mach_msg_send', DATA).check(0)
        spawn(c).call('wait', DATA+120).check(1001)
        msg(c, DATA+128, 2, size=64, port=PORT).check(0)
        c.call('write', 1, DATA+120, 4).call('write', 1, DATA+152, 1)
        c.call('mach_port_destroy', TASK, PORT).check(0)
        c.call('bootstrap_look_up', BOOT, DATA+64, DATA+512).check(1102)
        self.assertEqual(self.guest(c, bytes(4)+b'*', child.image())['lookups'], 1)

    def test_copy_retain_replace_and_delete(self):
        c = save(Client(b'k\0one\0two\0').call('xpc_dictionary_create_empty'))
        c.call('xpc_dictionary_set_string', None, DATA, DATA+2)
        save(load(c).call('xpc_copy', None), 1)
        load(c).call('xpc_dictionary_set_string', None, DATA, DATA+6)
        load(c).call('xpc_dictionary_get_string', None, DATA).call('puts', None)
        load(c).call('xpc_dictionary_set_value', None, DATA, 0)
        load(c).call('xpc_dictionary_get_count', None).check(0)
        load(c).call('xpc_release', None)
        load(c, 1).call('xpc_dictionary_get_value', None, DATA)
        save(c.call('xpc_retain', None))
        load(c, 1).call('xpc_release', None)
        load(c).call('xpc_string_get_string_ptr', None).call('puts', None)
        load(c).call('xpc_release', None)
        self.assertEqual(self.guest(c, b'two\none\n')['reclaimed'], 0)

    def test_container_cycles_and_stale_handles(self):
        c = save(Client().call('xpc_array_create_empty'))
        c.code.extend(b'\x4c\x89\xe6')
        c.call('xpc_array_append_value', None)
        self.guest(c, want=65, reason='ipc-service')
        c = save(Client().call('xpc_array_create_empty')).call('xpc_release', None)
        c.call('xpc_array_create_empty')
        load(c).call('xpc_array_get_count', None)
        self.guest(c, want=65, reason='ipc-service')

    def test_data_and_array_types(self):
        c = save(Client(b'A\0B').call('xpc_array_create', 0, 0))
        c.call('xpc_array_set_data', None, NEG, DATA, 3)
        load(c).call('xpc_array_set_int64', None, NEG, NEG).check(0)
        load(c).call('xpc_array_get_int64', None, 1).check(-1)
        load(c).call('xpc_array_get_uint64', None, 1).check(0)
        load(c).call('xpc_array_get_data', None, 0, DATA+32).call('write', 1, None, 3)
        c.call('write', 1, DATA+32, 8)
        load(c).call('xpc_release', None)
        self.guest(c, b'A\0B'+struct.pack('<Q', 3))

    def test_connection_lifecycle(self):
        c = save(Client(b'org.ryzova.system\0pid\0').call('xpc_connection_create_mach_service', DATA, 0, 0))
        save(c.call('xpc_dictionary_create_empty'), 1)
        for index, op in enumerate(('suspend', 'resume', 'resume', 'cancel')):
            load(c).call('xpc_connection_'+op, None)
            load(c).code.extend(b'\x4c\x89\xee')
            c.call('xpc_connection_send_message_with_reply_sync', None)
            if index == 2:
                save(c, 2).call('xpc_dictionary_get_uint64', None, DATA+18).check(1000)
                load(c, 2).call('xpc_release', None)
        load(c).call('xpc_release', None)
        load(c, 1).call('xpc_release', None)
        s = self.guest(c)
        self.assertEqual((s['requests'], s['replies'], s['reclaimed']), (4, 1, 0))

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            d = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((d/'reference.json').read_text())
            if 'ipc_probe' not in proof:
                self.skipTest('reference predates M24')
            app = ref.verify(arch, d, proof['ipc_probe'])
            path = self.root/'app'
            path.write_bytes(app)
            for case, output in ref.OUTPUT.items():
                run = subprocess.run([self.runner, '--demand', '1', '--posix', '--vfs', '--ipc',
                                      '--child', 'peer', path, path, '--', 'probe', case],
                                     input=b'', capture_output=True, timeout=12)
                self.assertEqual((run.returncode, run.stdout), (0, output), run.stderr)
                self.assertEqual(fields(run.stderr)['reclaimed'], 0)
            self.guest(app, argv=('probe', 'broker'), want=33)
        commands, markers = [], {}
        ref.guest_checks(commands, markers, self.root, 'http://10.0.2.2:8000', refs)
        self.assertEqual(len(markers), 4)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()), 240)
