# SPDX-License-Identifier: GPL-3.0-only
"""Exercise M25 through bound Mach-O imports and actual guest instructions."""
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

import test_tos1_m14_dyld as dy
from test_tos1_m20_demand import DemandFixture, fields
from test_tos1_m22_posix import Client, DATA, NEG
import compact_macos_m25_check as ref

BASE = 1 << 32
CODE = BASE+dy.ENTRY
FN = CODE+2560
Q = 0x7e0000000020  # private queue, first user descriptor
G = Q+16
STACK = 0xffffffffff200000+8192+4096+1024
TIMER = STACK+80
OPTIONS = ['--demand', '1', '--posix', '--vfs', '--ipc', '--dispatch']


class App(Client):
    def __init__(self, data=b'ABC\0'):
        super().__init__(data)
        self.callbacks = {}
        self.call('dispatch_queue_create', 0, 0)

    def fn(self, at, raw=b''):
        # Assemble calls at their final RIP-relative offsets, sharing the GOT.
        f = Client()
        f.imports = self.imports
        f.code = bytearray(at-CODE)+b'\x55'+raw
        self.callbacks[at] = f
        return f

    def emit(self, at=FN, offset=0):
        f = self.fn(at, bytes([0x48, 0x8d, 0x47, offset]))
        f.call('write', 1, None, 1)
        return self

    def d(self, name, *args):
        return self.call('dispatch_'+name, *args)

    def image(self):
        body = self.code+b'\x31\xc0\x5d\xc3'
        for at, f in sorted(self.callbacks.items()):
            assert len(body) <= at-CODE
            body = body.ljust(at-CODE, b'\x90')+f.code[at-CODE:]+b'\x5d\xc3'
        assert len(body) <= 3072 and len(self.imports) <= 16
        return dy.image(body, data=self.data, needs=[dy.SYSTEM], imports=self.imports)


def literal(isa=STACK, flags=0, size=40, pc=FN):
    return struct.pack('<QIIQQQQQ', isa, flags, 0, pc, DATA+40, 65, 0, size)


class Dispatch(DemandFixture):
    def guest(self, app, output=b'', want=0, reason='ok', argv=('app',), options=OPTIONS):
        path = self.root/'gcd'
        path.write_bytes(app.image() if isinstance(app, Client) else app)
        run = subprocess.run([self.runner, *options, path, '--', *argv],
                             capture_output=True, input=b'', timeout=10)
        self.assertEqual((run.returncode, run.stdout), (want, output), run.stderr)
        s = fields(run.stderr)
        self.assertEqual((s['reason'], s['remaining']), (reason, 0), run.stderr)
        self.assertLessEqual(s['charged'], 256)
        if not want:
            self.assertEqual((s['invoked'], s['queued'], s['held']), (s['completed'], 0, 0))
        return s

    def test_import_boundary(self):
        self.guest(App(), want=65, reason='unresolved-symbol', options=OPTIONS[:-1])
        self.guest(App().call('dispatch_unknown'), want=65, reason='unresolved-symbol')

    def test_fifo_suspend_and_barrier(self):
        a = App().emit().d('suspend', Q)
        a.d('async_f', Q, DATA, FN).d('barrier_async_f', Q, DATA+1, FN)
        a.d('resume', Q).d('barrier_sync_f', Q, DATA+2, FN)
        self.assertEqual(self.guest(a, b'ABC')['queue_high'], 3)

    def test_group_notify_detaches_at_zero(self):
        a = App().emit().d('group_create').d('group_enter', G)
        a.d('group_notify_f', G, Q, DATA+1, FN).d('group_async_f', G, Q, DATA, FN)
        a.d('group_wait', G, 0).check(1).d('group_leave', G).d('group_wait', G, NEG).check(0)
        a.d('group_enter', G).d('sync_f', Q, DATA+2, FN).d('group_leave', G)
        self.assertEqual(self.guest(a, b'ABC')['timeouts'], 1)

    def test_async_copies_capture_before_mutation(self):
        a = App(literal()).emit(offset=32).d('async', Q, DATA)
        a.call('memset', DATA+32, 66, 1).d('sync', Q, DATA)
        self.assertEqual(self.guest(a, b'AB')['copies'], 2)

    def test_retain_copied_block(self):
        a = App(literal()).emit(offset=32).call('_Block_copy', DATA)
        a.code.extend(b'\x49\x89\xc4')
        a.d('async', Q, None)
        a.code.extend(b'\x4c\x89\xe0')
        a.call('_Block_release', None).d('sync_f', Q, DATA, FN)
        self.assertEqual(self.guest(a, b'AA')['copies'], 1)

    def test_global_block_and_once(self):
        a = App(literal(STACK+16, 1 << 28)).emit(offset=32)
        for _ in range(2):
            a.d('once', DATA+80, DATA)
        a.call('write', 1, DATA+80, 8)
        self.assertEqual(self.guest(a, b'A'+b'\xff'*8)['copies'], 0)

    def test_malformed_blocks(self):
        for data in (literal(size=31), literal(size=513), literal(isa=33),
                     literal(pc=DATA), literal(flags=1 << 25)):
            self.guest(App(data).emit().d('sync', Q, DATA), want=65, reason='dispatch-service')

    def test_nested_queue_and_stack_restore(self):
        a = App().emit().d('queue_create', 0, 0)
        a.fn(FN+128).call('dispatch_sync_f', G, DATA, FN).call('write', 1, DATA+1, 1)
        a.d('sync_f', Q, 0, FN+128).call('write', 1, DATA+2, 1)
        self.assertEqual(self.guest(a, b'ABC')['depth'], 2)

    def test_semaphore_deadlines(self):
        a = App().d('semaphore_create', 0)
        a.fn(FN).call('dispatch_semaphore_signal', G)
        a.d('time', 0, 20).d('after_f', None, Q, 0, FN)
        a.d('semaphore_wait', G, 19).check(1).d('semaphore_wait', G, 21).check(0)
        a.d('semaphore_wait', G, 0).check(1)
        self.assertEqual(self.guest(a)['timeouts'], 2)

    def test_apply_indices_and_order(self):
        a = App().emit().d('async_f', Q, DATA+2, FN)
        a.fn(FN+128, b'\x48\x8d\x04\x37').call('write', 1, None, 1)
        a.d('apply_f', 3, Q, DATA, FN+128)
        self.guest(a, b'CABC')

    def test_timer_and_cancel(self):
        a = App().d('source_create', TIMER, 0, 0, Q).d('semaphore_create', 0)
        a.fn(FN).call('dispatch_source_get_data', G).check(1).call('dispatch_source_cancel', G)
        a.fn(FN+128).call('dispatch_semaphore_signal', G+16)
        a.d('source_set_event_handler_f', G, FN).d('source_set_cancel_handler_f', G, FN+128)
        a.d('source_set_timer', G, 10, 7, 0).d('activate', G)
        a.d('semaphore_wait', G+16, 100).check(0).d('source_testcancel', G).check(1)
        a.d('source_cancel', G)
        self.assertEqual(self.guest(a)['timers'], 1)

    def test_deadlock_and_stale_handles(self):
        a = App().d('semaphore_create', 0).d('semaphore_wait', G, NEG)
        self.guest(a, want=65, reason='dispatch-deadlock')
        a = App().d('release', Q).d('resume', Q)
        self.guest(a, want=65, reason='dispatch-service')

    def test_quota_and_cleanup(self):
        a = App().emit()
        for _ in range(65):
            a.d('async_f', Q, DATA, FN)
        self.assertEqual(self.guest(a, want=65, reason='dispatch-queue-full')['queued'], 64)

    def test_arm64_call_and_return(self):
        # Preserve LR across dispatch_sync_f. Callback stores 42 at the context pointer.
        body = dy.words(0xa9bf7bfd, 0xd2800000, 0xd2800001, 0x90000030,
                        0xf9400210, 0xd63f0200, 0x90000041, 0x10000122,
                        0x90000030, 0xf9400610, 0xd63f0200, 0x90000041,
                        0xb9400020, 0x5100a800, 0xa8c17bfd, 0xd65f03c0,
                        0x52800541, 0xb9000001, 0xd65f03c0)
        app = dy.image(body, arm=True, needs=[dy.SYSTEM],
                       imports=[(1, b'_dispatch_queue_create'), (1, b'_dispatch_sync_f')])
        self.assertEqual(self.guest(app)['completed'], 1)

    @unittest.skipUnless(os.getenv('MAC_M8_REFERENCES'), 'Mac reference pair required')
    def test_mac_images(self):
        refs = Path(os.environ['MAC_M8_REFERENCES'])
        for arch in ref.CPUS:
            directory = refs/f'macos-m8-jq-{arch}'
            proof = json.loads((directory/'reference.json').read_text())
            if 'paged_dispatch' not in proof:
                self.skipTest('reference predates M25')
            self.assertIn('dispatch_probe', proof)  # M9 keeps its own reference.
            app = ref.verify(arch, directory, proof['paged_dispatch'])
            for key, output in ref.OUTPUT.items():
                s = self.guest(app, output, argv=('probe', key))
                self.assertEqual(s['completed'], 9 if key == 'work' else 3)
        commands, markers = [], {}
        ref.guest_checks(commands, markers, self.root, 'http://10.0.2.2:8000', refs)
        self.assertEqual(len(markers), 4)
        for command in commands:
            self.assertLessEqual(len((command+'; echo CW6_STAGE_999\r').encode()), 240)
