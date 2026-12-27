<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M25 • Dispatch queues, Blocks and asynchronous callbacks

Enable the profile by adding `--dispatch` after `--posix --vfs --ipc`.
The [M24 services](TOS1-M24.md) remain available inside a callback. An M23
child inherits the profile with a private scheduler and clock.

    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch ./gcd25 -- probe work
    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch ./gcd25 -- probe timer

Use a thin ARM64 or x86-64 Mach-O executable. The examples run the
[Mac reference program](../scripts/compact_macos_m25_probe.c) with a 1 MiB
resident limit. The expected output lines are `Blocks+GCD` and `Timer+After`.

## Execution model

A call to dispatch_async or dispatch_after submits work and returns.
The interpreter runs the work at a group or semaphore wait, synchronous
submission, apply, or dispatch_main. Returning from main discards pending
work. A serial queue cannot reenter a running job. Concurrent and global
queues allow nested progress on the same interpreter. There is no parallel
worker pool or QoS differentiation. The main queue runs only under
dispatch_main. A main-loop callback can terminate the program with exit.

The scheduler chooses the earliest eligible deadline, then submission order
for queued work. The virtual clock starts at 1 ns and jumps forward when
a wait would block. DISPATCH_TIME_NOW polls without running a callback.
A finite wait without eligible work times out. An unbounded wait without
a possible producer stops with dispatch-deadlock. Timers support activation,
suspension, one-shot and periodic operation, missed tick counts and a
cancellation handler. Leeway is ignored. No host timer is installed.

Group notifications become eligible when the count reaches zero. Reentering
the group starts a new generation. dispatch_apply runs indices serially.
The once predicate is set to all ones after its callback returns. A recursive
once on the same predicate fails. See the [import table](../ryzova/compat/macos/m25_types.h)
for the supported function, Block and data symbols.

## Ownership and limits

The [Block reader](../ryzova/compat/macos/m25_blocks.h) accepts 64-bit
[Clang Block literals](https://clang.llvm.org/docs/Block-ABI-Apple.html).
It checks the invoke address against the admitted guest text, checks the
descriptor size and copies stack captures into demand-paged guest storage.
Global Blocks keep their identity. Heap copies are reference counted.
Plain scalars and pointers are copied by value. The caller owns pointees.
Captures requiring copy/dispose helpers, including managed objects and
escaping __block variables, are unsupported. The interpreter never invokes
a guest address as a host function.

Each task has 64 dispatch descriptors including the main and global queues.
Descriptors have stable identities for the launch. There are 64 queued jobs,
64 simultaneous 512-byte Block copies, 128 bytes per queue label, 12 nested
waits and 4,096 callback invocations. The M22 work and call limits, instruction
budget and page quotas still apply. Queued jobs keep their own Block reference.
M25_DISPATCH records the queue peak, outstanding jobs, invocations, completions,
timer events, timeouts and outstanding copied Blocks before task teardown.

## Verification

    python3 -B -m unittest discover -s tests -p 'test_tos1_m25*.py' -v

Set MAC_M8_REFERENCES to a directory containing both Mac M8 reference
folders to run the binaries compiled with Clang and -fblocks. The work
probe suspends its queue, submits a captured Block from a helper, mutates
state in a function callback, waits for a notification and exercises copy,
release, sync, once and apply. The timer probe cancels its source in the
event handler, waits for cancellation and then runs delayed work. The M8
native job checks image and output digests, callback counts and cleanup
on a fresh boot. Its results are in tos1_m25 in qualification.json.

[M26](TOS1-M26.md) adds the optional CoreFoundation and Foundation runtime.
