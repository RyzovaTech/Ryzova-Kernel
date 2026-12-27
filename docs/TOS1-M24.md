<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M24 • Darwin Mach IPC, XPC and virtual system services

Add `--ipc` immediately after `--posix --vfs` in the [M23 profile](TOS1-M23.md).
The hosted M20 runner and the native compact-macos-m8 program use the same
runtime. These examples use the matching thin Mac-built probe as both the
parent and the explicitly selected M23 child image.

    compact-macos-m8 --demand 1 --posix --vfs --ipc ./ipc24 -- probe local
    compact-macos-m8 --demand 1 --posix --vfs --ipc --child peer ./ipc24 ./ipc24 -- probe broker

The [import table](../ryzova/compat/macos/m24_types.h) adds 71 call spellings
and 12 globals. The linker resolves the task and bootstrap variables in
guest memory after placement. XPC type identities and object handles are
opaque. The extension has no host Mach ports, launchd connection or access
to arbitrary system services. It shares the M22 call and memory work limits.

## Mach messages

Each root launch has its own local namespace. A task allocates a receive
right, makes a send right, then registers a service using bootstrap_register.
A child must call bootstrap_look_up before it can send there. A numeric port
name alone grants no access. Names are stable across tasks within the launch
and never reused. Receive rights stay with their owner. Destroying a receive
right removes its registration, queue and outstanding send capabilities.

The port API includes type queries, send reference counts, deallocation and
destruction. Inline mach_msg, mach_msg_send and mach_msg_receive use 24-byte
headers. A sender may copy or move a send right, make a send right or move
a send-once right. The reply field accepts make-send, copy-send or
make-send-once. Delivery swaps the header ports and appends the eight-byte
format-zero trailer. A failed enqueue preserves move rights. MACH_RCV_LARGE
reports the required message size and keeps the queued message for a retry.
Allow space for the trailer as well. A combined call commits the send before
attempting the receive.

Limits are 32 ports, 32 live send-once names, 127 bytes per registration,
eight messages per FIFO and 32 messages total. A message is at most 4 KiB
including its header and must be four-byte aligned in size. Payloads are
copied. Operations are immediate. Full queues and empty receives return
timeout status. Nonzero timed waits, complex descriptors, out-of-line data,
vouchers, port sets, asynchronous notifications and dead-name accounting
remain outside this subset. M23 children run synchronously.

## XPC values and services

Each task owns up to 96 live objects. Dictionaries and arrays hold 16
entries each. Keys hold 63 bytes, strings 1,023 bytes and data 1,024 bytes.
Signed and unsigned 64-bit numbers and booleans remain distinct. Getters
borrow values. Retain a value to outlive replacement or container release.
A null dictionary value removes the key. Cycles and stale handles stop the
guest with ipc-service. A snapshot preserves shared subobjects independently
of the source. Getter bytes use up to 96 KiB of demand-paged guest space.
Runtime metadata and queued message buffers use separate bounded host memory.

Use xpc_connection_create_mach_service with a null queue and zero flags.
Resume the new connection and pass a dictionary to
xpc_connection_send_message_with_reply_sync. Release the result and cancel
and release the connection when done. A suspended, cancelled or unknown
service returns the virtual XPC_ERROR_CONNECTION_INVALID identity.

| Service | Reply |
| --- | --- |
| org.ryzova.echo | Deep snapshot of the request |
| org.ryzova.system | Virtual system, arch, pid, uid, gid, page_size, vfs_free_blocks and queued_messages, plus an optional unsigned request_id copied from the request |

These two synchronous endpoints run within the interpreter. Mach bootstrap
registrations are separate. This profile excludes Apple XPC wire formats,
listeners, callback blocks, dispatch queues and arbitrary host services.

## Verification

    python3 -B -m unittest discover -s tests -p 'test_tos1_m24*.py' -v

Set MAC_M8_REFERENCES to the parent of both extracted macos-m8-jq-* folders
to include Mac-built binaries. Each Mac compiles the [C probe](../scripts/compact_macos_m24_probe.c)
and runs local. It sends 41, replies with 42 using a send-once right, checks
an empty queue and exercises XPC containers. The expected output is Mach+XPC.

Only the Ryzova interpreter runs broker. A child looks up a parent mailbox
and sends its virtual PID. The parent validates that message, queries the
system service and checks echo snapshot isolation. The expected output is
RyzovaIPC. The M8 fresh boot runs both modes on both CPU profiles. Review
tos1_m24 in qualification.json for hashes, exit codes and resource counts.
M24_MACH and M24_XPC combine the parent and helper. Reclaimed counts objects
still owned at teardown. The probe requires zero such objects.

[M25](TOS1-M25.md) adds opt-in dispatch queues, C Blocks and timers to this profile.
