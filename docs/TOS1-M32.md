<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 M32 · Multi-process workspace

M32 lets two to four independent Mach-O applications share one foreground
ryzgui connection. Each interpreter runs in a separate process with its own
pager, private filesystem, Foundation heap, event queue and M31 session.
The parent owns the visible display, focus order, pasteboard and mailboxes.
Only applications selected at launch belong to this workspace.

## Launch

In Ryzova rc with matching compact-macos-m8, ryzgui and libdraw builds,
run two clients written for the [M31](TOS1-M31.md) display interface.

```sh
m=/amd64/bin/compact-macos-m8
ryzgui auto $m -G --demand 8 --workspace 640 360 /tmp/editor /tmp/viewer
```

The first number is the per-interpreter page budget in MiB, from 1 to 64.
The next two numbers are the logical width and height, at most 1024 by 800.
Supply two to four image paths in fixed launch order. Use capture in place
of auto for redirected terminal events and a final PPM. The display grant
is required. Workspace clients get the cumulative POSIX to AppKit profile,
one synthetic argv entry named workspace and no file or child grants.

Each client opens its own logical display at exactly the selected size,
creates windows and calls ryz_ws_step until it returns zero. The first
client supplies the shared background color. Each application sends its
premultiplied layer with transparency through a private pipe. The server
stacks these layers in application groups and sends WS31 damage packets
to ryzgui. A client's readback remains private to that client.

The last client starts in front. A primary press on a pixel with alpha at
least 64 raises the corresponding application and captures subsequent
drags and release. Only the active application receives keyboard input.
A client with no input still completes its step. The current space and
window order within each application remain local. The server supports
an optional cursor on the active layer. A suspended client becomes
transparent to the workspace.

## Desktop and IPC calls

See [m32_workspace.h](../ryzova/compat/macos/m32_workspace.h) for the
libSystem declarations. IDs are assigned in launch order starting at one.
The corresponding virtual process IDs start at 1001. Link AppKit and
use the managed NSApplication and NSWindow calls from M30.

- ryz_ws_apps returns a live bit mask. ryz_ws_frontmost returns the active
  ID or zero. ryz_ws_activate brings a live client forward and unhides it.
  ryz_ws_hide hides a client unless it has captured the pointer.
- ryz_ws_publish registers one unique service name per client. Repeating
  the same registration is idempotent. ryz_ws_lookup returns its ID or
  zero. Names expire when their owner leaves.
- ryz_ws_send copies 1 to 4095 bytes to another live client with a nonzero
  topic. It returns one on acceptance. A full eight-message inbox, an
  unavailable destination or a self-send returns zero. A sender cannot
  supply the source ID or sequence.
- ryz_ws_receive copies one FIFO entry and its three-word metadata to
  disjoint writable spans. Zero means empty. A short buffer reports the
  required length without consuming the entry. Invalid guest storage
  stops the client and fails the launch.

The AppKit subset exposes NSWorkspace sharedWorkspace, runningApplications
and frontmostApplication. NSRunningApplication supports currentApplication,
processIdentifier, isActive, isHidden, isTerminated, activateWithOptions:,
hide and unhide. NSApplication activation and hiding also reach the broker.

NSPasteboard generalPasteboard stores one UTF-8 string and one binary
representation. Use NSPasteboardTypeString (public.utf8-plain-text) with
setString:forType: and stringForType:, or public.data with setData:forType:
and dataForType:. The local revision increases on clearContents and every
successful write. changeCount reports it. A returned string or data object
is a new Foundation snapshot in the reader. Values are limited to 4095
bytes per representation and persist through writer exit until cleared or
the workspace ends. No system clipboard or unrelated process participates.

## Scheduling and limits

The server handles each live client in launch order until that client
submits a frame or exits. A presentation waits for all live clients,
then obtains one outer reply and releases the clients. Messages from a
later client become visible to earlier clients on the next turn. Avoid
spinning on an empty mailbox. A successful client may retire after at
least one frame. A failed client, incomplete request or exceeded budget
stops the workspace. The launcher closes all pipes and reaps the workers.

The parent allows 16,384 requests, 256 MiB of total incoming layer data,
4,096 presentations and 64 MiB of outgoing WS31 packets. Per-client
interpreter and graphics budgets still apply. Each client sends its full layer
once, then just the enclosing changed RGBA rectangle. An unchanged client
sends only metadata. The parent tracks final RGB damage separately for
the outer connection. Layer traffic counts pixel bytes before framing.
Clients cooperate at frame boundaries. This scope excludes a persistent
login daemon, asynchronous background scheduling, global macOS services,
GPU composition and unrestricted third-party application support.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_tos1_m32_workspace.py -v
```

The hosted tests run real worker processes, including an ARM64 producer
and an AMD64 recipient. They cover overlapping surfaces, focus, pointer
capture, service conflicts, queue pressure, termination, pasteboard value
lifetime and cleanup. The native M8 proof runs two AMD64 guests under
ryzgui capture. They assert both directions of IPC, two pasteboard formats,
the process list and focus transition. Four presentations end with a PPM
checked against an independent raster. The native test uses a source-built
Ryzova guest in QEMU and synthetic Mach-O clients.
