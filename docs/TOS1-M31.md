<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M31 · Desktop sessions, input and native display

M31 gives one paged Darwin application a private display server inside the
launcher. Four virtual desktops share the M29 window stack. The M30 responder
chain consumes input. A single foreground guest can now present directly to
Ryzova's ryzgui connection, wait for a reply and continue in the same process.
There is no background daemon or cross-process window sharing.

## Launch

Append `--desktop` after `--appkit`. Without a display grant the profile
provides a private software display, readback and caller-supplied reports.
On Ryzova, install the matching compact-macos-m8, ryzgui and libdraw builds.
A native rc invocation is

```sh
m=/amd64/bin/compact-macos-m8
p=(--demand 8 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation --appkit --desktop)
ryzgui auto $m -G $p /tmp/session -- demo
```

Use tty to force VT output, or capture with redirected input and output to
obtain an exact P6 PPM. In auto mode, ryzgui selects libdraw where available
and falls back to the existing terminal preview. The renderer owns the
display and maps coordinates back to logical pixels. The guest has no
draw descriptor. The private -G transport excludes stdin, read-only file
and child grants in the paged profile. Child launches do not inherit M31.
Existing W10 and W11 display lists keep their original protocol.

## Session contract

The [guest declarations](../ryzova/compat/macos/m31_desktop.h) are
libSystem extensions. Link AppKit for the bridge. CoreGraphics and AppKit
class bindings remain provider-specific. Open one screen with width 1–1024,
height 1–800 and opaque 0xRRGGBB desktop color. Before opening, display
queries use the M30 default of 1024 × 768. Pixel scale is one. NSScreen
exposes mainScreen, screens, frame, visibleFrame and backingScaleFactor.

| Guest operation | Behaviour |
| --- | --- |
| ryz_ws_step | Update dirty controls and sample M29 at monotonic virtual seconds. On a native connection, wait for one reply and dispatch it including checked target/action callbacks. Return zero on close. |
| ryz_ws_read | Copy the latest complete frame into a checked top-down RGBA8 span. Preserve row padding. Return the number of pixel bytes. |
| ryz_ws_damage | Write the changed bounding rectangle as four uint32 values in top-left coordinates. Return zero for no changes. |
| ryz_ws_space, ryz_ws_move | Switch to a desktop numbered 1–4 or assign one window to it. Remember key windows per space. Preserve ordered-out and miniature states. |
| ryz_ws_tile | Restore, tile left, tile right or maximize. The odd column goes on the right. The saved frame survives changes between tile modes. |
| ryz_ws_window_at | Pick a visible AppKit window number using model geometry and bottom-left coordinates. |
| ryz_ws_cursor | Enable or disable the optional software arrow. The default allows a native display to supply its own pointer. |
| ryz_ws_suspend | Cancel capture, clear pending events and show a solid screen on the next step. Resume restores focus. This is a presentation control without authentication. |
| ryz_ws_hid, ryz_ws_input | Translate a boot report or a packed W10 event into the local AppKit queue. Return the number of translated events before coalescing. |

Drain manually submitted input with run or ryz_ui_pump before switching
spaces or stepping. The native step updates the window model in response
to input after the corresponding frame. Its effect appears on the next
presentation. Avoid stepping inside a running callback. The session ends
with the guest. Close guest windows and release owned objects as in M30.

## Input

An eight-byte keyboard report carries modifiers, a reserved zero and six
usages. A US mapping covers letters, digits, basic punctuation, Tab, Return,
Backspace, Escape, Caps Lock, Delete and arrows. The engine releases old
keys before new presses, suppresses repeats, translates Shift and Caps Lock
and preserves modifier flags. Duplicate, rollover and unsupported usages
fail the call. A mouse report has three or four bytes for left/right bits,
signed relative X, Y and optional wheel. Positive USB Y points down.
Timestamps are nondecreasing integer microseconds. Consecutive motion can
coalesce while down, drag and release remain separate. The AppKit queue is
bounded to 32 records. The local Quartz event subset supports creation,
copying, inspection and posting inside this task. It cannot post to host
input taps. Global Quartz positions use a top-left origin. AppKit positions
use a bottom-left origin. Scrolling and secondary button events can be
inspected. Built-in controls implement primary button interaction.

## Display transport

The [sender](../ryzova/compat/macos/m31_display.h) composites premultiplied
rows over an opaque background, compares RGB against the previous frame
and sends only the smallest enclosing changed rectangle. Composition and
comparison still visit the screen. The first frame covers the whole display.
An unchanged frame has an empty rectangle and still obtains an input reply.

Each private request contains nine little-endian 32-bit words for WS31 magic,
width, height, one-based frame number, left, top, damage width, damage
height and byte offset. The remaining bytes are tightly packed RGB24.
A request is at most 65,536 bytes. Intermediate requests must fill the packet
and receive WsAck. The [receiver](../sys/src/cmd/ryzgui/wsframe.h) validates
dimensions, sequence, offsets and lengths, stages partial data and publishes
only a complete frame. EOF during transfer is an error. The display budget
is 4,096 frames or 64 MiB transferred. Existing M29 work, event, interpreter
and memory limits can finish a session earlier. The M31_DESKTOP record
counts frames, changed pixels, unchanged frames, traffic and input.

## Verification and scope

Run `python3 -m unittest discover -s tests -p 'test_tos1_m31_desktop.py' -v`.
The [Mac probe](../scripts/compact_macos_m31_probe.c) reads local event
properties without posting. Two Apple captures are replayed by the hosted
and native runners. The [display test](../scripts/compact_macos_m31_check.py)
also drives a 192 × 128 two-window guest through ryzgui capture. A press
brings the rear window forward, release preserves that order, and EOF ends
the third presentation. The reference raster is independently computed.
This exercises the native display pipe and capture backend. It does not
qualify physical USB enumeration, a particular monitor or GPU drivers.
This profile has no multi-user login service, hardware driver, general
WindowServer IPC, IME or arbitrary macOS application compatibility.
