<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K22 · Open a paged desktop from the terminal

K22 connects the Core launcher to the [M31 display](TOS1-M31.md).
A foreground Intel or ARM64 Mach-O can use a window, a terminal preview
or a captured frame. Leaving out the display option keeps the
[K21 private software desktop](TOS1-K21.md).

## Try it

On a Linux host, build the example archive from the repository root.

~~~sh
python3 -B tests/fixtures/tos1_k16.py /tmp/k22.tgz
~~~

Unpack the archive in an empty directory on a disposable rebuilt pc64
guest. Load the rc commands and open the single-line text field.

~~~sh
. /rc/lib/ryz-env
ryz plan --gui --demand 1 --mac-profile desktop pad22
ryz gui --demand 1 --mac-profile desktop pad22
~~~

Type some text, move the cursor with the arrow keys and close with
Ctrl-Q. This small demo holds the text in memory and stops on close or
after 128 frames. It has no save command. To force a terminal preview,
run `ryz open --tty --demand 1 --mac-profile desktop pad22`.

| Option | Display and input |
| --- | --- |
| `--gui` | Use libdraw when available and fall back to the terminal. `ryz gui` adds this option. |
| `--tty` | Use a 72 × 20 terminal grid with keyboard and SGR mouse input. |
| `--capture` | Consume terminal events from redirected input and emit the final complete RGB frame as a binary P6 PPM after a successful exit. |

The terminal and capture modes decode UTF-8, including four-byte
scalars. Arrow sequences ESC [ A, B, C and D reach the M31 responder
as up, down, right and left. In the AppKit field up and down jump to
the start and end. Left and right move one Unicode scalar at a time.
The original W10 display still maps arrows to its movement keys.
Font coverage, complex script shaping and input methods are separate
from decoding the text.

## Replay the captures

~~~sh
capture=(--capture --demand 1 --mac-profile desktop)
ryz open $capture click22 <mouse22 >front.ppm
cmp front.ppm front22.ppm
ryz open $capture pad22 <edit22 >edit.ppm
ryz open $capture type22 <direct22 >direct.ppm
cmp edit.ppm direct.ppm
~~~

The click raises a partially covered red window. The reference checks
all 192 × 128 pixels. The two input paths arrive at `Aමල🚀!Z` in a
160 × 64 field. The scripted `type22` program checks the actual string
before closing. A premature end of its input fails without emitting a
frame. The interactive `pad22` accepts arbitrary text within its limits.

## Boundaries and verification

Use an explicit `--demand MIB --mac-profile desktop` with one display
option. The planner checks the thin Mach-O entry and memory budgets.
A display launch gives the renderer sole control of input. File grants,
guest stdin, streaming, background jobs and parallel batches are excluded.
The launcher passes arguments after the image literally. Planning opens
no display. The interpreter uses the private renderer channel and has
no access to a host draw descriptor.

Run `python3 -B tests/test_phase9_tos1_k22.py -v` for the hosted
interpreter and renderer checks. The [pc64 regression](../tests/tos1_k22_guest.rc)
also exercises the real rc dispatcher and capture channel in QEMU.
The combined example executes Intel Mach-O guests. Both architectures
are tested for launch vectors. Physical display and keyboard behavior
require separate hardware testing.
