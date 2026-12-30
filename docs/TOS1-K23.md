<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K23 · Launch a shared desktop from rc

Use `ryz gui` to open two to four [M32 clients](TOS1-M32.md) on one
foreground display. Each process has a private pager and filesystem. The
clients can exchange messages and share a session pasteboard. Choose only
applications you intend to run together.

## Try the four-window example

Build the example archive on Linux from the repository root.

~~~sh
python3 -B tests/fixtures/tos1_k16.py /tmp/k23.tgz
~~~

Unpack the archive into an empty directory on a rebuilt pc64 guest and
run the following commands there.

~~~sh
. /rc/lib/ryz-env
tiles=(tile231 tile232 tile233 tile234)
ryz plan --gui --demand 2 --memory 8 --mac-workspace 32 32 $tiles
ryz gui --demand 2 --memory 8 --mac-workspace 32 32 $tiles
~~~

Each application paints a different quadrant. Close with Ctrl-Q. These
small test clients expect the first reply to close the display. To replay
the exact frame without a physical screen or keyboard, use capture mode.

~~~sh
ryz open --capture --demand 2 --mac-workspace 32 32 $tiles </dev/null >four.ppm
cmp four.ppm tiles23.ppm
~~~

## What the planner checks

- Supply one of `--gui`, `--tty` or `--capture`. The `ryz gui` shorthand
  supplies `--gui`. All clients must open the requested logical size,
  from 1 × 1 to 1024 × 800. The broker enforces this at runtime.
- `--demand` sets a 1–64 MiB page budget per client. The optional
  `--memory` limit applies to their sum. Four clients at 2 MiB each need
  at least 8 MiB. Graphics, interpreter metadata and host process memory
  are outside this page budget.
- `--mac-workspace WIDTH HEIGHT` selects the desktop profile. Put all
  options before the first path. Use `--` before an option-shaped first
  path. Every remaining word names an image, in launch order. M32 gives
  each client the synthetic argument `workspace`. Use [K22](TOS1-K22.md)
  for a single desktop program with arguments.
- Core checks every thin AMD64 or ARM64 Mach-O entry before starting the
  renderer. A plan reports the CPU family or `mixed`, client count, size
  and page totals without listing paths. Keep inputs stable. Interpreters
  reopen the images and perform full validation at launch.
- Workspace mode excludes swap, a second profile, file grants, guest
  stdin, streams, environment grants, background jobs and parallel batches.
  The renderer owns input. The last client starts in front.

## Replay IPC and mixed architectures

~~~sh
ryz open --capture --demand 2 --mac-workspace 192 128 send23 recv23 <keys23 >pair.ppm
cmp pair.ppm pair23.ppm
echo -n x >key23
ryz open --capture --demand 2 --mac-workspace 160 120 intel23 arm23 <key23 >mixed.ppm
cmp mixed.ppm mixed23.ppm
~~~

The first pair checks focus, both directions of messaging, Unicode text
and binary pasteboard data. The second pair checks an ARM64 message and
its broker-assigned sender ID inside an AMD64 reader.

Run `python3 -B tests/test_phase9_tos1_k23.py -v` for hosted replay and
`python3 -B -m unittest discover -s tests -p 'test_core_*.py' -v` for
launcher and process policy. The [U1 guest checks](../tests/tos1_k23_guest.rc)
also require refusal of an invalid peer, an empty capture after early
close and successful recovery. The tests cover selected M32 clients.
Physical input, arbitrary Mac applications and persistent desktop sessions
remain outside this scope.
