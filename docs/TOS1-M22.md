<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M22 • Darwin libSystem and POSIX for demand-paged Mach-O

M22 connects thin ARM64 and x86-64 terminal executables and their private
dylibs to 51 Darwin import names, including ABI spelling variants. This is
an opt-in, single-threaded subset. The existing snapshot profiles and plain
[M20](TOS1-M20.md) and [M21](TOS1-M21.md) commands keep their behavior.

## Run

Use the M20 hosted build or the native compact-macos-m8 program. The first
argument after the separator is the guest's argv[0]. The program path,
library paths and file grant path stay outside the argument vector.

    compact-macos-m8 --demand 1 --posix ./client -- client arg
    compact-macos-m8 --demand 1 --posix --stdin ./fd-probe -- fd-probe <input
    compact-macos-m8 --demand 1 --posix --stdin --read-only sample.bin ./data ./posix22 -- probe sample.bin TOS1 <input
    compact-macos-m8 --demand 1 --swap 4 --posix --objc --dylib ./libRyzova14.dylib ./m21-large -- app
    compact-macos-m8 --demand 1 --inspect --posix ./client

Keep options in this order. Inspection does not enter the program, open the
file grant or allocate swap. With --swap, K11 backing is plaintext. Use trusted
storage. The guest sees an empty environment and empty Apple vector. Host
stdin is available only with --stdin. Otherwise reads from descriptor 0
return EOF. Guest outputs share the launch stdout and stderr channels with
diagnostics on stderr. The hosted runner returns the low eight bits of the
guest exit code. Native rc receives success or failure, with the numeric
code in M20_PAGES. Explicit exit calls stop without running finalizers.

## Runtime boundaries

* The M20 two-level linker resolves only declared imports from the exact
  /usr/lib/libSystem.B.dylib provider. The m22_runtime.h tables list every
  spelling. The table index selects a synthetic service address. Calls
  require a resolved symbol in this launch. No host libc pointers or host
  file descriptors are guest values.
* ARM64 and Intel use their respective register conventions. Darwin ARM64
  variadic fcntl arguments come from the caller stack. Guest errno, argc,
  argv, the vector pointers and strings occupy a 16 KiB virtual reservation.
  Up to 32 arguments share 12 KiB including NUL bytes. The guest can inspect
  process arguments through the NS accessors and getprogname.
* malloc, calloc, realloc, free and malloc_size share the M8 allocator's
  4 MiB virtual arena and 16-byte alignment. Allocation reserves offsets.
  Only accessed pages consume frames. A failed resize leaves the old
  allocation intact. A moved allocation retains both blocks during copying.
  The Objective-C reservation follows the C heap. The 1 MiB example caps
  guest page payload. Allocator metadata and interpreter storage are extra.
* Copies, fills, comparisons, searches and bounded string operations use the
  pager. memmove handles overlap in both directions. Checked copy and fill
  variants reject lengths exceeding their destination bound. Invalid heap
  ownership or a pager failure stops this invocation.
* A single exact printable filename of at most 255 bytes can name one
  read-only launch grant. No slash, dot or dot-dot name is accepted. Keep
  the file stable. Each open starts at zero. dup, dup2 and F_DUPFD share
  offsets and status flags. Descriptor flags are local to the slot. pread
  leaves the offset unchanged. File positions are signed 64-bit values.
  There is no guest host-path lookup, file creation or filesystem write.
* There are 16 slots, two 8 KiB pipes, and at most 16 readv or writev
  entries. Vector metadata and ranges are checked before transfer. Short
  reads and writes are possible. A live stdin call performs at most one
  host read. Empty pipes with a live writer and full pipes return EAGAIN
  when no progress is possible. A closed reader yields EPIPE without a
  signal. poll and select support immediate snapshots for guest pipes,
  file grants, empty stdin and output channels. Timed waits and live
  stdin readiness return ENOTSUP. Blocking host reads can still wait.
* Limits per launch include 65,536 libSystem calls, 128 MiB of charged
  service memory transfers, 8 MiB of combined I/O including both ends of
  pipe transfers and a 1 MiB string search bound. M22_POSIX counts service
  calls, bytes, successful opens, allocations, guest blocks and errno
  writes. Caller-owned blocks are discarded on teardown.

This profile excludes a general Darwin syscall interface, stdio FILE objects,
process creation, sockets, workers, Apple frameworks, ARC, GUI and GPU.
The inherited M20 linker limits still apply.

## Verification

    python3 -B -m unittest discover -s tests -p 'test_tos1_m2[012]*.py' -v

Set MAC_M8_REFERENCES to the parent of both extracted macos-m8-jq-*
directories to run the Mac-built cases. Each Mac builds and runs the same
C probe with a 4,101-byte file and eight stdin bytes. It checks independent
and shared offsets, pread, readv, EBADF, overlapping copies, a 3 MiB resize
and writev. The M8 native workflow replays both binaries plus both M7
descriptor probes and both M21 Objective-C clients. The tos1_m22 record in
qualification.json contains input and output hashes and six sets of counters.

For private writable files, directory descriptors and explicit child images,
see the [M23 extension](TOS1-M23.md).
