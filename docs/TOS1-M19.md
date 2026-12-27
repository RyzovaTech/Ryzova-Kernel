# TOS1-M19 • Linked Objective-C filters and media foundations

The two M15 names describe different components. The TOS1-M15 interpreter
executes an Objective-C program. The standalone M15 inspector reads Mach-O
metadata from a file descriptor. M19 keeps both and gives them different
roles. No Apple source, frameworks or commercial binaries are included.

## Terminal execution

    compact-macos-m8 --objc --dylib ./libStep.dylib --stdin ./Filter.app -- filter <chunk.raw
    ./bundle-runner --objc --dylib ./libStep.dylib --stdin ./Filter.app -- filter <chunk.raw

Both launchers accept zero to two explicit --dylib FILE pairs, then
optional --stdin, then the executable or bundle and its argument vector.
The C entry mac19_run accepts immutable selected slices. Existing mac14_run
and mac15_run entry points keep their signatures and original input modes.

* One x86-64 or ARM64 executable may import libSystem, libobjc and up to
  two private guest libraries in any ordinal order. Libraries follow M14.
  Static classes belong to the executable. A dynamically installed method
  may also target an exact function export of a supplied library. All
  calls execute under the original interpreter and instruction budget.
* A 64-slot per-launch cache stores the starting class and a stable method
  record. Adding a method clears cached inherited results. Replacement
  and method_exchangeImplementations update records in place. Exchange
  requires identical interned type encodings.
* A supplied stdin snapshot enables reads from channel 0 and writes to
  channels 1 and 2. EOF is distinct from no grant. The input limit is
  64 KiB, output is bounded to 256 bytes per channel and mapped images
  share the 4 MiB budget. No additional file access, dynamic host calls,
  guest worker pool, GUI, database, live stream or anonymous mappings.
  This mode does not implement ARC, Apple Foundation or AppKit.

## Hosted raw-media runner

From the repository root on a POSIX x86-64 Linux host with a C11 toolchain.

    bash scripts/build_macos_m19.sh ./m19-media
    ./m19-media timeline.raw 0 4 ./filter ./libStep.dylib

Use a regular raw file of whole 64 KiB slabs, a zero-based first index,
a count of 1 to 256, a thin Mach-O executable and zero to two thin private
dylibs. This separate host tool uses four existing foundations.

1. The M15/K10 inspector reads executable metadata before copying. Its
   scope is MH_EXECUTE. The M14 snapshot linker validates the private
   dylibs and all executable bytes, including the fifth segment when a
   partial final __LINKEDIT needs its EOF and read-only checks. Metadata
   inspection does not authenticate signatures or grant execution.
2. M16 reads a file-backed window using eight resident slabs and two-slab
   read-ahead. It reads the requested range without mapping the whole file.
3. A serial M17 queue owns the cache. It prepares up to four outstanding
   buffers while the main thread runs the guest. M17's standalone C message
   cache also invalidates stale subclass hits. Its synchronous barrier is
   now a FIFO queue entry with exclusive execution, including against later
   submissions. A same-queue synchronous barrier returns an error.
4. An M18 single-producer/single-consumer ring publishes ordered completions.
   A slot is reused only after its guest returns. The native DSP benchmark
   is separate. Guest bytes never become host machine code.

Each slab starts a fresh invocation with argv[0] set to media and a fresh
snapshot of exactly one slab. Outputs are concatenated in order. A failed
job stops with status 125 and earlier completed output may already be
visible. Bad invocation syntax returns 64. Cache and handoff payloads
total at most 768 KiB, excluding interpreter, images, metadata and the
system file cache. The POSIX queue and file cache run on the host. The
native Ryzova launcher accepts its snapshot directly.

## Reproduction and limits

    python3 -B -m unittest discover -s tests -p 'test_tos1_m15*.py' -v
    python3 -B -m unittest discover -s tests -p 'test_tos1_m19*.py' -v

Set MAC_M8_REFERENCES to the parent directory of the two extracted
macos-m8-jq-* workflow artifacts including objc-probe and libRyzova14.dylib.
Tests that need those images skip when references are absent. Mac-built
programs verify independent Objective-C execution with a preloaded private
library. The linked call itself is exercised by generated filters for both
instruction sets. The filter reads a little-endian word, sends bump: to a
guest instance, increments it inside the library, and writes the result.
Tests cover direct exported methods, ordinary imported functions, sparse
file offsets near 120 GiB, ordering, mixed CPUs and rejected inputs.

The M8 workflow runs the Mac-built M15 probes and the generated M19
filters on the source-built AMD64 guest. Check tos1_m15 and tos1_m19 in
qualification.json, including both architectures, output digests and unique
success markers. A missing or cancelled job does not qualify the guest.
No physical NVMe throughput, codec, real-time video, GPU or Final Cut Pro
compatibility is inferred from the slab or instruction tests.
