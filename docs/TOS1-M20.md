# TOS1-M20 • Demand-paged Intel Mach-O programs

See [M21](TOS1-M21.md) for the ARM64 and Objective-C extensions.
M20 is an opt-in x86-64 interpreter profile. It connects the existing
K3/K8 pager and batch CPU to a Mach-O linker with explicit file inputs.
The eager M14/M15/M19 launchers keep their 4 MiB aggregate image limit and
their ARM64 support. No kernel, shared pager or Windows ABI changes.

## Run

On a source-built AMD64 Ryzova guest, use the installed launcher.

    compact-macos-m8 --demand 1 --link ./program
    compact-macos-m8 --demand 1 --dylib ./B --dylib ./A ./program
    compact-macos-m8 --demand 1 --swap 4 --dylib ./B --dylib ./A ./program
    compact-macos-m8 --demand 1 --inspect --dylib ./B --dylib ./A ./program

On a Linux x86-64 host, build the same frontend from the repository root
in Bash and substitute ./m20 for compact-macos-m8.

    cc -std=c11 -Wall -Wextra -Werror -pedantic -O2 \
        ryzova/compat/macos/{m20_runner,m8_image,m8_start,m8_fma,m8_heap}.c \
        ryzova/compat/windows/{cpu,loader,api,crt,sync_objects,files}.c -o m20

The number after --demand sets the page payload budget in MiB (1 to
4112). Bare --demand MIB IMAGE retains K3's original admission and output.
Use --link to select M20 without libraries. Each --dylib takes an explicit
file. Their order and filenames need not match the install names. Supply
a thin executable and keep all files unchanged for the full run. A clean
page can be read again from the original descriptor. There is no immutable
snapshot, code signature verification or host dynamic loader.

Inspect prints dependency edges including unsupported frameworks, checks
link metadata and stops before the first guest instruction. Missing or
unsupported dependencies fail admission. Lazy names can still fail at
first use. Hosted syntax errors return 64, admission and execution failures
return 65, and a successful launch returns the guest code (1 for codes
above 255). The native shell gets a failed status for nonzero results.
Read the M20_PAGES status and code to distinguish guest and runner errors.

## What gets loaded

* Thin AMD64 MH_EXECUTE with LC_MAIN and 4 GiB page zero, plus zero-based
  MH_DYLIB images. Read bounded command and fixup blocks using pread.
  __TEXT is RX, __DATA is RW and __DATA_CONST is read-only after page
  construction. Zero-fill occupies no file bytes. __LINKEDIT supplies
  metadata only. The guest has a 64 KiB stack with a checked return.
* Each library is slid above the preceding image with a guard page.
  Link by two-level ordinal and exact @rpath/name.dylib install key.
  Validate compatibility versions, duplicated or absent providers, cycles,
  disconnected libraries and regular function exports in __text. Reuse
  M14's bounded, non-recursive export trie validator. The guest cannot
  request directory searches or host library loads.
* The classic dyld subset supports aligned pointer rebase, bind and lazy
  streams. Modern chained imports support plain records and single-start
  4 KiB pages with PTR_64 or PTR_64_OFFSET. Reject unsupported weak binds,
  addends, re-exports, threaded and authenticated pointers. Validate each
  fixup in file-backed data. The pager indexes patches by module and
  48-bit file offset. On a clean fill it binary-searches for this page's
  patches. Lazy lookup occurs on first materialization of the pointer
  page, which can precede a call. A clean reload reuses the resolved
  target. A packed dirty restore bypasses patching completely.
* The shared pager evicts clean frames and packs dirty frames whose
  nonzero bytes fit one eight-byte window. Dense dirty pages stay charged
  unless the caller supplies --swap MIB before the linker options. That
  explicitly enables [K11](TOS1-K11.md) for repeated words and private
  file-backed pages, with a separate 1 to 4112 MiB disk quota. The file
  contains plaintext. Use trusted storage. Inspect never opens swap.
  Execution can stop if no frame can be reclaimed or backing fails.
  Resident frames and packed records count against the RAM budget.
  The page table, linked-image metadata, CPU, host file cache and runner
  allocations are additional memory.
* Limits include 8 private libraries, 17 mapped segments total (four
  libraries plus the program with the usual three segments each), 16
  dependencies per image, 128 regular exports per library, 2048 fixups,
  256 lazy slots, 64 KiB per command or link block, 4 MiB cumulative
  metadata reads and 16,777,216 interpreter steps. Each file must be
  smaller than 2^48 bytes. Dyld stream locations retain their 32-bit
  Mach-O encoding.
* The only libSystem service is _puts with 4096 total output bytes.
  There is no argv, live stdin, Objective-C runtime, framework execution,
  initializers, general dyld, GUI or ARM64 execution in this profile.

## Reproduction and evidence

    python3 -B -m unittest discover -s tests -p 'test_tos1_m20*.py' -v

Set MAC_M8_REFERENCES to the parent of an extracted macos-m8-jq-x86_64
reference directory to include the Mac-built cases. The M8 workflow
compiles a large executable with an initialized 8 MiB array on an Intel
Mac. It calls the M14 dylib with 41 from the last word and checks 42 at
the first word. Compare its exact stdout, exit and input hashes on Ryzova.
A separate generated guest calls four libraries before and after writing
and checking 2048 pages. A third case checks two separated words in each
of 768 pages using 1 MiB of guest payload and 4 MiB of K11 backing. The
K11_SWAP report includes actual reads, writes and remaining disk slots.
The native qualification JSON records all three cases
under tos1_m20. A hosted sparse-file case places one word at offset
120 GiB without allocating that much storage.

M20_LINK reports the graph, binds, lazy resolutions and total patch writes.
M20_IO counts logical file lengths, mapped bytes, metadata reads in bytes
and actual file bytes fetched for page fills. Refetches count again.
M20_PAGES reports peak resident and charged pages, faults, evictions,
packs, restores, remaining frames and records after teardown, steps and
guest code. These counters measure the interpreted guest, not host RSS.
