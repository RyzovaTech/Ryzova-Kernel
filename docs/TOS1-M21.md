<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M21 • ARM64 demand paging and Objective-C dispatch

M21 connects the ARM64 interpreter and the M15/M19 Objective-C runtime to
the [M20 file-backed linker](TOS1-M20.md). It also gives x86-64 demand
launches the same Objective-C implementation. These modes run guest
instructions in the interpreter. The CPU of the host need not match.

## Run

On the source-built AMD64 Ryzova guest, supply a thin executable and explicit
matching libraries. Examples use a 1 MiB guest page budget.

    compact-macos-m8 --demand 1 --link ./program
    compact-macos-m8 --demand 1 --objc ./objc-probe
    compact-macos-m8 --demand 1 --objc --dylib ./libRyzova14.dylib ./m21-large
    compact-macos-m8 --demand 1 --swap 4 --objc --dylib ./Filter ./program
    compact-macos-m8 --demand 1 --inspect --objc --dylib ./Filter ./program

Use the Linux x86-64 build command in M20 for the hosted runner. Keep
files stable during execution. Plain --demand MIB IMAGE and its standalone
--swap form retain K3/K11 behavior. For the new path use --link, --objc
or an explicit --dylib. Place --swap immediately after the RAM budget and
--objc before library pairs. --inspect examines link metadata without
running code, registering classes, opening swap or resolving lazy slots.

## Memory and execution

* ARM64 Mach-O uses a 16 KiB segment and chained-fixup page size. The K3
  pager still faults, accounts and evicts 4 KiB frames. M20 retains 4 KiB
  layout on x86-64. Reject mixed CPU graphs and ARM64e. Library slides
  have a guard gap and preserve the Mach-O alignment.
* The snapshot and paged ARM64 profiles share the existing instruction
  decoder. A single instruction copies at most 32 operand bytes, including
  paired SIMD transfers. Stores enter pg_transfer at instruction completion.
  Both halves of a cross-frame transfer pass the pager's permission and
  residency checks before a write. Instruction fetch requires execute
  permission and a four-byte aligned PC.
* The runtime copies class, metaclass and method records before nested
  lookups. It interns selectors after resolving relative references and
  reserves 128 KiB of virtual heap for selector and instance storage.
  Touched pages count against the same RAM budget as the guest stack and
  linked images. Host metadata, interpreter state and file cache are extra.
* Only explicitly declared libobjc imports can enter the shared runtime.
  Static class lists belong to the executable. Dispatch can tail-transfer
  to the main text or a private library's exact exported guest function.
  Method replacement, inherited lookup, super sends and disposal use the
  same per-launch metadata and method cache as the snapshot runtime.
  ARM64 preserves LR and x86-64 preserves the caller's return slot.
* K11 swap remains opt-in and stores plaintext. Choose trusted storage.
  An absent or exhausted backing store can stop execution under dirty
  pressure. The caller can inspect K11_SWAP, M20_IO and M20_PAGES counters.
  M21_RUN reports the CPU, Mach-O page size, Objective-C mode, static
  class count, runtime calls and dispatched guest methods.

## Reproduction

    python3 -B -m unittest discover -s tests -p 'test_tos1_m2[01]*.py' -v

Set MAC_M8_REFERENCES to the parent of both extracted macos-m8-jq-*
artifacts to include Mac-built images. Each Mac builds and executes
m21-large, which reads the last word in an initialized 8 MiB array, sends
a class message, increments 41 inside libRyzova14.dylib and checks 42 at
the first word. The native M8 qualification replays both images and both
M15 method probes. A generated ARM64 program also registers a private IMP
and calls it before and after writing and checking 768 cross-frame pairs
with a 1 MiB RAM cap and 4 MiB of K11 backing. The tos1_m21 receipt includes
input and output hashes and the counters from each run.

These probes do not qualify an arbitrary macOS application. Limits from
M20 apply to metadata, fixups and private dependencies. The only ordinary
libSystem service is bounded _puts. This mode provides no argv, stdin,
workers, bundle selection, ARC, categories, initializers, Apple frameworks,
signature trust, GUI or GPU. The original --objc snapshot profile remains
available for bundles, arguments and stdin within its original limit.

[M22](TOS1-M22.md) adds an explicit --posix profile for paged arguments,
descriptor I/O, C memory and string functions, including --posix --objc.
