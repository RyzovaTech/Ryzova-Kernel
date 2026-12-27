# TOS V1 Core K3 · GB-scale demand paging

`ryz open --demand MIB IMAGE` starts a supported AMD64 application with a
private software pager. Use `ryz plan` with the same arguments first. The
number sets the payload budget in MiB (1–4112, up to four decimal digits).
An additional `--memory` cap must cover this budget. The shell and ordinary
application launch paths keep their existing defaults.

```rc
ryz plan --demand 48 ./tags
ryz open --demand 48 ./tags
ryz open --demand 8 ./busybox echo hello
ryz open --demand 32 ./standalone.exe
ryz open --demand 32 ./standalone-macho
```

## Admission

| Format | K3 execution contract |
| --- | --- |
| ELF64 | Static AMD64 ET_EXEC with first-page program headers. Supports the existing paged Linux syscall subset and argv. The image, brk and up to 16 private anonymous maps share a 4112 MiB virtual allowance, subject to the stack guard. Whole-map unmap and heap shrink release packed records as well as frames. |
| PE32+ | Fixed preferred base, console subsystem, 4 KiB section alignment, first-page headers, up to 16 sections, empty data directories. File-backed entry, read-only headers and a synthetic caller with shadow space. |
| Mach-O64 | Thin fixed-address x86-64 executable with LC_SEGMENT_64 and one LC_MAIN. File-backed entry in __TEXT. No dynamic linker, fixups or other load commands. Up to 4112 MiB of mapped segments. |

The PE and Mach-O paths use the existing AMD64 instruction interpreter,
a 64 KiB non-executable guest stack and a checked top-level return. They
execute freestanding programs without arguments or API dispatch. The
regular launchers handle their existing imported applications. Demand
mode excludes GUI, stdin, stream, directory and environment grants.
[K9](TOS1-K9.md) adds explicit private PE libraries. [K13](TOS1-K13.md)
adds private delay imports and AMD64 Mach-O bundle and slice selection.
The existing `--paged` and `--paged-stdin` Linux modes
retain their own limits, snapshot behavior and clone support.

## What the budget covers

A 4096-byte guest page faults on the first permitted access. The pager
reads only the intersecting bytes from the same open executable descriptor
and zero-fills the rest. Keep that file unchanged while it runs. A short
read fails the access. There is no snapshot of the entire file.

Clean pages can be evicted and read again. Dirty pages that are zero
outside a single eight-byte window can be saved exactly as compact
in-memory records. Other dirty pages stay resident. When neither eviction
nor packing can make room, execution stops with a memory fault. This default uses no disk swap. [K11](TOS1-K11.md) adds
explicit file backing with `--swap MIB`. Metadata scales with resident frames and saved records.
Two-page operands check permissions and obtain both frames before writing.
A failed operand cannot leave a partial store.

The stderr receipt reports faults, evictions, peak frames, packs, restores
and remaining live frames plus records after cleanup. `charged_peak` is in
4 KiB units and includes full frames plus the rounded combined size of
packed records. Hash indexes, allocator bookkeeping and interpreter state
are outside the guest payload budget. Host RSS can exceed the requested
budget.

[K8](TOS1-K8.md) reduces each packed record to 24 bytes on AMD64.
The original qualification budgets below still run in regression tests.

## Reproduce on AMD64 Linux

```sh
python3 -m unittest discover -s tests -p test_core_demand.py -v
python3 -m unittest discover -s tests -p test_core_launch.py -v
python3 -m unittest discover -s tests -p test_phase9_work.py -v
```

Each K3 host execution runs under a 192 MiB process address-space limit
with undefined-behavior checks. The stress tests use original fixtures.

| Workload | Coverage | Guest payload budget |
| --- | --- | --- |
| ELF64 page tags | Write four bytes per page across 4 GiB and verify every tag in reverse | 48 MiB |
| PE32+ and Mach-O page tags | Same check across 2 GiB per format, then unaligned scalar and vector accesses | 32 MiB each |
| File reads | Read one word per page from 2 GiB sparse ranges beginning at file offsets 3 GiB and 5 GiB | 1 MiB each |
| Linux anonymous memory | Reuse a 2 GiB mapping and check that released contents are gone | 1 MiB |

The native QEMU integration gate runs a shorter test of 2048 locations
spread over 4 GiB for ELF and 2 GiB for each of PE and Mach-O. It requires
the 256-page cap, actual restores, zero remaining records and a successful
ordinary launch afterward. These are sparse working sets. Dense multi-GiB
dirty workloads need a larger budget or explicit K11 backing storage.
No general application compatibility or physical-device qualification is
implied.
