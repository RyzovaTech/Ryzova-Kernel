# TOS1 K9 · Large PE applications and private DLLs

The AMD64 demand runtime can link a fixed-base console application to a
small graph of private DLLs. The executable, libraries and stack share a
single K3/K8 guest page budget. The default freestanding PE and Mach-O
paths and the static Linux runner keep their previous admission rules.

[K13](TOS1-K13.md) extends this ordinary-import profile with eager
binding of private delay imports under the same aggregate limits.
[K14](TOS1-K14.md) also supports relocating eligible private DLLs when
their preferred address ranges overlap. [K15](TOS1-K15.md) permits
bounded export forwarding between explicitly supplied private DLLs.

## Launch

Supply each DLL explicitly, including dependencies of dependencies. Grant
order does not matter. For the two-library fixture, use

```sh
ryz plan --demand 1 --dll bridge.dll --dll leaf.dll client.exe
ryz open --demand 1 --dll bridge.dll --dll leaf.dll client.exe
```

The plan shows `mode=demand-linked libs=2` in separate fields and
`check=imports`. It does not execute the application. The native runner
reopens and revalidates all images before creating the guest address space.
Keep those files stable while a job runs. File descriptors are retained
for page faults, with no snapshot of subsequent in-place writes. A plan
does not pin the contents for a future launch.

The same arguments work with `ryz proc start` and as a headless job in
`ryz proc parallel`. An additional `--memory` limit can only tighten
`--demand`. This profile takes no guest arguments, display, input, file,
directory or environment grants. It never searches for DLLs, opens paths
from a guest table, calls host libraries or maps host executable code.

## What the loader checks

* All images must be console PE32+ AMD64 with distinct fixed image spans,
  a first-page section table, 4 KiB section alignment, and no writable
  executable pages. DLLs have no entry point. Executable code must use the
  supported Compact instruction subset and return to the synthetic caller.
* Up to four libraries, 17 aggregate header and section mappings, 4112 MiB
  aggregate SizeOfImage and 4 GiB per source file. The full image spans
  reserve addresses even when only a few bytes have file backing.
* Up to 2048 ordinary imports and 2048 dense, named code exports across
  the graph. Names have at most 95 printable ASCII bytes. Module names are
  case-insensitive DLL basenames. Export names are sorted and case-sensitive.
  An import can refer to one of those exports by name or ordinal.
* Each dependency has a separate lookup table and an initially matching
  address table. The IAT directory covers all slots in descriptor order,
  including null terminators. The loader requires a complete acyclic graph
  with every grant used. Unresolved symbols, invalid forwarders, unbacked metadata,
  duplicate names, overlapping images and malformed tables fail admission.
* No dynamic discovery, runtime LoadLibrary API, relocations, delay imports,
  TLS, initialization hooks, exception tables, OS service imports or GUI.
  Other PE data directories are rejected. DLLs share the application's
  address space and trust boundary.

## Paging and evidence

The planner reads metadata through an eight-page cache with at most 4096
page fills (16 MiB) per pass. It frees the temporary name index before
execution. The runtime routes each fault to the corresponding descriptor
and patches only the IAT slots in that guest page. Clean refaults reapply
the same bindings. Restored dirty frames retain their guest changes.
The page budget covers guest page payloads. Loader metadata, the CPU,
the pager index and host filesystem cache are outside this accounting.

`K9_LINK` reports library and import counts, metadata cache fills and bytes,
and guest IAT page fills during execution. `K3_PAGES` reports the shared
pool and exit status. Metadata counters describe the runner's admission
pass. They exclude the separate preview, guest faults and elapsed time.

Run the host regressions on AMD64 Linux with GNU ld supporting i386pep.

```sh
python3 -B -m unittest discover -s tests -p test_core_demand.py -v
python3 -B -m unittest discover -s tests -p test_core_process.py -v
```

The tests build an ordinary EXE/DLL pair with GNU ld and generate a
separate 240,087,040-byte virtual client with 537 ordinary import slots.
The latter calls a bridge and leaf through 538 total imports, reads 2048
scattered pages, then calls through the table again. The large host case
extends all three files sparsely past the 192 MiB process address-space
limit. The native QEMU check uses compact files with the same virtual
spans and requires both successful calls and a missing-dependency refusal.

The generated client matches two dimensions of the W13 VS Code inventory.
It does not implement Electron or Win32. The W13 guest separately checks
that the pinned Microsoft executable is refused by the new planner and
runtime before any guest instruction, then runs both working controls.
The GUI subsystem, extra directories, 735 delay imports and missing APIs
remain outside this profile. These tests make no desktop compatibility,
hardware performance or application startup time claim.
