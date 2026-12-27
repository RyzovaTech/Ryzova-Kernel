# TOS1 K14 · Demand-paged Windows DLL rebasing

Two PE libraries can request the same guest addresses. K14 lets the
AMD64 interpreter move an explicitly supplied private DLL when it has
a supported base relocation directory. The EXE and fixed DLLs keep
their preferred addresses. Conflicts between fixed images still fail
before the first guest instruction.

## Reproduce

On AMD64 Linux with GCC and GNU binutils supporting i386pep, run the
host checks and generate both sets of fixtures from the repository root.

```sh
python3 -B -m unittest discover -s tests -p test_core_demand.py -k k14 -v
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from core_link import gnu_pair, rebase_images
out = Path('artifacts/k14')
out.mkdir(parents=True, exist_ok=True)
gnu_pair(out)
rebase_images(out)
PY
```

Copy those files to one directory in a source-built AMD64 guest. In
that directory run the following commands.

```rc
ryz plan --demand 1 --dll beta.dll --dll alpha.dll pair.exe
ryz open --demand 1 --dll alpha.dll --dll beta.dll pair.exe
ryz open --memory 1 --demand 1 --dll shift.dll --dll base.dll rebase.exe
```

The first two commands use unmodified GNU linker output. Both libraries
request 0x180000000. The program adds 19 from alpha and 23 from beta.
An unchanged pointer in beta would read alpha's 19 and fail the test.
Success returns zero and reports `rebased=1 fixups=1 patches=1`.

The second client checks a relocated DLL handle and calls through
ordinary and delay imports before and after evicting guest pages. It
expects 1,024 validated pointers and 2,048 writes as two clean pages
are fetched twice. U1 requires the `K14_GNU_OK` and `K14_REFAULT_OK`
receipts, including refusal of a fixed-address collision and recovery.

## Placement and paging

* Reserve fixed images first, then try every movable DLL's preferred
  span in normalized basename order. Resolve remaining collisions in
  that order using free 64 KiB-aligned spans starting at 8 GiB. Grant
  order cannot select the winner. This placement is deterministic.
* Keep file offsets and relative virtual addresses separate from chosen
  guest addresses. Use the chosen bases for segment maps, named and
  ordinal imports and [K13](TOS1-K13.md) delay handles.
* Validate every relocation directory, including those of DLLs that
  stay at their preferred address. Accept strictly increasing page
  blocks and aligned AMD64 DIR64 sites with a single optional trailing
  zero padding word per block. Each site must be backed non-executable
  data holding a pointer into a mapped section of that DLL. Exclude
  headers, gaps, duplicate sites, linker metadata and import patches.
* For each clean fill of a moved DLL, locate that page's sites by binary
  search. Check the original pointer before writing the adjusted guest
  value. Restore dirty pages directly to preserve guest writes. Keep
  source files stable throughout a run. They remain open read-only.
* The [K9](TOS1-K9.md) graph limits apply, including four DLLs, 17
  mappings, 2,048 combined imports, 4,112 MiB of aggregate image spans
  and 4,096 metadata page reads. Across all DLLs allow 256 KiB of
  relocation directories and 65,536 sites. The separate relocation
  index uses at most 1 MiB of loader storage outside the guest page
  budget. Its allocation is released on rejection and after use.

A preview shows `mode=demand-rebased` or `mode=demand-delay-rebased`
when a DLL moves. The `K14_RELOC` receipt counts moved DLLs, validated
sites across all DLLs and actual page-fill pointer writes. Untouched
pages incur no writes. The host tests also exercise a dirty pointer
through swap and the 65,536-site limit.

This profile supports private console workloads. It adds no host
library calls, DLL entry points, runtime discovery, code relocations,
ASLR, Win32 services or GUI. The examples do not launch VS Code.
