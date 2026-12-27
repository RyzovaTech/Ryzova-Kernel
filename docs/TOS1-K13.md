# TOS1 K13 · Private delay imports and large Mach-O bundles

K13 extends the AMD64 user-space interpreters behind `ryz open --demand`.
The existing page and swap limits still apply. The examples use original
test programs. VS Code and Final Cut Pro remain outside the execution
profile.

## Windows

```rc
ryz inspect --large mixed.exe
ryz plan --memory 1 --demand 1 --dll bridge.dll --dll leaf.dll mixed.exe
ryz open --memory 1 --demand 1 --dll bridge.dll --dll leaf.dll mixed.exe
```

A plan with `mode=demand-delay` resolves **all** imports before execution.
A missing delay dependency fails admission even if no instruction would
call it. Supply every private DLL explicitly. One module can import from
the same DLL through both ordinary and delay tables. The [K9](TOS1-K9.md)
limits of four DLLs and 2,048 imports cover the combined acyclic graph.

The linker checks RVA-based descriptors, the terminating zero descriptor,
an initially empty module handle, and separate terminated lookup and
address tables. Initial delay addresses must point to file-backed local
executable code. Handles and delay address tables require writable,
non-executable backing. Their slots cannot alias other patches or the
metadata used to resolve them. Bound and unload tables, timestamps and
legacy VA descriptors fail closed.

The runner patches the guest handle with the provider's load address
(see [K14](TOS1-K14.md) for relocatable DLLs)
and resolves names or ordinals to guest code addresses. Clean refaults
reapply only the patches intersecting that page. Dirty restores keep
guest writes. Inputs stay open read-only and must remain stable. There
is no host DLL search, helper invocation, runtime loading or unloading.

LLD can generate a runtime function directory for its delay helper. A
delay image may carry up to 4,096 sorted, disjoint, file-backed code
ranges with bounded version-one unwind records. The loader checks header
and storage bounds only. It never interprets unwind operations, chains
records, dispatches exceptions or calls handlers.

`K9_LINK` counts all resolved imports. `K13_DELAY` separates ordinary and
delay imports and counts handle and delay table patches per page fill.
The mixed fixture matches the W13 inventory's virtual size and slot
counts. It uses 537 ordinary slots and 735 delay slots in the client,
plus one ordinary bridge-to-leaf import. It verifies the handle and calls
through both ends of the delay table before and after memory pressure.
Repeated symbols keep the provider small. These counts measure table
capacity. Win32, Electron, V8 and desktop startup require separate work.

## macOS

```rc
ryz plan --demand 1 Large.app
ryz open --memory 1 --demand 1 Large.app
```

The launcher accepts a thin executable, a canonical FAT32 or FAT64
container or a supported `.app` declaring either kind of executable.
Plans identify the additional routes as `demand-universal`, `demand-bundle`
and `demand-bundle-universal`. The runner independently selects the bundle
executable and AMD64 slice. Every file read stays inside that slice,
including clean refaults. A bundle grants no access to sibling files.

The selected image still has to pass [K3](TOS1-K3.md) admission. ARM64-only
images, dyld dependencies, frameworks, imported APIs, GUI, arguments and
input grants are unsupported here. Ordinary buffered launches keep their
4 MiB limit. A 1 MiB demand limit covers guest page payloads. Host memory
and interpreter metadata are accounted separately.

## Reproduction

On AMD64 Linux with GNU binutils, run the following from the repository
root. Set `LLD_LINK` to an absolute path if LLVM's `lld-link` is outside
PATH. Only the additional LLVM case requires this executable.

```sh
python3 -B -m unittest discover -s tests -p 'test_core_demand.py' -v
```

The LLVM test builds a delay-only console EXE and DLL with a trapping
helper. The mandatory generated cases include missing grants, duplicate
providers, malformed metadata, budget boundaries, slice truncation and
recovery. The host tests use a 192 MiB address-space ceiling and sparse
files with offsets above 4 GiB. U1 requires `K13_DELAY_OK` for the mixed
graph and `K13_BUNDLE_OK` for a FAT64 bundle under page pressure.
