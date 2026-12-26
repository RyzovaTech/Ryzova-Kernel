# TOS1-W14 · Calling a guest DLL from a Windows terminal program

The AMD64 interpreter can now execute functions from one explicitly supplied
PE32+ DLL. The test client calls Add by name and a second export by ordinal.
It checks both values, releases both references and confirms the module has
disappeared before writing `W14 DLL 42 73` to stdout. The second function
reads a constant from the DLL's own read-only section. A second implementation
is compiled from C with the Windows x64 calling convention and linked by GNU ld.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, GCC and GNU
binutils with i386pep support. The host tests use the same C loader, services
and interpreter as the native runner.

```sh
python3 -B -m unittest discover -s tests -p 'test_compact_windows_w14_tos1_dll.py' -v
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w14_dll import NAME, client, library, compiled_library, certificate, hashes
out = Path('artifacts/compact-windows/w14')
out.mkdir(parents=True, exist_ok=True)
for name, data in [('client.exe', client()), (NAME, library()),
                   ('cc.dll', compiled_library()), ('framed.exe', certificate(client()))]:
    (out/name).write_bytes(data)
print(hashes())
PY
```

Copy these files into a Ryzova terminal directory. The path following
`-dll` belongs to the launcher. The DLL's embedded basename is the guest
name, so either file can supply the same module.

```rc
ryz env windows
ryz run -stdio --memory 2 -a 7 -g 2:0x60 -g 4:0x720 -dll cwcalc14.dll -argv client.exe
ryz run -stdio --memory 2 -a 7 -g 2:0x60 -g 4:0x720 -dll cc.dll -argv client.exe
ryz run -stdio --memory 2 -a 7 -g 2:0x60 -g 4:0x720 -dll cwcalc14.dll -cert-table -argv framed.exe
```

For the source-built guest test, install QEMU, qemu-utils and mtools. Use
the pinned 9front 11952 AMD64 disk and its decompressed copy as in the
[workflow](../.github/workflows/compact-windows-tos1-w14.yml). Supply a new
output directory. Optionally set CW_CODE_EXE to the [W13](COMPACT-WINDOWS-TOS1-W13.md)
pinned Code.exe for the additional large-file refusal.

```sh
python3 -B tests/fixtures/windows_w14_tos1_guest.py 9front.qcow2.gz 9front.qcow2 /tmp/w14
```

The fixture installs the runtime and kernel, verifies the disk copy and
reboots. It checks the direct receipt, API counts, terminal output, negative
cases, input digests before and after, and an ordinary launch after failure.
On Windows x64, `python scripts/compact_windows_w14_dll.py` runs the original
generated pair in a temporary directory. CI compares its digests, output,
exit status and revision with the hosted and guest cases. The GNU-linked
variant is tested separately on Linux and Ryzova.

## Module policy

The launcher snapshots the DLL before execution and charges its mapped size
to the same guest budget as the EXE. The first successful load enables guest
memory access. GetModuleHandle borrows the handle. The last FreeLibrary
revokes reads and instruction fetches. The backing stays reserved for reuse
until process exit. Both modules share the same service permissions and CPU
budget. Only supply code trusted to use the application's grants.

| API | ID | Supported behavior |
| --- | --- | --- |
| GetModuleHandleA, GetProcAddress | 69, 70 | Live module, exact export name or low-word ordinal |
| LoadLibraryA, LoadLibraryW | 133, 134 | ASCII basename including .dll, case insensitive |
| LoadLibraryExA, LoadLibraryExW | 135, 136 | Null file handle and zero flags |
| FreeLibrary | 137 | Release one live reference |
| GetModuleHandleW | 138 | Borrow a handle or return the EXE base for NULL |

The new IDs require explicit grants in word 4 and a DLL binding. The sample
grants cover only its imports. Static import and trace defaults stay unchanged.
The guest never selects a host path. No system DLL lookup or native execution
is performed. The module must be an AMD64 console DLL with a zero entry
point, at a fixed preferred base of at least 1 MiB, below the application
address range with a guard page. Only read-only and read/execute sections
are accepted. The export directory must be read-only with at most 64 direct
functions and 64 sorted names. Forwarders, data exports, dependencies,
initializers, TLS and relocation directories are unsupported. A 20 or 24 byte
all-zero import terminator is allowed. The launcher rejects batch and display
mode with these switches. Automatic routing and the shared shell are unchanged.

## Certificate table

`-cert-table` requests one 8-byte-aligned WIN_CERTIFICATE at EOF, revision
0x0200, type 2 and one aligned length including padding from 16 to 65536 bytes.
This mode checks the original file offsets, rejects section overlap and retains
the record after the packed sections for revalidation. Only the headers and
sections are mapped. The 4 MiB cap includes the record. A 1 GiB sparse gap
can be skipped without allocating it. Use stable files during admission.

**No Authenticode verification is performed.** The contents are opaque and
confer no trust. The synthetic framed test uses dummy bytes. The ordinary
profile still refuses certificate tables. The pinned Windows VS Code desktop
image passes this narrow framing check but exceeds the data cap. It does
not start. Six more ordinary import names match the registry, which says
nothing about required flags, dependencies, GUI behavior or Electron support.
