# TOS1-W15 · Startup DLL imports in a Windows terminal program

A PE32+ console application can now call functions in up to four explicitly
supplied AMD64 guest DLLs through its ordinary import address table (IAT).
The loader resolves every import before the first EXE TLS callback or entry
instruction. The existing interpreter runs the DLL code with the application's
API grants, memory limits and instruction budget.

## Try the two clients

From the repository root on Linux x86-64, use Python 3.12, GCC and GNU
binutils with the i386pep emulation.

```sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w15_tos1_link.py -v
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w15_link import compiled, files, hashes
out = Path('artifacts/compact-windows/w15')
out.mkdir(parents=True, exist_ok=True)
inputs = files()
inputs['gcc.exe'], inputs['gcc.dll'] = compiled()
for name, data in inputs.items():
    (out/name).write_bytes(data)
print(hashes())
PY
```

Copy the five files into one Ryzova terminal directory and run the following
commands there.

```rc
ryz env windows
ryz run -stdio --memory 2 -a 7 -g 2:0x60 -g 4:0x220 -link cwcalc14.dll -link cwboost15.dll -argv client.exe
compact-windows -a 0 -link gcc.dll -argv gcc.exe
```

The first program writes `W15 LINK OK` and exits with code 0. Four calls
produce the letters in the middle. Add(19,57) returns 76, the first DLL's
ordinal 8 returns 73, Boost(26) returns 78 and the second DLL's ordinal 8
returns 75. The program checks that GetProcAddress resolves Boost to the
address already in the IAT and balances an extra LoadLibraryA reference.

The second program returns 102 from Add(Value(),29). Its direct receipt
includes `status=0 executed=1 exited=1 code=102`. GNU ld builds the DLL and
its import library, then links the C client against that library. Neither PE
file needs any post-link editing. The path `gcc.dll` grants the image whose
internal export name is `cwcalc14.dll`. No built-in service is needed.

## What the launcher grants

- Use `-link source` once per DLL before `-argv`. Each source is a trusted
  launcher choice. The guest cannot trigger a filesystem search. Every grant
  must satisfy a distinct import descriptor. Missing, unused, duplicate and
  overlapping modules fail admission. No implicit grants are made by `ryz open`.
  Automatic routing would require Core to pass explicit, approved sources and
  API masks through the shared launcher. The separate `--demand` path is unchanged.
- Embedded ASCII DLL basenames include the extension and ignore case. Export
  spelling is exact. The two-byte hint must be readable but cannot override
  spelling. PE32+ ordinal thunks require bit 63, zero bits 62 through 16 and
  an ordinal in the actual export range. Built-in imports still require names
  and the caller's API grants. A guest DLL cannot replace a built-in module.
- Only unbound tables are accepted. The lookup and address tables must agree
  before binding. An absent lookup table uses the IAT. Up to 16 descriptors
  and 256 slots are shared across all imports. The aggregate IAT is protected
  against writes. Guest targets contain virtual addresses in executable
  sections. A second parse at startup rebuilds the targets from the snapshots.
- Each linked DLL retains one reference for the process lifetime. A borrowed
  GetModuleHandle reference cannot be freed. Extra LoadLibrary references can
  be released. The separate W14 `-dll` mode still permits final unload.
  Combining `-link` with `-dll`, trace, batch or display mode is rejected.
- Allow only trusted libraries. Code in a DLL can use the same grants as
  the EXE. The W14 profile requires fixed, disjoint images below the EXE,
  a guard below the EXE, read-only or read/execute sections, a zero entry
  point and at most 64 direct functions and 64 sorted export names per DLL.
  No DLL dependencies, forwarders, data exports, DLL TLS, DllMain, DLL
  relocations, delay imports or host library execution are supported.
- The 4 MiB file limit applies to each DLL. EXE prefix, `-sections` and
  `-cert-table` reads retain their existing bounds. Certificate framing
  provides no authentication. The guest budget charges all mapped images,
  stack, guard and heap together, subject to the 64 MiB ceiling. Temporary
  file snapshots and runtime metadata consume additional host memory.

## Independent checks

Run `python scripts/compact_windows_w15_link.py` on Windows x64 for the
three-file reference. The W15 workflow compares the revision, SHA-256 of
each generated file, stdout and exit code, then runs ASan and UBSan and
reboots the source-built pc64 guest. The GNU-linked C pair is a separate
interpreter test. These small programs do not establish support for VS Code,
Electron, general Windows applications, ARM64 or physical hardware.

For a local guest run, install QEMU x86, qemu-utils and mtools. Use a fresh
output directory and the pinned 9front bootstrap below. Serial logs and
the generated rc script are retained in the output directory.

```sh
curl -fSL https://build.9front.org/release/9front-11952.amd64.qcow2.gz -o 9front.qcow2.gz
echo '3c1b57c4b609525e76cb0abac48bc657f71187fd3506674dba4e49b42141729c  9front.qcow2.gz' | sha256sum -c -
gzip -dc 9front.qcow2.gz > 9front.qcow2
python3 -B tests/fixtures/windows_w15_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w15-guest
```

Expect two direct runs, two terminal runs, nine deliberate refusals and a
successful ordinary `ryz open` control. The test verifies the installed
runtime hash after reboot and checks every input hash before and after use.
