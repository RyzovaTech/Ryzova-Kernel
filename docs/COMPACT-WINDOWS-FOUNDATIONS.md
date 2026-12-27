# Compact Windows W14–W19 on Ryzova pc64

The `-scale` option runs fixed-base AMD64 PE32+ applications in the existing
Compact Windows interpreter. It connects code in
`ryzova-foundations/compact-win-scale` to the installed `compact-windows`
program. It leaves normal `ryz open`, the W14 `-dll` and W15 `-link` profiles,
and the Core `--demand` path intact. These profiles cannot be combined on one
launch. The terminal remains the default.

## Run the examples

In a test guest built below, use the directory `/usr/glenda/scale`. The
fixture stage already runs the commands and checks the results. To repeat
them in the guest shell, use a fresh scratch filename each time.

```sh
cd /usr/glenda/scale
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -inspect -argv paged.exe
ryz run -scale -a 0x80000c07 -A 7 -pipe -stdio -argv control.exe
ryz run -scale -a 0x80000c07 -A 7 -pipe -surface -swap private.swap -argv paged.exe
ryzgui capture /amd64/bin/compact-windows -G -scale -surface -a 0 -argv drawing.exe </dev/null >frame.ppm
sha1sum -2 256 frame.ppm
```

The control and paged clients each write `W19 SCALE OK` and a newline.
The paged client checks the GS-based PEB pointer, a delay-loaded TLS
read twice, sparse and compressed restores, a Sinhala WM_CHAR (U+0D85)
and a pixel readback. It sends its result through the pipe. The diagnostic
records a single lazy binding, 64 peak frames, nonzero restores and 13 pipe
bytes. The file spans 5,246,976 bytes and describes a 268,763,136-byte image.
A separate GNU-linked C program reads a volatile byte beyond 5 MiB and
returns 42. Changing that byte changes its return value to 52.

The GUI program calls GetDC, SetPixel 15,360 times and ReleaseDC. The
existing Ryzova renderer converts its 160 × 96 surface to a 480 × 288 P6
image. The expected SHA-256 of the entire PPM is
`b2460ecedc74f8db74887129ca92b0f787f4c8ea5f22c39b7a746a2949c09bf5`.
The guest compares this against an independently encoded RGB reference.
Without the explicit GUI channel the GUI-subsystem EXE fails before entry.

## Runtime boundaries

- Put `-scale` first, or immediately after the launcher's `-G`. End the
  options with `-argv EXE`. There are no guest arguments in this profile.
  `-inspect` performs W14 metadata inventory only. It reports normal and
  delay slot counts, never authenticates a certificate and executes zero
  instructions. Successful inventory does not imply an image can run.
- Execution requires readable, disjoint sections with 4 KiB alignment,
  no writable executable pages, headers up to 4 KiB and file-backed code.
  This profile accepts only import, IAT and simple RVA delay directories.
  Named, unbound imports are limited to 64 tables and 1,024 total slots.
  Delay slots are checked against grants before entry and resolved to
  interpreter tokens on first call. No host code pointer enters the guest.
  Relocations, static TLS directories, exception metadata, arbitrary DLLs
  and delay helpers requiring a module handle are outside this profile.
- W15 backs the interpreter's page transfers with at most 64 resident
  4 KiB **image** frames. This count excludes stack, metadata, graphics
  and interpreter state. Metadata for evicted dirty pages is bounded at
  4,096 records. The pager stops on exhaustion. `-swap PATH` permits at most
  8 MiB of spills into a newly created, owner-only scratch file removed on
  close. Choose a trusted private directory. Existing files are refused.
  Use a stable local input throughout execution because clean pages may
  be reread. The 32-bit PE SizeOfImage field still limits a single image.
- `-b N` sets a nonzero budget up to 262,144 interpreter steps, including
  service dispatch. `-stdio` suppresses successful diagnostics. Guest
  stdout and stderr are buffered until successful completion. A nonzero
  guest exit is reported as a failed command by the native shell.
- The two API words `-a` and `-A` use the IDs in `api.h`. The only KERNEL32
  bindings are GetStdHandle for output, WriteFile, ExitProcess,
  GetLastError, SetLastError, TlsAlloc, TlsFree, TlsGetValue, TlsSetValue,
  ReadFile and CloseHandle, plus CreatePipe under `-pipe`. The default words
  are CW_LEGACY_APIS and zero. W16 supplies the guest TEB, PEB and 64
  dynamic TLS slots for one thread. Page access checks protect the
  environment and IAT. The host trampoline is excluded.
- `-pipe` grants one job-local W17 anonymous pipe, with a 256-byte pending
  limit. Reads, writes and close also require their mask bits. Empty reads,
  invalid handles and overlapping asynchronous I/O are refused. Neither
  shared memory nor child processes are exposed.
- `-surface` grants one private W18 surface, one device context at a time,
  USER32 GetDesktopWindow, GetDC, ReleaseDC, PostMessageW, PeekMessageW
  and GDI32 SetPixel and GetPixel. Post accepts WM_CHAR and WM_PAINT.
  Peek requires PM_REMOVE without filters. A console client can work
  offscreen. Only a launcher-supplied display channel can present changed
  pixels on ReleaseDC. The channel can send a close or key event back.
  This is a restricted software surface without a full desktop or GPU.

## Reproduce from the repository root

On x86-64 Linux use Python 3, GCC with ASan and UBSan, and GNU ld with
`i386pep`. The first command checks the checked-in portable source against
the original modules, builds the W14–W18 tests in a temporary directory
and gives fresh JSON to the original W19 qualification script. The copy
uses private temporary paths for test files. W19 checks five gates and
recompiles five objects twice. The host tests and the guest checks cover
different execution environments.

```sh
python3 -B scripts/compact_windows_foundations.py --replay
python3 -B -m unittest discover -s tests -p test_compact_windows_w19_scale.py -v
python3 -B -m unittest discover -s tests -p 'test_compact_windows*.py'
```

The isolated pc64 build archive includes only the Compact Windows sources
for this component. Run `python3 scripts/compact_windows_foundations.py --generate`
after reviewing changes to upstream foundations. It copies W14, W15 and
W18 implementation bodies, the W16 environment and TLS routines, and W17
pipe and owner checks. It omits POSIX-only headers, unsupported host
services and the host ABI trampoline. Verify the resulting diff and replay.
No generated binary or precomputed qualification result is required.

For the guest use QEMU x86 TCG, qemu-img, mtools and the pinned W6
bootstrap. Use a new output directory. The harness builds the runtime,
ryzwork and pc64 kernel from the checkout, verifies the installed kernel,
reboots, rebuilds libdraw against the checkout headers, builds ryzgui and checks serial receipts,
file digests, expected refusals, scratch cleanup and ordinary launch recovery.

```sh
curl -fSL https://build.9front.org/release/9front-11952.amd64.qcow2.gz -o 9front.qcow2.gz
echo '3c1b57c4b609525e76cb0abac48bc657f71187fd3506674dba4e49b42141729c  9front.qcow2.gz' | sha256sum -c -
gzip -dc 9front.qcow2.gz > 9front.qcow2
python3 -B tests/fixtures/windows_w19_scale_guest.py 9front.qcow2.gz 9front.qcow2 /tmp/w19-pc64
```

Optionally set `CW_CODE_EXE` to the local W13-pinned Code.exe 1.151.1.
The guest must report 537 normal and 735 delay slots, then refuse
execution at step zero. The proprietary executable stays outside Git.

On Windows x64, `python scripts/compact_windows_scale.py` runs only the
portable control. The dedicated GitHub workflow compares its revision,
hash, exit and output with Linux and runs the pc64 suite. The extended
client and drawing fixture target the restricted Ryzova surface.

The original W19 gate describes standalone foundations. Its open items
remain separate from the pc64 evidence here. There is no qualification
for general Win32 apps, VS Code, Electron, V8, multiprocess rendering,
a 100 GiB workspace, physical NVMe, hardware graphics or ARM64.
