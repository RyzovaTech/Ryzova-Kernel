# TOS1-W20 · Windows ripgrep in the Ryzova terminal

The installed AMD64 Compact Windows interpreter can run the x64 `rg.exe`
from the Windows ZIP of VS Code 1.151.1. This milestone exercises the
standalone search tool. The desktop editor, Electron, V8, extensions,
workspace traversal and GPU services remain unqualified.

## Run in pc64

Put the verified binary and an input file in a writable test directory.
Choose a new scratch filename. The interpreter refuses to replace a file.

```sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -argv rg.exe --version
ryz run -scale -cli -stdin -stdio -b 16777216 -swap private -argv rg.exe -n -F abc - <literal.in
```

For input lines `abc`, `def`, `abc`, the second command prints `1:abc` and
`3:abc`. The terminal opens the input. The program sees a standard handle.
Omit `-stdio` for a separate callback, heap, I/O and pager receipt on stderr.
With `-stdio`, a nonzero guest exit becomes a Plan 9 failure status containing
the numeric guest code. An interpreter failure discards buffered guest
output and reports the reason. Normal `ryz open` and existing launch profiles
are unchanged.

## What runs

- The generated include embeds the current Core K10 PE reader used by W14.
  This keeps Windows-only guest archives self-contained. The source
  equality test checks both K10 headers on regeneration. The W15 pager
  brings file-backed code and data into 64 frames of 4 KiB. The W16 TEB
  and PEB prefix are supplemented by process parameters, the Windows
  command line and one static TLS template. Up to eight validated process
  attach callbacks run before entry. The image uses its preferred base.
- The CPU interpreter adds a virtual CPUID baseline and selected bit scans,
  double shifts, locked memory operations, string and SSE/SSE2 operations
  only for paged CLI execution. Unsupported instructions stop execution.
  SIMD feature bits are not a guarantee of complete ISA coverage.
- Named imports use checked tokens. Unimplemented imports can be present,
  but calling one traps and reports the module and export. No host DLL
  or guest machine code is loaded natively. An import count measures slots,
  not the number of implemented services. The startup services include
  a bounded process heap, UTF conversion, virtual process identity, TLS,
  single-thread FLS and critical sections, standard handles and synchronous
  Win32 and NT stream operations. ProcessPrng can consume up to 4 KiB
  from the system random device. Time queries use the system clock.
- A virtual C drive root and empty environment isolate launch strings.
  The runtime gives no general file access, child processes, network,
  UI or shared pipes to this profile. There is no SEH dispatch, thread
  creation, FLS destructor execution, delay loading, JIT or general DLL
  loading here. Certificate framing is checked without authenticating a
  signature. Debug, exception, relocation and load configuration records
  do not enable unwind, rebasing or control-flow protection services.

## Limits

`-cli` must immediately follow `-scale`. This explicit service profile
cannot be combined with inspection, pipe or display options. The existing
API masks still restrict the corresponding standard handle operations.
CLI-specific services are enabled by `-cli` itself.

| Resource | Bound |
| --- | --- |
| Guest instructions | 262,144 by default, 16,777,216 maximum |
| Input | Requires `-stdin`, 64 KiB plus one EOF probe, 8 KiB per read |
| Output | 128 KiB per channel, buffered until successful interpretation |
| Command | 128 words including the executable, 1,024 UTF-16 units including terminator |
| Heap | 8,192 live blocks, 4 MiB live and 32 MiB cumulative allocation work |
| Static TLS | 4 KiB including zero fill |
| Dirty backing | Up to 8 MiB through the existing exclusive `-swap` path |

## Reproduce

From the checkout root on Linux with Python 3, GCC, curl and unzip, run
the offline tests, regenerate only if the Foundations sources change,
then fetch the pinned Microsoft ZIP. The probe checks the archive and
member lengths and SHA-256 before launching. No upstream executable is
committed or included in CI artifacts.

```sh
python3 -B scripts/compact_windows_foundations.py --replay
python3 -B -m unittest discover -s tests -p test_compact_windows_w20_cli.py -v
curl -fsSL --retry 3 "$(python3 scripts/compact_windows_w13_vscode.py --url)" -o release.zip
python3 -B scripts/compact_windows_w20_rg.py --archive release.zip > hosted.json
unzip -p release.zip '*@vscode/ripgrep-universal/bin/win32-x64/rg.exe' > rg.exe
```

On x64 Windows with the same archive and revision, run the following in
Git Bash. Copy only the JSON receipt to the Linux checkout. CI also checks
that the source revision in the receipt matches the job.

```sh
python scripts/compact_windows_w20_rg.py --archive release.zip --windows > reference.json
```

On Linux, compare the thirteen input, output, error and status cases and
the first version line. CPU-specific version lines can differ. The host
also checks the 74,445-byte help output against a regression digest.
For the guest, install QEMU x86, qemu-utils and mtools and use the pinned
W6 disk. Use a new output directory on every run.

```sh
python3 -B scripts/compact_windows_w20_rg.py --exe rg.exe --reference reference.json
curl -fsSL --retry 3 https://build.9front.org/release/9front-11952.amd64.qcow2.gz -o 9front.qcow2.gz
echo '3c1b57c4b609525e76cb0abac48bc657f71187fd3506674dba4e49b42141729c  9front.qcow2.gz' | sha256sum -c -
gzip -dc 9front.qcow2.gz > 9front.qcow2
CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w20_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w20-out
```

The guest fixture builds the installed runtime, ryzwork and pc64, reboots,
checks the installed digest, runs the version directly and launches
searches through `ryz run`. It checks the same stream digests and statuses,
including a successful 64 KiB search. It then tests rejection of oversized
input, a budget stop, a missing stdin grant and default profile refusal.
Finally it verifies scratch cleanup, ordinary terminal recovery and an
unchanged executable.
