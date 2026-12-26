# TOS1-L13 · Linux CPython at the Ryzova terminal

The direct Compact Linux jobs runner can start the same static AMD64
CPython 3.12.10 ELF used on Linux. A foreground session accepts Python
expressions. The example project imports a second source module, reads
its argument, writes Sinhala text as UTF-8, parses JSON with a float and
a large integer, checks the data and removes a temporary directory.

This work starts at main `8986c2252a8a592c55fc5f2522aeae8028522af3`.
It does not depend on the separate L12 demand scheduler PR. There are no
changes to Core, its launcher, the default shell, other runtimes or CI.

## Build and compare on Linux AMD64

Use a clean CPython checkout, Python 3.12 for the driver, GCC, GNU make,
binutils, Git and the existing pinned musl 1.2.6 fixture build. Run from
the Ryzova checkout. The output directory must be new.

```sh
export COMPACT_MUSL_DIR="$PWD/artifacts/musl-fixtures"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
work=$(mktemp -d)
git clone --depth 1 --single-branch --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
python3 scripts/compact_linux_l13.py "$work/cpython" "$work/out" --jobs 4
cat "$work/out/results.json"
sha256sum "$work/out/python" "$work/out/py.tar.gz"
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l13.py' -v
```

The driver checks CPython commit
`0cc81280367df838c4b199f8f0378837165071c2` and the musl archive digest.
It builds outside the checkout using upstream configure and make. A
compiler wrapper reports the musl multiarch triplet. A build-local
`Modules/Setup.local` selects static modules from the generated upstream
recipes. The driver copies the executable unchanged. It uses that build
to generate ordinary Python bytecode for the required standard library
modules. Dependencies and generated binaries stay outside the repository.
CPython configure warns that the musl target is outside its support tiers.

The script compares stdout against native Linux for the version, a
command and two project inputs (100 and 17). It also drives a three-prompt
console and requires rejection at the old instruction ceiling and failure
without the library mount. These host tests do not boot Ryzova. Run the
guest checks below separately. The regular Phase 9 tests use a compiled
musl ELF and assembly fixtures without downloading CPython.

Two clean local builds using GCC 14.2.0 produced the same 6,095,200-byte
executable and runtime archive. Compare each guest transfer to its own
host artifacts. Other toolchains can change the ELF or instruction counts.

```text
1ff1ef6016826bb0083ad3dbed41b5bc23c97b714b0a20b4d558a2ce5c8d8795  python
9ecfb3e2ebd899c2bc103e0227dbd03612c5f9c90b39e6cbcb84196072965235  py.tar.gz
```

## Ryzova terminal

Use the current source staging layout from `scripts/phase3-native-build.py`
with the Linux directory under `/sys/src/cmd/compact-linux` and the matching
headers in `/sys/include`. Copy the two artifacts into the guest's private
`/tmp` and check both hashes before extracting. The quotes around the
mount argument protect the equals sign from rc. The shell function below
is local to the test session.

```rc
cd /sys/src/cmd/compact-linux && mk -a install
cd /tmp
sha1sum -2 256 python py.tar.gz
tar xzf py.tar.gz
fn py13 { compact-linux --drive -r --large 134217728 -M 'r:/py=/tmp/py' /tmp/python $* }
py13 -V
py13 -c 'print(sum(i*i for i in range(101)))'
py13 -B /py/tos1_l13_demo.py 100
compact-linux --drive -r --console --large 134217728 -M 'r:/py=/tmp/py' /tmp/python -B
```

At the Python prompt, enter each line after the preceding prompt returns.

```python
x = 6
print(x * 7)
raise SystemExit(0)
```

The session prints `42` and returns to rc. The example uses the Linux
interpreter running inside the rebuilt Plan 9 user-space runtime. The
local guest used QEMU 10.0.13 TCG, two qemu64 vCPUs, 2048 MiB and an
isolated 9front 11952 overlay with the existing K1 kernel. Both ryzwork
and Compact Linux were rebuilt in the guest. No physical hardware test.

| Invocation | Observed result | Exit |
| --- | --- | --- |
| Version | Python 3.12.10 | 0 |
| Command | 338350 | 0 |
| Interactive | Three prompts, retained x, printed 42 | 0 |
| Two-module project | fib(100) = 354224848179261915075, sum = 338350, ratio = 1.25, Unicode round trip and cleanup | 0 |

The project takes about 128 million guest steps. Startup and imports can
take minutes under TCG. The 16 MiB arena peak measures the reservation,
not resident host memory. The second host input produced fib(17) = 1597.

## Runtime boundaries

- `--large N` opts into a job-wide limit of 1 to 134217728 steps and a
  guarded 512 KiB stack inside the existing 16 MiB arena. The regular
  `-b` ceiling remains 16777216 and the ordinary stack remains 64 KiB.
  Duplicate budgets, signs, overflow and mixed budgets are rejected.
- The file-backed static ELF path for executables over 4 MiB accepts a
  single read-only PT_TLS template within a readable PT_LOAD. It checks
  offsets, size, alignment and containment. Static musl initializes TLS
  using the guest program headers. Dynamic loaders stay excluded here.
  The default strict planner and the paged and demand planners retain
  their TLS policies.
- Guest instructions cover the scalar single-precision moves, arithmetic,
  conversions and comparisons exercised here, MINSD, PMAXUB, PADDD and
  PSUBD. STMXCSR reports the fixed masked nearest-even default. Sticky
  exception flags and LDMXCSR are unsupported. Large jobs can select
  masked x87 53-bit arithmetic with an extended exponent and one rounding
  step. This remains an AMD64 subset.
- Explicit read-only mounts under `--large` allow files up to 1 MiB with
  short reads up to 64 KiB. Writable files keep their 64 KiB cap. The
  4 MiB aggregate traffic budget, revocation and directory bounds remain.
  The project writes only in its private guest filesystem.
- `--console` is opt-in, foreground, cooked input through the existing
  terminal port. It waits for one byte only when a guest read blocks,
  leaving subsequent shell input untouched. It uses 24 rows, 80 columns
  and at most 65536 input events. There is no live resize, readline
  history or asynchronous host input while computing. Network grants and
  display mode cannot be combined with this blocking adapter.
- This verifies a custom static build of upstream CPython and a selected
  library set. Stock distribution interpreters, package installation,
  general native extensions, full standard library coverage, Python
  threads, subprocesses, TLS networking and arbitrary large applications
  remain unqualified. No change to the V1 acceptance plan.
