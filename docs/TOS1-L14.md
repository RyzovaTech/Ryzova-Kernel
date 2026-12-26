# TOS1-L14 · Python jobs at the Ryzova terminal

This increment builds on the L13 interpreter work in #257. The direct
`compact-linux` runtime runs a Linux AMD64 CPython process with three
Python worker threads, a Queue, CSV release records, a version parser,
a private JSON file and a separately granted BusyBox child. The child
transforms a summary through two pipes. The application also touches and
releases two consecutive 20 MiB bytearrays. It checks that reused storage
reads as zero. Passing no child path runs the Python-only workload.

## Rebuild on Linux AMD64

Use GCC, Git, binutils, make and Python 3.12 with pip. Use a fresh
directory outside the CPython source tree. These commands use the Phase 9
musl and BusyBox fixture builders. A preexisting pinned fixture is fine.

```sh
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
python3 scripts/phase9_shell.py --fetch "$work/shell"
git clone --depth 1 --single-branch --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
python3 -m pip install --no-deps --only-binary=:all: --target "$work/deps" packaging==26.4
python3 scripts/compact_linux_l14.py "$work/cpython" "$work/out" --jobs 4 \
    --packaging "$work/deps/packaging" --busybox "$work/shell/busybox"
cat "$work/out/results.json"
sha256sum "$work/out/python" "$work/out/py.tar.gz" "$work/shell/busybox"
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l1[34].py' -v
```

The driver uses upstream CPython commit
`0cc81280367df838c4b199f8f0378837165071c2` with a build-local static
module selection and musl 1.2.6. It checks the two packaging 26.4 sources
before importing them in an isolated build, compiles the selected library
with that interpreter and normalizes the archive. It compares stdout
from Linux with the C runtime on Linux and checks the absent grant case.
The runner uses emulated thread, exec and pipe operations throughout.
The driver leaves guest verification to the separate boot below.

GCC 14.2 reference hashes from two local builds

| File | SHA-256 |
| --- | --- |
| Linux CPython, 6,318,128 bytes | `37d0149a0ddceffa3e96e2299a2774ef97df2291c32fae658fb8d724b6b8081f` |
| py.tar.gz, 57 bytecode files plus source fixtures and os.py | `98e6b8ba1305917984ac53678c798446487978841eaef4ed66941eea11976744` |
| Phase 9 BusyBox 1.35.0 | `6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348` |

Toolchain or configuration changes can affect the ELF hash. The branch
contains no vendored interpreter, BusyBox, third-party sources or bytecode.
Keep the upstream notices with any separately distributed software.

## Run in a fresh Ryzova AMD64 guest

Use the source layout and terminal environment in [L13](TOS1-L13.md).
Build `/sys/src/cmd/ryzwork` and `/sys/src/cmd/compact-linux` with
`mk -a install`. Copy the three files above to /tmp. Verify the hashes
before extraction. Run the following in rc.

```sh
. /rc/lib/ryz-env
cd /tmp
sha1sum -2 256 python py.tar.gz busybox
tar xzf py.tar.gz
compact-linux --drive -r --app 536870912 -M 'r:/py=/tmp/py' -x '/bin/busybox=/tmp/busybox' /tmp/python -B /py/tos1_l14_project.py /bin/busybox
```

Expected application output

```text
CPython 3.12.10 workers 3 rows 128
release 1.0rc11 totals 312 888 912
buffer 0 20971520 14
buffer 1 20971520 14
RELEASE 2.0RC1 2024-02-29 TOTAL 2112
```

A local QEMU TCG boot with a Ryzova K1 kernel, 9front 11952 AMD64,
2 virtual CPUs and 2048 MiB returned status 0, exit 0. The jobs log
counted four task creations including the threads, one exec, four peak
tasks and 74 pipe bytes. Mapped peak was 33,837,056 bytes and cumulative
unmaps were 48,865,280 bytes. Hash randomization and scheduling can change
the counts. This run does not establish physical hardware compatibility.

## Limits and behavior

- `--app N` accepts 1 through 536870912 instructions per job. It is
  exclusive with `-b` and `--large`. Their ceilings remain unchanged.
  The application stack is 512 KiB. Use trusted local programs only.
- The default arena span is 48 MiB. With `-B bytes` the runner takes
  one third of the aggregate budget, rounds down to a page and clamps to
  16 through 48 MiB. The aggregate limit still applies to every allocation,
  including fork and atomic exec staging. A budget below 16 MiB cannot
  start the job. The maximum aggregate reservation remains 144 MiB.
- The contiguous arena is reserved up front. Mapping counts reflect live
  guest pages in one address space. The high water mark is the largest
  single address space observed. Unmaps count removed mappings across the
  job, including relocations. Neither counter measures host RSS or physical
  pages returned to the OS. Shared threads use one mapping count. Fork
  copies it. Exec recounts from the new image. A descending free run scan
  selects a gap. Address limit checks account for replacement mappings.
- Only read-only app mounts allow up to 128 entries per directory. Writable
  and ordinary directories retain 32. A partial directory read advances the
  cursor before reporting overflow. Existing file and traffic caps remain.
  A large initial file can use explicit, separately buffered child grants
  of at most 4 MiB each. The CLI rejects an implicit alias to that file.
- The register interpreter can continue through checked stack operations,
  direct transfers and full-width memory moves within a live page. The
  current budget, data permissions and last instruction address are
  preserved. File bindings, pagers and edge cases retain existing paths.
  The tests compare every stop in a short program with the older decoder.
- The job scheduler is cooperative. This exercise does not establish
  CPU-parallel Python, general subprocess compatibility, a distribution
  Python install, arbitrary pip packages, shared extension modules or GUI
  support. Only the version component of packaging and its package
  initializer ship in the selected library. Core and the shell are unchanged.

## Repeat the host timing comparison

```sh
python3 scripts/compact_linux_l13.py "$work/cpython" "$work/l13" --jobs 4
python3 scripts/compact_linux_l14_bench.py "$work/l13" "$work/out"
```

Use the L13 checkout at `2f6556cd1ffd863ca07192fc6addca3b291162f1` for
the first command to compare revisions. Running both commands on this
branch compares modes. Both runners use the identical L13 ELF, module tree,
demo argument 100, 16 MiB span, 48 MiB aggregate budget and instruction
limit. The benchmark discards a warm-up pair and reverses the order each
round. The local five-sample medians were 3.426 s for L13 and 3.060 s for
L14. This 10.68% elapsed time reduction applies to this host workload only.
