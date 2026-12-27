# TOS1-L15 · Demand-paged Linux Python applications

This increment builds on #257 and #260. Use the direct Compact Linux
terminal runner on AMD64. No GUI or boot changes are required.

## Reproduce the Linux comparison

Use a clean, trusted GCC, make, Git, binutils and Python build environment.
The host fetches build inputs. The installer running inside Compact Linux
only reads local wheels. The test suite can also run without CPython.

```sh
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --single-branch --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
python3 -m pip install --no-deps --only-binary=:all: --target "$work/deps" packaging==26.4 pyhumps==3.8.0
python3 scripts/compact_linux_l15.py "$work/cpython" "$work/out" --jobs 4 \
    --packaging "$work/deps/packaging" --humps-root "$work/deps"
cat "$work/out/results.json"
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l1[345].py' -v
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    -C "$work/out" -czf "$work/payload.tar.gz" python ld.so _l15.so libmetrics.so py wheels
```

The driver checks CPython commit
`0cc81280367df838c4b199f8f0378837165071c2`, the musl 1.2.6 archive,
two packaging sources and the pyhumps package and metadata. It links the
upstream CPython objects as a non-PIE Linux executable with PT_INTERP,
dynamic musl and exported CPython symbols. The module selection and
library subset are specific to this build. The executable and two test
libraries come from the build directory. No generated ELF is committed.

The driver runs the installer under Compact, then gives a fresh Python
process read-only access to the result. The standard importlib extension
loader opens a Linux C extension, calls PyInit__l15 and resolves a
DT_NEEDED dependency on libmetrics.so through the guest musl loader.
Linux runs the same binaries and installed files for the reference.
The driver also checks the missing dependency and 64 MiB failure cases.

## Run at a Ryzova test terminal

Build and install the current Compact Linux runtime with the repository's
normal native build. On a clean test guest copy the above payload to
`/tmp/payload.tar.gz`, verify the transfer and use these rc commands.
Keep the inputs immutable and give the installer a fresh, private store.

```sh
cd /tmp
tar xzf payload.tar.gz
mkdir /tmp/store
compact-linux --drive -r --vm 536870912 -M 'r:/py=/tmp/py' -x '/lib/ld-musl-x86_64.so.1=/tmp/ld.so' -M 'r:/wheels=/tmp/wheels' -M 'rw:/store=/tmp/store' /tmp/python -B /py/install.py /wheels/lock.txt /store/site
compact-linux --drive -r --vm 536870912 -M 'r:/py=/tmp/py' -x '/lib/ld-musl-x86_64.so.1=/tmp/ld.so' -x '/lib/libmetrics.so=/tmp/libmetrics.so' -x '/lib/_l15.so=/tmp/_l15.so' -M 'r:/store=/tmp/store' /tmp/python -B /py/project.py /store/site /lib/_l15.so sparse
compact-linux --drive -r --vm 536870912 -M 'r:/py=/tmp/py' -x '/lib/ld-musl-x86_64.so.1=/tmp/ld.so' -x '/lib/libmetrics.so=/tmp/libmetrics.so' -x '/lib/_l15.so=/tmp/_l15.so' -M 'r:/store=/tmp/store' /tmp/python -B /py/project.py /store/site /lib/_l15.so dense
```

Expected application output across the three successful jobs

```text
installed pyhumps==3.8.0 release-report==1.0
CPython 3.12.10 _l15 sparse
pageChecksum=12881
CPython 3.12.10 _l15 dense
pageChecksum=3668006
```

The shared library grows an 8 MiB mapping to 224 MiB, verifies sentinels
and zero fill, writes once per MiB or once per 4 KiB, sums the values,
discards pages with MADV_DONTNEED, checks zeroes and unmaps. The installed
release-report wheel calls pyhumps to format the output key. This tests
the imports and memory contents independently of runtime counters.

## Test sparse reclamation independently

Build the small freestanding neighbor test with the same host flags as
the suite. Transfer the result to a test guest as `/tmp/vm2`.

```sh
cc -O1 -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
   -fcf-protection=none -fno-pie -fno-tree-vectorize -mno-sse -mno-mmx -nostdlib \
   -static -no-pie -Wl,--build-id=none tests/fixtures/compact_process_start.S \
   tests/fixtures/tos1_l15_vm.c -o "$work/vm2"
```

Run `compact-linux --drive -r --vm 536870912 /tmp/vm2 s` at the terminal.
Expect exit 0. The fixture checks four live pages immediately above the
old mapping after a sparse relocation, discard and unmap. The companion
host test also records the exact ranges given to the discard callback,
so a broad release across untouched pages fails even on hosts where the
neighbor survives.

## Memory and compatibility boundaries

- `--vm STEPS` selects a single contiguous guest reservation of up to
  268435456 bytes. The optional runner `-B BYTES` lowers the cap, rounded
  down to whole pages. It covers code, stack, interpreter and mappings.
  The Python `-B` after the executable suppresses bytecode writes.
  The instruction limit is 536870912. Other profiles retain their ceilings.
- Mappings store permissions and page provenance separately. Checked fetch,
  read and write paths populate 4 KiB pages. Large main executables use
  positional reads on a held descriptor. Keep that file unchanged.
  Program headers and PT_INTERP must fit in the first 4096 bytes for
  files over 4 MiB. Smaller inputs and explicit library grants are buffered,
  with a 4 MiB limit per grant. The loader performs relocations in the guest.
- `span` and `arena_peak` describe reservation. `mapped_peak` counts
  mapped bytes. `peak_pages` measures initialized guest pages, including
  the initial stack. `file_bytes` counts main-image fault reads, excluding
  the header window and grants. `discarded` counts invalidated live pages.
  The runner aligns the reservation to page boundaries and only requests
  host discard for consecutive initialized pages. Release is best effort.
  Sparse moves skip every unpopulated gap. These counters
  do not measure host RSS. There is no swap or automatic pressure eviction.
- This profile supports shared-address-space threads through the jobs
  scheduler. Separate fork, vfork and exec return EOPNOTSUPP. Use the L14
  profile for its bounded child-process workload. No general glibc, distro
  Python, third-party native wheel, interactive REPL or hardware claim.
- The installer supports trusted SHA-256 locked, uncompressed
  `py3-none-any` wheels with numeric versions, exact dependency pins,
  simple numeric Python constraints and verified RECORD entries. It
  accepts up to 8 wheels of 256 KiB each, 96 members per wheel, 64 KiB
  per member and 128 files total. It stages into a sibling directory
  and publishes to a new destination on an exclusively held mount.
  Supply the lock through a trusted channel. No network resolver, pip,
  source builds, install hooks or native wheel extraction. Native code
  needs explicit executable grants and a compatible ABI.
