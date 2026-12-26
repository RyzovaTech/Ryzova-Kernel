# TOS1-L16 · Sparse Linux processes and CPython SQLite

This terminal-only increment builds on #257, #260 and #264. It adds a
separate Compact Linux jobs profile for AMD64. No boot, GUI, driver or
kernel changes are needed.

## Reproduce on Linux

Use a clean AMD64 build machine with Git, GCC, make, binutils, Python 3,
pip and a filesystem that supports executable files. The build host needs
the upstream sources. The guest uses only the listed local files.

```sh
set -e
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
python3 scripts/phase9_shell.py --fetch "$work/shell"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 -m pip install --no-deps --only-binary=:all: --target "$work/deps" packaging==26.4 pyhumps==3.8.0
python3 scripts/compact_linux_l16.py "$work/cpython" "$work/out" --jobs 4 \
    --packaging "$work/deps/packaging" --humps-root "$work/deps" \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --busybox "$work/shell/busybox"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l16/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so mmap.so zlib.so py wheels install.rc create.rc reload.rc
sha256sum "$work/payload.tar.gz" "$work/shell/busybox"
```

The driver checks the L15 inputs, zlib commit
`51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf`, the C and header digests
of the SQLite 3.46.1 amalgamation and the Phase 9 BusyBox digest. It builds
the unmodified CPython 3.12.10 sources with a selected module set and a
small library tree. The guest's musl 1.2.6 loader resolves the dependency
from upstream _sqlite3.so to libsqlite3.so. Native CPython modules are
individual ELF grants. This test does not install binary wheels.

The driver checks stdout, exit status and paging counters, then compares
the serialized databases byte for byte with independent Linux invocations
of the same interpreter and installed packages. No generated binaries
belong in the source tree. Run the independent sanitizer and installer
regressions without building CPython using

```sh
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l1[3456].py' -v
```

## Run on a Ryzova test terminal

Install the matching native Compact Linux build. Transfer the payload and
the separate pinned Linux BusyBox executable to a private, clean test
guest. Keep both immutable. Verify both digests against the build host.

```sh
cd /tmp
sha1sum -2 256 payload.tar.gz busybox
tar xzf payload.tar.gz
mkdir /tmp/store /tmp/data
rc /tmp/l16/install.rc
rc /tmp/l16/create.rc
rc /tmp/l16/reload.rc
sha1sum -2 256 /tmp/data/demo.db
```

Expected application output in addition to the runtime counters

```text
zlib 1.3.1
installed pyhumps==3.8.0 release-report==1.0 report-db==1.0
child exec OK
private mapping 448 MiB OK
SQLite 3.46.1 create 128 pageChecksum=24768
SQLite 3.46.1 reload 128 pageChecksum=24768
```

The create job checks private writes across fork, waits for the child to
exec BusyBox, inserts 128 rows in a transaction, rolls back a delete and
exports the database to a fresh file. A new process with read-only data
and package mounts deserializes the image. Both run PRAGMA integrity_check
and verify the aggregate. SQLite uses an in-memory database and temporary
storage with loadable SQL extensions disabled. Direct file-backed SQLite
locking, crash recovery, WAL and concurrent writers are untested.

## Bounds and failure behavior

* `--vm-fork STEPS` allows at most 536870912 guest steps. The optional
  `-B BYTES` lowers the 512 MiB address span per process, rounded down
  to a page. Three spans can be charged simultaneously, including an
  exec image under construction. At full size this reserves 1.5 GiB of
  virtual address space. Leave room for runtime and OS allocations.
  The old `--vm` profile retains its 256 MiB ceiling and rejects fork/exec.
* The interpreter snapshots initialized pages on fork. Cold pages keep
  their zero-fill or image source. Mapped shared files and shared anonymous
  pages use the existing coherence rules. This path has no write-fault
  copy-on-write optimization. An extra private fork or exec can fail with
  ENOMEM. A failed exec leaves the running image intact. Exec targets
  require explicit grants within the existing 4 MiB limit per grant.
* `arena_peak` counts charged bytes. `peak_pages` is the maximum number
  of initialized pages in any one address space. `copied_pages` counts
  pages copied by fork. Neither the peak nor the copy count measures host
  RSS. The 448 MiB test is sparse. Dense workloads need separate testing.
* The new installer entry point accepts a trusted offline lock and a root
  requirement. It validates SHA-256 and RECORD, then tries the highest
  compatible candidate first. Here release-report 2.0 needs an unavailable
  pyhumps version, so 1.0 wins. Use a fresh destination on an exclusive
  writable mount. The original two-argument installer keeps the stored
  wheel and exact pin policy.
* Up to eight locked py3-none-any candidates, 16 requirements per wheel,
  256 KiB per archive, 64 KiB per member and 512 KiB expanded per wheel
  are supported. Only numeric versions of up to three components and
  comma-separated comparisons are accepted. No index access, build hooks,
  extras, environment markers or full pip compatibility. Use trusted
  packages and an isolated guest. This is a bounded development runtime.
