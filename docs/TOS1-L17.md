# TOS1-L17 · Private fork snapshots and a file-backed Python CLI

L17 builds on #257, #260, #264 and #266 inside the AMD64 Compact Linux
terminal runtime. The default profile, the 256 MiB single-space VM and
the 512 MiB eager-fork profile keep their existing limits.

## Run the focused tests

```sh
python3 tests/test_phase9_tos1_l17.py -v
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l1[34567].py' -v
```

The L17 cases use GCC, ASan and UBSan. They exercise first-write isolation,
large cold ELF/BSS ranges, file mirrors, failed exec, nested fork, peer
exit and slot reuse, cross-page protection, discard, replacement and moving
mappings. They also check that the report launcher has no write grants.
The larger comparison below is separate from these tests.

## Rebuild and compare with Linux

Use an AMD64 Linux build host with GCC, binutils, make, Git, Python with
sqlite3 and pip. Start in the repository root. Network access is needed
on the build host to fetch the upstream inputs.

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
python3 scripts/compact_linux_l17.py "$work/cpython" "$work/out" --jobs 4 \
    --packaging "$work/deps/packaging" --humps-root "$work/deps" \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --busybox "$work/shell/busybox"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l17/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so array.so mmap.so zlib.so py wheels install.rc import.rc report.rc
sha256sum "$work/payload.tar.gz" "$work/shell/busybox"
```

The driver reuses the source and digest checks from [L16](TOS1-L16.md).
It builds an upstream Linux CPython 3.12.10 executable, a selected library
tree including argparse and gettext, and an additional native array
extension. The import command reads CSV, takes a private snapshot, runs
a granted BusyBox child and commits orders via SQLite 3.46.1. It deletes
the rows and rolls back that deletion. A second process reads the file
with SQLite in read-only mode. The Python array sum and SQL sum must agree.

The driver compares stdout and database bytes with independent Linux
executions of the same ELF files, checks a stable digest after reporting,
then uses the build host's sqlite3 module to verify every row. It records
counters and digests in results.json. Do not commit build products.

## Reproduce at a Ryzova terminal

Install the matching native Compact Linux runner. Transfer the payload
and pinned BusyBox to an isolated guest with fresh, private directories.
Verify the hashes against the build host before extraction.

```sh
cd /tmp
sha1sum -2 256 payload.tar.gz busybox
tar xzf payload.tar.gz
mkdir /tmp/store /tmp/data
rc /tmp/l17/install.rc
rc /tmp/l17/import.rc
sha1sum -2 256 /tmp/data/orders.db
rc /tmp/l17/report.rc
sha1sum -2 256 /tmp/data/orders.db
```

Expected application lines, in addition to successful runtime counters

```text
zlib 1.3.1
installed pyhumps==3.8.0 release-report==1.0 report-db==1.0
child exec OK
896 MiB snapshot OK
SQLite 3.46.1 rw 256 pageChecksum=98688
SQLite 3.46.1 ro 256 pageChecksum=98688
```

The example takes a new file only. Run install and import once per fresh
store and data directory. Report can be repeated. The CSV contains two
integers per row, order ID and amount, without a header. The CLI accepts
a different CSV path through --import-csv within an explicitly granted
mount. The automatic reference checks assume the supplied dataset.

### Storage limits

The CLI opens a real SQLite file using the upstream unix-none VFS on a
private directory with one process at a time. Native mounts have no POSIX
advisory lock or fsync guarantee. It uses an in-memory rollback journal and
synchronous=OFF. A clean close and reopen is tested. Do not use this
configuration for concurrent writers or valuable data. A failed import
can leave a file behind. Power-loss durability, recovery, WAL, network
filesystems and persistence across an OS reboot are outside this test.
The demonstration uses /tmp. Use only trusted code and inputs.

### Memory model and counters

- Select `--vm-cow STEPS` explicitly, up to 536870912 steps. The default
  address span is 1 GiB per process. Use `-B BYTES` to lower it to a
  page-aligned value. Up to three spans, including exec staging, can be
  charged simultaneously. At the maximum this is 3 GiB of virtual address
  reservations in the runner. Dense private writes can exhaust physical
  memory. The Python workload touches 32 MiB densely and the far endpoint
  of a sparse 896 MiB mapping.
- During fork each populated private page retains one owner. A borrower
  refers directly to that owner's slot at the same page offset. The jobs
  scheduler serializes these operations. Single-page CPU reads can use
  the owner's bytes after checking guest permissions. A borrower writing
  a page gets a private copy. An owner writing a shared page first moves
  its old contents to one borrower and redirects any remaining readers.
- Cold ELF and anonymous pages retain their original backing. Shared file
  mirrors keep the existing refresh and commit protocol. CLONE_VM tasks
  share the same space. Exec prepares an independent space before release.
  Owner exit, exec, discard and relocation preserve surviving borrowers.
- `copied_pages` counts eager copies at fork, including initialized file
  mirrors. `shared_pages` counts loans issued. `write_copies` counts first
  write splits. `read_copies` counts local copies for contiguous pointers
  or moving a borrowed page. `handoffs` counts owner transfers during
  release or remapping. The interpreter implements these transitions in
  software. Counters describe guest page operations, not host RSS.
