# TOS1 L23 — scheduled wholesale transactions on large SQLite volumes

This extends L22 in the Compact Linux terminal runtime. It uses the same
upstream AMD64 CPython 3.12.10 ELF, selected standard library modules,
musl 1.2.6 and dynamically loaded SQLite 3.46.1. All order processing,
payments, checkpoint requests and reports run inside the guest job.
The initial settled invoice archive is generated offline.

## Terminal use

Run only on a disposable guest with the L23 launcher and an explicitly
labelled v3 disk. Install the application under /usr/glenda/l23.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
rc l23/office.rc dispatch 32
rc l23/office.rc dispatch 32
rc l23/office.rc dashboard
rc l23/office.rc history 1
rc l23/office.rc window 1
rc l23/office.rc scan 1
rc l23/office.rc statement 1
rc l23/office.rc status
```

The office uses two trusted files under py/. Put one to 256 rows in each
before launch. Use unquoted ASCII without headers, up to 96 bytes per line.
The reference namespace is shared across both files.

| File | Fields | Example |
| --- | --- | --- |
| orders.csv | reference,account,SKU,quantity | S0000,1,1,1 |
| payments.csv | reference,account,cents | P0000,1,10 |

The L22 limits on credit, payment, stock and reference identity apply.
Each accepted payment must be covered by sales already posted by that
point. The sample starts with 512 accounts and 4,096 stock items. The
first dispatch records 128 sales and 128 payments with 48,067 cents due.
The second reports 256 replays, preserving the main file byte for byte.

Dashboard aggregates all archived documents. History shows historical
totals for one account. Window and scan compare indexed and unindexed
access to the same first 8,192 archived invoices for one account.
Statement shows up to 100 current postings. Status reconciles current
entries and can trigger recovery of a pending WAL before reporting.
Read-only commands refuse a hot database.

## Process and storage contract

- The fulfilment process forks persistent collections and maintenance
  workers before opening any SQLite connections. Each process opens its
  own connection. The parent also owns a separate portfolio reader.
  Four unidirectional pipes carry commands and replies, without SQLite
  handles crossing fork. All share the one job's volatile WAL index.
- Dispatch takes a quantum of 1–64 rows. Each nonempty queue gets one
  transaction per round, sales first. Each transaction uses IMMEDIATE
  and synchronous=FULL. SQLite admits one writer at a time. An error
  can leave a committed prefix. Correct the error, check status and retry
  the same references. Conflicting replays fail. Atomicity applies to
  one quantum at a time. The instruction and I/O budgets still apply.
- At a WAL length of at least four 32 KiB pages the scheduler asks a
  child to run a PASSIVE checkpoint while the foreground checks journal
  visibility. A reused WAL may contain fewer live frames than its length suggests.
  The first reader pins its pre-dispatch view, so a partial checkpoint
  is expected. The reader releases that view and later rounds retry.
  There is at most one outstanding maintenance request. The parent waits
  for its result before the next write round. A final TRUNCATE checkpoint
  drains even a short tail. The worker exits with its job.
- Other launcher invocations take turns under the existing exclusive
  volume lease. Do not mount the same writable disk in multiple VMs.
  Separate jobs do not share SQLite connections or the page cache.
- V3 requires `--store-mib 576 --volume` with locked COW storage. Four
  576 MiB slots each have 18,432 logical 32 KiB pages. Two bits per
  page select a hole or one of two physical copies. Selector 3 is invalid.
  Two 32 KiB CRC-protected metadata banks and all copies require a sparse
  disk of 4,831,903,744 bytes. Page offsets and aggregate traffic math use
  64-bit arithmetic. The v1 and v2 layouts keep their original sizes.
- The optional `--volume-cache` flag is v3-only. Sixteen direct-mapped
  slots hold 512 KiB of page data plus tags. Cache hits require the
  current page number and copy selector. Writes reach the alternate
  copy before cache replacement. Holes bypass cached data. No dirty
  pages are deferred past sync. Normal office connections request an
  eight-page SQLite cache each and disable mmap. These settings bound
  the launcher data cache and suggest a SQLite pager size. They do
  not impose a fixed limit on interpreter or process memory.
- A covering index on client, id, quantity and total avoids reading
  receipt blobs for common reports. The application imports precompiled
  bytecode with its readable sources outside the import path. This
  avoids recompiling source under -B on every launch.

## Reproducible Linux checks

Use AMD64 Linux, Python 3.12 with sqlite3 and the L19 build prerequisites.
Use a sparse-capable filesystem for the test images. Leave space for
the temporary SQLite databases and the source builds.

```sh
set -e
python3 tests/test_phase9_tos1_l23.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l23.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l23/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so py sources office.rc
sha256sum "$work/payload.tar.gz"
for mib in 256 512
do
    python3 scripts/compact_linux_l23_store.py create "$work/office$mib.img" --mib "$mib"
done
```

The driver compares eight calls per size against the same ELF on Linux
and verifies every settled document, SKU, account and journal entry. It
checks SQLite integrity and the complete main file digest. Two controls
per size disable the volume cache and reintroduce import-time compilation
respectively. Compare results made with the same seed generator and system
SQLite version. A different database packer may change placement and hashes.

The host reference run measured 218 versus 33 dispatch page reads without
and with the cache. Both performed 126 data writes and 23 logical barriers.
For client 1 the unindexed window used 2,052 reads and the indexed window
used 3. The 512 MiB window control fell from 96,841,076 interpreted
instructions to 62,925,277 with the bytecode-only import path. These are
operation counts for the supplied inputs. No time threshold is asserted.

## Native Ryzova repeat

Use two disposable AMD64 Ryzova guests with a matching rebuilt launcher.
Keep each system disk on virtio-scsi target zero. Add its own fresh
application disk on target one. For example

```sh
-drive if=none,id=office,file="$work/office512.img",format=raw,cache=writeback \
-device scsi-hd,drive=office,scsi-id=1,lun=0,product=RYZOVA-L23
```

Confirm the product and geometry of /dev/sd01 before launching. Never
point the runtime at a real disk. The test device is 9,437,312 sectors
of 512 bytes. The supplied developer kit includes notices and source.
Verify its hash before installing, persist the OS-side application files
and reboot. The data disk is independent of hjfs.

The native evidence includes a freestanding probe that touches the last
physical page above 4 GiB, checks truncation and slot reuse and walks
each 32 KiB database page. The page sample checks the first and last
byte of every page. The offline verification also hashes the full file.
Run the first six terminal commands above in order, starting with the
two dispatch calls. Stop each VM before the following check. Supply
the raw terminal session as --log only when it contains that exact
six-command sequence.

```sh
for mib in 256 512
do
    python3 scripts/compact_linux_l23_check.py "$work/out/results.json" \
        "$work/office$mib.img" --mib "$mib"
done
```

These checks use synthetic documents, cooperating launchers and QEMU
storage. They do not establish arbitrary Python package support, physical
power-loss protection, production accounting suitability or whole-OS
compatibility. No change to kernel, hjfs, display or CI is required.
