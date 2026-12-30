# TOS1 L26 — Eight SQLite writers on a 4 GiB database

Branch runs the existing AMD64 musl CPython 3.12.10 build with SQLite
3.46.1. The sample settles 256 sales and 256 deposits against 512 accounts
and 4,096 stock items. The initial main file contains 522,697 synthetic
settled invoices with receipt data, a covering index and operational tables.
It occupies 131,072 SQLite pages of 32 KiB each, exactly 4,294,967,296 bytes.
The image generator rejects an oversized file or free pages. Row counts can
vary if the host SQLite version changes the layout.

## First run

Use a private, disposable AMD64 VM with the matching Compact Linux runtime.
On a Linux host, allow at least 10 GiB of free space on local sparse storage
for provisioning and offline inspection, including temporary space.

~~~sh
python3 scripts/compact_linux_l26_store.py create branch.img
~~~

Keep the boot disk at target zero. Attach the raw disk as target one.

~~~sh
-drive if=none,id=trade,file=branch.img,format=raw,cache=writeback \
-device scsi-hd,drive=trade,scsi-id=1,lun=0,product=RYZOVA-L26
~~~

Verify the kit manifest, extract under /usr/glenda and sync the system
disk. The source build below produces branch.rc, py, python, ld.so,
libsqlite3.so and _sqlite3.so. Confirm that /dev/sd01/ctl identifies
RYZOVA-L26 with geometry 75498496 512 and a virtio binding before use.
Never attach a live disk to a second VM or open it from the host.

~~~sh
. /rc/lib/ryz-env
cd /usr/glenda/l26
rc branch.rc settle 32
rc branch.rc start 1
rc branch.rc portfolio
rc branch.rc dashboard
~~~

The first settle adds 512 entries with 96,600 cents due. A repeat adds
zero. The dashboard totals 5,226,935 units and 11,210,118,185 cents for
the reference seed. The read-only brief command gives a client's historical
totals and up to 100 current entries in one interpreter and one connection.
The history and statement commands produce the same data separately.
The dashboard sums the covering index and checks account membership by
indexed lookups without reading receipt blobs into Python.

## Concurrency and limits

* Eight processes open independent SQLite connections in one runner. Two
  groups of four use seven pairs of pipes, with both coordinators posting.
  Each child closes unrelated descriptors. Every fork happens before that
  process opens SQLite. Each connection uses the unix VFS, WAL, FULL sync,
  zero busy timeout, no mmap and a suggested eight-page cache.
* One SQLite writer owns the lock at a time. With writer zero holding
  BEGIN IMMEDIATE, each other writer must report SQLITE_BUSY. A round-robin
  grant then admits one batch per active queue per round. Only BUSY at
  BEGIN with no transaction open is retryable. A round must make progress.
  COMMIT and I/O failures stop the job. The launcher lease serializes
  separate jobs, including reports. This exercise makes no multi-host
  or parallel-commit claim.
* Use 8–256 matched CSV pairs and a quantum of 1–32 pairs per writer.
  The sample compares 4 and 32, or 64 and 8 commits for the same 512 entries.
  Grouping stock and receivable changes inside each transaction reduces
  physical writes and sync operations. Each batch is atomic. A stopped job
  can leave a committed prefix of the request.
* Only the V6 COW profile can use eight family slots and 14 pipes. Its
  eight spans must fit in 1 GiB. Branch uses 64 MiB each, reserving a
  combined 512 MiB of virtual arena. The 16-descriptor per-process limit
  stays in place. The volume cache is 512 KiB. V5 retains its four-slot
  admission limit and six pipes. The full V6 scan gets up to 1,024 extra
  resource calls on its locked store after the normal 65,536 calls.

## Disk format and recovery

The explicit 4608 MiB grant selects RYZ-L26-VOL6. Four logical file
slots have two physical copies per 32 KiB page. The raw disk length is
38,655,229,952 bytes including two 256 KiB metadata banks. The generation,
parity, checksum, names, modes, 64-bit lengths and packed page selectors
are checked on open. Each V6 length occupies bytes 64–71 in its directory
entry. Mode starts at byte 72. V1–V5 keep their previous layouts. Provision
a new disk for V6. Relabelling an existing disk is unsupported.

A sync flushes page data, writes the inactive metadata bank in four
64 KiB chunks, then flushes again before advancing the live generation.
The guest uses SCSI SYNCHRONIZE CACHE. A failed publication stops that
job. Restart chooses the latest valid bank. The SHM index is volatile.

Start the application with **start CLIENT** after an interruption. This
is also the normal status and client-report entry point. Recovery runs
on application launch, without a repair command or the original CSVs.
Status performs the same recovery without a client report.

1. Preflight validates the whole request under the lease and syncs a
   checksummed intent before the first posting.
2. On restart SQLite rebuilds its WAL index. Branch checks the operational
   tables and reconciles the journal, stock and accounts before checkpoint.
3. Branch validates pending references and submits the saved pairs again.
   Exact matches are harmless replays. A conflicting reference or a damaged
   request stops processing and retains the request for inspection.
4. After all workers exit, Branch reconciles, checkpoints, syncs the main
   file and directory, then removes the intent and syncs the directory.
   Immutable reports refuse outstanding recovery work.

Only use the fault command on a fresh, expendable test disk controlled
by an external harness. The supplied sample with **blackout 16** commits
32 entries, begins another transaction, changes stock and accounts, and
issues an unsynced 32 KiB scratch write. At POWER WINDOW OPEN the harness
kills its QEMU process. A test drive cache keeps unflushed sectors in
memory and discards them on disconnect. The scratch write makes that loss
observable. This case tests a committed WAL prefix, an open transaction
and lost volatile disk data. It cannot establish physical power safety,
tolerance to dishonest flushes, arbitrary media damage or every timing
of an interrupted write. The separate fault tests tear each bank chunk.

On a stopped disk immediately after the cut, save the snapshot before
booting again. Expect only trade.db, trade.db-wal and trade.db.pending.

~~~sh
python3 scripts/compact_linux_l26_check.py branch.img >snapshot.json
~~~

Boot a new VM process on the same disk, run the environment setup and
then **rc /usr/glenda/l26/branch.rc start 1**. Expect auto-recovered,
480 new postings, 32 replays and the client brief. Shut down before export.

~~~sh
python3 scripts/compact_linux_l26_store.py inspect branch.img --export checked.db
~~~

## Reproduction and validation

The small tests use Linux AMD64, a C compiler with ASan and UBSan and
Python 3.12. The full comparison needs the L19 musl build prerequisites
and space for the seed, a V6 image and a separate export. Allow at least
16 GiB of local free space plus build dependencies.

~~~sh
set -eu
python3 tests/test_phase9_tos1_l26.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l26.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --repeats 3
~~~

The hosted comparison alternates transaction sizes on fresh volumes.
It measures end-to-end job time including interpreter startup, checks
writes, barriers and instructions, and reports postings per second.
It also kills a hosted runner and compares the recovered reports with
the same Linux ELF on the host. The VM test separately models drive-cache
loss. The evidence bundle contains the guest harness, cache simulator,
serial logs and JSON inputs. Use a trusted, isolated local test environment.

For the guest probe compile tests/fixtures/tos1_l23_volume.c with -DL26
and the test suite's freestanding flags. Run test and scan on the initial
volume. The scan verifies the SQLite lock page, samples every page and
rereads a hot page 32 times. The final checker takes the probe transcript,
cut harness log, lost-cache record, stopped snapshot, restart transcript
and hosted reference in order.

~~~sh
python3 scripts/compact_linux_l26_check.py branch.img --verify \
    l26-tradebuild.log cut.log cache.json snapshot.json l26-tradeapps.log \
    "$work/out/results.json"
~~~

The checker exports the single clean database and verifies SQLite integrity,
all receipt documents, every posting, all accounts and every SKU. It reports
byte equality separately because identical logical results can have
different file layouts after checkpointing.
