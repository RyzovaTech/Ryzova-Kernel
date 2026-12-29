# TOS1 L25 — four SQLite writers on a 2 GiB database

The Hub workload runs a Linux AMD64 CPython 3.12.10 executable with musl
1.2.6, SQLite 3.46.1 and a selected Python library. Four tills share
inventory and receivables. The supplied inputs settle 256 orders with
256 deposits against a synthetic archive. The main file is 2,147,483,648
bytes. Each process has a 128 MiB virtual span.

## Terminal exercise

Use a disposable AMD64 guest with an L25 build of compact-linux and a
private data disk. Keep the boot disk at virtio-scsi target zero. On a
Linux host with local sparse storage create a new raw image.

~~~sh
python3 scripts/compact_linux_l25_store.py create hub.img
~~~

Add these QEMU arguments to attach that image at target one.

~~~sh
-drive if=none,id=trade,file=hub.img,format=raw,cache=writeback \
-device scsi-hd,drive=trade,scsi-id=1,lun=0,product=RYZOVA-L25
~~~

Verify the developer kit checksum, extract it under /usr/glenda and
sync the system disk before testing a restart. The source build below
generates hub.rc, the py directory, python, ld.so, libsqlite3.so and
_sqlite3.so for /usr/glenda/l25. Check /dev/sd01/ctl for RYZOVA-L25
and geometry 37749248 512. Never attach the disk to another VM or run
host disk tools while the VM has it open.

For the recovery exercise use a fresh disk and run the following once.

~~~sh
. /rc/lib/ryz-env
rc /usr/glenda/l25/hub.rc cut 64
~~~

Exit 86 is deliberate. It stops the job immediately after the first FULL
commit. For a reboot test, stop the VM here and restart with the same
two disks. Use these three commands after sourcing the environment.

~~~sh
. /rc/lib/ryz-env
rc /usr/glenda/l25/hub.rc status
rc /usr/glenda/l25/hub.rc settle 64
rc /usr/glenda/l25/hub.rc brief 1
~~~

The first status reconstructs the volatile WAL index, checks the operational
tables, checkpoints and resumes the saved input. Expect 384 new journal
entries and 128 recognized replays. The subsequent settlement should
recognize all 512 entries, leave 96,600 cents due and preserve the main
database byte for byte. Replay still writes one temporary request page.
For ordinary operation omit cut and run settle 64. Use status after an
interruption. Repeating the same settlement also triggers recovery.

## Posting and reports

- Supply 4–256 paired rows in py/orders.csv and py/payments.csv. The files
  use ASCII without quoting or headers and a 96-byte line limit. Order
  columns are reference, client, SKU and quantity. Payment columns are
  reference, client and cents. References must be unique across the two
  files. Preserve references and original pairings on retries. The journal
  records individual references and values. It has no separate pairing key.
- Each deposit belongs to the same client and cannot exceed the sale.
  Preflight checks all prior references and the combined stock and credit
  requirements while the job holds the exclusive volume lease. Each
  transaction applies the L24 indexed replay lookup, grouped stock and
  account updates and batched inserts. A sale and its deposit commit
  together. The whole input can commit in several independent batches.
- Before forking, the job persists the input and quantum in trade.db.pending
  with a CRC32, a file sync and a directory sync. Status needs no CSV to
  resume. Conflicting requests and bad checksums stop processing. The job
  removes the saved request only after reconciling, draining the WAL and
  syncing the database. An interruption before request publication can
  require resubmission. A checksum detects accidental damage only.
- Every fourth pair goes to the same process. Three children and the
  parent each open a fresh connection with synchronous FULL, mmap disabled
  and an eight-page SQLite cache target. All four contend for the same
  write lock. SQLite serializes commits. The first holder waits for three
  observed BUSY results. Later rounds dispatch every unfinished till.
  Only SQLITE_BUSY at BEGIN IMMEDIATE before entering a transaction can
  trigger retry. Every round must commit at least one batch or abort.
  This bounds the retry count of each participant by its peers' batch
  count. An error after admission aborts the job and retains the request.
- Choose 1–64 pairs per transaction. For 256 pairs, 4 gives 64 commits
  and 64 gives four commits. Larger batches amortize journal and sync work.
  Smaller batches reduce the amount of work covered by one lock hold.
- Use portfolio, dashboard, history N and statement N for read-only
  reporting. Brief combines history and statement for one account under
  a single lease and interpreter start. Reports refuse a pending request
  or WAL. Run status first.

## Storage and process limits

V5 uses four 2,304 MiB slots with two physical copies per 32 KiB page.
The raw sparse file spans 19,327,614,976 bytes. Two 128 KiB banks hold
generation, directory, two-bit page selectors and CRC. Each bank transfer
uses two 64 KiB operations. Sync flushes page data before publishing the
inactive bank and flushes again before success. Reopening selects the
newest valid generation. Both invalid banks cause the open to fail.
Only use a newly provisioned v5 disk with --store-mib 2304. Existing
formats remain separate. The private volume cache still holds 16 pages.

The v5 grant allows six pipes for three request/reply pairs. The fourth
copy-on-write arena requires an explicit span at most 256 MiB so the
four spans together fit within 1 GiB. Hub requests 128 MiB each, or
512 MiB combined. Older profiles keep their three-arena and four-pipe
budgets. All jobs retain the descriptor, execution and I/O limits.

## Reproduce on Linux

Use an AMD64 host with Python 3.11 or newer, build tools, sanitizer
support and enough space for the build, a seed, a sparse volume and an
export. Allow at least 6 GiB for the three working data copies. The
temporary directory must accommodate one 2 GiB database during verification.

~~~sh
set -eu
python3 tests/test_phase9_tos1_l25.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l25.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --repeats 3
cat "$work/out/results.json"
~~~

The driver alternates transaction sizes on copies of a common seed.
It reports median end-to-end time, postings per second, instructions,
reads, writes and sync barriers. The timed region includes interpreter
startup and final sync. Setup and independent verification are excluded.
The driver verifies SQLite integrity, every archived invoice, each
posting, all 512 accounts and all 4,096 SKUs. It compares the same ELF
running directly on Linux. Insertion order, file hashes and elapsed time
may differ. Correctness and operation counts are the acceptance checks.

For guest evidence compile tests/fixtures/tos1_l23_volume.c with -DL25
and the same freestanding build flags as the test suite. Run the volume
boundary test followed by scan on the fresh image before settlement.
The scan reads two pages per syscall, checks the reserved lock page at
1 GiB, samples every page and rereads a hot page 32 times. Save the probe,
interruption and restart transcripts from the serial harness. With the
guest stopped, verify the disk and all three logs.

~~~sh
python3 scripts/compact_linux_l25_check.py "$work/out/results.json" \
    hub.img l25-hubone.log l25-hubcut.log l25-hubapps.log
~~~

The interruption is a controlled application exit followed by a VM
restart. This covers the dedicated test volume, one guest and a bounded
Python workload. Physical power failure, independent machines writing
one disk and general Python package compatibility remain unqualified.
