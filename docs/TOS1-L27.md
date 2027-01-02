# TOS1 L27 — District settlement on an 8 GiB SQLite database

District runs the AMD64 Linux CPython 3.12.10 build with SQLite 3.46.1.
The reference database has 1,045,429 historical invoices with receipt
documents, 512 accounts, 4,096 stock items and an empty operating journal.
The database occupies 262,144 real 32 KiB pages with no freelist pages.
Different SQLite builds can pack a different number of invoices.

## Run the sample

Use an expendable AMD64 guest with the matching Compact Linux runtime.
Allow at least 20 GiB across the Linux host's output and temporary
filesystems for provisioning. Use local storage that supports sparse
files. The raw disk has an apparent size of 77,310,066,688 bytes.

~~~sh
python3 scripts/compact_linux_l27_store.py create district.img
~~~

Attach the new raw disk as target one on the guest's virtio-scsi
controller. Leave the boot disk at target zero.

~~~sh
-drive if=none,id=trade,file=district.img,format=raw,cache=writeback \
-device scsi-hd,drive=trade,scsi-id=1,lun=0,product=RYZOVA-L27
~~~

Verify the payload manifest on Linux. Install under /usr/glenda/l27
and sync the system disk. The source build below generates district.rc,
py, python, ld.so, libsqlite3.so and _sqlite3.so. Check for RYZOVA-L27,
geometry 150996224 512 and a virtio binding in /dev/sd01/ctl. Keep the
disk private to this VM. Never access the live disk from host tools.

~~~sh
. /rc/lib/ryz-env
cd /usr/glenda/l27
rc district.rc settle 16
rc district.rc start 1
rc district.rc dashboard
rc district.rc portfolio
~~~

The 256 sales and 256 deposits leave 96,600 cents due. The next identical
settlement adds zero entries. The reference dashboard reports 10,454,257
units and 22,446,042,923 cents of settled business. It sums at most 512
precomputed client rows. Triggers reject inserts, updates and deletes on
the historical documents and their summary after provisioning. The offline
checker independently recomputes those totals. Live account balances stay
in separate tables. The brief command combines history and the first 100
statement lines in one interpreter.

## Writer admission and durability

* Sixteen concurrent processes share a database inside a single runner.
  The leader and four group coordinators all post. Groups contain 4, 4, 4
  and 3 writers, connected by 15 request/reply pipe pairs. No child inherits
  an open SQLite connection. The launcher lease excludes other runners.
* Every writer opens its own unix VFS, WAL, synchronous=FULL connection.
  SQLite admits one write transaction at a time. While the leader holds
  BEGIN IMMEDIATE the other 15 must each observe SQLITE_BUSY. They retry
  in round-robin order after a successful commit. Only a busy BEGIN with
  no active transaction qualifies. Stop on a failed commit, I/O error or
  round without progress.
* Match 16–256 unique sales and receipts by client. Choose 1–16 pairs per
  transaction per writer. The supplied workload takes 64 commits at four
  pairs and 16 at sixteen. A transaction is atomic. An interruption can
  leave a committed prefix of the larger request.
* A V7 COW family can use 16 slots if their combined spans fit in 1 GiB.
  District uses 32 MiB per process, 512 MiB aggregate virtual arena, a
  512 KiB volume cache and the existing per-process descriptor cap.
  V7 supports 30 pipes and 128 open descriptions across the job. V5 and
  V6 retain their respective four- and eight-slot gates. Only the selected
  V7 store can extend the 65,536 resource call limit to 132,096 for a full
  page walk and control calls.

## Disk layout and automatic recovery

The explicit 9216 MiB grant selects RYZ-L27-VOL7. Four file slots each
have two physical copies per page. Each directory entry holds a little-
endian 64-bit length at offset 64 and mode at 72. Two 320 KiB banks
contain packed page selectors. A sync flushes data, writes five 64 KiB
chunks to the inactive bank and flushes again before publication. The
guest uses SCSI SYNCHRONIZE CACHE. Reopen selects the highest valid
generation after checking parity, CRC, names, modes, lengths and page
selectors. V1–V6 retain their own disk formats. Create a new V7 image.

1. Under the exclusive lease, preflight the complete request and sync
   the checksummed HUB5 intent before any posting.
2. After interruption, **start CLIENT** or **status** resumes automatically
   at application launch, even without the original CSVs. SQLite rebuilds
   the volatile WAL index. One process checks the live tables and reconciles
   accounts and stock. It applies missing pairs in one bounded FULL commit.
   Exact pairs are skipped. Partial or conflicting references and damaged
   requests stop the job and preserve the intent.
3. Reconcile and checkpoint, close the database, sync the main file and
   directory, unlink the intent and sync the directory again. Another
   interruption before removal can safely replay the same request.
   Immutable reporting refuses pending work. Full historical inspection
   is an offline operation.

## Fault test on a separate fresh disk

The **blackout 16** command deliberately waits forever. Only run it with
an external controller. The sample commits 32 entries, starts another
transaction with cache spilling enabled and writes 32 KiB of unsynced
scratch data. At POWER WINDOW OPEN, the controller kills the disposable
QEMU process and a volatile test disk discards unflushed sectors.
Capture the stopped disk before restarting. Expect the original main
file, the WAL and the pending request.

~~~sh
python3 scripts/compact_linux_l27_check.py district.img >snapshot.json
~~~

Boot a fresh VM process on that disk. After loading ryz-env run
**rc /usr/glenda/l27/district.rc start 1**. Expect 480 new postings,
32 replays and the correct client brief. Stop all users before export.

~~~sh
python3 scripts/compact_linux_l27_store.py inspect district.img --export checked.db
~~~

This fault model covers loss of unflushed sectors with an honest flush
boundary. Physical power failure, arbitrary media corruption, multi-host
coordination and dishonest flush acknowledgements remain unqualified.

## Source build and verification

The small tests use Linux AMD64, Python 3.12 and a C compiler with ASan
and UBSan. For full comparisons use the L19 musl prerequisites. Allow
32 GiB plus build dependencies for the seed, disk and offline export.

~~~sh
set -eu
python3 tests/test_phase9_tos1_l27.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l27.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --repeats 3
~~~

The hosted comparison runs both the L26 and L27 recovery algorithms on
freshly interrupted V7 images and alternates transaction sizes on clean volumes.
It measures end-to-end job time including interpreter startup, checks
writes, barriers and instructions, and reports postings per second.
It also kills a hosted runner and compares the recovered reports with
the same Linux ELF on the host. The VM test separately models drive-cache
loss. The evidence bundle contains the guest harness, cache simulator,
serial logs and JSON inputs. Use a trusted, isolated local test environment.

For the guest probe compile tests/fixtures/tos1_l23_volume.c with -DL27
and the test suite's freestanding flags. Run test and scan on the initial
volume. The scan verifies the SQLite lock page, samples every page and
rereads a hot page 32 times. The final checker takes the probe transcript,
cut harness log, lost-cache record, stopped snapshot, restart transcript
and hosted reference in order.

~~~sh
python3 scripts/compact_linux_l27_check.py district.img --verify \
    l27-tradebuild.log cut.log cache.json snapshot.json l27-tradeapps.log \
    "$work/out/results.json"
~~~

The checker exports the single clean database and verifies SQLite integrity,
all receipt documents, every posting, all accounts, historical totals and every SKU. It reports
byte equality separately because identical logical results can have
different file layouts after checkpointing.
