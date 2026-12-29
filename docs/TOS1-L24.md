# TOS1 L24 — concurrent wholesale tills on a 1 GiB SQLite database

L24 runs the Linux AMD64 CPython 3.12.10 executable with a selected standard
library, musl 1.2.6 and SQLite 3.46.1 in the Compact Linux terminal runtime.
The test seed contains real SQLite pages filled with synthetic documents.
The 1 GiB figure describes the database file. The process address span and
resident pages are separate quantities.

## Terminal workflow

Use a disposable AMD64 Ryzova VM with a rebuilt launcher. Keep the system
drive on virtio-scsi target zero. Create a **new** disk with the tool below
and attach it to target one. Never use a real or shared data volume.

```sh
-drive if=none,id=firm,file=firm.img,format=raw,cache=writeback \
-device scsi-hd,drive=firm,scsi-id=1,lun=0,product=RYZOVA-L24
```

Check the SHA-256 of the supplied kit, extract under /usr/glenda, sync and
reboot. Confirm that /dev/sd01/ctl identifies RYZOVA-L24 with geometry
18874624 512. Run the following from the terminal.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
rc l24/firm.rc settle 64
rc l24/firm.rc settle 64
rc l24/firm.rc portfolio
rc l24/firm.rc statement 1
rc l24/firm.rc history 1
rc l24/firm.rc dashboard
rc l24/firm.rc status
```

Supply 2–256 rows in each CSV under py/. Use unquoted ASCII, no header,
up to 96 bytes per line. Order fields are reference, account, SKU and
quantity. Deposit fields are reference, account and cents. Pair lines in
order. Both lines must name the same account and the positive deposit
must be covered by that sale. Use distinct, stable references across
both files. Keep the original pairing on retry. The journal stores
individual references and values, with no separate pairing identifier.

The example settles 256 sales and 256 deposits, leaving 96,535 cents due.
Repeating the same input reports 512 replays and zero new postings.
Portfolio lists the ten largest open balances with current posting counts
and historical sales. The other reports and startup recovery reuse L23.

## Transaction boundaries and retry

- Even and odd input positions go to separate processes. Each opens its
  own connection after fork. Both use synchronous FULL and a common
  volatile WAL index within one job. SQLite grants one write lock at a time.
- The first transaction holds BEGIN IMMEDIATE until the other till has
  observed SQLITE_BUSY. Subsequent batches compete independently. A busy
  BEGIN consumes one peer commit notification before retrying. The two
  pipes each carry at most 128 commit notices plus control and retry
  counts. Old notices can prompt an extra attempt. The number of retries
  per process is bounded by the number of peer batches. A closed pipe,
  exhausted budget or unexpected SQLite error terminates the operation.
- Each transaction applies 1–64 sale/deposit pairs with an indexed replay
  lookup, grouped stock and balance updates and batched journal insertion.
  The credit limit applies to the net change of the whole batch. No
  business SQL or failed COMMIT is automatically repeated. A failed job
  can leave a committed prefix. Use status, correct the cause and retry
  with the same references. The final writer reconciles accounts and
  inventory and performs a TRUNCATE checkpoint after reaping its peer.
- Separate launchers serialize on the existing exclusive volume lease.
  The v4-only --volume-retry retries only lease contention before reading
  a bank or executing an ELF. Delays start at 10, 20, 40 and 80 ms and
  then stay at 100 ms, for at most 6,000 sleeps. This allows roughly ten
  minutes of requested sleep. Existing --volume-wait retains 500 attempts
  at 10 ms. The options are mutually exclusive.
- The v4 layout requires --store-mib 1152, --volume and a locked COW job.
  Each of four slots holds 36,864 logical 32 KiB pages with two physical
  copies and packed two-bit selectors. Two 64 KiB CRC-protected banks
  increase the addressable range. The sparse device has a logical size
  of 9,663,807,488 bytes. The optional write-through cache retains 512 KiB
  of page data plus tags per lease. The earlier formats retain their own
  metadata sizes and geometry. There is no in-place upgrade.

## Reproduction on Linux

Use AMD64 Linux and Python 3.12 with SQLite. The build uses the L19 sources
and compiler setup in [L23](TOS1-L23.md). Use a sparse-capable filesystem
with space for the compiler, seed, writable image and temporary database.
Use fresh output and disk paths. The disk tool refuses to overwrite files.

```sh
set -eu
python3 tests/test_phase9_tos1_l24.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l24.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --repeats 3
cat "$work/out/results.json"
python3 scripts/compact_linux_l24_store.py create "$work/firm.img"
```

The driver alternates small and large transactions on fresh copies of one
seed. It checks every invoice, SKU, account, posting and SQLite integrity.
It also launches two copies together, checks lease handoff and compares
the same interpreter directly on Linux. Retry counts, journal insertion
order and binary database hashes can vary. A replay must preserve the data.
For the supplied input the median hosted run measured the following.

| Pairs per transaction | Commits | Page writes | Barriers | Instructions | Journal entries/s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 64 | 966 | 72 | 122,160,429 | 43.7 |
| 64 | 4 | 66 | 12 | 109,588,209 | 65.6 |

Three runs per configuration include interpreter startup and final sync.
The machine also ran QEMU and regression tests. The timing is illustrative.
The driver gates operation counts and accounting correctness only.

## Guest verification

Build the L23 freestanding probe with -DL24 for the 1 GiB page walk
and final physical copy above 8 GiB. After the probe and a clean install,
record the first three application commands above with absolute paths
and the supplied serial harness. Stop the guest before checking its disk.

```sh
python3 scripts/compact_linux_l24_check.py "$work/out/results.json" \
    "$work/firm.img" l24-firmapps.log
```

This exercise does not qualify physical power failure, simultaneous
write ownership, arbitrary Python packages or production accounting.
