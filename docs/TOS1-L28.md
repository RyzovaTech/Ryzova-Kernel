# TOS1 L28 • regional settlement on a 16 GiB SQLite database

This is a disposable Compact Linux workload for Ryzova on AMD64. Use a
matching L28 runner, the Region kit and a new V8 volume. Earlier volume
formats keep their existing geometry and resource limits. There is no
in-place conversion. Never attach a production disk to this test.

## Storage and execution

| Setting | L28 |
| --- | --- |
| SQLite main file | 17,179,869,184 bytes, 524,288 pages of 32 KiB |
| Store profile | 18,432 MiB per file, four slots and two copies |
| Raw test image | 154,620,133,376 bytes, 301,992,448 sectors of 512 bytes |
| Identification | RYZOVA-L28 on the second virtio-scsi disk, RYZ-L28-VOL8 on disk |
| Memory | 32 MiB arena per process, 1 GiB aggregate arena ceiling |
| Lease | One runner using the disk, with a 512 KiB private write-through page cache |

The image is sparse. Retain the holes when copying it. V8 places all
four first copies before the four second copies. The two 640 KiB metadata
banks contain generations, file lengths, two-bit page selectors and CRCs.
A sync flushes data before publishing the inactive bank in ten 64 KiB
transfers and flushing again. Mount validates the two banks and selects
the newest valid generation. Aligned reads can fetch two consecutive cold
pages with a single 64 KiB request when both use the same physical copy.
Holes, mixed selectors, cache hits and partial pages retain the single-page
path. The scan checks page types and a two-byte sample from every page.
Offline verification checks the entire database separately.

## Settlement and restart

The coordinator is writer zero. A tree with up to three children per node
keeps each process under the 16-descriptor limit. Each of the 32 processes
opens its own SQLite connection after forking its children. The V8 profile
allows 62 pipes, 256 shared open descriptions and 128 record locks. The
shared WAL index exists only inside the job.

SQLite serializes writes. While the first BEGIN IMMEDIATE holds the lock,
each of the other 31 connections must observe SQLITE_BUSY. After the first
commit, round-robin scheduling retries busy acquisitions. A failed commit
does not trigger a blind retry. The 256 sale and payment pairs use 32
transactions at eight pairs per grant, or 128 at two pairs per grant.
The benchmark compares identical postings with WAL and synchronous=FULL.
Report postings per second separately from database commits per second.

The launcher validates input and syncs a checksummed pending request
before writing. On the next start, one process opens the durable WAL,
checks the operational tables, validates balances and inventory, skips
already posted pairs and applies missing pairs in a single transaction.
The intent survives until checkpoint, close and sync succeed. A partial
pair, conflicting reference or corrupt request stops recovery. Startup is
triggered by the application command. There is no system boot service.

The catalogue check validates all prices and keys. It groups changed stock
and shipment quantities by SKU to check the balance. The client brief uses
the frozen archive totals. The portfolio ranks accounts before joining
the ten selected clients with their postings and historical totals. The
offline verifier checks every receipt, recalculates all historical totals
and runs integrity_check. Keep archive and settled immutable together.

## Build and run

From the L28 source tree on AMD64 Linux, run the focused tests first.

```sh
PYTHONPATH=tests:scripts python3 -m unittest -v test_phase9_tos1_l28
```

For the full hosted comparison, use the existing L19 toolchain with
CPython 3.12.10, musl 1.2.6, clean zlib v1.3.1 and the SQLite 3.46.1
amalgamation from go-sqlite3 v1.14.24. Use a new output path and at
least 52 GiB free on a sparse-capable filesystem for seed, image and
offline exports. This includes repeated full integrity and receipt checks.

```sh
export COMPACT_MUSL_DIR=/path/to/musl-fixtures
export TMPDIR=/path/to/large/tmp
python3 scripts/compact_linux_l28.py /path/to/cpython /path/to/new-output \
    --zlib /path/to/zlib --sqlite /path/to/go-sqlite3 --repeats 3
```

To prepare a separate VM volume, allow at least 34 GiB during creation.

```sh
python3 scripts/compact_linux_l28_store.py create region.img
```

Build and install the matching Compact Linux runner in the guest. Attach
region.img as the second disk with flush support and the identification
above. Extract the verified kit into a fresh /usr/glenda/l28 and run

```sh
. /rc/lib/ryz-env
rc /usr/glenda/l28/region.rc settle 8
rc /usr/glenda/l28/region.rc start 1
rc /usr/glenda/l28/region.rc portfolio
rc /usr/glenda/l28/region.rc dashboard
```

The bundled batch must produce 512 entries and 96,600 cents due. A repeat
must recognize all 512 existing references without changing the database.

## Power-loss simulation

Use a different fresh isolated disk and a disposable VM. The test harness
buffers unflushed sectors, persists flushes and FUA, and discards volatile
writes on disconnect. Run the following command only under supervision.

```sh
rc /usr/glenda/l28/region.rc blackout 8
```

After the first 16 postings commit, the second transaction spills dirty
pages. At POWER WINDOW OPEN the harness terminates that VM. Record the
cache trace and stopped disk directory before reboot. Reopen the same
disk in a new guest and run only the next command.

```sh
rc /usr/glenda/l28/region.rc start 1
```

Expect 496 new entries, 16 recognized entries and the same client brief as
the uninterrupted run. Inspect only stopped volumes. Use fresh paths.

```sh
python3 scripts/compact_linux_l28_store.py inspect region.img --export trade.db
python3 scripts/compact_linux_l28_check.py region.img --verify \
    probes.log cut.log cut-cache.json snapshot.json apps.log reference.json sales.log
```

Supply the concatenated native probe transcripts, termination transcript
including the supervisor result, cache trace, pre-reboot snapshot, raw
restart transcript, hosted reference JSON and raw clean settlement transcript.
Run the checker against the complete raw recovered image. The evidence
bundle also describes how to verify its compressed copy. This test covers
a virtual drive with explicit flush semantics. Physical controllers and
media may behave differently.
