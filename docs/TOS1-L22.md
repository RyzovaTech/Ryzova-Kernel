# TOS1 L22 — wholesale trading on Compact Linux

The terminal command runs a musl AMD64 CPython 3.12.10 ELF, a selected
stdlib and a dynamically loaded _sqlite3 extension with SQLite 3.46.1.
All transactions run inside the application. Only the initial synthetic
archive is built offline. The launcher has no database-specific calls.

## Storage and coordination

Use a **new disposable image** for each trial. The v2 format has two
32 KiB metadata banks, four file slots and two physical copies per 32 KiB
page. Each slot can address 5,120 pages. The image is 1,342,242,816 bytes
(2,621,568 sectors of 512 bytes). Sparse files can save host space.
The larger per-file grant requires the COW job profile, job locks,
a locked mount and explicit `--store-mib 160 --volume`. The original
16 MiB v1 format and ordinary directory grants retain their sizes.

All participating launchers, including readers, take an exclusive lease
before loading either bank. The host locks the image inode. Ryzova uses
the L21 volatile service lease for both formats and checks the exact
sd01 product and geometry. Without `--volume-wait` a busy lease fails
immediately. With it the launcher can sleep up to 500 times for 10 ms
each on contention. There is no fairness guarantee. The host regression
blocks the owner on a FIFO, sees an immediate rejection, then lets the
waiting launcher proceed from the owner's new generation.

Within one job the parent and two forked children open separate SQLite
connections. The children each encounter SQLITE_BUSY and retry by pipe
signal. They serialize their commits while the parent retains a read
snapshot showing 9,998 units. Releasing the snapshot exposes 9,991.
This tests overlapping process lifetimes and one writer at a time.
Do not give another VM or an unrelated process access to a live image.

## Terminal commands

Install the checked application in /usr/glenda/l22 with a matching
native launcher. Use a fresh volume for writers, crash or cut. For
normal business use start with import or sell.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
rc l22/trade.rc writers
rc l22/trade.rc import
rc l22/trade.rc import
rc l22/trade.rc pay PAY1 1 100
rc l22/trade.rc sell SALE1 1 3 2
rc l22/trade.rc statement 1
rc l22/trade.rc status
rc l22/trade.rc report
```

The 512 accounts start with zero due. Each of 4,096 SKUs starts with
10,000 units priced at SKU + 100 cents. A sale takes a unique reference,
account, SKU and quantity. A payment takes a reference, account and
integer cents. Overpayment, overselling and balances above one billion
cents fail. Equal retries have no financial effect. Reusing a reference
with different parameters fails. Statements show up to 100 entries in
reference order. Reports scan settled invoices and rank the top ten
outstanding balances. Status reconciles the operational journal.

Provide a trusted py/orders.csv before launch. Use one to 256 rows
of unquoted ASCII reference,account,sku,quantity without a header,
up to 96 bytes per line. References allow 1–32 letters, digits,
underscores or hyphens. The sample contains 128 distinct sales.
Import takes one IMMEDIATE transaction with FULL synchronization.
The serial control commits each row independently and can leave a
partial batch. Benchmark comparisons count **orders per second**.
Batching changes the transaction boundary and amortizes the flush cost.

On a writable launch a pending WAL triggers SQLite index reconstruction,
operational checks, reconciliation and a truncating checkpoint before
the requested transaction. An index is volatile and local to one job.
Read-only reporting refuses pending recovery. Use status or the next
normal writable command. Treat any failed launch as an uncertain result
and retry the same references only after checking storage health.
Use the launcher exit status as well as the terminal output.

## Linux reproduction

Use AMD64 Linux, Python 3.12 with sqlite3, the L19 build prerequisites
and free temporary space for the database copies and build. Keep the
same system SQLite for seed creation when comparing exact file hashes.

```sh
set -e
python3 tests/test_phase9_tos1_l22.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l22.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l22/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so py trade.rc
sha256sum "$work/payload.tar.gz"
for mib in 64 128
do
    python3 scripts/compact_linux_l22_store.py create "$work/trade$mib.img" --mib "$mib"
done
```

Each populated database has 2,048 or 4,096 SQLite pages with zero free
pages. Each historical document contains 7,168 synthetic bytes. The
driver compares stdout and main database bytes for eight jobs per size
against the same ELF on Linux. It independently verifies every byte of
each invoice, stock, account and entry and runs SQLite integrity_check.
The crash fixture exits 17 after three commits and an uncommitted spill.
The suite also tears the last WAL frame and exercises failed publication.

The benchmark alternates serial and batch runs on fresh 128 MiB images.
It includes Compact Linux process startup, FULL syncs, checkpoint and
shutdown. It excludes seed creation and verification. Three runs per
mode produced medians of 20.01 and 25.26 orders/s on the development
host. The 128 orders took 135 versus 8 logical barriers and 1,926 versus
21 volume page writes. The host was also running two QEMU instances.
Timing depends on host load and storage. Only the barrier reduction
and identical business results are asserted. Counts exclude metadata
page writes. One logical barrier may issue multiple physical flushes.

## Ryzova cut and restart

Use separate disposable AMD64 Ryzova guests with a virtio-scsi controller
and OS disk at target zero. Rebuild and install compact-linux from this
branch in the guest. Attach the matching image at target one, for example

```sh
-drive if=none,id=trade,file="$work/trade128.img",format=raw,cache=writeback \
-device scsi-hd,drive=trade,scsi-id=1,lun=0,product=RYZOVA-L22
```

Verify /dev/sd01/ctl, transfer and check the payload hash, then extract
it under /usr/glenda. Sync the installation to the OS disk and cold boot.
Run `rc /usr/glenda/l22/trade.rc cut`. Only on the **L22_CUT_READY**
output line kill that disposable QEMU process with SIGKILL. This marker
follows WAL and directory sync with the fourth transaction uncommitted.
Copy the stopped test disk as trade128-cut.img. Restart both unchanged
disks, run import then report and stop the VM before saving the final
disk as trade128-after.img. Repeat for 64 MiB. Check offline copies with

```sh
for mib in 64 128
do
    python3 scripts/compact_linux_l22_check.py "$work/out/results.json" \
        "$work/trade$mib-cut.img" "$work/trade$mib-after.img" --mib "$mib"
done
```

The verifier independently replays a copy of the interrupted WAL with
system SQLite and checks the final main database against Linux. Different
WAL salts are expected. Recovery assumes a working device flush and
SQLite's crash model. The metadata CRC covers the bank only. Unrelated
media corruption, arbitrary lost sectors, physical power failures,
parallel SQLite commits, general Linux compatibility and production
accounting suitability remain outside this test. No kernel, hjfs,
terminal or workflow modifications are required.
