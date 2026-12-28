# TOS1-L21 · Native barriers, interrupted WAL writers and inventory CLI

L21 extends [L20](TOS1-L20.md) in the AMD64 Compact Linux launcher. Use
synthetic data and a disposable QEMU guest. The ordinary hjfs backend
still rejects per-file durability barriers. Its asynchronous command
pipe is separate from the new backend.

## Storage contract

- Use `-r --vm-cow 536870912 --job-locks --store-lock /data --store-mib 16`.
  The new limit allows 16 MiB per regular file on the selected locked
  mount and 128 MiB of transfers shared by processes. The original 2
  through 8 MiB choices and defaults are unchanged. The 65,536-call
  bound and separate limits on other mounts still apply.
- Add `--volume` to select the flat four-file store. Names are 1 to 63
  bytes. No directories below the root, links or renames. Timestamps
  report the generation. Each writable database job also uses
  `--wal-index stock.db-shm` for the volatile shared index. Reports use
  read-only mounts and require clean files.
- On Ryzova, grant exactly `-M 'rw:/data=/dev/sd01'`. The launcher
  checks the QEMU product, 512-byte geometry, virtio binding and existing
  volume metadata. It accesses the fixed second target via the native
  storage device. It acquires an exclusive, volatile service name before
  opening the disk. No raw descriptor or SCSI command is guest-controlled.
  Do not combine with `--hjfs-sync`. On Linux grant the private directory
  containing volume.img. The probe requires an exclusive flock and refuses
  symlinks, additional hard links, special files and wrong sizes.
- Only one cooperating launcher per image, including readers. Do not
  expose the same disk through another grant, filesystem or process.
  Never use a physical disk, partitioned disk, shared image or production
  data. Never open a live image with the offline tools.
- Both fsync and fdatasync, including directory barriers, synchronize the
  entire store. Writes target the inactive copy of each 4096-byte page.
  A barrier first waits for SCSI SYNCHRONIZE CACHE(10) with IMMED clear
  and good status, or fsync on the Linux image. For dirty state it then
  writes the alternate metadata bank and waits for another successful
  flush. A successful launcher exit publishes any remaining changes.
  A failed or interrupted job skips that final publication. Check launcher
  exit status, even when the ELF returned zero.
- An I/O failure stops further publication in the job. A missing final
  acknowledgement leaves an uncertain commit. Reopen and reconcile
  before retrying. A lost response can leave a fully committed generation.
  Acknowledgement assumes the virtual storage stack honours flushes.

The offline creator uses exclusive creation and never reformats a file.
The image is 134,283,264 bytes. Both 32 KiB banks contain a 12-byte
signature, a little-endian 32-bit generation at offset 12, four 128-byte
entries starting at offset 64 (name, size, mode), one byte per logical
page from offset 4096 and CRC-32 in the last four bytes. Generation parity
chooses the bank. Zero is a hole. Values 1 and 2 select the two consecutive
physical copies after the banks. Reopen selects the newest valid bank
and refuses two invalid banks or a failed read. Generation wrap fails.
CRC covers metadata only. This is crash consistency under ordered I/O,
without data redundancy against arbitrary later media corruption.

## CLI and concurrency

The inventory starts with 16,384 products, 100 units each, integer prices
in cents and 600 bytes of synthetic detail per product. With the pinned
SQLite build the database is 11,231,232 bytes. Use these terminal commands
on a fresh store. Use the crash sequence below instead for interruption
testing.

```sh
rc l21/stock.rc init
rc l21/stock.rc writers
rc l21/stock.rc ship ship-1 1 7
rc l21/stock.rc dispatch order-2
rc l21/stock.rc history 1
rc l21/stock.rc reorder
rc l21/stock.rc audit
rc l21/stock.rc receive in-3 2 30
rc l21/stock.rc show 2
```

Receive and ship take a ticket, SKU and positive quantity. Dispatch
reads py/order.csv with one to 256 decimal SKU,quantity rows and no
header. Select a trusted CSV before starting the launcher. A batch is
atomic. Reusing a ticket with the same ordered movements is a replay.
A different payload fails. History returns the last 20 movements.
Reorder lists up to 100 products below 25 units. Audit reconciles the
catalogue and movement journal and runs SQLite integrity_check.

The writers exercise forks before opening SQLite. Two independent Unix
VFS connections contend on the same SKU with zero timeout, WAL mode
and synchronous=FULL. Pipes force each process to encounter SQLITE_BUSY
while the other holds BEGIN IMMEDIATE. The first receives 15, the second
sees 115 and ships 7. The first observes 108. SQLite serializes the two
commits inside a single scheduled job. These are overlapping processes,
without parallel commits, separate launcher writers or a throughput claim.

## Linux reproduction

Use the L19 build prerequisites, Python 3.12 and a clean source checkout.
No compiled dependency is committed.

```sh
set -e
python3 tests/test_phase9_tos1_l21.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l21.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l21/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so py stock.rc
sha256sum "$work/payload.tar.gz"
python3 scripts/compact_linux_volume.py create "$work/volume.img"
```

The driver compares stdout and main database bytes for eleven invocations
of the same Linux CPython ELF directly and through Compact Linux. It checks
every product and order independently. The crash command exits 17 after
a WAL spill. Only after all Linux connections exit does the driver discard
the reference index. The tests additionally inject short data and metadata
writes, a failed barrier, a lost acknowledgement and a torn final WAL frame.

## Abrupt VM cut and cold recovery

Use a disposable AMD64 Ryzova boot image with the matching native runner
and a virtio-scsi controller. Leave the boot disk at target 0. Add the
following QEMU arguments, using the absolute path of the new test image.

```sh
-drive if=none,id=stock,file="$work/volume.img",format=raw,cache=writeback \
-device scsi-hd,drive=stock,scsi-id=1,lun=0,product=RYZOVA-L21
```

Verify the test product on sd01. Transfer the checked payload to /tmp.
Persist the installed launcher and kit on the system disk before testing.
The hjfs command here is only for that installation. Wait for its console
sync message. The inventory goes to the separate test disk.

```sh
. /rc/lib/ryz-env
cat /dev/sd01/ctl
cd /usr/glenda
sha1sum -2 256 /tmp/payload.tar.gz
tar xzf /tmp/payload.tar.gz
echo sync >> /srv/hjfs.cmd
sleep 6
rc l21/stock.rc init
rc l21/stock.rc cut
```

After both commits, a third transaction changes the first 1,024 products
to zero. The program forces uncommitted frames to storage and waits at
L21_CUT_READY. At that line immediately kill **only this disposable QEMU
process** from its parent harness, without a guest shutdown. For example
use `vm.kill()` on the exact subprocess handle and check `vm.wait() == -9`.
Wait for exit and copy the offline image to cut.img. Restart with the same
disks. Recovery here is specific to this two-order exercise. Preserve a
copy first and inspect other interruptions offline.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
rc l21/stock.rc recover
rc l21/stock.rc ship ship-1 1 7
rc l21/stock.rc dispatch order-2
rc l21/stock.rc history 1
rc l21/stock.rc reorder
rc l21/stock.rc audit
```

Expect 1,638,408 units after recovery, a replay and 1,638,234 units
after dispatch. Stop the VM and verify both snapshots offline.

```sh
python3 scripts/compact_linux_volume.py inspect "$work/cut.img"
python3 scripts/compact_linux_l21_check.py "$work/out/results.json" \
    "$work/cut.img" "$work/volume.img"
```

The checker replays the WAL independently on a temporary copy, compares
the initial, recovered and final databases to Linux, and checks that the
volatile index never reached the disk. Killing QEMU leaves the host and
its caches alive. Physical power loss, arbitrary torn sectors, recovery
from arbitrary media damage and general Linux compatibility remain unverified.
