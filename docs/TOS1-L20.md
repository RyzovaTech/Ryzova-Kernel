# TOS1-L20 · Concurrent WAL readers and a terminal ledger

This extends [L19](TOS1-L19.md) inside the AMD64 Compact Linux runtime.
Use only synthetic data on a disposable, local test disk. Keep one
cooperating launcher per store. The concurrency is **inside** that job.
There are no kernel, hjfs, desktop, shell or CI changes.

## Launcher contract

- Keep `-r --vm-cow 536870912 --job-locks --store-lock /data` and the
  explicit mount grants. Add `--store-mib 8` for an 8 MiB limit per regular
  file on that mount. The argument is one decimal digit from 2 through 8.
  The job shares a separate store transfer budget of eight times that
  limit across all processes, including reads. Other mounts retain the
  4 MiB pool. The 65,536-call and 64 KiB transfer bounds still apply.
  Without this opt-in the previous limits apply.
- `--wal-index bank.db-shm` reserves one direct child of the locked
  writable store. An existing or inaccessible host entry aborts setup.
  The index is a volatile, job-local inode capped at 64 KiB. SQLite uses
  ordinary Unix VFS locks and MAP_SHARED at this name. Open handles,
  truncation, directory listing and mappings refer to the same bytes.
  Only shared, non-executable mappings are allowed. New mappings recheck
  mount rights. Existing mappings remain job-local until unmap or exit.
  No other mounted file becomes mappable. The index cannot be renamed,
  persisted or recreated while a deleted instance is still held.
- Keep all database files under one real directory. Avoid aliases, nested
  mounts and external access, including programs that ignore the launcher
  lock. The lock excludes a second cooperating runner, including a report.
  A stale native marker requires offline inspection. Never steal a lock.
- The native-only flag `--hjfs-sync` requires a writable locked store.
  The trusted launcher opens /srv/hjfs.cmd before executing the ELF.
  After guest success it sends a fixed sync command under the lock and
  another after verifying that its marker has left the directory. The hjfs
  worker can process remove-on-close after the close reply. The launcher
  probes the original Qid up to 100 times with 10 ms between probes.
  It never removes a marker by name. A new Qid on the same device means a
  subsequent launcher has acquired the store. An ambiguous lookup, timeout,
  failed open or short write is a launcher error. Check the launcher exit status,
  not just the execution counters. The service acts on the local hjfs
  instance. Only select it for the matching local store.
- `COMPACT_STORE_SYNC hjfs=requested acknowledged=0` means the launcher
  queued requests. The command pipe has no completion reply. Native
  fsync and fdatasync still return EOPNOTSUPP. The native example
  explicitly selects reboot policy with synchronous=OFF. Observe both
  hjfs sync messages externally before restarting. No power-loss,
  device-cache or per-commit durability guarantee is implied. Linux
  full mode uses SQLite FULL and explicit file and directory barriers.
  Failure of the initial directory sync aborts before database creation.
  Never automatically retry a failed operation with uncertain commit state.

## Workload and checks

The CPython CLI initializes 8,192 accounts with 320-byte profiles and
indexed transfer history. Each account starts at 100000 plus its ID.
Balances use integer units. The initial database occupies 2,826,240
bytes with the pinned SQLite build. The following test uses the default
Unix SQLite VFS, a 4 KiB page size and zero busy timeout.

1. Fork two readers before opening SQLite connections. Each begins a
   query-only transaction on its own connection after a pipe signal.
2. Pin reader A at revision 0. Transfer 17 units from 1 to 8192. Pin B at
   revision 1. Transfer 23 units from 1 to 2. The writer sees 99961.
   Reader A still sees 100001 and B sees 99984 when asked to finish.
3. Try a truncating checkpoint before releasing each reader. Both report
   busy. The number of frames copied advances from 0 to 5 out of 9
   when the first reader exits. All three processes share one scheduled
   job. This exercise measures overlapping transactions, not CPU parallelism.
4. Save a SHA-256 receipt for the WAL and exit without closing the
   writer. No persistent index is needed. On a fresh job, reject a torn
   or mismatched WAL before opening SQLite, reconstruct the index, check
   the second revision, run integrity and balance reconciliation, checkpoint
   and remove the receipt. The receipt is a corruption check, not authentication.
   This recovery command is scoped to the interrupted readers exercise.
   Other interruptions or missing files require offline inspection.
5. Test a transfer and a three-row CSV import. Each batch is one transaction.
   A failing row rolls back earlier rows. Use 1 to 256 rows, strictly
   decimal source,destination,units with no header. Replaying a batch
   posts it again. History shows the latest 20 entries for one account.
   Reports use read-only grants and reject live sidecars.

## Reproduce on Linux AMD64

Use the L19 build prerequisites and Python 3.12. No third-party binary is
checked in. The driver verifies pinned source inputs and builds a selected
standard library, the interpreter, SQLite and its Python extension.

```sh
set -e
python3 tests/test_phase9_tos1_l20.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l20.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l20/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so py ledger.rc sample.csv
sha256sum "$work/payload.tar.gz"
```

Compare the identical ELF directly on Linux and in both Compact policies.
The driver discards the Linux reference index only after all processes
exit. It compares stdout and main database bytes after each command and
independently checks every account and transfer after clean closes.
The negative paths inject unsupported sync, truncate a WAL, try a report
while recovery is pending and overdraw the second row of a batch.

## Reproduce in a Ryzova terminal

Install the matching native runner. Copy the test payload to /tmp in a
fresh AMD64 guest, verify its digest and use an unused data directory.
Wait for the two hjfs sync messages after each successful mutating job.
Stop on any error.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 /tmp/payload.tar.gz
tar xzf /tmp/payload.tar.gz
mkdir l20-data
rc l20/ledger.rc init
rc l20/ledger.rc readers
sha1sum -2 256 l20-data/bank.db l20-data/bank.db-wal l20-data/bank.db.pending
```

During init a second terminal running `rc l20/ledger.rc report` should
fail the store lock before executing Python. After the readers exercise,
restart the same disk and compare all three hashes before recovery.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 l20-data/bank.db l20-data/bank.db-wal l20-data/bank.db.pending
rc l20/ledger.rc recover
rc l20/ledger.rc transfer 1 2 5
cp l20/sample.csv l20-data/bank.db.csv
rc l20/ledger.rc batch
sha1sum -2 256 l20-data/bank.db
```

Restart once more. Compare the last database hash. The overdraw below
must fail without changing the hash or requesting a successful-job sync.
Expect revision 6, account 1 balance 100045 and 16 group totals.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 l20-data/bank.db
rc l20/ledger.rc transfer 1 2 999999
sha1sum -2 256 l20-data/bank.db
rc l20/ledger.rc audit
rc l20/ledger.rc history 1
rc l20/ledger.rc report
```
