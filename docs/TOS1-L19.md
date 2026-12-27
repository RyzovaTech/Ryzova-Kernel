# TOS1-L19 · Exclusive stores, WAL recovery and Python reports

L19 extends the [L18 job-local byte-range locks](TOS1-L18.md) in the
AMD64 Compact Linux terminal runtime. Use an isolated, disposable store.
There is no kernel, GUI, shell or CI change.

## Contract

Use `-r --job-locks --store-lock /data -M rw:/data=HOST_DIRECTORY`. The
argument selects exactly one guest mount. At most this mount can be
writable. Other grants must be read-only. The launcher holds a nonblocking
exclusive lock through job completion, including guest fork and exec.
A second cooperating invocation, including a read-only report, must wait
outside the runner or fail. No retries or timed lock stealing occur.

- The Linux probe takes flock on the open directory descriptor. The kernel
  releases it on close or process death. A conflicting or invalid store
  grant exits 75 before executing the ELF.
- The Ryzova native launcher creates .ryz-store-lock at the store root with
  OEXCL and ORCLOSE. The marker is reserved and hidden on that mount.
  The launcher needs directory write permission even for read-only guest
  access. The guest receives no extra rights. Use a local hjfs directory
  that supports exclusive creation and remove-on-close. If a crash leaves
  a stale marker, fail closed. Inspect the disk offline before any cleanup.
- All clients must choose the same store root and use the same backend
  and protocol. Directory aliases, nested overlapping grants, external
  writers and unguarded launchers are outside the contract. No arbitration
  between the POSIX and hjfs backends. Guest fcntl remains job-local.
- Large jobs can write files up to 1 MiB on this mount. The default writable
  cap remains 64 KiB. The 64 KiB transfer and 4 MiB traffic budgets remain.
  The read-only report still requires a checkpointed database.

## Storage semantics

The test application uses SQLite 3.46.1, the unix VFS and EXCLUSIVE locking
before the first WAL access. SQLite keeps the WAL index in process memory.
It uses a single active connection, with no shared -shm mapping or concurrent
reader guarantee. The writer commits two transactions, makes a third update
spill frames, then exits 17 without calling close. Its supervisor must
exit zero. Recovery checks integrity and the contents of every row before
a TRUNCATE checkpoint. The host driver separately checks the frame layout
and reads all rows with host SQLite.

| Policy | Behavior |
|---|---|
| full | Linux reference and POSIX probe. Require directory fsync before creation, SQLite synchronous=FULL, explicit WAL and directory sync after commits, and database and directory sync after checkpoint. |
| reboot | Native rc launchers and test backend refusing fsync. Explicit synchronous=OFF. Requires a separate filesystem sync and orderly restart. |

There is no automatic fallback. A backend returning EOPNOTSUPP must reject
full mode. Native hjfs has no verified per-file durability barrier. A sync
request plus a restart checks persistence under those conditions only.
No physical disk or abrupt power-loss guarantee follows.

Snapshot copies a checkpointed database to a new file, prefixes the SHA-256
of the payload and publishes by same-directory rename. Restore checks the
digest, database integrity and row contents before publication. Full mode
syncs the staged file before rename and directory after rename. A failure
after rename can leave a published file with uncertain durability. Use
only trusted archives. The digest detects corruption and provides no
authentication. The commands refuse live journals, existing targets and
partial attempts. Inspect partial files offline. Never overwrite the only
copy of a database.

## Reproduce on Linux AMD64

Use the L18 build dependencies and Python 3.12. The shared library builder
also builds zlib and mmap, which the WAL launcher does not grant. Pinned
sources are checked before compilation.

```sh
set -e
python3 tests/test_phase9_tos1_l19.py -v
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 scripts/compact_linux_l19.py "$work/cpython" "$work/out" --jobs 4 \
    --sqlite "$work/sqlite" --zlib "$work/zlib" --repeats 3
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l19/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so py write.rc recover.rc report.rc snapshot.rc restore.rc
sha256sum "$work/payload.tar.gz"
```

The driver compares identical Linux CPython executables and checks stdout,
database bytes, backup contents, refusal of damaged input and sync failure.
For the same 16 totals it rotates three variants each round. The first
aggregates individual rows in Python source. The second uses SQL GROUP BY
with the same source. The third runs that query from application bytecode
built with the target interpreter. All use -B -S and the same reduced
standard library. Compare median guest instructions, syscalls and page
counts. These counters do not measure elapsed time or general Python speed.

## Ryzova terminal test

Install the matching native runner in an isolated AMD64 guest. Transfer
the payload to /tmp, check its digest against the host, and use fresh paths.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 /tmp/payload.tar.gz
tar xzf /tmp/payload.tar.gz
mkdir l19-data
rc l19/write.rc >/tmp/primary >[2=1] &
```

While l19-data/.ryz-store-lock exists, try `rc l19/write.rc` in a second
terminal. Expect a lock refusal before the ELF runs. Wait for the first
command to finish and the marker to disappear. Check the supervisor result.

```sh
cat /tmp/primary
sha1sum -2 256 l19-data/orders.db l19-data/orders.db-wal
echo sync >> /srv/hjfs.cmd
sleep 6
```

Wait for filesystem sync and restart the same disk. Check that both hashes
match the first boot before running recovery. Stop on errors.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 l19-data/orders.db l19-data/orders.db-wal
rc l19/recover.rc
rc l19/report.rc
rc l19/snapshot.rc
sha1sum -2 256 l19-data/orders.db l19-data/orders.db.backup
echo sync >> /srv/hjfs.cmd
sleep 6
```

Restart again and verify both hashes. Preserve the original database
under a fresh name on this disposable test disk. Restore must produce
identical bytes and all 16 totals. Expect 4,096 rows and sum 25,171,975.

```sh
. /rc/lib/ryz-env
cd /usr/glenda
sha1sum -2 256 l19-data/orders.db l19-data/orders.db.backup
mv l19-data/orders.db l19-data/previous.db
rc l19/restore.rc
sha1sum -2 256 l19-data/previous.db l19-data/orders.db
rc l19/report.rc
```
