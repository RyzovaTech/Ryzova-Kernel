# TOS1-L18 · Job-local file locks and a recoverable Python ledger

L18 extends [L17](TOS1-L17.md) in the AMD64 Compact Linux terminal
runtime. It uses the same upstream Linux CPython 3.12.10 executable and
SQLite 3.46.1 sources. The selected library now includes the upstream
multiprocessing fork implementation. No system Python or network access is
required inside the guest.

## Lock scope

Use `--job-locks` only on a directory reserved exclusively for one runner.
Every reader and writer must participate in the same job. The launcher
requires explicit directory grants and leaves locking disabled by default.
Two terminal commands running concurrently have independent tables.
External programs, other runners and writes ignoring advisory locks are
outside this protocol. Keep the files private and disposable.

- On regular mounted files, AMD64 fcntl commands F_GETLK and F_SETLK
  support shared reads, exclusive writes and unlocks. The runner decodes
  the 32-byte guest flock using checked buffer transfers. Each backend
  provides device and inode identity from the opened handle. The native
  backend uses server type, device and qid path.
- The cooperative scheduler serializes updates. Lock owners are guest
  process IDs. Threads sharing the file table use the same owner. Fork
  inherits descriptors without inheriting locks. Any close of that inode
  by the owner releases its records, including dup2 replacement and
  close-on-exec. Other records survive exec. Final exit releases locks.
- SEEK_SET, SEEK_CUR and SEEK_END, negative lengths and through-EOF locks
  are normalized to half-open intervals. Locking beyond current EOF is
  allowed, including SQLite's high lock bytes. File size, I/O and
  instruction limits are unchanged. Conflicts return EAGAIN. The per-job
  limit is 64 intervals. A split or insertion that cannot fit returns
  ENOLCK without disturbing existing locks.
- Blocking F_SETLKW, OFD locks, flock, WAL and locks on private synthetic
  VFS nodes are outside this implementation. Native fsync still reports
  unsupported. This exercise uses SQLite unix, DELETE and synchronous=OFF.
  It checks process interruption and a synchronized guest disk restart.
  It makes no power-loss or physical-hardware guarantee.

The L18 kit sets SQLITE_DEFAULT_SYNCHRONOUS=0 for its private SQLite
library. SQLite may request an initial hot-journal sync before the
application can issue its first PRAGMA. The default L16 and L17 builds
are unchanged. Never use this private library for valuable data. The
Linux comparison runner links a test-only fsync wrapper that returns
EOPNOTSUPP to match the native mount. The actual runtime still reports
the backend result and does not simulate successful sync.

## Regression tests

Run from the repository root with a Linux AMD64 compiler and Python.

```sh
python3 tests/test_phase9_tos1_l18.py -v
python3 -m unittest discover -s tests -p 'test_phase9_tos1_l1[5678].py' -v
```

The tests compare a static ELF on Linux and the sanitized Compact Linux
jobs interpreter. They cover lock ranges, readers, contention, hard-link
aliases, descriptor replacement, exit, exec, permission revocation, bad
addresses, table exhaustion and the default opt-out. Environment tests
cover conflicting roots, dependency backtracking and changes to a site.

## Build and compare with Linux

Use the same AMD64 build dependencies as L17. Only the build host needs
access to the upstream sources. Use a clean working directory.

```sh
set -e
work=$(mktemp -d)
export COMPACT_MUSL_DIR="$work/musl"
python3 scripts/phase9_compiler.py --build "$COMPACT_MUSL_DIR"
git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython.git "$work/cpython"
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib.git "$work/zlib"
git clone --depth 1 --branch v1.14.24 https://github.com/mattn/go-sqlite3.git "$work/sqlite"
python3 -m pip install --no-deps --only-binary=:all: --target "$work/deps" packaging==26.4 pyhumps==3.8.0
python3 scripts/compact_linux_l18.py "$work/cpython" "$work/out" --jobs 4 \
    --packaging "$work/deps/packaging" --humps-root "$work/deps" \
    --sqlite "$work/sqlite" --zlib "$work/zlib"
cat "$work/out/results.json"
tar --format=ustar --sort=name --mtime=@1744070400 --owner=0 --group=0 --numeric-owner \
    --transform='s,^,l18/,' -C "$work/out" -czf "$work/payload.tar.gz" \
    python ld.so _sqlite3.so libsqlite3.so array.so zlib.so py wheels \
    install.rc exercise.rc reuse.rc recover.rc report.rc
sha256sum "$work/payload.tar.gz"
```

The build driver compares all five commands directly on Linux and under
the interpreter with separate state directories. It checks identical
database bytes, independent host reads of every recovered row and rejection
of a modified package. It also compares guest instruction counts for the
read-only report with and without Python's automatic site startup.

## Reproduce from the Ryzova terminal

Install the matching native Compact Linux runner. Transfer the verified
archive to a fresh, isolated test guest with hjfs. Do not reuse an existing
state directory. Compare the digest with the build host before extraction.

```sh
cd /usr/glenda
sha1sum -2 256 /tmp/payload.tar.gz
tar xzf /tmp/payload.tar.gz
mkdir l18-state l18-state/store l18-state/data
rc l18/install.rc
rc l18/exercise.rc
sha1sum -2 256 l18-state/data/orders.db l18-state/data/orders.db-journal
echo sync >> /srv/hjfs.cmd
sleep 6
```

The installer resolves three root constraints together using at most eight
locked pure Python wheels. The host generates a manifest of file digests
from the verified plan. Install publishes a new site by directory rename.
Subsequent launches verify the exact directory contents and digests before
adding it to the import path. The kit and manifest must remain trusted.
This is a numeric constraint subset with no build hooks or arbitrary pip
support. The installed packages are pyhumps 3.8.0, release-report 1.0 and
report-db 1.0.

The exercise uses a private 256-row ledger. A fork worker holds a SQLite
write reservation while the parent verifies the prior committed sum and
observes SQLITE_BUSY on a competing writer. Two pipes coordinate commit.
A second worker spills dirty pages and exits 17 without closing SQLite.
The supervisor must exit zero with a changed database and a rollback
journal present. Restart the guest with the same writable disk. Do not
reinstall the runtime, kit or wheels. Check that both digests survived.

```sh
cd /usr/glenda
sha1sum -2 256 l18-state/data/orders.db l18-state/data/orders.db-journal
rc l18/reuse.rc
rc l18/recover.rc
sha1sum -2 256 l18-state/data/orders.db
rc l18/report.rc
sha1sum -2 256 l18-state/data/orders.db
```

Reuse has no wheel mount, zlib grant or write grant. Recovery consumes
the journal once. Report uses only read-only mounts. Both check integrity
and every row. The two final digests must agree. Expected output includes

```text
verified 18 package files
multiprocessing fork, reader isolation, SQLITE_BUSY, commit OK
writer exited 17 with hot journal
reused pyhumps==3.8.0 release-report==1.0 report-db==1.0
recovered 256 pageChecksum=98689
read-only 256 pageChecksum=98689
```
