<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W31 · Windows SQLite on the Ryzova terminal

The W31 workload uses the x64 sqlite3.exe and sqldiff.exe from the
[SQLite 3.55.0 tools archive](https://www.sqlite.org/2026/sqlite-tools-win-x64-3550000.zip).
The runner checks the archive SHA3-256 and both PE SHA-256 digests before
execution. The repository contains no copy of the tools. SQL parsing,
B-trees, journaling, backup and comparison run inside the Windows programs.

## Try it on pc64

From the repository root on a development host with Python 3.11 or later,
extract only the two pinned executables into a fresh directory.

~~~sh
mkdir tools31
curl -fsSL --retry 3 https://www.sqlite.org/2026/sqlite-tools-win-x64-3550000.zip -o tools31/release.zip
PYTHONPATH=scripts python3 -B -c 'from pathlib import Path; from compact_windows_w31_sqlite import unpack; unpack(Path("tools31/release.zip"),Path("tools31"))'
~~~

Transfer the two .exe files to an empty directory on the rebuilt pc64 guest.
These are rc commands. The two adjacent single quotes inside a quoted
argument produce one SQL quote.

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -stdio -argv sqlite3.exe -batch ':memory:' 'SELECT sqlite_version(), 6*7;'
ryz run -scale -cli -b 16777216 -swap private -workdir work -output-dir ledger -output-file work/db.sqlite db.sqlite -output-file work/db.sqlite-journal journal -stdio -argv sqlite3.exe -batch db.sqlite 'BEGIN IMMEDIATE; CREATE TABLE city(name TEXT); INSERT INTO city VALUES(''කොළඹ''),(''ගාල්ල''); COMMIT; PRAGMA integrity_check;'
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/source.db ledger/db.sqlite -stdio -argv sqlite3.exe -batch -readonly -json source.db 'SELECT name FROM city ORDER BY rowid;'
~~~

The first command prints 3.55.0|42. The transaction prints ok and the JSON
query returns the two Sinhala names. The output directory must be new. The
database and its rollback journal are separate guest grants. SQLite removes
the journal on success. To edit a saved database, use a new output grant
and restore a private copy. The original input stays immutable.

~~~sh
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/source.db ledger/db.sqlite -output-dir edited -output-file work/db.sqlite db.sqlite -output-file work/db.sqlite-journal journal -stdio -argv sqlite3.exe -batch db.sqlite '.restore source.db' 'INSERT INTO city VALUES(''මහනුවර''); PRAGMA integrity_check;'
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/source.db ledger/db.sqlite -input-file work/other.db edited/db.sqlite -stdio -argv sqldiff.exe --summary source.db other.db
~~~

The comparison should report one insertion and two unchanged rows.

## What the tests measure

The automated example uses a separate two-table ledger with a foreign key
and an index. The workflow compares the same executables against native
x64 Windows, the hosted interpreter and a source-built pc64 QEMU guest.
It checks standard output, standard error, exit status and the SHA-256
of every resulting database. The guest also checks the runtime and both
executable hashes on each boot.

| Case | Required observation |
| --- | --- |
| Recursive in-memory query | Version 3.55.0, sum 5050 and සිංහල |
| Create and commit | Default DELETE journal, savepoint rollback and full rollback, three sales totaling 500, integrity ok |
| Duplicate key | Exit 1 with a UNIQUE error, no published directory in Ryzova |
| Reopen after sync and reboot | Same 20,480-byte file, indexed JSON join with totals 200 and 300, integrity ok and no foreign key violations |
| SQL from standard input | Column headers and three CSV rows with CRLF endings |
| Backup and comparison | .backup into a fresh database, sqldiff reports all five rows unchanged |
| Restore and comparison | .restore into a new database, total 510, one update, one deletion, one insertion, original digest preserved |

The backup and source have different database headers. Each is compared to
its corresponding Windows file. The sqldiff results verify logical contents.
The negative test isolates the native working directory because an earlier
successful SQL statement may already have committed before a later failure.
Ryzova publishes the result group only after a successful process exit.

## Reproduce

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w31_sqlite.py -v
python3 -B scripts/compact_windows_w31_sqlite.py --archive tools31/release.zip > hosted.json
~~~

On Windows x64, use the same script with --windows to produce reference.json.
Use --reference reference.json on the hosted run to require exact agreement.
Keep GITHUB_SHA equal on both hosts, or unset it on both for a local run.
The W31 workflow includes the pinned W6 bootstrap acquisition and verification.
Given those two input images and a new output path, run the guest check with

~~~sh
CW_W31_ARCHIVE=tools31/release.zip CW_W31_REFERENCE=reference.json python3 -B tests/fixtures/windows_w31_tos1_guest.py 9front.qcow2.gz 9front.qcow2 proof31
~~~

## Scope

- The paged CLI accepts up to one page of aligned zero padding in a read-only
  import address table ending exactly at the import directory. Only verified
  import slots become executable call tokens.
- Synchronous disk handles support 64-bit offsets with null events. The
  runtime tracks up to 64 shared or exclusive ranges across private opens.
  Duplicate handles share ownership. An unavailable blocking lock returns
  an error. The locks do not coordinate independent jobs or host processes.
- Guest instruction counts provide a virtual tick counter. Timezone conversion
  uses UTC. Control handler registration has no signal delivery. Exclusive SRW
  locks and locked arithmetic use the serial worker model.
- Existing snapshot, output and work limits remain in effect. The examples
  use 64 KiB maximum input snapshots, 1 MiB per output, a 4 MiB aggregate
  write budget and at most 16,777,216 guest instructions per invocation.
  File flushes complete against private storage. The persistence test uses
  an explicit hjfs sync before restarting the VM.
- Coverage is limited to the tested batch commands. Live shared databases,
  WAL coordination, asynchronous I/O, crash recovery, interactive editing,
  desktop applications and physical hardware remain unverified.
