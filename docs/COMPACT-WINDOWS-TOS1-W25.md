# TOS1-W25 · Windows output directories

A terminal launch can now collect up to eight results in **one new
directory**. The Windows program sees only the names explicitly granted
to it. The launcher publishes the directory in one rename after a clean
zero exit and successful delivery of any remaining terminal streams.
A nonzero exit discards the whole group, including redirected diagnostics.
Leave stderr on the terminal if you need to see errors from a failed job.

## Try it on pc64

Start rc in a private, writable hjfs directory containing the pinned
Windows x64 ripgrep from W20. Use a fresh destination name.

~~~sh
. /rc/lib/ryz-env
ryz env windows
echo 'TOKEN one' >source
echo 'TOKEN two' >>source
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file in.txt source -output-dir report -stdout-file hits.txt hits -stderr-file debug.txt debug -stdio -argv rg.exe --debug --mmap -j1 -F -r සිංහල TOKEN in.txt
cat report/hits
cat report/debug
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file hits.txt report/hits -stdio -argv rg.exe --no-mmap -c -F සිංහල hits.txt
~~~

The first launch replaces TOKEN in both matching lines and puts ripgrep's
debug log in a separate file. The second explicitly grants the saved hits
as input. It should print 2. The original source stays unchanged.
Repeating the first command with the same report name must fail to publish.

## Caller contract

- Add `-output-dir DIR` once. Add one or more `-output-file NAME MEMBER`,
  `-stdout-file NAME MEMBER` or `-stderr-file NAME MEMBER` grants in any
  order. Each stream can be redirected once. Without a directory, only
  one output grant is allowed and its last argument remains the W24
  destination file. A standalone stderr grant works too.
- DIR and each MEMBER are launcher basenames of 1–63 ASCII letters,
  digits, dots, underscores or hyphens. A leading dot is forbidden.
  Members must be distinct ignoring ASCII case. Keep the scratch name
  separate. Do not grant untrusted users access to the working directory.
- NAME is a W23 virtual file. Use `-workdir .` or a granted parent to
  allow Unicode. No guest spelling becomes a host path. A directory
  grant does not expose a host directory or grant any guest children
  by itself. All inputs and outputs together must fit the 32 aliases.
- An ordinary output starts absent. Redirected streams start as empty
  files with independent writable handles in GetStdHandle and the x64
  process parameters. Only created files still present at exit are
  published. If none survive, no directory appears.
- Each result has a 1 MiB limit. Up to eight buffers are allocated on
  demand. The entire launch shares 4 MiB of writes, zero-filled holes
  and copied bytes. Deleting, shrinking or replacing files never refunds
  that work. Copies also use normal read budgets. Renames exchange
  backing buffers without copying bytes.

## Guest file operations

The W24 synchronous handle operations apply to each output. The following
wide-character calls are enabled only with `-output-dir`. They require
closed disk handles on both names, including duplicates. They cannot
change a directory or operate on redirected streams.

| Operation | Supported behavior |
| --- | --- |
| CopyFileW | Copy bytes from a granted input or a live output into an ordinary result. Honor fail-if-exists. |
| MoveFileW | Move a live result to an absent result slot. |
| MoveFileExW | Accept zero or MOVEFILE_REPLACE_EXISTING (1). Only another granted ordinary result may be replaced. |
| DeleteFileW | Remove a live ordinary result from this invocation. Its grant remains available for recreation. |

Input grants can never be moved, deleted or overwritten. There is no
metadata replication, open-file rename, delete-pending state, arbitrary
temporary name, writable mapping or general Windows filesystem support.
A handled Win32 error may still be followed by a successful exit.
Quota exhaustion, interpreter faults and instruction limits abort the job.

## Publication and diagnostics

The runtime writes all members privately, closes each and then names the
directory with hjfs dirwstat or Linux renameat2 with RENAME_NOREPLACE.
Even an empty existing directory is a collision. Group publication fails
on hosts without the required rename primitive. Single-file publication
retains the W24 path. Temporary names use the .cw25- prefix for directories.
Ordinary write and rename failures trigger cleanup. Crashes or filesystem
cleanup errors can leave private staging data. No power-loss durability
or recovery guarantee is made.

Without `-stdio`, CW_OUTPUT reports the surviving file count, write count,
bytes written, work charged, total surviving bytes and number published.
The final launch status includes publication errors. CW_SCALE alone only
describes execution. Terminal bytes sent before publication cannot be
recalled.

## Reproduce

Use Python 3.12 and the same revision on Windows x64 and Linux. The
archive is the pinned W13 VS Code distribution. Its checksum and the
embedded rg.exe digest are checked before execution. The workflow lists
guest dependencies and the pinned boot disk checksum.

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w25_results.py -v
python scripts/compact_windows_w25_results.py --archive release.zip --windows > reference.json
python3 -B scripts/compact_windows_w25_results.py --archive release.zip --reference reference.json
CW_W25_REFERENCE=reference.json CW_RG_EXE=/absolute/path/rg.exe python3 -B tests/fixtures/windows_w25_tos1_guest.py 9front.qcow2.gz 9front.qcow2 /tmp/new-w25
~~~

Run the reference command under Windows with a byte-preserving redirect,
then transfer the JSON to Linux. Use identical GITHUB_SHA values if set.
A generated AMD64 client copies, renames, replaces and deletes Unicode
files and writes to both disk streams. The pinned rg.exe replaces 40
markers with Sinhala text. A new invocation counts the saved lines.
Only the machine-specific current directory and hostname in the debug
log are normalized for the Windows comparison. Other outputs are
byte-checked. QEMU covers direct and terminal launches, empty and occupied
destination collisions, nonzero discard and recovery. These checks do
not qualify desktop VS Code, Electron or physical hardware.
