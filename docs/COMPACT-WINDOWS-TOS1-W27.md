<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W27 · Private Windows file views above 4 GiB

Use `-cow-file NAME SOURCE` to let a Windows x64 command edit its own
memory view of an existing file. The launcher opens SOURCE read-only.
Each copy-on-write view starts clean, including a second view from the
same section at the same offset. For example, a program can try two
edits of a large input and save selected ranges as separate results.

## Run the example

Create the AMD64 client and two small data files in a clean host directory
with this checkout's scripts on the Python path.

~~~sh
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w27_cow import PREFIX, TAIL, fixture
for name, data in [('prefix', PREFIX), ('tailbytes', TAIL), ('edit.exe', fixture())]:
    with Path(name).open('xb') as stream:
        stream.write(data)
PY
~~~

Transfer those three files and the pinned W20 Windows `rg.exe` to a
fresh directory on the rebuilt pc64 guest. Create the sparse file on
hjfs so the large zero range need never travel over the network.

~~~sh
. /rc/lib/ryz-env
ryz env windows
cp prefix high
dd -if tailbytes -of high -trunc 0 -bs 65536 -seek 65537
ryz run -scale -cli -b 16777216 -swap private -workdir . -cow-file මුල.txt high -output-dir saved -output-file සටහන්.txt first -output-file වෙනත්.txt second -output-file 確認.bin control -stdio -argv edit.exe
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file සටහන්.txt saved/first -stdio -argv rg.exe --mmap -j1 -n -b -o -F සිංහල සටහන්.txt
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file වෙනත්.txt saved/second -stdio -argv rg.exe --no-mmap -c -F other-view-only! වෙනත්.txt
cmp tailbytes saved/control
~~~

The first search prints `1:4091:සිංහල`. The second prints `1`. The control
matches the entire original window. Reusing the saved directory fails.

The client maps 131,086 bytes beginning at 4 GiB + 64 KiB, closes its file
and section handles, then writes two different 16-byte strings across the
same page boundary in two private views. It flushes both, exports each
whole view and an independent read-only view through `WriteFile`, then
unmaps all three. The expected diagnostic without `-stdio` is
`CW_COW views=2 pages=4 live=0 peak=4 stored=32`.

## Runtime contract

- The grant works only in the paged CLI. `CreateFileMappingW/A` accepts
  unnamed `PAGE_WRITECOPY` or `PAGE_READONLY` sections on a readable
  handle. `FILE_MAP_COPY` requires the new grant. Ordinary `-map-file`,
  `-input-file` and W26 `-mapped-output` retain their existing rights.
  The new grant cannot extend the source or open it for disk writes.
- `MapViewOfFile` and `MapViewOfFileEx` with a null base use 64 KiB
  offset alignment. Length zero means through the end of the section.
  Exact byte bounds apply, including the last partial page. Fixed base
  placement, executable views, named and anonymous sections are outside
  this profile.
- Clean bytes use the W22 pinned file and page cache. A first write
  copies just the affected 4 KiB pages into that view. Ordinary reads
  through the disk handle still see source bytes. Keep the input stable
  throughout execution. Metadata checks on cache fills cannot guarantee
  a filesystem snapshot during external changes.
- `FlushViewOfFile` validates a live private range and leaves edits in
  memory. Unmap or process teardown discards them. Persistence requires
  explicit writes to separately granted outputs. W25 publication rules
  apply, including discard after a fault or nonzero guest exit.
- Limits per launch include 16 live views, 256 live private pages (1 MiB
  payload), 1,024 total private page allocations and 4 MiB of shared
  write work including repeated stores and output writes. Unmap releases
  live capacity. Cumulative counters never reset during a launch. Dirty
  reads count toward the 64 MiB logical read limit. The separate 64 MiB
  backing-fetch budget, 8 GiB per input, 32 GiB aggregate paged input
  and 1 MiB per result limits still apply.

## Reproduce the checks

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w27_cow.py -v
python3 -B scripts/compact_windows_w27_cow.py --archive release.zip --windows > reference.json
python3 -B scripts/compact_windows_w27_cow.py --archive release.zip --reference reference.json
~~~

Use a Windows x64 shell with UTF-8 redirection for the second command
and Linux for the others. Use the same revision and `GITHUB_SHA` value.
The [W27 workflow](../.github/workflows/compact-windows-tos1-w27.yml)
obtains and verifies the W20 archive, compares the native and hosted
records, builds pc64 and runs two QEMU boots. The guest check covers
direct and terminal execution, failed publication, sync and fresh
searches after reboot. It checks source size, prefix and the entire
high window. It does not hash the intervening sparse hole. The test PE
performs the private edits. Stock Windows ripgrep searches the exports.
Desktop applications and physical machines are outside this test.
