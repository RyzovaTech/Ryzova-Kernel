<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W26 · Writable Windows file views

A Windows x64 CLI can edit a private result through overlapping memory
views. Grant each such result with `-mapped-output NAME MEMBER` inside
a W25 `-output-dir DIR` launch. Windows sees the virtual NAME. Only the
launcher chooses DIR and MEMBER. Existing `-map-file` and `-input-file`
data remain read-only. Ordinary outputs and redirected streams still
reject section creation.

## Try the mapped editor

On the host, generate the test PE and source file from this checkout.

~~~sh
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w26_views import INPUT, fixture
Path('edit.exe').write_bytes(fixture())
Path('source').write_bytes(INPUT)
PY
~~~

Place them and the pinned W20 `rg.exe` in a private writable hjfs working
directory on the rebuilt pc64 guest. Use a fresh destination named saved.

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file මුල.txt source -output-dir saved -mapped-output සටහන්.txt text -mapped-output 確認.bin proof -stdio -argv edit.exe
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file සටහන්.txt saved/text -stdio -argv rg.exe --mmap -j1 -n -b -o -F සිංහල සටහන්.txt
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file සටහන්.txt saved/text -stdio -argv rg.exe --no-mmap -c -F සිංහල සටහන්.txt
~~~

Expect two matches from the first search and a count from the second.

~~~text
1:4091:සිංහල
9:69627:සිංහල
2
~~~

The generated editor copies 128 KiB into its first result. It opens two
writable views and one read-only view, closes both handles and edits two
ranges across 4 KiB page boundaries. The second writable view starts
64 KiB into the file. A read through the overlapping views supplies the
16 bytes written into a second, newly extended file. The input stays
unchanged. A second launch against the same destination must fail.

## Supported contract

- `CreateFileMappingW` and `CreateFileMappingA` accept unnamed, file-backed
  sections. `PAGE_READWRITE` needs a mapped result and a disk handle open
  for both read and write. `PAGE_READONLY` needs read access. A zero
  maximum uses the current file length. Empty sections are refused.
  A larger writable maximum extends the result with charged zero bytes.
- `MapViewOfFile` accepts `FILE_MAP_READ` and, on writable sections,
  `FILE_MAP_WRITE` alone or combined with read. Offsets align to 64 KiB.
  Length zero maps the remaining section. Views have exact byte bounds.
  Each section retains its original maximum, even when the file grows.
- Loads, stores and synchronous file I/O share the same private bytes.
  Overlapping file and view transfers preserve their original source bytes.
  A view survives closing both handles. `UnmapViewOfFile` requires the
  original base. Retired addresses cannot be reused during the launch.
- An open section, a duplicate or a surviving view blocks truncating
  opens, `SetEndOfFile` and W25 copy, move and delete operations involving
  that mapped result. Close and unmap before changing its name.
- `FlushViewOfFile` validates a live result range. A zero byte count means
  through the end of the view. Stores are already visible within the
  invocation. Flush neither publishes files nor promises disk durability.
- W25 still caps a launch at eight outputs, 1 MiB per output and 4 MiB
  total charged work. Mapped stores, file copies, ordinary writes and
  extensions all spend that shared allowance. Read and view budgets
  remain in force. The 16 active views are shared with read-only inputs.
- A clean zero exit and successful stream delivery are prerequisites for
  publication. Faults, exhausted quotas and nonzero exit discard the group,
  even after flush. Use the W25 private-directory and no-replace rules.

No executable, copy-on-write, named, anonymous or cross-process sections
are supported by this profile. There is no writable host mount or hardware
power-loss guarantee. This test covers Windows CLI programs on AMD64.

## Reproduce the checks

Use Python 3.12 and matching revisions on Windows x64 and Linux. The
[workflow](../.github/workflows/compact-windows-tos1-w26.yml) pins the
boot disk and verifies the W13 archive and the embedded Windows ripgrep.
Run the native reference command in Bash on Windows. Copy the resulting
JSON to Linux. Use the same GITHUB_SHA value if set.

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w26_views.py -v
python scripts/compact_windows_w26_views.py --archive release.zip --windows > reference.json
python3 -B scripts/compact_windows_w26_views.py --archive release.zip --reference reference.json
CW_W26_REFERENCE=reference.json CW_RG_EXE=/absolute/path/rg.exe python3 -B tests/fixtures/windows_w26_tos1_guest.py 9front.qcow2.gz 9front.qcow2 /tmp/new-w26
~~~

Compare exact bytes and exit codes without normalization. The guest
fixture builds and installs the runtime, terminal router and kernel.
It checks direct and routed execution, a late exit 23, collision refusal,
hjfs sync, then a new VM boot on the same disk. Both searches run without
downloading the saved files again. The fixture also checks recovery.
