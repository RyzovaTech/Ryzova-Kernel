# TOS1-W22 · Read-only Windows file mappings

A Windows x64 terminal program can now read a selected file through a
mapped view. The guest receives a virtual address in the interpreter.
The launcher opens the source once, and the interpreter fetches the pages
that the guest reads. No host directory, host pointer, native executable
mapping or write capability is passed to the guest.

## Terminal example

Use the W20 pinned `rg.exe` in a writable test directory. Choose a new
scratch name. These commands give the two files names in the virtual
directory `src` and ask ripgrep to search it recursively.

```sh
. /rc/lib/ryz-env
ryz env windows
echo 'needle one' >one
echo 'needle two' >two
ryz run -scale -cli -b 16777216 -swap private -map-file src/a.txt one -map-file src/sub/b.txt two -argv rg.exe --mmap --sort path --path-separator / -n -F needle src
```

The expected matches are `src/a.txt:1:needle one` and
`src/sub/b.txt:1:needle two`. The W21 `-input-file NAME SOURCE` option
continues to take an immutable snapshot of at most 64 KiB. It can be
combined with `-map-file NAME SOURCE`. Both kinds can be mapped. Neither
implicitly authorizes stdin. Terminal routing, the desktop and the
default launch profile are unchanged.

Omit `-stdio` to see the counters. The `CW_MAP` line reports paged
files, sections, successful views, explicit unmaps, peak live views,
logical bytes read through views, page fills and bytes fetched for those
fills. `CW_FILES` counts ordinary reads separately. A successful search
alone cannot prove mmap use because programs can fall back to reads.
Use `-stdio` when scripts need the exact guest streams and exit code.

## Boundaries

- Up to 32 explicit aliases, including at most eight snapshots, share
  the W21 case-folded ASCII namespace. All aliases are checked for
  conflicts before opening sources. Each paged file can be up to 8 GiB,
  with 32 GiB combined. The source must be trusted and stable. A rename
  cannot retarget its open descriptor. Cache fills check size and the
  host modification timestamp or guest Qid version before and after
  reading. This is a best-effort change check. Cached pages are not
  revalidated on each hit, and same-version edits can escape detection.
  Use snapshots for small inputs requiring isolation from later edits.
- A shared, direct-mapped cache holds at most 64 data pages of 4 KiB.
  This is 256 KiB of file payload in addition to the PE pager, snapshots,
  metadata, process heap and stack. A launch permits 64 MiB of logical
  file reads and 64 MiB of page fills, with a separate 4 MiB sublimit
  on snapshot reads. Reads through views also count. Repeated access
  can reach the budgets before a large sequential search finishes. The
  existing 16,777,216-instruction ceiling remains in force.
- CreateFileMappingW/A accepts unnamed PAGE_READONLY sections on readable
  files. MapViewOfFile accepts FILE_MAP_READ with 64 KiB-aligned offsets.
  A zero length extends to the section end. The interpreter checks both
  halves of 64-bit offsets and rejects writes, execution, empty mappings,
  overflow and access beyond the requested range. Closing a file or section
  preserves existing views. UnmapViewOfFile retires the exact base address.
  The process releases remaining views and descriptors at shutdown.
- At most 16 views and 30 file, search or section handles can be live.
  DuplicateHandle supports same-process, non-inheritable file and section
  duplicates with DUPLICATE_SAME_ACCESS. File duplicates share a cursor.
  Named or anonymous shared memory, copy-on-write, writable mappings,
  cross-process duplication, arbitrary host directory traversal and
  file-backed execution are outside this profile.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w22_maps.py -v
url=$(python3 scripts/compact_windows_w13_vscode.py --url)
curl -fsSL --retry 3 "$url" -o release.zip
python3 -B scripts/compact_windows_w22_maps.py --archive release.zip > hosted.json
unzip -p release.zip '*@vscode/ripgrep-universal/bin/win32-x64/rg.exe' > rg.exe
CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w22_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w22
```

Use the W22 workflow for the pinned bootstrap and CI prerequisites.
On Windows AMD64 run the same comparison script with `--windows` and
save its JSON. Pass `--reference reference.json` to the Linux invocation
at the same revision. Use the same GITHUB_SHA setting on both sides.

The generated PE opens two views of a sparse file, closes the mapping and
file, then checks a load that crosses a page and writes a marker from
offset 4 GiB plus 64 KiB. Three page fills fetch 8,204 bytes. The sparse
file proves offset handling. The separate unmodified ripgrep tests cover
a full 4 MiB search with and without mmap, boundary matches, no match,
UTF-16 text and a mixed-source tree. The guest harness rebuilds and reboots
pc64, checks the runtime hash and verifies results through the terminal.
These tests do not qualify the VS Code desktop application, Windows in
general or physical hardware.
