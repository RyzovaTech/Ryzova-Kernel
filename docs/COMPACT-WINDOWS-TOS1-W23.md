# TOS1-W23 · Unicode names and working directories

A terminal user can give a Windows console program a starting directory
inside its private file tree. The optional `-workdir NAME` selects the
directory and enables Unicode names in that launch. Use `-workdir .` for
the virtual root. This option requires `-scale -cli` and at least one
explicit file grant. Without it the W21 and W22 ASCII rules still apply.

## Try it on pc64

Install the Windows runtime and terminal router. In a fresh writable test
directory, use the pinned Windows x64 ripgrep from W20 and run under rc.

```sh
. /rc/lib/ryz-env
ryz env windows
echo 'abc first' >one
echo 'abc second' >two
ryz run -scale -cli -b 16777216 -swap private -workdir 'කේත' -map-file 'කේත/資料😀/A.txt' one -input-file 'කේත/資料😀/සිංහල.txt' two -stdio -argv rg.exe --sort path --path-separator / --no-ignore --mmap -n -F abc '資料😀'
```

Expected output

```text
資料😀/A.txt:1:abc first
資料😀/සිංහල.txt:1:abc second
```

Omit `-stdio` to show the file, view and instruction counters. Choose an
unused scratch name for `-swap`. The loader and rc still resolve the EXE
and source files from the launcher's own directory.

## Namespace and limits

- Aliases and the initial working directory are UTF-8 paths relative to the
  private drive root. The runtime validates them and resolves all name
  conflicts before opening any input. A directory exists only as an
  ancestor of a granted file. File grants remain read-only.
- The starting directory is independent of access control. The
  guest can reach **every** granted alias by an absolute virtual path or
  through parents. Grant only files this program should see. Walking above
  the virtual root fails. No host directory is mounted and SetCurrentDirectoryW
  cannot change the host working directory.
- Ordinary guest paths may use either separator, a local C drive prefix,
  single dots and parent components. The extended local drive form accepts
  canonical components only. UNC paths, device names including COM and LPT
  superscript forms, alternate streams, malformed encodings, repeated
  separators and trailing spaces or dots are rejected. The existing exact
  and final single-star searches are supported.
- Names preserve spelling. ASCII letters compare case-insensitively.
  The first spelling of a shared directory is used for enumeration.
  Non-ASCII UTF-16 units compare exactly. Composed and decomposed spellings
  can name different files. Full Windows Unicode case tables, normalization,
  short names, reparse points and arbitrary wildcard expressions are outside
  this subset.
- Allow up to 16 components, 63 UTF-16 units per component and 240 units
  including separators after resolution. Supplementary characters consume
  two units. Guest path input is capped at 259 units plus the terminator.
  The W22 limits of 32 aliases with at most eight snapshots, the read and
  page-fill budgets, and the instruction ceiling still apply.
- SetCurrentDirectoryW and GetCurrentDirectoryW operate on per-launch
  state. A failed change leaves the directory unchanged. Relative opens,
  attributes, searches, GetFullPathNameW and GetFinalPathNameByHandleW
  use the same private tree. Buffer lengths and file-part offsets count
  UTF-16 units. The API subset does not emulate all process parameters,
  drive-relative paths or filesystem behavior.

## Reproduce

```sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w23_paths.py -v
url=$(python3 scripts/compact_windows_w13_vscode.py --url)
curl -fsSL --retry 3 "$url" -o release.zip
python3 -B scripts/compact_windows_w23_paths.py --archive release.zip > hosted.json
unzip -p release.zip '*@vscode/ripgrep-universal/bin/win32-x64/rg.exe' > rg.exe
CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w23_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w23
```

Use the W23 workflow for the pinned bootstrap and dependencies. On an
AMD64 Windows machine with a case-insensitive NTFS working directory, use
the workflow's sparse checkout and run the comparison with `--windows`.
Pass the saved JSON to the Linux command with `--reference reference.json`.
Both sides must have the same GITHUB_SHA setting.

The generated PE changes to a child directory and back. It writes the
actual UTF-16 directory tails, file-part pointer contents, enumerated
name and relative file bytes. Only the tails are compared because Windows
uses a different temporary root. Ten unmodified ripgrep invocations cover
mapped and buffered reads, names with spaces and supplementary characters,
a Unicode pattern file, a parent path, distinct combining sequences,
listing, recursive matching and a no-match exit. The guest test checks
stream hashes, statuses, mapped I/O counters, six invalid launches,
source integrity and recovery. This does not qualify the VS Code desktop,
arbitrary Windows software or physical hardware.
