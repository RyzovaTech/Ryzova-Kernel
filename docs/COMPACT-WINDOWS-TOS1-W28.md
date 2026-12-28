<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W28 · A Unicode process environment for Windows terminal programs

Use `-env NAME VALUE` after `-scale -cli` and before `-argv` to supply a
setting to one Windows program. Repeat it for more settings. The default
environment is empty. Each launch starts fresh, even when the terminal
has a setting with the same name. Command lines may be visible in process
listings and history, so keep secrets out of these arguments.

## Run a Windows program that configures another program

Create the AMD64 configuration writer, the pattern list and the document
in a clean directory from the repository root.

~~~sh
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w28_env import fixture, PATTERNS, TEXT
for name, data in [('setup.exe', fixture()), ('list', PATTERNS), ('doc', TEXT)]:
    with Path(name).open('xb') as stream:
        stream.write(data)
PY
~~~

Transfer these three files and the pinned W20 Windows x64 `rg.exe` to a
fresh directory on the rebuilt pc64 guest. In rc run

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -workdir 'කේත 🧰' -env RIPGREP_CONFIG_PATH 'සැකසුම් 📘.cfg' -env W28_MODE --no-mmap -env W28_RULES 'පද 📄.lst' -output-file 'කේත 🧰/සැකසුම් 📘.cfg' profile -stdio -argv setup.exe
ryz run -scale -cli -b 16777216 -swap private -workdir 'කේත 🧰' -env RIPGREP_CONFIG_PATH 'සැකසුම් 📘.cfg' -input-file 'කේත 🧰/සැකසුම් 📘.cfg' profile -input-file 'කේත 🧰/පද 📄.lst' list -map-file 'කේත 🧰/සටහන.txt' doc -stdio -argv rg.exe සටහන.txt
~~~

The writer sizes and reads the configuration path, takes a snapshot,
changes the mode from `--no-mmap` to `--mmap`, verifies the old snapshot,
frees it and expands the template. It deletes the mode, checks for error
203 on lookup and writes 90 UTF-8 bytes to the granted destination. Only
the file persists. The second launch receives one setting and three
separate file grants. A path in a variable cannot open a host file.

Stock Windows ripgrep gets only the document name as an argument. The
configuration selects a memory map and supplies the pattern list and
output options. The first match spans a 4 KiB boundary.

~~~text
1:4091:සිංහල
3:4112:東京
~~~

Insert `--count --no-mmap` before the document argument to get `2` with
no mapped views. Use `--no-config -F abc` to bypass the configuration and
print `abc`. Omitting the setting and using `-F abc` has the same effect,
even with the configuration file still granted and a host variable set.

## Contract and limits

- The paged x64 CLI implements the A and W forms of
  `GetEnvironmentVariable`, `SetEnvironmentVariable`,
  `ExpandEnvironmentStrings`, `GetEnvironmentStrings` and
  `FreeEnvironmentStrings`. The unsuffixed enumeration returns narrow
  strings. A uses the CLI's UTF-8 code page. W uses UTF-16. Name matching
  folds ASCII case and compares other UTF-16 units exactly.
- Supply at most 16 distinct names. Names require 1–63 UTF-16 units and
  exclude `=`. Values allow 0–255 units, including `=`. Limits exclude
  the terminator. Reject malformed input and duplicate launch names.
  A null value pointer deletes an entry. An empty value remains present.
- A successful variable read returns the length excluding the terminator.
  A size query or short buffer returns the required size including it.
  Expansion always counts the terminator on success. Sizes count bytes
  for A and UTF-16 units for W. Short buffers stay untouched. Expansion
  makes one pass over up to 1,023 units and produces up to 4,095 units.
  Unknown tokens and unmatched percent signs remain literal.
- The process parameters point to a live, sorted, double-NUL-terminated
  UTF-16 block. An enumeration returns an independent snapshot. Both
  regions are read-only and non-executable. Only a live base pointer
  with matching encoding can be freed. Freed addresses stay retired.
- The environment uses API mask bit 6. Each launch allows eight live
  snapshots, 4,096 environment calls and 4 MiB of aggregate returned
  data including terminators and snapshots. Freeing a snapshot releases
  its storage without refunding work. Diagnostic counters omit names
  and values.
- Scope excludes registry or system settings, child process creation,
  drive pseudo-variables, arbitrary Windows code pages, full Unicode
  case folding, desktop integration and physical hardware qualification.
  The terminal router and file grants retain their existing behavior.

## Reproduce the comparison

Use the W20 release archive pinned by the W13 and W20 scripts. The
workflow checks both the archive and executable. Run the first command
on Windows x64 and copy the JSON to the same revision on Linux. Set
`GITHUB_SHA` identically on both sides or leave it unset on both.

~~~sh
python scripts/compact_windows_w28_env.py --archive release.zip --windows > reference.json
python3 -B -m unittest discover -s tests -p test_compact_windows_w28_env.py -v
python3 -B scripts/compact_windows_w28_env.py --archive release.zip --reference reference.json > hosted.json
CW_W28_REFERENCE=reference.json CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w28_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w28
~~~

The guest fixture builds pc64 and the runtime from source. It saves a
profile directly and through the terminal, checks late exit 23 and a
destination collision, syncs hjfs and starts a fresh QEMU process on the
same disk. A second boot checks five ripgrep exits and both output streams
against the reference, verifies mapped and buffered reads, checks file
digests and opens an ordinary PE through the terminal again. A miss exits
1 with empty streams. Use a fresh output directory for each run.
