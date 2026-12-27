# TOS1-W21 · Search named files from the terminal

The opt-in paged CLI can present up to eight selected files to a Windows
x64 console program. It builds the directory tree from the aliases supplied
by the terminal user. The existing W20 stdin profile keeps its own grant.

## Try it on pc64

Use the verified Windows x64 ripgrep 15.0.0 from the W20 fixture and a new
scratch name in a writable test directory. After installing Compact Windows
and the existing terminal router, run these commands under rc.

```sh
. /rc/lib/ryz-env
ryz env windows
echo 'abc first' >sample1
echo 'abc second' >sample2
ryz run -scale -cli -b 16777216 -swap private -input-file src/a.txt sample1 -input-file src/sub/b.txt sample2 -stdio -argv rg.exe --sort path --path-separator / -n -F abc src
```

The two expected matches are `src/a.txt:1:abc first` and
`src/sub/b.txt:1:abc second`. Omit `-stdio` for separate file, CLI and
paging counters. Use `-stdin` as well if the program must read a pipe.
The existing default launcher, desktop and Core code are unchanged.

## Scope and limits

- Each `-input-file NAME SOURCE` captures one regular file of at most
  65,536 bytes before guest execution. Only the trusted launcher reads
  SOURCE. No host directory is mounted. The host capture checks for size
  changes, but cannot detect a same-size rewrite during capture. Use stable
  inputs. The eight copies can hold 512 KiB in addition to runtime memory.
- NAME is a relative ASCII path on virtual drive C. The shared validator
  folds case, accepts either separator and rejects device names, ambiguous
  aliases, file versus directory conflicts, traversal and alternate streams.
  Limits are 240 characters, 16 components and 63 characters per component.
  The root is the current directory. The guest may also use a local
  absolute or extended drive path. Enumeration yields lowercase aliases,
  no dot entries and no host metadata. Directory order follows grants.
- The CLI handles existing-file and metadata opens, share checks, short
  synchronous reads, EOF, seeks, size, type, path queries, basic attributes,
  synthetic times and file IDs, exact lookup and terminal single-star
  enumeration. Supported extended handle information classes are 0, 1, 9
  and 18. Error strings cover a small English system-message subset.
  There are 30 simultaneous file and search handles and a cumulative 4 MiB
  file-read budget across seeks and reopens. The CLI requires the create,
  read, close and size API bits for grants and the seek bit for seeks.
- Writes, creation, deletion, asynchronous I/O, mapped file views, host
  symlinks as guest entries, arbitrary Win32 glob expressions and changes
  of working directory are outside this profile. A failed mapping request
  allows this ripgrep build to retry with reads. Filtering, regexes,
  ignore rules and text decoding run inside the guest executable. Other
  unsupported calls or instructions can still stop execution.
- This exercises the standalone search binary packaged with VS Code
  1.151.1. No claim covers the editor, Electron, extensions, arbitrary
  Windows applications or physical hardware.

## Reproduce

```sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w21_files.py -v
url=$(python3 scripts/compact_windows_w13_vscode.py --url)
curl -fsSL --retry 3 "$url" -o release.zip
python3 -B scripts/compact_windows_w21_files.py --archive release.zip > hosted.json
unzip -p release.zip '*@vscode/ripgrep-universal/bin/win32-x64/rg.exe' > rg.exe
CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w21_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w21
```

The W21 workflow pins the archive, member and guest bootstrap hashes. Use
a fresh output directory and the compressed and decompressed W6 bootstrap.
Run the same comparison script with `--windows` on native Windows AMD64,
save its JSON and pass `--reference reference.json` to the hosted run.
Use the same GITHUB_SHA value for both, or leave it unset for both.
The comparison checks the executable, file and stdin digests, exact output
streams and exit codes. The pc64 harness builds the kernel and runtime,
reboots, checks the installed binary, runs the same cases against fixed byte
expectations and checks the sources again. It also tests missing aliases,
a parent path, an oversize source, duplicate grants, absent stdin, scratch
cleanup and a subsequent ordinary launch.
