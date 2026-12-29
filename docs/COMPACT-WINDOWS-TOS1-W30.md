<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W30 · Search a directory with Windows tgrep on pc64

The paged CLI can run the stock x64 tgrep 1.3.0 binary included in the
pinned VS Code distribution. This exercises a separate executable in that
archive. It makes no claim about Code.exe or the desktop.

## Try it from the terminal

Use the W30 Python helper below to extract tgrep.exe and rg.exe. Transfer
both executables and the three data files to an empty directory on pc64.
Run the following in rc after installing the rebuilt runtime.

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file 'work/සිංහල notes.txt' data0 -input-file work/src/code.txt data1 -input-file work/ignored.md data2 -stdio -argv tgrep.exe --no-index --sort path --threads 1 -n -g '*.txt' 'සිංහල|東京' .
~~~

The search descends into src, skips a matching Markdown document and emits
four lines from the two text files in path order.

~~~text
.\src\code.txt:2:සිංහල වාර්තාව
.\සිංහල notes.txt:2:සිංහල එක
.\සිංහල notes.txt:3:東京 012
.\සිංහල notes.txt:4:සිංහල දෙක
~~~

For a machine-readable result, use a fresh output name and the following
pipeline. The Windows version of ripgrep keeps the two match events. Their
line numbers are 2 and 4 and their UTF-8 byte offsets are 6 and 40.

~~~sh
ryz run -scale -cli -b 16777216 -swap first -workdir work -input-file 'work/සිංහල notes.txt' data0 -stdio -argv tgrep.exe --no-index --json -F සිංහල 'සිංහල notes.txt' | ryz run -scale -cli -b 16777216 -swap second -stdin -stdio -stdout-file result saved -argv rg.exe -F '"type":"match"' -
ryz run -scale -cli -b 16777216 -swap private -input-file result saved -stdio -argv tgrep.exe --no-index -c -F සිංහල result
~~~

The last command prints 2. The pipe belongs to the Ryzova shell. A separate
test uses a generated Windows parent to launch the stock tgrep executable
through CreateProcessW, collect its output via anonymous pipes and wait for
its process exit. The parent only grants the single notes document.

## Execution model

- CreateThread switches to the worker before the caller resumes. Up to
  eight workers can start per process, including nested calls. A worker
  shares the image, heap, files and instruction budget with its caller.
  Each has a separate register set, last error, thread ID, TEB, static TLS
  template copy and dynamic TLS/FLS values. The PEB stays process-wide.
- A worker stack region is 512 KiB, with 8 KiB for the TEB and static TLS.
  A reserve hint up to 32 MiB is accepted. It does not enlarge that region.
  Completed stacks are inaccessible. Worker addresses and handles are
  never recycled during a process. The main stack size is unchanged.
- The runtime calls the image TLS callbacks for thread attach and detach.
  A routine can return a DWORD or call ExitThread. ExitProcess terminates
  the entire job even inside a worker. The CW_THREADS report precedes
  teardown. In this directory search two workers start, one returns and
  is joined, and the outer worker exits the process with one handle open.
  Teardown frees every worker, including the interrupted callers.
- WaitForSingleObject and WaitForSingleObjectEx can observe a completed
  worker. A zero-time poll on a running worker can time out. Blocking
  dependencies on suspended callers and contended critical sections fail
  closed. There is no parallel scheduler, alertable APC delivery, FLS
  destructor execution, suspended creation or native host thread.
- The CLI adds signed byte and word comparisons, byte shifts, double-lane
  shuffle and selected single-precision SSE operations. Scalar arithmetic
  supports finite normal values and zero in the default MXCSR mode.
  Floating-point exception flags are incomplete. No general SIMD coverage
  is implied. File access stays within the explicit CLI grants.
- The tested scope is direct search with --no-index. Persistent indexing,
  the tgrep server, network services and GUI support are outside this proof.

## Reproduce

Use the same checkout and GITHUB_SHA value on both machines, or leave the
variable unset on both. The archive URL comes from the W13 helper. The
W20 and W30 helpers verify archive and executable digests before launch.

~~~sh
url=$(python3 scripts/compact_windows_w13_vscode.py --url)
curl -fsSL "$url" -o release.zip
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w30_tgrep import FILES, unpack
root = Path('demo')
root.mkdir()
unpack(Path('release.zip'), root)
for i, data in enumerate(FILES.values()):
    (root / ('data'+str(i))).write_bytes(data)
PY
~~~

On Windows x64 use Bash to produce reference.json.

~~~sh
python scripts/compact_windows_w30_tgrep.py --archive release.zip --windows > reference.json
~~~

Copy reference.json to Linux. The guest test uses the same pinned 9front
bootstrap and decompressed base image as W29. The workflow includes the
download and digest checks.

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w30_threads.py -v
python3 -B scripts/compact_windows_w30_tgrep.py --archive release.zip --reference reference.json > hosted.json
CW_W30_REFERENCE=reference.json CW_W30_ARCHIVE=release.zip python3 -B tests/fixtures/windows_w30_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w30
~~~

Compare exact stdout and stderr hashes and exits for version, directory
search, regex, context, no match, invalid regex and delegated launch. Check
the JSON match fields independently. Only the two match records enter the
digest, since the end and summary events include timing. The pc64 test
checks the saved bytes after a fresh boot and reopens them with tgrep.
