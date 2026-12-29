<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W29 · Windows child processes and anonymous pipes

An AMD64 Windows console program can launch an explicitly granted PE
with `CreateProcessW`, pass it a Unicode environment, collect its exit
code and reuse its output as the next program's input. The paged CLI
interprets each child to completion before returning to the parent.
The parent never asks a host shell to resolve a command.

## Run the example

From the checkout root, generate the parent and three small input files.
The Windows x64 ripgrep executable comes from the pinned W20 archive.

~~~sh
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w29_children import FILES, fixture
for i, data in enumerate(FILES.values()):
    with Path('src'+str(i)).open('xb') as f:
        f.write(data)
for name in ('chain', 'miss', 'bad'):
    with Path(name+'.exe').open('xb') as f:
        f.write(fixture(name))
PY
~~~

Transfer the six files and the verified `rg.exe` to a fresh directory on
the rebuilt pc64 guest. In rc run

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -child rg.exe rg.exe -child-input 'මුල් 📗.cfg' src0 -child-input 'දෙවන 📘.cfg' src1 -child-input 'පද 📄.lst' src2 -stdio -argv chain.exe
~~~

The parent supplies 67 UTF-8 bytes to the first child through a pipe.
The child inherits the parent's current `RIPGREP_CONFIG_PATH`, reads
the pattern list and emits four matches totaling 46 bytes. The parent
closes the first output writer and passes the reader directly as the
second child's stdin. A new UTF-16 environment selects the second
configuration. The second search finds two Sinhala matches. The byte
offsets refer to the intermediate stream.

~~~text
2:7:සිංහල
4:30:සිංහල
~~~

Replace `chain.exe` with `miss.exe` for empty streams and exit 1, or
`bad.exe` for an unrecognized option on stderr and exit 2. Remove
`-stdio` to see the process, pipe, stream and instruction counts.
The success case reports two runs, two waits, five pipes and zero
remaining handles. The child byte counters sum both launches, so the
intermediate bytes count once on each side.

Insert `-stdout-file result saved` before `-stdio` to persist the
parent's successful output to a new file. After sync and reboot the
following command checks it independently and prints `2`.

~~~sh
ryz run -scale -cli -b 16777216 -swap private -input-file result saved -stdio -argv rg.exe -c -F සිංහල result
~~~

## Launch contract

- `-child NAME SOURCE` authorizes one guest executable basename ending
  in `.exe`. The launcher opens SOURCE once and retains its descriptor.
  The file must stay unchanged while the job runs. Match the basename
  or `C:\NAME` with ASCII case folding. A null application name selects
  the first quoted or unquoted command token. No PATH lookup, shell,
  implicit extension, recursive launch or execution of host commands.
- Repeat `-child-input NAME SOURCE` for up to eight read-only snapshots.
  The children receive their own virtual C drive and independent file
  handles and cursors. Parent file grants, output destinations, host stdin
  and host environment are unavailable to children. Pipe handles are
  the only inherited I/O capabilities.
- Supply a 104-byte x64 STARTUPINFOW with STARTF_USESTDHANDLES, three
  valid inheritable pipe ends and a writable PROCESS_INFORMATION. Pass
  true for handle inheritance. Security attributes for creation and
  the current directory must be null. The command line is writable
  UTF-16, up to 1,023 units before the terminator.
- Inherit a copy of the current W28 variables or use
  CREATE_UNICODE_ENVIRONMENT with a double-NUL-terminated UTF-16 block.
  Other creation flags are unsupported. The W28 limits apply to names,
  values and count. A child cannot change the parent environment.
- Use CreatePipe, SetHandleInformation and GetHandleInformation to
  prepare the streams. Close the input writer before launch. Keep
  separate stdout and stderr writers with live readers. Close each
  writer before testing its reader for EOF. A closed empty pipe gives
  error 109. Reading an empty open pipe in the parent gives error 232.
- WaitForSingleObject observes a completed process or main thread.
  GetProcessId and GetThreadId return synthetic IDs. GetExitCodeProcess
  retains the full DWORD. CloseHandle retires each token separately.
- Each launch permits eight pipes with 64 KiB cumulative writes per
  pipe, four completed children and 16 creation attempts. Each child
  gets a fresh CPU, heap, stack, TLS and pager with up to 512 resident
  4 KiB image frames and no swap. The parent's existing frame limit is
  unchanged. All guest instructions count against the parent budget.
  A child runtime fault, exhausted budget or oversized child output stops
  the job. Nonzero guest exit codes can be handled by the parent.

Concurrent execution, blocking readers, shared writers, overlapped I/O,
arbitrary handle inheritance and desktop applications remain outside
this subset. These tests use hosted execution and pc64 QEMU.

## Reproduce Windows and pc64 results

Use the same checkout and pinned archive on Windows x64 and Linux.
Set GITHUB_SHA identically or leave it unset on both. Run the first
command in Bash on Windows and copy reference.json to the Linux job.

~~~sh
python scripts/compact_windows_w29_children.py --archive release.zip --windows > reference.json
python3 -B -m unittest discover -s tests -p test_compact_windows_w29_children.py -v
python3 -B scripts/compact_windows_w29_children.py --archive release.zip --reference reference.json > hosted.json
CW_W29_REFERENCE=reference.json CW_RG_EXE="$PWD/rg.exe" python3 -B tests/fixtures/windows_w29_tos1_guest.py 9front.qcow2.gz 9front.qcow2 w29
~~~

The workflow verifies the archive and executable, compares each parent
image and both output streams, and checks all three exit codes. The
guest fixture rebuilds pc64 and the runtime. It checks direct execution,
terminal output publication, a denied name, reboot persistence and
terminal recovery on a disposable disk.
