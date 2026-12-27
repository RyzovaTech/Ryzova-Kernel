# TOS1-W24 · Windows CLI file output

A terminal launch may grant one result file to a Windows x64 console
program. Without a result grant the W21–W23 input tree stays read-only.
Use a **private, writable launcher directory** on hjfs or a POSIX filesystem
supporting hard links. Choose a new destination name for each launch.

## Run a Windows program twice on pc64

Use the pinned Windows x64 ripgrep from W20. Start rc in a new test
directory containing rg.exe and run the following commands.

~~~sh
. /rc/lib/ryz-env
ryz env windows
echo 'abc one' >original
echo 'abc two' >>original
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file source.txt original -stdout-file result.txt matches -stdio -argv rg.exe --mmap -F -r Ryzova abc source.txt
cat matches
ryz run -scale -cli -b 16777216 -swap private -workdir . -map-file result.txt matches -stdio -argv rg.exe --mmap -F -c Ryzova result.txt
~~~

The first run writes two lines to matches, with Ryzova in place of abc.
The second explicitly grants those bytes back to the program and prints 2.
The original file stays unchanged. Omitting -stdio gives counters for the
interpreter, input reads, mappings and result. Check the launcher status
and CW_OUTPUT published field for the final outcome. CW_SCALE reports
guest execution before publication. A name collision can still fail the job.

## Grant and lifetime

- Use either `-output-file NAME DEST` or `-stdout-file NAME DEST` with
  `-scale -cli`. NAME is a private drive alias. As with inputs, use
  `-workdir .` or a granted parent directory for Unicode names. Alias
  conflicts and the W23 limits apply across all 32 slots, including this
  result. The launcher never uses the guest spelling for host I/O.
- DEST is one launcher-selected basename of 1–63 ASCII letters, digits,
  dots, underscores or hyphens. A leading dot is forbidden. Use a different
  scratch name. Keep the directory under the launcher's exclusive control
  during publication. An untrusted party able to replace temporary directory
  entries is outside this contract.
- With -output-file only the parents exist until a successful CreateFileW
  creates the result. A successful program that never creates it leaves no
  destination. With -stdout-file the result starts empty with a writable
  disk handle in GetStdHandle and the x64 process parameters. Stderr remains
  independent. An empty created file is publishable.
- Data stays private until a clean zero exit and successful delivery of
  buffered guest streams. An instruction limit, memory fault, quota failure
  or nonzero exit discards the staged data, including for ripgrep exit 1.
  Ordinary guest API errors are recoverable. A guest that handles an error
  and exits zero can publish earlier successful writes.
- The runtime closes a completed private 0600 file before a same-directory
  hjfs rename or POSIX hard link. A pre-existing target is never opened or
  replaced. Failure to publish makes the launch fail. Terminal text already
  emitted cannot be recalled. This offers no power-loss durability or
  crash cleanup guarantee. A host interruption or cleanup failure can
  leave a .cw24- temporary file.

## Supported subset

- CreateFileW supports CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS
  and TRUNCATE_EXISTING on the granted leaf. Use generic read/write access
  for creation and truncation. Share checks apply in both directions before
  any truncation. Open handles see the same bytes. DuplicateHandle with
  same access shares a cursor, and a fresh open starts at zero.
- Synchronous WriteFile and NtWriteFile use the current cursor. Seek with
  SetFilePointerEx. Read with ReadFile. SetEndOfFile shrinks or zero-extends
  the file. FlushFileBuffers confirms completion in the private buffer.
  Closing or flushing a handle cannot publish the result early.
- Maximum file size is 1 MiB. Writes, overwrites and zero-filled gaps share
  a cumulative 4 MiB work limit. Shrinking never refunds work. A zero-byte
  write leaves the size unchanged. Read and instruction limits still apply.
- No host directory mount, mutation of input grants, append-only mode,
  overlapped I/O, guest rename or delete, or mappings of the mutable file.
  This is bounded terminal execution. The tests exercise one Windows tool
  bundled with VS Code and one generated PE32+ client. They establish no
  support for the editor, Electron or general Windows applications.

## Reproduce

Run the offline tests from the repository root. The comparison additionally
requires the W13 pinned release archive. Its digest and the embedded
Windows x64 binary are checked before execution. Run the Windows reference
on x64 Windows with Python 3.12. Transfer the resulting JSON to the hosted
test machine. Use the same revision for both jobs and the same GITHUB_SHA
value if set.

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w24_outputs.py -v
python scripts/compact_windows_w24_outputs.py --archive release.zip --windows > reference.json
python3 -B scripts/compact_windows_w24_outputs.py --archive release.zip --reference reference.json
CW_RG_EXE=/absolute/path/rg.exe python3 -B tests/fixtures/windows_w24_tos1_guest.py 9front.qcow2.gz 9front.qcow2 /tmp/new-w24
~~~

The W24 workflow provides the pinned guest image checksum, extraction
commands, sanitizer build and QEMU dependencies. The writing PE truncates
via a duplicate, writes beyond EOF, flushes, closes, reopens and reads
back a 31-byte binary result. The second comparison transforms 163,840
bytes into 163,960 bytes via redirected ripgrep. A fresh process counts
40 matches and a buffered search for the old string returns exit 1.
The boot test also exercises a name collision, a deliberate instruction
limit and recovery through the terminal.
