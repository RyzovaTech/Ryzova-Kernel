<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W34 · Windows Node.js on the Ryzova terminal

The target is the stock [Node.js 22.14.0 Windows x64 executable](https://nodejs.org/dist/v22.14.0/win-x64/node.exe).
The interpreter loads its PE image, runs its TLS callbacks and follows the
program into Node, libuv and V8. The JavaScript tests select V8's interpreter
with `--jitless --no-expose-wasm`. Executable heap pages remain disabled.
There is no host JavaScript engine or Node command substitution.

## Run on pc64

Use a private scratch directory on hjfs. Place the release binary there as
`node.exe` and verify it against the [release manifest](https://nodejs.org/dist/v22.14.0/SHASUMS256.txt)
before launching. The pinned executable is 83,344,536 bytes with SHA-256
`33b1bc1a8aca11fd5a4f2699e51019c63c0af30cf437701d07af69be7706771b`.

```rc
. /rc/lib/ryz-env
ryz env windows
sha1sum -2 256 node.exe
ryz run -scale -cli -mt -a 0x8fffffff -A 7 -b 16777216 -swap private -argv node.exe --version
echo 'console.log(6*7)' >app.js
ryz run -scale -cli -mt -a 0x8fffffff -A 7 -large -disk-stdio -b 268435456 -swap private -input-file app.js app.js -argv node.exe --jitless --no-expose-wasm app.js
```

Expect `v22.14.0` and `42`. Keep `private` unused before each invocation.
Add `-stdio` before `-argv` to capture only the program streams and propagate
its exit status. Quote rc arguments containing operators, such as `'6*7'`
or `'--max-old-space-size=64'`.

Each input grant names a guest file followed by its source. Explicitly
grant every required module and data file. Even an inline expression uses
a private file table so an absent configuration file is reported as
missing. With the command above, replace the final `app.js` with `-p '6*7'`
to use the expression path. `-disk-stdio` reports synchronous standard
streams as redirected files to libuv. It grants no host file handles.

## Reproduce the comparisons

Run from the repository root with Python 3, a C11 compiler and the pinned
PE. These checks do not require a host Node installation.

```sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w34_node.py -v
python3 -B scripts/compact_windows_w34_node.py --exe node.exe > hosted.json
```

On Windows x64, run the same script with `--windows` to create the native
control. The script verifies size and SHA-256 before starting any executable.
Capture JSON as UTF-8. Pass `--reference reference.json` to the hosted
command for a paired run with the same revision. The W34 workflow transfers
the Windows receipt as job output, rebuilds pc64 and checks its serial log
after reboot. To run that last stage locally, supply the pinned W6 bootstrap
and its decompressed base image to the fixture and choose a new output path.

```sh
CW_W34_REFERENCE=hosted.json CW_W34_EXE=node.exe python3 -B tests/fixtures/windows_w34_tos1_guest.py 9front.qcow2.gz 9front.qcow2 run-w34
```

| Check | Required behavior |
| --- | --- |
| Nine CLI invocations | Version options, Bash completion, V8 help and three invalid combinations including exit 9 |
| V8 help | All 785 ordered flag names compared with Windows. CPU-dependent text can differ. The entire output is compared between hosted Ryzova and pc64. |
| Eight JavaScript invocations | Arithmetic, file entry point, synchronous file read, an array calculation and Sinhala UTF-8 bytes, explicit exit 17, CommonJS and JSON, event ordering, and denial of an ungranted file |
| pc64 | PE and runtime digests, CLI outputs, expression result, five worker returns and joins, ten-step budget failure, scratch cleanup and subsequent PE launch |

The optional `--version 12.22.12` control takes that release's separate
pinned x64 executable and runs only the CLI matrix. Use these historical
builds for isolated compatibility tests.

## Runtime boundaries

- The main EXE export directory is metadata. Dynamic lookups yield checked
  guest tokens. NT information queries use previously granted files and
  virtual metadata. Winsock startup and byte order conversion work offline.
- The `-mt` scheduler interleaves at most eight guest workers under a shared
  budget. Support includes synchronous one-time initialization, bounded
  shared locks, critical-section condition waits, and posted completion
  packets. No kernel I/O association, alertable waits or general timed
  completion waits are provided.
- The `-large` profile permits up to 64 sparse reservations of up to 256 MiB
  each with 1 GiB cumulative reservation work. It retains the 16 MiB live
  data-page cap, 64 MiB cumulative commit cap and 4 MiB heap limit. It
  increases allocation slots to 16,384 and critical sections to 512.
  Reserved, released and decommitted pages cannot be accessed. Data pages
  cannot be executed.
- A short JavaScript launch can exceed 120 million interpreted x64
  instructions. The tests use a 268,435,456-step limit and bounded output.
  Full Node compatibility, native addons, general asynchronous I/O, network
  access, npm, Electron, Chromium and VS Code remain outside this evidence.
