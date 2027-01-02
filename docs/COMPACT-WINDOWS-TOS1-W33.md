<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W33 · Large 7z updates with Windows compression threads

The terminal runs the stock Windows x64 7za.exe from 7-Zip Extra 25.01.
The Windows program performs all archive operations. The interpreter
schedules multiple guest threads on one host execution thread. This
exercises synchronization and interleaving. It provides no multicore
speedup guarantee.

## Workload

| Stage | Operation | Expected result |
| --- | --- | --- |
| Base | Store an 8 MiB binary file using Copy | 8,388,722-byte archive.7z |
| Update | Preserve that block and compress a second 2 MiB file with LZMA2 and -mmt=2 | 8,389,399-byte mixed.7z |
| Test | Restart QEMU after an hjfs sync and run 7za t | Both blocks pass |
| Extract | Run 7za x with two output grants | 10,485,760 recovered bytes |
| Damaged input | Flip one bit inside the second compressed block | Exit 2 and no result directory |

The two inputs repeat all 256 byte values. The new member occupies 614
compressed bytes. That size is specific to this deliberately repetitive
fixture. The 8 MiB member stays uncompressed to exercise large archive
I/O during the update. Both archive names are separate grants so the
original archive remains readable and unchanged.

### Full 8 MiB compression

The `--full` comparison adds two cases on native Windows and the hosted
interpreter. The first compresses the entire 8,388,608-byte sample using
LZMA2, a 64 KiB dictionary and `-mmt=2`. The second extracts it into an
empty directory and compares all bytes. The fixed input produces a
1,644-byte archive, including 114 bytes of headers. The compression ratio
reflects the repeated byte pattern and does not predict results for other
data. The pc64 reboot test covers the five mixed-archive cases above.

The hosted run recorded 324,784,696 worker instructions, 17,476 context
switches and 471 matched waits and wakeups during full compression.
Both workers returned and were joined. These counts describe one run.
The test checks per-worker progress, consistent instruction totals,
successful joins, balanced waits and closed handles.

## Run in the terminal

Prepare a fresh directory on a development host with Python 3.11+ and
7zz or 7z in PATH. The helper validates the package and executable.

~~~sh
mkdir demo33
curl -fsSL --retry 3 https://www.7-zip.org/a/7z2501-extra.7z -o demo33/extra.7z
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w33_7za import INPUTS, unpack
root = Path('demo33')
unpack(root/'extra.7z', root)
for alias, data in INPUTS.values():
    (root/alias).write_bytes(data)
PY
~~~

Transfer 7za.exe, big and data into a fresh directory on the rebuilt
pc64 machine. In rc, run the commands below. The update uses a distinct
output archive and keeps the existing block. Its diagnostics are left
enabled so the runtime prints CW_THREADS and CW_MT on standard error.

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -large -mt -b 268435456 -swap private -workdir work -map-file work/sample.bin big -output-file work/archive.7z archive.7z -stdio -argv 7za.exe a -t7z -mx=0 -mtm=off -mmt=2 -bd -y -sccUTF-8 archive.7z sample.bin
ryz run -scale -cli -large -mt -b 268435456 -swap private -workdir work -map-file work/archive.7z archive.7z -map-file 'work/සිංහල text.bin' data -output-file work/mixed.7z mixed.7z -argv 7za.exe u -t7z -mx=5 -md=64k -mtm=off -mmt=2 -bd -y -sccUTF-8 -u- '-up1q1r2x1y2z1w2!mixed.7z' archive.7z 'සිංහල text.bin'
ryz run -scale -cli -large -mt -b 268435456 -swap private -workdir work -map-file work/mixed.7z mixed.7z -stdio -argv 7za.exe t -mmt=2 -bd -y -sccUTF-8 mixed.7z
ryz run -scale -cli -large -mt -b 268435456 -swap private -workdir work -map-file work/mixed.7z mixed.7z -output-dir restored -output-file work/sample.bin big -output-file 'work/සිංහල text.bin' data -stdio -argv 7za.exe x -mmt=2 -bd -y -sccUTF-8 mixed.7z
cmp big restored/big && cmp data restored/data
sha1sum -2 256 archive.7z mixed.7z
~~~

| File | SHA-256 |
| --- | --- |
| archive.7z | 17da5866c140b2ae936ef44431048f77b0ff8a4d99821db3ab0c74b790a905ba |
| mixed.7z | 7a8c95c81f041889b3964c898c4e4cbafeec54cc97797c9dfb37ce9bc73e2813 |
| large.7z (full compression) | e269ad5eb83fbe0ea0267ef78aabda639f5ddc93f5b52818d3ce943726300d55 |

## Execution model and bounds

- The opt-in -mt profile reports two logical processors. It uses a
  round-robin quantum of 32,768 guest instructions and can switch sooner
  on creation, resume, blocking or termination. Worker TLS callbacks,
  registers, SIMD state, stacks, last error and fiber slots follow their
  thread. The instruction budget belongs to the whole process.
- The profile supports up to eight worker creations and 64 unnamed event
  or semaphore creations per invocation. A released semaphore unit or
  auto-reset signal goes to one blocked waiter. Manual-reset events wake
  all current waiters. A contended critical section transfers ownership
  when the final recursive acquisition is released. If no runnable thread
  remains the launcher aborts the job. Polls and infinite, non-alertable
  single-object waits are the tested cases. Named objects, APCs, timed
  scheduling and general multi-object waits are outside this profile.
- The opt-in -large profile grows private outputs as needed, up to 32 MiB
  each, 64 MiB aggregate write work including holes and preallocation,
  and 128 MiB reserved output capacity. The maximum requested budget is
  1,073,741,824 instructions. The example requests 268,435,456.
  Without -large, the 1 MiB per-file, 4 MiB write and 16,777,216 step
  ceilings remain. The 64 KiB snapshot limit is unchanged. Use -map-file
  to pin larger read-only inputs with a 64 MiB logical read budget.
- Only granted names are available. The launcher publishes the group
  after success and never replaces an existing destination. Large
  arbitrary archive trees, encryption, a GUI and physical hardware have
  not been qualified.

## Reproduction

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w33_7za.py -v
python3 -B scripts/compact_windows_w33_7za.py --archive demo33/extra.7z --full --damaged damaged.7z > hosted.json
~~~

Run the helper with `--windows --full` on native Windows x64, omit
`--damaged` and redirect stdout to reference.json. Add `--reference
reference.json` to the hosted command above. Keep GITHUB_SHA identical
between stages or unset everywhere. CI passes the small JSON reference as
a job output and records serial evidence in the run log. Neither operation
requires artifact storage. The workflow checks two
worker returns, both joins, instructions executed by each worker, waits,
wakeups and handle cleanup. An independent decoder checks all members.
The pc64 fixture uses a fresh W6 overlay and the same negative input.

~~~sh
CW_W33_REFERENCE=reference.json CW_W33_ARCHIVE=demo33/extra.7z python3 -B tests/fixtures/windows_w33_tos1_guest.py 9front.qcow2.gz 9front.qcow2 proof33
~~~
