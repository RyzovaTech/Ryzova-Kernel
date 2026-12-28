<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K20 · Select and verify a frame from the terminal

An Intel Mach-O draws a moving tile. A Windows PE reads a frame number
and a Sinhala label from its own environment. A Linux ELF verifies every
pixel at all three sample times and checks the selected record before it
can be saved. The two windows are CPU-rendered into a bitmap.

| Input on K19 | Revision | Contribution |
| --- | --- | --- |
| [M29](TOS1-M29.md) · #254 | `57f05172d` | Core Animation and virtual windows |
| [W28](COMPACT-WINDOWS-TOS1-W28.md) · #280 | `a60796b71` | Private Unicode process settings |
| [L23](TOS1-L23.md) · #284 | `814a5a474` | Scheduled SQLite workloads and a v3 volume cache |
| [H25](../examples/driver-sandbox/h25/README.md) · #279 | `26513a00e` | Automatic holds on repeatedly failing USB slots |

The H25 regression also includes the test synchronization fix from
`28e222e7e`. The test waits for both probe batches before reading health.
H26 device inspection remains separate.

## Run the example

At the repository root, run `python3 -B tests/fixtures/tos1_k16.py /tmp/k20.tgz`.
Transfer the archive to a disposable K20 pc64 guest and unpack it in an
empty directory. In rc, run the following commands.

~~~sh
. /rc/lib/ryz-env
mkdir reel20
ryz open --demand 1 --mac-profile animation motion20 >reel20/frames
ryz plan --win-env නම 'මල🚀' --win-env RYZ_FRAME 1 --win-cow data reel20/frames pick20.exe
ryz open --win-env නම 'මල🚀' --win-env RYZ_FRAME 1 --win-cow data reel20/frames pick20.exe >reel20/pick
root20=`{pwd}
compact-linux -r --vm-cow 4000000 -M 'r:/home/share='^$root20/reel20 ./proof20 1
~~~

At virtual times 0, 1 and 2 seconds, the green square starts at column
0, 12 and 24 respectively. Each 32 × 16 RGBA frame occupies 2,048 bytes.
The PE emits eight UTF-16LE label bytes followed by the selected frame.
Change both the setting and the verifier argument to select another
time. A mismatched selection exits the ELF with code 2. Truncated or
extra data yields code 1.

## Launch contracts

- `--mac-profile animation` follows `text` in the explicit demand-paged
  chain for thin Intel and ARM64 Mach-O images. Without the new level a
  QuartzCore dependency fails before the first guest instruction. The
  profile grants no desktop connection, GPU device or event loop.
- Each `--win-env NAME VALUE` supplies one process-local entry to the
  AMD64 paged CLI. Supply up to 16 distinct names of 1–63 UTF-16 units.
  Names exclude `=`. Values allow 0–255 units. Both require valid UTF-8.
  Names fold ASCII case only. The planner exposes the count. Keep secrets
  off command lines because shell history and process listings may be visible.
- The environment starts empty and grants no file access. Add one
  [K19 private view](TOS1-K19.md) with `--win-cow` to read a source.
  The same module and argument limits apply with or without the file.
  Arguments after the PE stay literal. The legacy `--env` route retains
  its earlier contract. Mixing it or other grants with `--win-env` fails.

## Evidence and scope

Run `python3 -B tests/test_phase9_tos1_k20.py -v` on Linux with a
sparse-capable temporary filesystem. The test uses a fresh L23 disk
image. Invalid frames, labels, lengths and selections leave generation
zero untouched. The verified 2,056-byte record crosses 512 MiB at a
file offset of 512 MiB minus 1,024 bytes. Each fresh reader checks it
twice. With the cache, two volume reads and two cache hits suffice.
Without it, four reads are required. Both readers leave generation one
unchanged and issue no new barrier.

The [ordinary pc64 boot](../tests/tos1_k20_guest.rc) checks rendering,
selection, refusal and verification, rejects a cache on a v2 profile
and refuses an ordinary directory as a v3 disk. It builds the H25 lab
tool and requires denial outside its dedicated guest. Use
`sh examples/driver-sandbox/h25/run.sh` for the hosted isolation tests.
The separate L23 and H25 guides describe their lab procedures. These
tests do not establish physical USB behavior or power-loss durability.
