<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K21 · Select a private desktop through a Windows child

A Mach-O program paints a blue left window in space 1 and a red right
window in space 2. A Windows parent sends a space number to a named child
through a pipe. Only the child has the snapshot containing both desktops.
A Linux ELF checks every pixel in the source and the reply.

| Team | Input | Revision |
| --- | --- | --- |
| macOS | [M30 AppKit](TOS1-M30.md) and [M31 desktop](TOS1-M31.md), #287 | `d8b711fe2` |
| Windows | [W29 child processes and anonymous pipes](COMPACT-WINDOWS-TOS1-W29.md), #288 | `b3fbcf143` |
| Linux | [L24 v4 volumes and lease retry](TOS1-L24.md), #286 | `ec642e8c4` |
| USB | [H26 inspection](../examples/driver-sandbox/h26/README.md), [H27 matching](../examples/driver-sandbox/h27/README.md) and [H28 diagnosis](../examples/driver-sandbox/h28/README.md), #279 | `6e73c2d9d` |

## Run the example

At the checkout root run `python3 -B tests/fixtures/tos1_k16.py /tmp/k21.tgz`.
Unpack the archive in a fresh directory on a disposable rebuilt pc64 guest.
Run these commands in rc.

~~~sh
. /rc/lib/ryz-env
mkdir deskdata21
ryz open --demand 1 --mac-profile desktop desk21 >deskdata21/spaces
opts=(--win-child tile.exe tile21.exe --win-child-input spaces deskdata21/spaces)
ryz plan $opts --win-env RYZ_SPACE 2 request21.exe
ryz open $opts --win-env RYZ_SPACE 2 request21.exe >deskdata21/reply
here=`{pwd}
compact-linux -r --vm-cow 4000000 -M 'r:/home/share='^$here/deskdata21 ./proof21 2
~~~

The source contains two 8 × 4 RGBA frames. The reply contains exactly
128 bytes. Change both occurrences of the selection in the last two
commands to 1 to check the other desktop. The verifier exits with 1 on a
length error and 2 on a pixel or selection mismatch.

## Launch options

- The cumulative thin Mach-O profiles now end with `animation`, `appkit`
  and `desktop`. The last profile uses a private software display. The
  terminal route supplies no native display or physical input. See M31
  for the separate direct ryzgui invocation.
- `--win-child NAME.exe FILE` admits one explicit AMD64 PE image up to
  8 GiB. Keep the files unchanged between planning and execution. The
  launcher checks both PE headers and W29 validates the executable at
  runtime. The child runs synchronously under the parent's step budget.
- `--win-child-input NAME FILE` adds one read-only snapshot up to 65,536
  bytes to that child's virtual drive. Its name must differ from the
  child alias under ASCII case folding. Both use the K19 basename rules.
  Both options precede the parent image. Arguments after it stay literal.
- The parent can use K20 `--win-env` entries. Other grants, including
  `--win-cow`, are excluded from this route. The preview shows
  `mode=win-child` with `read=child` or `read=none` and omits paths,
  names and values. Avoid secrets in shell history or process arguments.

## Verification

Run `python3 -B tests/test_phase9_tos1_k21.py -v` on a Linux host with
a sparse-capable temporary filesystem. A diagnostic replay checks one
child, one wait, three pipes and zero live handles. Invalid replies and
corrupted source pixels leave the new v4 disk at generation zero. The
accepted frame straddles the 1 GiB file boundary. A fresh read-only job
checks it twice, with two reads and two cache hits. The test independently
checks both halves on the stopped image at physical offsets above 4 GiB.

The [ordinary guest regression](../tests/tos1_k21_guest.rc) checks both
spaces, rejects a v3 retry request and refuses an ordinary directory as
a v4 disk. It verifies denial of all six USB commands on the normal boot.
Run `sh examples/driver-sandbox/h28/run.sh` for the separate hosted USB
tests. These checks cover a software display and disposable test storage.
Physical USB devices and power-loss recovery require separate evidence.
