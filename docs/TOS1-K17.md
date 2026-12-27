<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K17 · A bitmap across three runtimes

K17 takes four team snapshots on K16 (`11754567e`). The Phase 3 AMD64
native build runs the K16 checks first and then invokes
[the K17 guest script](../tests/tos1_k17_guest.rc) in the same U1 boot.

| Team input | PR and source | Required result |
| --- | --- | --- |
| [M27 CoreGraphics](TOS1-M27.md) | #254 · `f5dfaaa18` | `K17_M27_OK` |
| [W25 output directories](COMPACT-WINDOWS-TOS1-W25.md) | #276 · `957c61718` | `K17_W25_OK` |
| [L20 hjfs marker release](TOS1-L20.md) | #273 · `d2f02c182` | `K17_L20_OK` |
| [H21 recovery](../examples/driver-sandbox/h21/README.md) and [H22 replacement](../examples/driver-sandbox/h22/README.md) | #258 · `90a7ebf0a` | `K17_H22_OK` |

## What the guest verifies

1. A Mach-O program must fail without the graphics grant. With the grant
   it draws two RGBA rows, each with four padding bytes. The test compares
   all 24 bytes to an independent expectation, including alpha, zeros,
   orientation and untouched padding. Graphics resources must be released.
2. The PE client reads the actual rendered bytes through a single file
   grant. It copies, renames and deletes temporary files and publishes
   two identical copies plus separate stdout and stderr files. Retrying
   with the same destination must preserve the existing directory.
3. A freestanding Linux ELF reads those two copies from a read-only
   `/results` mount and creates a new file in the locked `/db` store.
   A second launch reacquires the store and verifies the file. Both
   launches must report marker release. The native hjfs service accepts
   sync requests without a completion reply. These checks establish
   reopen behavior only. A doubled input must be rejected.
4. The guest builds H22 in the disposable USB lab. Both scan and guard
   must refuse the ordinary boot profile. Recovery and replacement
   scenarios use the dedicated lab tests. No physical USB device is used.

## Reproduce the focused checks

Run from the repository root on AMD64 Linux with the existing toolchain.

```sh
for suite in test_phase9_tos1_l20 test_compact_windows_w25_results test_tos1_m27_graphics
do
    PYTHONPATH=scripts python3 -B -m unittest discover -s tests -p "$suite.py" -v
done
sh examples/driver-sandbox/h21/run.sh
sh examples/driver-sandbox/h22/run.sh
python3 -B tests/fixtures/tos1_k16.py /tmp/k16.tgz
```

The last command prepares the shared K16 and K17 inputs. The full test
requires the source-built pc64 guest, its hjfs service and the three
installed runtimes. The M8 workflow separately collects Intel and Apple
Silicon references for M27. The graphics check is a software bitmap test
with no window server or GPU.
