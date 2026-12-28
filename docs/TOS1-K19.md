<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K19 · Render, edit and verify a glyph sheet

K19 adds two terminal launch options. The existing K18 profiles and
ordinary PE launches keep their previous permissions.

| Input on K18 | Commit | Role |
| --- | --- | --- |
| [M28](TOS1-M28.md) · #254 | `3f18e87d1` | CoreText subset, line layout and TrueType outlines |
| [W27](COMPACT-WINDOWS-TOS1-W27.md) · #280 | `9235240d6` | Private Windows views on a read-only source |
| [L22](TOS1-L22.md) · #282 | `09b7922e2` | Larger opt-in test volumes, leases and SQLite workloads |
| [H24](../examples/driver-sandbox/h24/README.md) · #279 | `81044b4ce` | Isolate a USB slot and require review before reuse |

## Terminal example

Run `python3 -B tests/fixtures/tos1_k16.py /tmp/k19.tgz` at the
repository root. Transfer the archive to a disposable pc64 guest with
the K19 runtime. Unpack it into an empty directory and run these commands.

    mkdir sheets
    ryz plan --demand 1 --mac-profile text font19
    ryz open --demand 1 --mac-profile text font19 >sheets/sheet
    ryz open --demand 1 --mac-profile text arm19 >metrics
    cmp widths19 metrics
    ryz plan --win-cow data sheets/sheet views0.exe
    ryz open --win-cow data sheets/sheet views0.exe >sheets/views
    compact-linux -r --vm-cow 1000000 -M 'r:/home/share='^`{pwd}/sheets ./proof19

The Intel guest draws four glyphs to a 96 × 40 RGBA surface. The ARM64
guest returns three advances and their sum as doubles. The PE program
opens the sheet under the name `data` and writes different eight-byte
markers at byte 4091 in two private views. It exports both views to
stdout. The ELF checks the lengths, 13 coverage samples, partial alpha,
black color channels and every byte of both edits against the source.
An extra byte, short read, duplicated view or unexpected edit fails.

## Launch boundaries

- `--mac-profile text` includes the previous graphics level and requires
  explicit demand paging. A graphics-only launch still refuses CoreText
  before the first guest instruction. The guest supplies its test font.
  Complex-script shaping and desktop applications remain outside the test.
- `--win-cow NAME FILE` selects the AMD64 Windows CLI with one read-only
  file up to 8 GiB. Use a single ASCII basename of up to 63 characters,
  with letters, digits, dots, hyphens and underscores. Device names,
  trailing dots and directory components are rejected. The runtime pins
  and checks the source. It never writes private pages back to the file.
- The Windows option stands alone. It grants no output directory, host
  swap file, environment, display, stdin or DLLs. Arguments after the
  executable remain guest data. The module basename and arguments fit
  in 128 words and a quoted command line of 1,024 UTF-16 units including
  the terminator. The CLI uses its built-in limits. A successful plan
  leaves import and runtime checks to the interpreter.

## Reproduction and limits

On Linux run `python3 -B tests/test_phase9_tos1_k19.py -v` from the
repository root. [The host test](../tests/test_phase9_tos1_k19.py) builds
the three interpreters and uses the launcher's actual argument vectors.
It repeats the edit at 4 GiB + 64 KiB in a sparse file, checks the input,
rejects malformed results and writes the two valid views across the
128 MiB boundary in a new L22 volume image. A separate process reopens
the volume and compares all 30,720 bytes without issuing another barrier.

[The U1 guest](../tests/tos1_k19_guest.rc) requires six markers covering
CoreText refusal, rendering and metrics, private edits, Linux validation,
L22 directory refusal and H24 ordinary-boot refusal. It uses offset zero
in temporary storage. The dedicated W27 workflow exercises the high
offset on pc64. The ordinary boot cannot qualify power loss, dedicated
disk flushes, live USB isolation or physical hardware. Use the L22 and H24
guides for the separate lab procedures.
