<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K18 · Launch a paged Mach-O from the terminal

K18 brings the [M27](TOS1-M27.md) update from #254 at `e66001909`
onto [K17](TOS1-K17.md). It includes bounded raster spans, two-circle
gradients, stroke paths and separable blends. The public launcher can
now select the same interpreter and service set for a thin x86-64 or
ARM64 Mach-O executable.

The same build includes the [Linux L21 volume backend](TOS1-L21.md)
(#278, `d9bdea251`), [H23 USB diagnostics](../examples/driver-sandbox/h23/README.md)
(#279, `8e6b8f88e`) and [Windows W26 file views](COMPACT-WINDOWS-TOS1-W26.md)
(#280, `8d9597c3e`). The dedicated volume and USB lab remain opt-in.

## Try the two architectures

Build the offline fixtures at the repository root with
`python3 -B tests/fixtures/tos1_k16.py /tmp/k18.tgz`. Copy the archive
into a disposable TOS guest and unpack it in an empty directory. In
that directory, run the following commands.

    ryz plan --memory 1 --demand 1 --mac-profile graphics arm18
    ryz open --demand 1 --mac-profile graphics intel18 >intel.out
    ryz open --demand 1 --mac-profile graphics arm18 >arm.out
    cmp pixels18 intel.out && cmp pixels18 arm.out
    ryz open --demand 1 --mac-profile posix --read-file frame frame27 read18 --graphics >copy.out
    cmp frame27 copy.out

Both gradient programs must produce the bytes `00 40 80 bf ff ff`.
The reader sees a single read-only file as `frame`. Its final
`--graphics` is a guest argument. Moving an option after the image
cannot enable a runtime service.

## Launch contract

Choose one profile before the image. Each includes all preceding levels
in this order — `posix`, `vfs`, `ipc`, `dispatch`, `foundation`, `graphics`.
The profile requires `--demand MIB`. Existing page memory and swap limits
apply. They cover guest pages and backing storage, not the entire host
process. Graphics uses a software bitmap with its own resource limits.

The launcher supplies the image basename as guest argv[0]. It allows up
to 32 strings and 12,288 bytes including argv[0] and terminating NULs.
One optional `--read-file NAME FILE` grants input. Display, directory,
stdin, environment and library grants cannot be combined with a profile.
The existing routes for universal binaries and .app bundles are unchanged.

`ryz plan` reports `check=entry` after checking the header, at most
512 commands in 64 KiB, the dynamic linker path and an entry in the
executable text segment. The interpreter checks sections, imports and
frameworks at launch. A successful plan cannot establish application
compatibility. The same planner serves `ryz open`, `ryz proc start`,
`ryz proc hold` and each job in `ryz proc parallel`.

## Boot evidence

The [guest checks](../tests/tos1_k18_guest.rc) run after K16 and K17 in
the U1 boot. [The host verifier](../scripts/u1_jq.py) requires every marker.

| Marker | Required observation |
| --- | --- |
| `K18_REFUSAL_OK` | Invalid plans fail and a Foundation-only launch rejects the graphics image before any guest instruction. |
| `K18_INTEL_OK` | The Intel guest draws the expected gradient and releases graphics resources and pages. |
| `K18_ARM_OK` | The ARM64 guest independently produces the same bytes and releases its resources. |
| `K18_FILE_OK` | Reading without a grant fails. With the grant the reader returns K17's 24-byte stored frame. |
| `K18_PARALLEL_OK` | Two concurrent jobs return the Foundation text followed by the ARM64 pixels within a 2 MiB page budget. |
| `K18_W26_OK` | A Windows editor writes two Sinhala strings across page boundaries in a private copy of a 128 KiB document. The copy retains the Mac reader's frame, the original is unchanged and the proof bytes match. |
| `K18_L21_OK` | The volume backend rejects a normal directory before running the guest. The K17 frame survives without a leftover lock. |
| `K18_H23_OK` | The guest builds the health monitor, then both scan and guard refuse the ordinary boot profile. |

These small interpreted workloads exercise a subset of macOS services.
They provide no evidence for full desktop applications, GPU rendering
or execution on physical TOS hardware. Use the separate L21 and H23
procedures for volume recovery and live USB diagnostics. The ordinary
boot checks isolation without granting access to either device.
