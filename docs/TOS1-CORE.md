# Ryzova TOS V1 Core · K0 and K1

See [K1.1–K1.3](TOS1-INTEGRATION.md) for integrated team changes, large PE routing, .app resolution, Unicode values and redirected stdin.

See [K2](TOS1-K2.md) for the common 64-bit guest map and per-launch memory limits.

See [K3](TOS1-K3.md) for on-demand execution across supported AMD64 images.

See [K4](TOS1-K4.md) for background terminal jobs, lifecycle control and bounded output.

See [K6](TOS1-K6.md) for parallel foreground applications with ordered output.

See [K7](TOS1-K7.md) for live capacity and adaptive application scheduling.

See [K8](TOS1-K8.md) for smaller sparse records, fixed-image startup and paired host benchmarks.

See [K9](TOS1-K9.md) for demand-paged PE imports and explicit private DLLs.

See [K10](TOS1-K10.md) for large PE and Mach-O inspection and host audit evidence.

See [K11](TOS1-K11.md) for private swap, repeated-word compression and parallel disk quotas.

See [K12](TOS1-K12.md) for bounded AMD64 loop translation and native host tests.

See [K13](TOS1-K13.md) for private delay imports and demand-paged Mach-O bundles.

See [K14](TOS1-K14.md) for guest DLL base conflicts and demand-paged data relocations.

See [K15](TOS1-K15.md) for forwarding private DLL exports by name or ordinal.

See [K16](TOS1-K16.md) for Linux, Windows, macOS and USB checks in one pc64 guest.

See [K17](TOS1-K17.md) for a macOS bitmap passed through Windows and Linux plus the H22 boot check.

See [K18](TOS1-K18.md) for demand-paged Intel and ARM64 Mach-O profiles in the terminal launcher.

See [K19](TOS1-K19.md) for TrueType rendering, private Windows file views and Linux verification of the edited images.

See [K20](TOS1-K20.md) for animation and process-local Unicode settings.

See [K21](TOS1-K21.md) for private desktops and named Windows child processes.

See [K22](TOS1-K22.md) for interactive desktop launch, terminal input and capture.

See [K23](TOS1-K23.md) for a shared desktop with two to four Mach-O clients and a combined page budget.

See [K24](TOS1-K24.md) for Finder, Dock, trusted app catalogs and desktop session restore.

See [K5](TOS1-K5.md) for bounded AMD64 instruction grouping and reproducible benchmarks.

## K0 · Audit and ownership

At main commit `02ef9ea8f`, W1–W10 could route three image families.
The rc dispatcher selected one grant and built a different argument list in
each branch. A Linux app needing both its musl libraries and a read-only
folder had no single launch path. The Windows environment branch also
returned before it could attach a directory. W9 workspaces stored context
only. W10 owned the foreground display for one application's lifetime.

K1 moves the built-in launch decision into the existing user-space
`ryzwork` command. Boot, login, the native process ABI, physical memory
management and the three interpreters are unchanged. The terminal remains
the shell. An explicit display request gives one app a temporary surface.

| Team | Owns | Contract with Core |
| --- | --- | --- |
| Core | `sys/src/cmd/ryzwork/{ryzwork.c,launch.h,deps.h}` and built-in launch dispatch in `rc/lib/ryz-env` | Validate the image header, requested capabilities and argument boundaries. Select one fixed runtime. |
| Compact Linux | `ryzova/compat/linux/` | Revalidate the ELF and handle memory, syscalls, mounts and executable grants. L1 can extend the paged interpreter without changing the launch grammar. |
| Compact Windows | `ryzova/compat/windows/` | Revalidate PE sections, import masks, CRT arguments and file rights. W1 needs a matching inspector change before large files can pass automatic routing. |
| Compact macOS | `ryzova/compat/macos/` | Validate the selected Mach-O and enforce the guest basename. Keep the shared universal header contract stable. M1 bundle resolution needs a separate handoff before directories can be routed. |
| Universal Terminal | `work` commands, `workspace.h`, help and completion | Pass an argv vector. T1 can restore directory, dialect and target. Saved workspaces never imply resource grants. |

An adapter change should include an accepted case, a rejected case, and a
subsequent clean launch. Coordinate any change to the CLI grammar, host
resource rights, API masks or inspector limits with Core. Test host routing
and guest execution separately. A release still requires the Q-series gates.

## K1 · Preview and launch

In a rebuilt AMD64 guest, source `/rc/lib/ryz-env`. Use the same options
and arguments for preview and launch.

```rc
ryz plan --libs ./runtime --read-dir ./data ./filter input.json
ryz open --libs ./runtime --read-dir ./data ./filter input.json
ryz plan --env WORK_COLOR blue --read-dir ./data ./filter.exe
ryz open --env WORK_COLOR blue --read-dir ./data ./filter.exe
ryz open --gui --read-file input.json ./data/input.json ./viewer-macos
ryz work run studio --gui --read-dir ./data ./viewer-linux
```

These examples assume compatible applications and local resources.
The first image argument ends option parsing. Use `--` before an image
named like an option. Empty arguments, spaces and option-like application
arguments stay separate. The planner never evaluates argument text.

| Target | CLI options | Foreground display with optional read access |
| --- | --- | --- |
| Linux AMD64 ELF | `--libs DIR` and/or `--read-dir DIR`, or `--paged MIB` alone | `--read-dir DIR` maps read-only at `/home/share` |
| Windows AMD64 PE32+ | `--env NAME VALUE` and/or `--read-dir DIR` | `--read-dir DIR` uses the existing rights mask 9 |
| macOS Mach-O (original route) | `--read-file NAME FILE` | AMD64 only, with optional `--read-file NAME FILE` |
| Thin Mach-O with `--demand MIB --mac-profile desktop` | Private desktop with optional read-only file | Intel or ARM64, foreground only, no file or stdin grants |

Choose one of `--gui`, `--tty` and `--capture` for display. `ryz gui`
adds `--gui`. Each option may occur once. Compatible options work in either
order. Invalid combinations stop before dispatch. No automatic downloads,
network grants, directory discovery, native fallback or extension selection
are added. Explicit `ryz app drive ext-*` handlers remain in rc. Low-level
`ryz run` interpreter options and managed package launchers retain their own
contracts.

### Core interface version 1

`ryzwork plan TARGET [OPTIONS] [--] IMAGE [ARGS...]` and the guest-only
`ryzwork launch` operation call the same preparation code. TARGET is
`auto`, `linux`, `windows`, `macos` or the `macintosh` alias.
Explicit targets must match the header. The guest executes the validated
vector directly. The host build refuses to execute it.

A successful preview returns one line and zero status. For example,

```
core=1 target=windows format=PE32+ cpu=amd64 mode=buffer display=off read=dir libs=0 env=1 paged_mib=0 args=1 check=header
```

The fields describe the image, selected display, read access, resolved
library count, explicit environment count, requested paging budget and
argument count after the image. Paths, environment keys and values, and
argument contents are omitted. An error returns nonzero with a diagnostic
on stderr. A preview is advisory. It neither runs application code nor
establishes that every import, instruction or API will work.

The planner checks one descriptor through header inspection and library
resolution. The interpreter reopens paths and validates the image again.
Use stable trusted inputs throughout launch. A preview cannot pin file
identity. Keep secrets out of command lines even though previews redact them.

K1 retains existing image and runtime limits. Static ELF paging uses 1–4112
MiB of frames. A Windows environment request still selects the wider W7
console/CRT API mask. The read grant stays read-only. No general large PE,
large Mach-O, shared pager, GPU or desktop support is implied.

## Reproduce

```sh
python3 -m unittest discover -s tests -p test_core_launch.py -v
python3 -m unittest discover -s tests -p test_phase9_work.py -v
python3 -m unittest discover -s tests -p test_phase9_gui.py -v
```

The host test fixture records the exact argv vector in a test-only
executable. The native build stages the entire ryzwork directory and the
shared universal header. Install the new ryzwork and rc dispatcher together.
The U1 guest session requires `K1_LINUX_OK` for musl with a directory,
`K1_WINDOWS_OK` for jq with an environment entry and directory,
`K1_MACOS_OK` for captured Sketch pixels with a file grant, and
`K1_RETURN_OK` for terminal recovery. These exercise combined launch and
compare outputs. The existing C5 checks cover permitted and denied file reads.
