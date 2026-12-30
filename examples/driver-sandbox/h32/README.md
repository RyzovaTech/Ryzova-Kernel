<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H32 · Follow a USB warning

In the [dedicated H2 pc64 lab](../h2/README.md), run nusb/usbd without
class drivers and stop active guard sessions. From examples/driver-sandbox/h2 run

```sh
mk -f ../h32/mkfile h32usb
./h32usb watch
```

Use `./h32usb watch hardware` for hardware alone. At the monitor prompt
enter one command per line.

| Command | What it shows |
| --- | --- |
| `alerts` | [H31](../h31/README.md) patterns in the last 60 seconds. |
| `follow` | What the latest complete observation says about each warning and why earlier warnings ended. |
| `follow 1 2` | Hub 1, port 2 and global scan problems. Both numbers must be decimal 1 to 127 without leading zeros. |
| `history 1 2` | Recent observations, including interface changes, for the same port. |
| `health` | Session counts and scan failures. |
| `status` | Request a new sample. |
| `quit` | Discard session state and stop. EOF also stops the monitor. |

For example, three module losses may still appear in `alerts` after a
candidate has returned. H32 prints an update without waiting for input.

```text
H32_UPDATE type=driver hub=1 port=2 state=candidate
H32_HELP Affected interfaces have candidates again. Review them before granting access.
```

## Reading live updates

| State | Interpretation |
| --- | --- |
| `retrying` | The same global check keeps failing. There is no trustworthy port snapshot. |
| `vacant` | No device was observed on this port. |
| `settling` | A device is present. The monitor needs more consistent readings. |
| `steady` | At least three occupied samples with unchanged USB details span at least five seconds. |
| `missing` | At least one interface is reporting an unavailable module. |
| `unmatched` | No module failure is visible but a previously affected interface lacks a candidate. |
| `candidate` | Every interface observed with an unavailable module during this warning has a candidate. A separate guard review is required before use. |

The five-second rule is a lab default. Gaps over three seconds between
samples restart the stability measurement. A removal or change to address,
mapping or descriptor bytes also restarts it. A new device can occupy the
same port. A steady port gives no guarantee about physical identity,
intermittent faults, driver operation or future reliability.

`H32_UPDATE` appears on entry and state changes. `H32_CLOSE` explains
why tracking ended. Only `scan-ok` means a complete scan succeeded after
a global failure. The other reasons are window expiry (`expired`), loss
of observation (`scan-gap`), a new failure reason (`cause-changed`),
controller changes (`roots`), a backwards or invalid clock (`clock`),
removal (`detached`) and changed attachment details (`changed`).
An expired pattern can immediately qualify again on a new observation.

`follow` reads session memory. It returns `H32_CURRENT` rows, then
`H32_PAST` rows oldest first and an `H32_END` summary. The last state
in a past row describes the previous observation. The active and closed
counts reflect the filter. The last 16 closures are retained independently
of live warnings. Retained and overwritten totals cover the session across
all ports. The saturated flag signals a counter overflow attempt.
Current rows cannot include transitions H31 skipped at capacity.

H32 uses the existing [H29](../h29/README.md) polling loop and adds no
USB reads, workers, device writes, package changes or grants. The same
limit of four occupied direct xHCI ports applies. Polling can miss brief
events and blocked I/O can delay checks. The ordinary boot refuses watch.

## Reproduce

Use a clean checkout, the pinned H2 image and a fresh guest output path.
From the repository root run

```sh
sh examples/driver-sandbox/h32/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h32/run.sh
python3 -B examples/driver-sandbox/h32/guest_follow.py 9front.qcow2.gz /tmp/h32-follow
```

The sanitizer command disables leak detection. The host fixtures test
time boundaries, composite roles, simultaneous patterns, scan gaps,
command parsing and history wrap. QEMU exercises ordinary boot refusal,
four hotplug cycles, a registry interruption and three module losses.
A separate process changes files in the disposable guest.
