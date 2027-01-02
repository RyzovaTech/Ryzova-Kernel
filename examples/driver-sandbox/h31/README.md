<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H31 · USB reliability warnings in the terminal

In the dedicated [H2 pc64 guest](../h2/README.md), stop any active
guard and keep nusb/usbd running without class drivers. From
`examples/driver-sandbox/h2` run

```sh
mk -f ../h31/mkfile h31usb
./h31usb watch
```

Use `./h31usb watch hardware` to skip registry and module checks.
[H29 live monitoring](../h29/README.md) and [H30 history and health](../h30/README.md)
remain available. The foreground monitor prints an `H31_ALERT` followed by
plain-language `H31_HELP` when a pattern reaches the warning threshold.
You can keep watching or enter one of these commands.

| Command | Result |
| --- | --- |
| `alerts` | All current patterns, including any scan failure. |
| `alerts 1 2` | Patterns for hub 1, port 2. Global failures also apply to this view. |
| `history 1 2` | Recent events and interface diagnoses for the same port. |
| `health` | Counts for the full session and the latest failure streak. |
| `status` | Request a fresh observation. |
| `quit` | End the session and discard its state. EOF also stops monitoring. |

Both coordinates must be decimal integers from 1 to 127 without leading
zeros. Queries read memory only. The normal polling schedule continues.
An example after a third observed removal follows.

```text
H31_ALERT type=disconnects hub=1 port=1 span_ms=8100
H31_HELP Devices keep leaving this port. If unexpected, check the connector and power.
```

This is a prompt to investigate. Deliberately swapping devices also
produces removals. The watcher cannot establish persistent identity,
infer a defective cable or diagnose a physical fault from these records.

## Rules

A warning needs **three observations of the same kind in less than
60 seconds**. The period is measured at the end of each check. A sample
exactly 60 seconds old has expired. Repeated warnings are suppressed
until the pattern falls below threshold or its evidence is cleared.
A later query shows each active pattern as `H31_ACTIVE` and the span of
its latest three observations. Expiry advances with samples, including
quiet polls. The thresholds are lab defaults without field calibration.

| Type | Evidence |
| --- | --- |
| `disconnects` | Three observed removals at one hub and port. Intentional removals count too. |
| `changes` | Three changes of address, mapping or descriptor bytes while the port stays occupied. Removal breaks the sequence. |
| `driver` | Three transitions into the H28 module-unavailable diagnosis on an otherwise unchanged attachment. Several affected interfaces in the same observation count once. An unchanged failure and ordinary package switches add nothing. |
| `registry`, `inventory`, `roots`, `descriptors` | Three consecutive failed checks with that same reason. Automatic retries and requested checks count. A success or a new failure reason breaks the sequence. These warnings use global coordinates 0,0. |

A scan gap or root reset clears per-port evidence. Removal or an address,
mapping or descriptor change clears previous module evidence. A backwards
clock clears timing evidence. The 32-port tracking table is separate from
H30's 32-event history. It uses fixed storage and retains only port
coordinates and recent observation times per pattern. Expired entries
are reusable. If full, it preserves tracked evidence and reports the first
skipped transition with `H31_LIMIT`.

Read through `H31_END` for a complete query. `active` counts the displayed
patterns. `issued`, `skipped` and `clock_resets` are session totals across
all ports. `saturated=1` signals a counter reached its integer ceiling.
Zero active warnings cannot certify a healthy system.

The watcher never starts a worker, changes USB configuration, binds a
driver or grants access. A separate guard session still requires review.
Polling may miss short changes and can be delayed by control reads or
blocked output. H29's limit of four occupied direct xHCI ports still
applies. No physical hardware certification is implied.

## Reproduce

Use a clean checkout and the pinned [H2 bootstrap](../h2/README.md).
Run from the checkout root with a fresh evidence directory.

```sh
sh examples/driver-sandbox/h31/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h31/run.sh
python3 -B examples/driver-sandbox/h31/guest_alerts.py 9front.qcow2.gz /tmp/h31-alerts
```

The host suite tests threshold crossing, expiry, rearming, clock rollback,
bounded capacity, role changes and H25–H30 regressions. The sanitizer
example disables leak detection. QEMU tests ordinary boot refusal, four
devices in succession on one port, registry recovery and repeated module
loss in a disposable pc64 guest. The separate test producer changes files.
The monitor only observes them.
