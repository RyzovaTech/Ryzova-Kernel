<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H34 · Survey a crowded USB bus

In the [dedicated pc64 lab](../h2/README.md), use the terminal to find
a device before inspecting it. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h34/mkfile h34usb
./h34usb survey
./h34usb survey 1 2
./h34usb survey details
```

| Command | What it does |
| --- | --- |
| `survey` | Lists occupied direct xHCI ports using kernel control files only. No USB descriptor requests. |
| `survey 1 2` | Requests details only at hub 1 port 2 if that port is idle. Checks the whole topology before and after. |
| `survey details` | Checks every idle port in order, releasing one control endpoint before opening the next. |

Coordinates are two decimal numbers from 1 through 127 without leading zeros.
A missing target fails without selecting a different device. The ordinary
boot refuses all three commands.

## Read the result

Each `H34_PORT` names a hub, port, conservative recovery group and state.
The group includes the full observed topology even for a one-port query.
It can change between commands and does not identify a controller.

| State | Meaning |
| --- | --- |
| `idle` | The kernel reported an idle control endpoint. No interface inspection was requested. |
| `busy` | The control endpoint was already open. The survey skipped it. |
| `inspected` | Two matching descriptor snapshots passed the [H26 checks](../h26/README.md). Read the following `H34_INTERFACE` rows. |
| `unknown` | The port could not be verified. The device may be changing, unreadable or use an unsupported layout. Other ports can still have useful results. |

Check the exit status and final `H34_END`. The `ports` count is for the
whole bus. The four state counts add up to `shown` for the selection.
A successful survey can contain busy or unknown ports. Neither state
establishes compatibility. A missing end row means the report is incomplete.

## Bounds and safety

The survey accepts up to 32 occupied direct ports, independently of
the number of USB root records. Two complete inventory walks must agree
before inspection. A third walk must match before any port rows are
published. Missing roots, duplicate coordinates, inconsistent mappings,
unsupported downstream hubs and over-capacity inventories fail the whole
request. A change that reverses between walks can escape detection.
Sequential reads provide no persistent device identity. A stalled control
request can delay a whole command.

The survey has no driver approval, package lookup, data endpoint transfers,
worker startup or automatic binding. It cannot release another process's
hold. It produces no slot numbers. The existing `watch`, `guard`, `scan`,
`inspect`, `match` and `diagnose` paths retain their four-port limit and
their existing checks. Use the [H33 procedure](../h33/README.md) for a
separate guard session after verifying the new plan.

## Reproduce

From a clean repository root with the pinned H2 image and a fresh output path run

```sh
sh examples/driver-sandbox/h34/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h34/run.sh
python3 -B examples/driver-sandbox/h34/guest_survey.py 9front.qcow2.gz /tmp/h34-survey
```

The sanitizer example disables leak detection. The 32-port checks use host
fixtures. The QEMU test uses six devices across two emulated controllers,
two layouts and disposable disk images. No physical hardware is required.
