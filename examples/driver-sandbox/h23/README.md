<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H23 · USB health and recovery history in the terminal

Use the [H22 dedicated pc64 lab setup](../h22/README.md) with one
trusted operator. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h23/mkfile h23usb
./h23usb scan
./h23usb guard
```

Inside the guard, use these commands even while a port is busy, offline
or held for review. A slot number is the number from this session's
H19_SLOT row. Replace 3 below with a slot in your plan.

| Command | Output |
| --- | --- |
| `health` | One summary per port and one per recovery group |
| `health 3` | Slot 3 and its group's current state and totals |
| `history` | The last 32 diagnostic events in supervisor observation order |
| `history 3` | Retained events for slot 3 and group-wide events affecting it |

Each reply ends with H23_END. Wait for that line before the next
command. Existing H20 grants and H21/H22 recovery rules still apply.
The queries read the supervisor's memory. They never send a command
to a broker, open a USB endpoint, consume a grant or start a worker.

## Reading the results

- **broker** is idle, busy or offline. **binding** reports the last
  observed attachment state. Waiting includes unrecognized devices
  and probes in progress. An offline broker has unknown binding.
  Attached says nothing about permission to run. Use `status SLOT`
  for the current approval state.
- **attaches** counts completed attachment reviews. **probes_failed**
  counts unsuccessful probe attempts. **disconnects** counts actual
  detach notices. Shutdown cleanup does not count as a disconnect.
- **timeouts** counts USB read deadlines reported by the native adapter.
  The periodic terminal polling alarm and other worker failures do not
  increment it. **aborts** counts H16_ABORT outcomes. A single failed
  read can cause both a timeout and an abort. Do not add those counters
  to estimate the number of failures.
- **reviews** counts H21 automatic reviews after an operation abort.
  **restored** counts those returning to ready. **blocks** counts
  transitions into the blocked state. **successes** counts published
  operation results. A grant, denial, status request or completed review
  does not count as a successful data operation.
- **losses** counts brokers going offline and **replacements** counts
  replacement processes started. Totals follow the port across reconnects
  and process replacement. They do not identify individual peripherals.
- **automatic** and **operator** count started automatic and requested
  group reviews. **limits** counts transitions to manual intervention.
  **repeats** counts reviews invalidated by a further detach. **completed**
  counts completed group reviews, including reviews after replacement.
  A group can complete a review while a member remains blocked.

Group events have slot 0. Filtered history omits other ports' individual
events. Sequence numbers order observations across all slots. Gaps can
be caused by filtering. Successful data operations increment totals
without filling the journal. The global retained and overwritten totals
appear on every H23_END. Once a counter would exceed 2147483647, it
stays at that value and saturated becomes 1. Ring order still applies.

## Scope and failure behavior

The supervisor keeps fixed-size counters and a 32-entry ring for this
guard session. Entries contain a sequence, slot, group and event type.
There are no wall-clock timestamps, device-provided strings, grants,
identifiers for individual processes, input samples or disk contents in
the journal. Exit discards the data. Ordinary interactive status output
still includes tickets, so treat full terminal transcripts as private.

Private port channels carry one-byte diagnostic codes only between
complete tagged records. The receiving channel supplies the slot.
Unknown codes and codes inside report text cause a channel error.
Neither a diagnostic nor a printed line can acknowledge a command.
A query is a snapshot of observations processed so far. A dying broker
can lose a report before delivery. This tool cannot measure a stalled
kernel or controller. It provides no physical qualification or DMA
isolation. The lab supports up to four direct xHCI ports with H20 profiles.

## Reproduce

Use the [H2 prerequisites and pinned image](../h2/README.md) and a fresh
output path. From the checkout root run

```sh
sh examples/driver-sandbox/h23/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h23/run.sh
python3 -B examples/driver-sandbox/h23/guest_health.py 9front.qcow2.gz /tmp/h23-evidence
```

The host runner includes a C framing and saturation test, the H22
regressions and H23 cases with real processes and synthetic ports.
The sanitizer invocation disables leak checking. The guest runner
uses the ordinary H23 lab binary on USB 2 and mixed USB 2/3 layouts.
It checks passive queries, a pending mouse read, a real USB timeout,
peer disk progress, automatic review, detach, fresh approval on
reattachment, USB captures and cleanup. It also exercises the previous
H22 mixed-speed replacement test with its dedicated fault target.
