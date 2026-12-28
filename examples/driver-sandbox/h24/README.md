<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H24 · Isolate a USB slot and review it before reuse

Use the [H23 dedicated pc64 lab](../h23/README.md) with one trusted
operator. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h24/mkfile h24usb
./h24usb scan
./h24usb guard
```

## At the terminal

Use a slot number from the current guard's H19 plan. For example,
if a device in slot 3 is behaving unexpectedly, enter `isolate 3`.
Wait for H24_ISOLATED. A pending value of 1 means work already sent
to the broker may still finish. Check `health 3` and `history 3` before
deciding whether to reconnect or resume. The rest of the group can
still serve requests while the group is open.

| Command | Effect |
| --- | --- |
| `isolate 3` | Immediately stop dispatching new operator commands to slot 3. Repeat during a resume check to veto reopening. |
| `status` | List all brokers, recovery groups and the isolation state of each slot. |
| `health 3` | Inspect attachment, activity, failures, isolation and review counts. |
| `history 3` | Inspect retained port and group events, including isolate, resume and resume-refused. |
| `resume 3` | Request a fresh control review for an idle, isolated slot in an open group. |

While isolated, the supervisor rejects `status 3`, `grant`, `run`,
`revoke` and `restart` for that slot. The supervisor's own diagnostic
commands remain available. A ticket printed by a broker during a hold
does not override the hold. An unused grant remains inaccessible until
discarded by review, disconnect or shutdown.

### After a resume request

- **DENIED** means review did not start. Check the slot, broker and
  group. Follow the [H21 recovery](../h21/README.md) or
  [H22 replacement](../h22/README.md) procedure if needed.
- **H24_CHECK** means review is in progress. The slot stays isolated.
  A ready row alone is insufficient. Wait for the supervisor's decision.
- **H24_HELD** means the check failed or was vetoed. A missing attachment,
  blocked device, changed binding or program, broker loss, group hold or
  intervening isolation prevents reopening. Check the state again.
- **H24_RESUMED** followed by **DONE** means the slot passed review.
  Use `status 3` and request a fresh [H20 grant](../h20/README.md)
  with the latest ready ticket. No old grant or operation is replayed.

The health field `isolation` is clear, held or checking. The counter
`isolations` counts new holds and vetoes. Repeating an existing hold
leaves it unchanged. The `resumes` and `refused` counters record the
outcomes of dispatched reviews. A preflight denial does not count.
H23's 32-entry history, ordering and saturation rules still apply.

## Boundaries

The supervisor keeps the hold on the planned slot across reattachment,
group recovery and broker replacement. A fresh review checks the pinned
attachment, driver, interfaces, profiles and approved programs, then
rotates the ticket. Only a positive acknowledgement on the matching
private channel while that check is pending can reopen the slot. Text,
ordinary acknowledgements and diagnostic bytes cannot authorize it.
A completed review preserves both the attachment restart allowance and
the group's automatic review budget.

This is a session-local restriction on new guard commands. The broker
can still observe attachments and participate in control reviews. It
does not cancel in-flight I/O, stop enumeration, cut power, prevent DMA
or control other processes. A physical detach still triggers H21 group
policy. Observation and recovery depend on the kernel and controller.
Exiting clears all holds. The lab supports up to four direct xHCI ports
and the H20 profiles. Physical hardware remains unqualified.

## Reproduce

Use the [H2 prerequisites and pinned image](../h2/README.md), fresh
output paths and emulated devices only. From the repository root run

```sh
sh examples/driver-sandbox/h24/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h24/run.sh
python3 -B examples/driver-sandbox/h24/guest_isolation.py 9front.qcow2.gz /tmp/h24-evidence
```

The host runner checks framing, actual broker and worker processes on
synthetic ports, vetoes, group holds, budget limits, broker loss,
replacement and shutdown. It includes H22 and H23 regressions. The
sanitizer command disables leak checking.

The pc64 runner checks normal-boot refusal, then uses the ordinary H24
binary on USB 2 and mixed USB 2/3 layouts. It checks an unused disk
grant, a pending mouse read with peer progress, expiry, unplug, refusal
on an empty slot, replacement input only after new approval, packet
captures and cleanup. It also runs the previous H23 mixed-speed test.
