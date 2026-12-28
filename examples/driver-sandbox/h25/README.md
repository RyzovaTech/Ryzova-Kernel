<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H25 · Automatic holds for repeated USB failures

H25 uses the [H24 isolation and resume controls](../h24/README.md).
The supervisor can now hold a slot on its own. This protects the next
operation while leaving other eligible slots available to the operator.

Use a trusted terminal and the dedicated [H2 pc64 lab](../h2/README.md)
with H20 profiles. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h25/mkfile h25usb
./h25usb scan
./h25usb guard
```

## When a slot is held

For example, the supervisor can report
`H25_ISOLATED slot=3 reason=data failures=2`. It stops new operator
commands to slot 3 immediately. A worker already running may finish.
Control observations and H21 group reviews continue.

1. Check `health 3` and `history 3`. Use the actual slot in your plan.
   Inspect the binding, group and last failures.
2. Stabilize the device. If the binding is blocked, inspect it and
   reconnect it or end the session. For an exhausted probe budget,
   correct the problem and request a group review with `recover GROUP`.
   Follow H22 replacement rules if the broker was lost.
3. With the broker idle and the group open, enter `resume 3`.
   Wait for H24_RESUMED and DONE. A ready row or RECOVERY complete
   alone does not authorize reuse. H24_HELD means the hold remains.
4. Use `status 3` and the latest ready ticket to request a new grant.
   Review never performs or repeats a data operation.

## Rules for each planned slot

| Trigger | Counted outcome | Reset before a hold |
| --- | --- | --- |
| Two failed data operations | One abort after a granted run consumes its ticket, including interruption by loss or change of the attachment | A published operation result on that slot |
| Three unsuccessful attachment probes | One failed control probe per attempt, matching the H9 attempt limit | A completed attachment review on that slot |

The thresholds are fixed lab policy. One read can generate a timeout,
abort, automatic review and block. Only the abort advances the data
count. Invalid commands, ticket denials, revoked grants, broker exits
alone, idle disconnects and group reviews do not count as data failures.
A driver that loses the attachment during a consumed run reports the
abort before dropping it. No restart is attempted on that attachment.

Counts follow the planned port across a change of device address and
broker replacement. There is no wall-clock window. A successful attach
clears the probe count and leaves the data count alone. Neither attachment
nor a successful automatic review releases an existing hold. Only a
successful operator resume clears both counts and the hold in that
session. An empty, blocked or changed binding cannot pass. H21's
per-attachment restart allowance and group budget still apply.

| Health field | Meaning |
| --- | --- |
| `isolation` | clear, held or checking |
| `reason` | none, operator, data or probe |
| `data_streak`, `probe_streak` | Current counts capped at two and three |
| `data_holds`, `probe_holds` | Cumulative automatic holds of each kind |
| `isolations`, `resumes`, `refused` | H24 operator holds or vetoes and review outcomes |

The journal adds `data-hold` or `probe-hold` when the automatic rule
takes effect. An existing operator hold takes precedence. Another
failure while held cannot create a duplicate hold. Repeating `isolate`
during an automatic hold's resume vetoes the review and retains the
original reason. A slot stays held even when the event leaves the
32-entry journal.

## Scope

This opt-in userspace policy uses fixed memory and typed notices on
private channels. It does not infer decisions from terminal text or
diagnose physical defects. Inactivity can expire a mouse read, and a
different device on the same port can inherit a failure count. Check
the evidence before deciding that hardware is faulty. A broker that
dies before reporting a failure may leave it uncounted. H22 loss
handling still closes the affected group.

The lab covers up to four direct xHCI ports and the H20 operations.
A hold gates new guard commands for this session only. It cannot
cancel in-flight requests, disable enumeration, cut power, prevent DMA,
recover a wedged controller or limit other applications. Physical
hardware compatibility remains unverified.

## Reproduce

Use a fresh output directory and the H2 pinned image. From the checkout
root run

```sh
sh examples/driver-sandbox/h25/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h25/run.sh
python3 -B examples/driver-sandbox/h25/guest_containment.py 9front.qcow2.gz /tmp/h25-evidence
```

The host suite uses real processes on synthetic ports. It retains 37
earlier cases unchanged, revises three expectations for automatic holds,
and adds 12 cases. The sanitizer invocation disables leak detection.
The dedicated QEMU sessions use the ordinary H25 executable with
emulated devices. USB 2 exhausts the same attachment's restart allowance.
The mixed USB 2/3 layout replaces the mouse between two real read
deadlines. Both check peer progress, one automatic hold, fresh consent,
packet captures and cleanup. The runner also checks refusal on ordinary
boot and repeats the H24 mixed-speed regression.
