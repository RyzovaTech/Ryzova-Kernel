<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H21 · Automatic recovery after an operation fails or a USB device leaves

Use the [H20 dedicated lab setup](../h20/README.md) with one trusted
terminal operator and a prepared H4 registry. From
`examples/driver-sandbox/h2` run

```sh
mk -f ../h21/mkfile h21usb
./h21usb scan
./h21usb guard
```

The [H19 port plan](../h19/README.md) and [H20 profiles](../h20/README.md)
still apply. Each slot has a broker. An operator grants one operation
and redeems it with a separate ticket. Recovery can restore a slot to
`ready`. It never creates a grant, starts an input worker or repeats a
data request.

## What the terminal shows

| Event | Effect | What to do |
| --- | --- | --- |
| H16_ABORT and H21_REVIEW | The operation failed with the attachment still present. The broker consumes its one automatic review. | Wait for DONE. Inspect the new state with `status SLOT`. |
| H16_STATE with state=ready | The attachment and allowed profiles passed review. | Use a new grant if another operation is wanted. |
| H16_STATE with state=blocked | Review changed or failed, or a second operation failed on this attachment. | Inspect the device. Reattach or restart the session. A group review keeps this state. |
| GROUP hold and H21_AUTO | The supervisor stops dispatch to this group. Once all its brokers are idle, it requests a fresh review from every member. | Wait for RECOVERY complete. Check the new tickets. |
| H21_MANUAL | The group has used both automatic attempts. | Stabilize the hardware and run `recover GROUP`. |
| GROUP lost | A port broker or its channel was lost. Its group stays closed. | Other groups can continue. Restart the session to replace the broker. |

For example, if the terminal reports H21_MANUAL for group 1, run
`status` and wait for its ports to become idle. Enter `recover 1`.
After RECOVERY complete, check `status 2` for slot 2. If that slot offers
a disk, use `grant 2 READY capacity.v1` with the **new** ready ticket.
Check H20_GRANT before using `run 2 GRANTED` with its granted ticket.

## Recovery boundaries

- A failed operation burns its grant before any data access. The first
  failure on an unchanged attachment spends the existing H16 restart
  allowance. Control review checks the pinned device, HID report bindings,
  installed packages and exact permitted programs. A successful sample
  does not restore this allowance. The next worker is created only by a
  new explicit run. A bad response and an unexpected worker exit both use
  this conservative policy.
- A detach notice holds the whole possibly shared controller group.
  Commands already dispatched can finish subject to their own attachment
  checks. A busy member delays the barrier without consuming an attempt.
  A separate group can run or recover at the same time. A detach during
  checking requires a second complete barrier. Old permissions on the
  affected ports become unusable. A waiting slot can attach later.
- Each group gets two automatic attempts per session, counting repeated
  barriers. Only a completed operator-requested barrier replenishes this
  budget. A slot's restart allowance is independent. Wait for completion
  before quitting. An interrupted barrier or broker loss fails shutdown.
- These are userspace control checks on up to four previously discovered
  direct xHCI ports. Recovery depends on kernel enumeration and timeouts.
  It cannot reset a hung kernel, authenticate a peripheral, isolate DMA or
  guarantee availability when a controller or terminal stalls. H19's
  conservative grouping can temporarily hold independent devices together.
  No physical hardware qualification is implied.

## Reproduction

Use the [H2 prerequisites and pinned image](../h2/README.md) with a fresh
output directory. From the checkout root run

```sh
sh examples/driver-sandbox/h21/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h21/run.sh
python3 -B examples/driver-sandbox/h21/guest_recovery.py 9front.qcow2.gz /tmp/h21-evidence
```

Linux tests use synthetic USB and real processes, including a worker
killed during input, a lost broker, a bad disk tag, changing descriptors
and programs, stalled group reviews, repeated disconnects and stale grants.
The sanitizer command disables leak detection.

The guest runner builds pc64 and checks ordinary boot refusal. A separate
test binary, h21fault, makes the first HID worker on a port exit between
input and reply. Tests require no result from that sample, a fresh ticket
and a successful new run. The ordinary h21usb binary then handles a QMP
unplug and replacement without a manual recover command. Both USB 2 and
mixed-speed two-controller layouts check grant scope, endpoint cleanup,
executable hashes and packet captures. An additional guest exercises the
H20 mixed-speed path. All captured inputs are synthetic.
