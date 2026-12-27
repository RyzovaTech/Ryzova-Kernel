<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H16 per-device permissions and worker recovery

A foreground broker holds one to four USB control channels. Each port
has its own review, one-use permission and restart limit. A disk query
can remain approved while an unrelated HID worker exits. The terminal
process handles one command at a time. It never reruns a failed command.

## Try the guard

Use the disposable [H8 guest](../h8/README.md) with nusb/usbd running
without class drivers. Build from examples/driver-sandbox/h2. Use
[H15](../h15/README.md) to get hub, port and HID interface numbers.
In a fresh trusted lab directory, install the HID profiles if needed.

```sh
mk h4pkg
./h4pkg init
./h4pkg install ../h4/packages/motion.rzdrv motion.1.pointer.any
./h4pkg install ../h4/packages/keys.rzdrv keys.1.keyboard.any
mk -f ../h16/mkfile h16usb
./h16usb guard 1 2 2 3 2 4 1 1
```

Each hub and port pair defines a slot, numbered from one in command
order. The example uses a mouse, two USB 3 disks and a keyboard. The
dedicated guest must own the control channels. Ordinary boot rejects
the command. Use a single trusted operator.

Read the state for the relevant slot. Replace READY with its current
ready ticket. After a successful grant, replace GRANTED with the new
granted ticket. For example, to query only the first disk's capacity,
enter one line at a time.

```text
status
grant 2 READY size
run 2 GRANTED
```

For the mouse in slot 1 and keyboard in slot 4, interface 0 is the
reviewed interface on each device. The examples use exact package and
module approvals. Generate input only after H8_READY. The keyboard
sample includes a press and a release.

```text
grant 1 READY sample 0 motion.1.pointer.any rotate 01020403020405
run 1 GRANTED
grant 4 READY sample 0 keys.1.keyboard.any presence 010102010d
run 4 GRANTED
```

- `status` prints every slot and its current ticket. Tickets are public
  references local to this broker. They do not authenticate an operator.
- `grant SLOT READY size` authorizes a single H11 capacity query. It
  cannot authorize a block read, filesystem command or storage write.
- `grant SLOT READY sample IFACE PACKAGE MODULE APPROVAL` covers one
  interface and one sample. MODULE is one of `rotate`, `private` and
  `presence`. Paths are fixed in the broker. It checks the report binding,
  active package, profile and exact H5 instructions at grant and run.
- `revoke SLOT GRANTED` cancels an unused permission and issues a new
  review ticket. `run SLOT GRANTED` consumes it before data access. A
  new ticket is needed even after success. Grant and revoke use no bulk
  or interrupt data endpoint.
- A failed operation discards the result. If the pinned device still
  matches, `restart SLOT FAILED` rechecks the attachment and report
  bindings once. Use the failed ticket. The next sample or query needs
  a new grant and starts a fresh worker. A second failure after restart
  blocks the slot for the rest of this attachment. A changed device on a
  still-pinned channel also blocks the slot.
- A lost attachment discards its permission. A new attachment must be
  observed twice and reviewed again. A failed initial probe is suppressed
  until the candidate disappears or changes. `quit` or EOF closes every
  channel. No permission survives process exit.

## Driver API and boundaries

The trusted H16Driver table in drivers.c maps exact H11 versioned class
names to operation names. Review captures the descriptor binding. Prepare
validates and copies bounded inputs. Execute stages a typed result using
the existing H7 or H11 worker. Publish runs only after cleanup and a
fresh port and descriptor check. A new H11 class has no H16 permission
until its adapter is explicitly registered. No arbitrary driver code,
device path, raw USB command or background service is accepted.

The USB adapter parks the other open control channels while a command
runs. This requires serialized broker access. Each worker uses the
existing [H2 isolation checks](../h2/README.md) and only receives the
data for its job. The Linux adapter tests child processes and framing.
The Ryzova guest also checks namespace and descriptor restrictions.
A blocked kernel operation may still delay all slots. USB controller
resets can affect multiple devices. A broker crash ends the session.
Recovery requires a new command after detachment or a blocked slot if
the original device stays in place. No physical USB, production driver
loading, DMA isolation or cross-user security is qualified.

## Reproduce

Follow the [H15 prerequisites](../h15/README.md), use the pinned bootstrap,
and run from the checkout root with a fresh evidence directory.

```sh
sh examples/driver-sandbox/h16/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h16/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h16 9front.qcow2.gz /tmp/h16-evidence
```

The 23 Linux tests use real worker processes with a synthetic bus. They
include same-class swaps, replay, module removal, malformed frames,
SIGKILL during a sample, detach, cleanup failure, restart exhaustion and 50
successive capacity grants. Leak checking is disabled in the second run.

The cumulative guest runner includes H2 through H15. It compares binary
hashes across normal and dedicated boots. In guard.log the ordinary
h16usb session exercises revocation, wrong-slot rejection, a capacity
query and a keyboard sample. The separate h16fault build sets the H7
exit test for the first authorized HID input. The worker exits before
replying. An already granted disk query still completes. The operator
restarts the affected slot, rejects the stale permission and approves
new motion. QMP then removes a disk with a pending permission. Its
ticket must fail. The runner checks idle endpoints, no remaining workers
and exactly one successful capacity query per disk in guard/disk*.pcap.
The test-only injection is absent from h16usb.
