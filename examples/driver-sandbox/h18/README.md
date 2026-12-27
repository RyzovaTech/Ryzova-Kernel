<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H18 · Recover USB ports by controller group

Use this foreground command when you know which root hubs share an
xHCI controller. A detach notice stops new commands to the affected
group. Other groups keep their own approvals and can finish operations
or start a separate review.

## Configure the test guest

Use the dedicated pc64 guest, trusted operator, H4 registry and two
installed HID profiles from [H17](../h17/README.md). Ordinary boot
refuses H18. Run from examples/driver-sandbox/h2.

```sh
mk -f ../h18/mkfile h18usb
./h18usb guard 1 1 2 1 2 3 2 4 4 2 3 1
```

Each triple is GROUP HUB PORT. The order assigns slot numbers. Use
two to four distinct ports. Group numbers range from 1 to 4. The
example matches the first QEMU fixture.

| Slot | Group | Root hub | Port | Device |
| --- | --- | --- | --- | --- |
| 1 | 1 | 1 | 2 | Mouse |
| 2 | 1 | 2 | 3 | 16 MiB disk |
| 3 | 2 | 4 | 4 | 33 MiB disk |
| 4 | 2 | 3 | 1 | Keyboard |

Check the controller wiring in the VM configuration and the guest's
/dev/usb/ctl inventory. A controller can expose both a high-speed and
a SuperSpeed root. Keep all its roots together. **If uncertain, put all
ports in one group.** The ordinary kernel control view omits the
controller number. The supervisor checks the enabled xHCI root, the
port range and consistent assignment of each root. It cannot detect
two different roots of one controller assigned to separate groups.
External hubs and other controller types are outside this experiment.

## Operate from the terminal

Use `status` for all port and group states. For an open group use
`status 3` for slot 3's current ticket. As in H17, replace READY and
GRANTED below with the actual tickets from that slot. Wait for its
DONE record after each command. A denial can also receive DONE.

```text
status
status 3
grant 3 READY size
run 3 GRANTED
```

The H16 operations, revoke and manual worker restart remain available.
Only H16_SIZE, H16_POINTER and H16_KEYBOARD publish successful data.
Tickets name public session state. One command may be in flight per slot.
There is no automatic binding, permission replay or storage write.

## After a disruption

1. The first observed disconnect sends a separate control byte to the
   supervisor, even on an idle port. When it consumes the notice it
   holds that entire group. A single unplug also triggers this precaution.
   Global `status` and `quit` remain available.
2. Let outstanding operations finish. An already dispatched operation
   can complete if its own attachment remains valid. Existing H16 checks
   discard a result on observed loss. No command is forcibly interrupted.
3. Enter `recover 1` for group 1. All its brokers must be idle and online.
   Each drops unused grants and reviews its attachment. Other groups may
   be busy. There is no implicit global recovery in H18.
4. Wait for `RECOVERY complete group=1` and inspect each slot. A waiting
   slot can receive a device later. A failed or blocked slot retains its
   failure and restart history. A fresh operation needs a new grant.
   A detach during review requires another review after all replies arrive.
5. A lost broker permanently closes its group for this session. Quit and
   restart the supervisor to replace it. Lost brokers and unfinished
   reviews cause a failed exit. Quit joins the brokers and releases the
   registry lock.

This is a userspace dispatch policy. It relies on the kernel to reset
and re-enumerate a controller. It cannot prevent a physical disconnect,
a shared controller outage, stalled terminal output or a kernel hang.
The test does not establish physical hardware compatibility, DMA
isolation, cross-user authentication or production readiness.

## Reproduce

Use the [H2 bootstrap](../h2/README.md), Linux host prerequisites and a
fresh output directory. Run from the checkout root.

```sh
sh examples/driver-sandbox/h18/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h18/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h18 9front.qcow2.gz /tmp/h18-evidence
```

The Linux suite runs real broker and worker processes with synthetic
USB. Fourteen cases cover topology, command parsing, concurrent reviews,
detachment after an acknowledgement, busy ports, worker restart limits,
broker loss, ticket lifetime and shutdown. A C test splits and combines
control records and tagged reports. Leak checking is disabled.

The cumulative guest runner includes H2 through H17. It boots a fresh
overlay for each H18 test. In groups.log the two storage devices use
SuperSpeed. In groups2.log the controllers swap roles and both disks
use USB 2 on their HID peers' root hubs. Each test removes a mouse
during an active read, checks the other controller's existing disk
grant and keeps a keyboard read pending throughout local recovery.
For each affected slot the old ticket must fail before its operation
can succeed with fresh approval. The summary records whether kernel
recovery was observed. Each `groups*/disk*.pcap` is audited for one
successful READ CAPACITY(10) with at most one initial retry. The runner
checks ten idle non-root endpoints, broker and worker exit, registry
release and the normal-boot refusal.
