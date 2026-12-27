<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H22 · Replace a lost idle USB broker from the terminal

Use the [H21 dedicated guest setup](../h21/README.md) and one trusted
terminal operator. Build from `examples/driver-sandbox/h2`.

```sh
mk -f ../h22/mkfile h22usb
./h22usb scan
./h22usb guard
```

The [H19 port plan](../h19/README.md), [H20 profiles](../h20/README.md)
and H21 failure limits still apply. A slot is a position in this session's
port plan. A group is the set of ports that may share a controller.
Neither number is a USB device ID.

## If a broker exits

1. Read `status`. The supervisor marks the port offline and stops new
   commands for its group. Independent groups can continue working.
2. Wait for `H22_REAP` for the lost slot. Check for `idle=1`. This means
   the supervisor collected the child exit with no outstanding command
   or partial report. It does not by itself authorize replacement.
3. Unplug the device from that port. Let outstanding work on sibling
   ports finish. For a lost broker in slot 3, type `replace 3`.
4. Wait for `H22_REPLACE` and `RECOVERY complete` for that group.
   Each member must finish its control review. Check each slot with
   `status SLOT`. Previously blocked siblings stay blocked.
5. Reconnect the device. Review its new profiles and use a new grant.
   The replacement's tickets start with `r-`. Copy the entire ticket,
   including that prefix. A new grant is also required for any operation
   on the group's other ports. No previous command is replayed.

| Terminal response | Next step |
| --- | --- |
| `DENIED replacement slot` | Use one slot digit from the current plan. |
| `DENIED replacement slot=N check-vacancy` | Check the original port is empty and the inventory stable. Retry after enumeration settles. |
| `DENIED replacement slot=N unavailable` | Check for an outstanding sibling command or missing exit receipt. If the loss is ineligible, quit and restart the supervisor. |
| `DENIED replacement slot=N spawn` | The group remains closed. Resolve resource pressure before trying again. |
| `H22_REAP ... idle=0` | Restart the supervisor. An in-flight operation or partial report leaves uncertain state. |

## Boundaries

- One replacement per slot per session. Only a single loss from an open
  group qualifies. Two losses in that group before recovery, a loss
  during a hold or review, or loss of the replacement require a new
  session. Unrecovered loss or interrupted review fails shutdown.
- The supervisor checks its own child wait queue without waiting for a
  slow device. Closing a channel alone cannot authorize replacement.
  The original registry lock stays held. The new process gets a new
  channel, empty broker state and a separate ticket namespace.
- Two bounded USB control inventories must agree on the original roots
  and remaining port mappings. An occupied target, even a busy one, fails
  the check. The new process watches the original port only. Inventory
  reads depend on a responsive kernel. These observations cannot establish
  physical identity or exclude a concurrent hotplug.
- Replacement does not replenish the group's H21 automatic review
  allowance. An ordinary `recover GROUP` cannot replace a lost broker.
  H22 does not reset controllers or recover a hung kernel. Coverage is
  limited to the opt-in userspace lab, up to four direct xHCI ports
  and the established profiles. There is no physical hardware or DMA
  isolation qualification.

## Reproduce

From the checkout root use the [H2 prerequisites](../h2/README.md),
the pinned image and a new evidence directory.

```sh
sh examples/driver-sandbox/h22/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h22/run.sh
python3 -B examples/driver-sandbox/h22/guest_replacement.py 9front.qcow2.gz /tmp/h22-evidence
```

The Linux tests use real child processes, synthetic ports and targeted
process termination. The sanitizer command disables leak checking.
The pc64 runner checks ordinary-boot refusal and live-slot denial.
A separate test target, `h22fault`, exits the original mouse broker
after its first acknowledged command. USB 2 and mixed USB 2/3 runs check
the wait receipt, occupied-port refusal, QMP unplug, replacement, fresh
approval on reconnect, stale tickets, packet captures and cleanup.
A separate mixed-speed run exercises the earlier H21 path.
