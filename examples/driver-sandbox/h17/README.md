<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H17 independent USB ports and controller recovery

The foreground supervisor runs two to four [H16 guards](../h16/README.md),
each in a separate process. A blocked HID read leaves a peer free to
answer a capacity request. A trusted operator can discard all unused
permissions and review the ports again after a controller disruption.
Nothing binds automatically.

## Use the terminal

Use the dedicated pc64 USB guest and trusted H4 registry described in
[H16](../h16/README.md). Install the two profiles shown there before
starting the supervisor. Use H15 to check hub and port numbers. From
examples/driver-sandbox/h2 run the following for the four-port fixture.

```sh
mk -f ../h17/mkfile h17usb
./h17usb guard 1 2 2 3 2 4 1 1
```

Slot order is mouse, 16 MiB disk, 33 MiB disk, keyboard. Each pair must
be distinct. H17[0] identifies the supervisor. H17[1] through H17[4]
identify the port brokers. A port prints its H16 state and current
ticket. Tickets identify public session state. Use a single trusted
operator. Normal boot refuses this command.

Replace the placeholders below with the latest ticket for that slot
and state. Send one command at a time per slot. Wait for DONE for that
slot before reusing it. DONE also acknowledges denials. Only H16_SIZE,
H16_POINTER and H16_KEYBOARD are successful operation results.

```text
status
status 1
grant 1 MOUSE_READY sample 0 motion.1.pointer.any rotate 01020403020405
grant 2 DISK_READY size
run 1 MOUSE_GRANTED
run 2 DISK_GRANTED
```

Wait for H8_READY from slot 1 before running slot 2. Leave the mouse
still until slot 2 reports its size, then move it within the five-second
USB read deadline. The mouse sample is returned to the terminal only.
The global status lists busy, idle or offline. A numbered status requests
an attachment report on an idle port. Use the H16 syntax for revoke and
restart. A busy port rejects extra commands without queueing them.

## Recovery

- Each broker holds its own USB control channel. On observed detachment
  it drops its ticket and waits for two observations of the replacement.
  Control-only probe failures retry with a delay of four then eight poll
  iterations. After three failures, a new attachment or an explicit
  review is needed. No sample, data request or authorization is retried.
- To discard outstanding grants across the session, wait for all ports
  to be idle and enter `recover`. The supervisor refuses to start if
  any port is busy or offline. During review it accepts global status
  and quit. It opens dispatch again after every broker acknowledges.
  A broker lost during review leaves dispatch closed until quit.
- RECOVERY complete means the brokers answered. Inspect their new
  states. An empty port waits for a device. A matching port receives a
  new ticket. An unused grant is cleared. A failed or blocked port stays
  failed or blocked. Recovery cannot reset the H16 one-restart limit or
  grant access to a changed descriptor. An operator must explicitly
  grant and run a new operation.
- A worker loss is local to its port. An idle broker loss marks the port
  offline and surviving brokers can still serve commands. Quit and
  restart the supervisor to replace a lost broker. Quit or EOF joins
  the children, drains pending results and releases the H4 lock. Loss
  of a broker or an unfinished review makes shutdown report failure.

## Boundaries

The H10 manager owns the registry lock throughout. Each child inherits
the validated registry snapshot. Cooperating installers must wait until
exit. Keep the registry and approved module files trusted. H16 still
checks report bindings, exact module instructions and device identity.
Workers use existing H2 restrictions. Their private input and replies
are separate from the broker's command channel.

Only the supervisor writes tagged lines to the terminal. It assembles
fragmented records per port, checks slot tags, handles command
acknowledgements between records and services bounded bursts. A blocked
terminal, kernel hang or shared controller failure can still delay other
work. Recovery uses the kernel's existing enumeration. This command
does not reset xHCI hardware. No background service, automatic replay,
storage writes, raw driver loading or cross-user authentication is
provided. Physical hardware and DMA isolation remain unqualified.

## Reproduce

Use the H16 host prerequisites and pinned bootstrap. From a clean
checkout root with a new guest evidence directory run

```sh
sh examples/driver-sandbox/h17/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h17/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h17 9front.qcow2.gz /tmp/h17-evidence
```

Linux uses real supervisor, broker and worker processes with synthetic
USB transport. Twenty tests cover stalls in both directions, simultaneous
HID workers, admission, failures, replay, recovery and shutdown. A C test
checks stream boundaries and invalid records. Leak checking is disabled
for the sanitizer run.

The cumulative guest runner includes H2 through H16. Inspect parallel.log
and parallel/disk*.pcap. A disk must complete before the test sends any
mouse movement. The test removes the mouse during another read, checks
peer review and stale-ticket denial, then uses fresh disk and mouse
permissions. It audits USB bulk commands, confirms ten idle non-root
endpoints, checks broker and worker cleanup, and reopens the registry.
The fixture records whether xHCI recovery was observed on this run.
