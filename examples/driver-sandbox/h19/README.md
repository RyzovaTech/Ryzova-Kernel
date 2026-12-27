<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H19 · Discover and group attached USB ports

In the [dedicated pc64 lab guest](../h18/README.md), start usbd and
prepare the H4 registry and HID profiles as for H18. From
`examples/driver-sandbox/h2` run

```sh
mk -f ../h19/mkfile h19usb
./h19usb scan
./h19usb guard
```

`scan` reads endpoint-zero control files only. It lists occupied direct
xHCI ports in hub and port order. Each H19_SLOT line gives the slot,
recovery group, hub, logical port, physical root port and current device
number. The last H19_PLAN line gives the total ports and groups. A
group number belongs to this session. It is not a controller ID.

`guard` makes its own fresh plan, prints it and starts the H18 supervisor
with one to four slots. No previous output or user-supplied mapping is
accepted. H16 reviews the device on each port and reports a candidate
driver and a fresh ticket, or a wait or failure. For example, when slot 2
offers `storage.capacity.v1`, use the following commands interactively.
Replace READY and GRANTED with the corresponding tickets and wait for
DONE after each request.

```text
status
status 2
grant 2 READY size
run 2 GRANTED
quit
```

A disconnect holds its group. Wait for outstanding operations to finish,
then use `recover 1` for group 1 or the corresponding group number.
Inspect the new state before approving another operation. A lost broker
requires restarting the session. See the [H18 controls](../h18/README.md)
for recovery, HID samples, revocation and restart limits.

## Why two controllers may share a group

The ordinary USB control view omits the controller number. This lab
relies on the pinned kernel's [rootport mapping](../../../sys/src/9/port/devusb.c)
and fixed controller layout. In usbinit a controller can expose two
roots with disjoint sets of physical ports. For a direct child, logical
port p maps to the p-th physical port in that root's set, counting from
one. For two different roots on that controller, any observations
(p, a) and (q, b) must have distinct physical indices a and b. The
first p and first q ports must all fit within the first max(a, b)
physical positions.

H19 separates two roots only when some pair contradicts one of these
conditions. For example, logical port 4 at physical position 5 and
logical port 3 at position 4 would require seven positions within five.
Keep all other pairs together, including transitive connections. An
ambiguous third root can join two otherwise separate groups. The same
root never splits. Speed, vendor text, device number and enumeration
order do not identify controllers.

## Limits and failure handling

- Use a trusted operator and the opt-in disposable guest. Ordinary boot
  denies both commands. No kernel, shared dispatcher or driver binding
  changes are required. There is no automatic grant or storage write.
- Each walk checks at most 2048 directory entries. Two walks must agree
  on root IDs and counts, port locations, physical indices, device IDs
  and addresses. Busy non-root ports, malformed topology, missing roots,
  unsupported root types, nested devices and more than four attachments
  stop planning. Empty scans are allowed. An empty guard is refused.
- Discovery covers port topology. It makes no claim about a device's
  class or identity. After an observed detach a replacement needs fresh
  approval. The snapshots are not atomic. A change
  between observations that restores the same values can go unnoticed.
  The supervisor monitors only the original ports. Restart it to include
  other ports. Changing controller wiring or kernel mapping semantics
  requires a new review. Physical devices and DMA isolation are unverified.

## Reproduce

Use the [H2 bootstrap](../h2/README.md) and a fresh output directory.
From the repository root run

```sh
sh examples/driver-sandbox/h19/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h19/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h19 9front.qcow2.gz /tmp/h19-evidence
```

The Linux suite uses synthetic control records with real broker processes.
It enumerates all complementary nonempty root masks on eight physical
ports and checks 420 distinct two-device observations. Other tests
exercise inconsistent walks, malformed records, transitive uncertainty,
overflow, group holds and stale permissions. Leak checking is disabled
in the sanitizer command.

The cumulative QEMU run includes H2 through H18. The two H19 fixtures
use two xHCI controllers and four devices. In auto2 the two occupied
roots can be separated. In auto3 mixed USB 2 and USB 3 roots remain in
one conservative group. The tests remove a mouse, check dispatch during
the hold, recover, reject stale disk tickets, reconnect the mouse and
check cleanup. Each storage capture must contain one successful capacity
query with at most one initial retry. Compare the executable hashes
against the ordinary boot in native.log.
