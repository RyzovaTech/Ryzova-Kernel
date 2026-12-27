<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H20 · Choose a USB operation by name

H20 lists the operations a terminal operator can approve on each reviewed
interface. A profile fixes the driver operation and, for HID, the exact
module instructions. The underlying [H19 discovery](../h19/README.md)
and group recovery rules still apply. H20 runs in a dedicated pc64 lab
guest with one trusted operator.

## Start a session

Use a fresh trusted lab directory in the [dedicated guest](../h8/README.md)
with nusb/usbd running without class drivers. From
`examples/driver-sandbox/h2` run

```sh
mk h4pkg
./h4pkg init
./h4pkg install ../h4/packages/motion.rzdrv motion.1.pointer.any
./h4pkg install ../h4/packages/keys.rzdrv keys.1.keyboard.any
mk -f ../h20/mkfile h20usb
./h20usb scan
./h20usb guard
```

`scan` lists the occupied direct xHCI ports and recovery groups. In
`guard`, read the tagged rows for the desired slot. Each H20_CAP gives a
candidate profile, interface, package token, module and approval. An
H20_NONE row means there is no grantable profile on that attachment.
The H16_STATE line identifies the adapter, its underlying operation and
the ticket. No data worker starts during review or grant.

| Profile | Operation per run | Fixed policy |
| --- | --- | --- |
| `pointer.v1` | One relative pointer sample with buttons and signed deltas | Pass through the H7 decoded fields, approval `0102010101` |
| `keyboard.v1` | One sample and a verified release | Report non-modifier key presence as 0 or 1, hide modifiers, approval `010104020d0c` |
| `capacity.v1` | Block size and total bytes | Built-in LUN 0 READ CAPACITY(10), one initial retry allowed, no sector access |

For example, if slot 1 offers a pointer on interface 2, use the following
one line at a time. Replace READY with the ready ticket, then check
H20_GRANT and replace GRANTED with the new granted ticket. Wait for DONE
after each command. Generate a mouse event after H8_READY.

```text
status 1
grant 1 READY pointer.v1 2
status 1
run 1 GRANTED
quit
```

Omit the interface only if the profile occurs exactly once on that slot.
For example, `grant 2 READY capacity.v1` can approve one disk measurement.
Use `revoke 1 GRANTED` to cancel instead of running. A run consumes the
ticket before dispatch, including on failure. Old raw `sample` and `size`
grant forms are rejected by h20usb. Earlier tools retain their interfaces.

## What the review covers

- The [H11](../h11/README.md) match and [H16](../h16/README.md) control
  review bind a slot to its attachment and HID report bytes. Vendor
  interfaces have no profile. The locked H4 registry selects a package
  by protocol with an exact ID rule preferred over the generic rule.
  A missing package or incorrect program excludes that candidate.
- The displayed list records the attachment review. Changing a module
  on disk cannot change an approval. Grant and execution check the
  descriptor binding, package and module again. The H7 worker validates
  the actual HID layout at execution before opening input. A candidate
  can still fail, including for an unsupported report layout.
- `status` reports supervisor state and `status SLOT` repeats the slot
  review or the active approval. A disconnect holds the affected group.
  Follow [H18 recovery](../h18/README.md) and obtain a fresh grant.
  Restart the session to refresh packages or include newly occupied ports.
- Limits include four direct ports, the existing narrow HID layouts and
  single-interface bulk-only storage. The names are Ryzova lab profiles.
  Device descriptors do not authenticate hardware. Physical compatibility,
  DMA isolation and general third-party driver support remain unverified.

## Reproduce

Use the [H2 prerequisites and pinned image](../h2/README.md). Run from the
repository root with a fresh guest output directory.

```sh
sh examples/driver-sandbox/h20/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h20/run.sh
python3 -B examples/driver-sandbox/h20/guest_profiles.py 9front.qcow2.gz /tmp/h20-evidence
```

Linux tests run the supervisor, brokers and workers against synthetic
devices, including a composite with two identical roles. The focused
guest runner builds pc64, checks ordinary boot refusal and exercises
H19 recovery and H20 separately on two QEMU xHCI layouts. It compares
executable hashes, checks one-use tickets, and audits USB captures for
the generated HID samples and capacity-only disk commands. Captures
include raw synthetic input. Use disposable guests without host USB
passthrough. Leak checking is disabled in the sanitizer command.
