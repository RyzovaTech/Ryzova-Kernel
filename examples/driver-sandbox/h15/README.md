<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H15 terminal hardware discovery

Use one foreground command to list PCI functions and USB interfaces, find
a role and review the matching USB driver. Discovery uses the kernel's
control files and the existing [H11 driver table](../h11/README.md).
It starts no workers, changes no bindings and requires the dedicated
disposable USB guest. There is no change to normal boot or the terminal
dispatcher.

## Try it

Build from examples/driver-sandbox/h2 in the [H8 guest](../h8/README.md).
The example port is specific to the USB 3 disk fixture. Use the hub and
port from your own listing.

```sh
mk -f ../h15/mkfile h15hw
./h15hw list
./h15hw find network
./h15hw find disk
./h15hw select mouse
./h15hw select disk 2 3
```

- PCI roles are `bridge`, `storage-controller`, `network`, `display`,
  `audio`, `usb-controller` and `other`. A row shows decimal bus, device
  and function, hexadecimal class codes and vendor/product IDs. These are
  inventory only. There is no PCI driver dispatch or raw configuration
  access. A storage controller alone says nothing about attached disks.
- USB roles are `keyboard`, `mouse` and `disk`. The broker checks active
  configurations and interface descriptors. Devices with the same IDs can
  have different roles. One composite device can supply several interfaces.
  A candidate still needs further checks to perform any operation.
- `find ROLE` scans only the relevant bus. `list` also shows USB devices
  that are busy, unavailable or unsupported. Busy and unavailable devices
  count as unresolved. The USB count in H15_END counts matching interfaces.
- `select ROLE [HUB PORT]` requires one matching USB interface and no
  unresolved device in the requested scope. With a port, only that port
  receives descriptor probes. If two interfaces on one device match the
  same role, review their individual bindings with `./h15hw scan ID`.

Selection reopens the chosen control channel and checks the port, driver
and descriptor token again. H15_TOKEN is a public review value. Nothing
executes automatically. For HID, follow the printed scan command and the
[H11 approval procedure](../h11/README.md) with h15hw. For disks, use the
printed watch command for [H14 read-only browsing](../h14/README.md).
For a single capacity query, separately approve `./h15hw run ID storage.capacity.v1 TOKEN`
using the current selection. Never reuse a review after a device change.

## Limits

The inventory is a sequence of observations. There is no atomic bus
snapshot or persistent hardware identity. A replacement at the same
USB address with identical descriptors can repeat the token. H11 run
checks the address and descriptors independently. The token does not
bind a port. Use a single operator in the disposable guest.

H15 reads the class and ID prefix in the PCI control file and the first
kernel-formatted USB control line. It omits root hubs, BAR details and
device-provided text. Each bus walk is limited to 2048 directory entries,
with at most 64 PCI functions and 32 non-root USB devices. Duplicate
locations, malformed records, overflow or a failed walk stop the command
before it prints a partial list. Each idle USB probe uses two snapshots
and checks the hub and port before and after. Discovery never opens a
bulk or interrupt data endpoint. USB support stays within the existing
HID and bulk-only SCSI descriptor grammars. No physical device, production
driver isolation or general hardware compatibility is certified.

## Reproduce

Use the [H14 prerequisites](../h14/README.md) and pinned bootstrap.
Run from the repository root with a fresh guest evidence directory.

```sh
sh examples/driver-sandbox/h15/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h15/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h15 9front.qcow2.gz /tmp/h15-evidence
```

The 20 Linux tests exercise the real CLI against a synthetic bus. They
check all 65,536 PCI names and 127 USB addresses, malformed input,
composite roles, ambiguity, disconnects, descriptor changes and cleanup.
The test adapter aborts on a data transfer. Leak detection is disabled
in the sanitizer command.

The cumulative guest run checks normal-boot refusal and runs two extra
boots with USB 2 and USB 3 storage. Compare inventory2.log and
inventory3.log with each matching pci.json from QMP. The fixture uses
a flat PCI bus. The runner checks every address, class/subclass and ID,
two HID roles and two same-model disks. It checks an ambiguous selection,
denies a token for the wrong disk, removes the first disk through QMP
and queries the remaining 33 MiB disk after explicit approval. It checks
the captures for premature bulk traffic, audits the capacity exchange,
checks idle endpoints and compares h15hw hashes across the three boots.
See the h15_inventory2 and h15_inventory3 entries in summary.json.
