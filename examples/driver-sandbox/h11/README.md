<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H11 USB class framework

A terminal command identifies an emulated USB device by its descriptors
and runs one explicitly approved class operation. To add a class, implement
a side-effect-free probe and a bounded request handler, then register both
under a unique versioned name in framework.c. Zero or multiple matches
are rejected. Only reviewed code compiled into the broker can access USB.
There is no dynamic driver loading, background service or automatic binding.

## Terminal use

In the dedicated disposable [H8 guest](../h8/README.md), build from
examples/driver-sandbox/h2. Addresses below are specific to the H11 fixture.
Replace TOKEN with the entire H11_DEVICE value from the relevant scan.
Use the binding from that mouse's H8 scan in place of BIND.

```sh
mk -f ../h11/mkfile h11usb
./h11usb scan 5
./h11usb run 5 storage.capacity.v1 TOKEN
./h11usb scan 4
./h11usb run 4 hid.report.v1 TOKEN BIND motion.1.pointer.any ../h5/modules/rotate.rzmod 01020403020405
```

* **hid.report.v1** delegates the single or composite layout to H9 and
  the H8 broker. The example needs the H4 motion package activated.
  Each selected interface still requires its binding, active package,
  module and exact byte approval. H7 workers process the reports.
* **storage.capacity.v1** takes no additional arguments. Its scan uses
  control transfers only. It accepts a single active SCSI transparent
  bulk-only interface (08/06/50), separate bulk endpoint numbers and
  restricted 32-byte or 44-byte configurations. It accepts no raw CDB,
  sector address, file path, module or caller-selected LUN.

The storage token encodes the USB address and full device and configuration
descriptors. It is public and can repeat for identical replacements.
Keep the guest single-operator and rescan after attaching a device.
The broker keeps the control channel open and rechecks descriptors before
and after the exchange and before printing the result. The only storage
command is READ CAPACITY(10) for LUN zero. Only the correlation tag varies.
A newly attached disk can reject the first command. One retry is allowed
only after a complete response with matching tag, failure status 1 and
all eight bytes reported as residue. Transport errors terminate the query.

Both bulk endpoints close before the isolated H11 worker starts. It receives
only a fixed frame containing the expected tag, eight capacity bytes and
13 status bytes. The broker verifies the reply against the frame using the
same decoder and requires clean worker exit. The M1 capacity guard applies.
An all-ones last LBA requires a larger command and is rejected.

Storage queries run individually, outside the H10 hotplug supervisor.
There is no block I/O, mount, UAS, support for arbitrary USB layouts,
DMA isolation or physical device qualification. Tests use QEMU only for
native I/O. Keep real devices disconnected from the VM.

## Reproduce

Use the [H8 prerequisites](../h8/README.md) plus QEMU usb-storage with
the pcap property. Run from a trusted checkout root with a fresh output
directory. Leak checking is disabled for the sanitizer run.

```sh
sh examples/driver-sandbox/h11/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h11/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h11 9front.qcow2.gz /tmp/h11-evidence
```

The 18 Linux tests use simulated USB transport and real worker processes.
They cover class selection, descriptor variation, malformed requests,
stale approvals, status and length errors, cleanup and worker failure.
The guest runner includes H2 through H10 and checks refusal on normal boot.
A dedicated boot exercises an emulated mouse and two temporary read-only
USB disks of 16 and 33 MiB. It checks binary hashes across boots, denied
requests, capacities, transformed motion and eight idle endpoints.
The runner audits disk0.pcap and disk1.pcap for the exact bulk command
bytes, expected tags, response sizes, statuses and command counts.
