<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H12 read-only USB blocks and disconnect recovery

The foreground monitor watches one USB port in the dedicated test guest.
It uses [H11 class selection](../h11/README.md) and accepts only a supported
SCSI transparent bulk-only disk. It never mounts the disk or registers a
system driver. Ordinary boot refuses the monitor.

## Terminal procedure

In examples/driver-sandbox/h2 run the following in the disposable guest.
Use the hub and port shown for the disk in /dev/usb/ctl. They are separate
from the USB device address. The example uses the SuperSpeed fixture.

```sh
mk -f ../h12/mkfile h12usb
./h12usb watch 2 3
```

Wait for H12_ATTACHED. Copy its ticket into each request in place of TICKET.
The USB 2 fixture uses hub 1 port 3. Commands use single spaces and canonical
unsigned decimal numbers.

```text
status
size TICKET
read TICKET 0 1
read TICKET 287 8
rescan
quit
```

The last two fields of a read are the starting logical block address and
the number of blocks. Block 287 is an example from the emulated FAT16
volume. The test locates its file independently. Only 512-byte and 4096-byte
logical sectors are readable. Each request permits 1 to 8 sectors up to
4096 bytes total. A response consists of H12_DATA, one H12_HEX line per
64 bytes and a final H12_END marker. Treat output without the final marker
as incomplete. Hex encoding keeps control bytes away from the terminal.

## I/O and recovery

- Discovery pins the control endpoint after two observations. A ticket is
  specific to the current watch and generation. It is visible to the
  operator and assumes a single trusted terminal. Discovery sends no bulk
  commands. Rescan drops the grant. An unsupported device stops being
  probed after three failures.
- Every authorized read rechecks the port, descriptors and current capacity
  using the H11 worker. The broker checks the requested range by subtraction
  and constructs one READ(10) for LUN zero. It never retries a data read.
  The bounded H11 retry for READ CAPACITY(10) is unchanged.
- The broker requires exact transfer lengths, the expected status signature
  and tag, zero residue, success and endpoint cleanup. The isolated block
  worker checks the frame and converts data to hex. The broker checks every
  byte, reaps the worker and rechecks the device before publishing output.
- I/O, device, worker or cleanup failure aborts the request and discards
  the ticket. The monitor stays in the foreground. A replacement can reuse
  the USB address and still needs a new ticket. After an inventory error
  the monitor exits. EOF and quit release the port.

## Reproduce

Use the [H8 prerequisites](../h8/README.md) with mformat, mcopy, mtype and
QEMU supporting usb-storage packet capture, NBD and 4096-byte logical
blocks. Keep physical devices disconnected. Run from the checkout root
with the pinned bootstrap and a fresh output directory.

```sh
sh examples/driver-sandbox/h12/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h12/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h12 9front.qcow2.gz /tmp/h12-evidence
```

The host runs 18 block tests with synthetic USB and real worker processes,
plus five capture tests. They include 65,536 possible frame lengths, 104
status bit changes, overflow, split input, partial transfers, worker exit,
corrupt output, stale tickets, repeated reads and a replacement device.
Leak checking is disabled in the sanitizer command.

The runner includes H2 through H11. Two additional boots use SuperSpeed
and high-speed USB. Each creates a 16 MiB FAT16 image, copies a binary file
and verifies it with mtype. A read-only loopback NBD backend supplies the
image and holds one specified read so QMP can remove the USB device with
an outstanding request. The runner checks the boot sector, the file's first
4096 bytes and the final sector against the source. A replacement with
4096-byte sectors uses the same port and address. It must reject the old
ticket and return the correct last block under fresh approval.

The runner checks the full data through the guest serial output and audits
the two USB captures per boot. QEMU records at most the first 256 payload
bytes of each large read. The captures must show the exact command
sequence and a pending bulk IN at removal. No other storage operation is
allowed by the test.

## Limits

This is a single-port lab. An xHCI recovery and a five-second USB read
timeout can precede the abort. Other devices on that controller can be
affected. No hard recovery deadline is guaranteed for a hung kernel call.
Media or content changes behind an unchanged device are not tracked.
The monitor has no filesystem reader, writes, raw command passthrough,
UAS, multiple LUNs, READ CAPACITY(16), DMA isolation or physical hardware
qualification. Tickets do not authenticate the operator or the disk.
