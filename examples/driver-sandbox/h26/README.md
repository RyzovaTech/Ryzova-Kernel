<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H26 · Inspect USB interfaces from the terminal

Use `inspect` to see what a device advertises before considering a
driver. The dedicated [H2 pc64 lab](../h2/README.md) requires a trusted
operator and nusb/usbd running without class drivers. Use emulated
devices only. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h26/mkfile h26usb
./h26usb scan
./h26usb inspect
```

`scan` retains the [H19 port plan](../h19/README.md) and reads kernel
control files only. `inspect` also opens endpoint zero and sends standard
device and configuration descriptor reads and GET_CONFIGURATION.
It does not start a worker, request strings, set a protocol, open a data
endpoint, install a package, issue a ticket or grant access.

## Reading the result

For example, the emulated serial adapter in the USB 2 test appears as

```text
H26_DEVICE slot=3 group=2 hub=3 port=2 interfaces=1 candidate=none
H26_INTERFACE slot=3 interface=0 family=vendor class=255 subclass=255 protocol=255 in=1 out=1 bulk=2 interrupt=0 iso=0
```

This interface advertises two bulk endpoints, one in each direction.
The function is vendor-specific. Its descriptors alone cannot tell the
operator that it is a serial adapter. No matching driver was found.
H26 never guesses the function from a vendor name or device ID.

| Field | Meaning |
| --- | --- |
| `slot`, `group`, `hub`, `port` | Coordinates in this invocation's fresh plan |
| `candidate` | Existing H11 whole-device match, either `hid.report.v1`, `storage.capacity.v1` or `none` |
| `interface` | Interface number in the active configuration |
| `family` | Short label for a recognized class code, otherwise `other` |
| `class`, `subclass`, `protocol` | Decimal USB interface codes |
| `in`, `out` | Endpoint counts by direction relative to the host |
| `bulk`, `interrupt`, `iso` | Endpoint counts by transfer type, excluding endpoint zero |

An inventory is complete only after `H26_END` and successful exit.
Treat a missing end row or a denial as an incomplete inspection.
A matching class code alone cannot select a driver. A candidate does
not establish that every interface is usable, that a required package
is installed, or that a device is trusted.

To use the existing operations, prepare the [H20 profiles](../h20/README.md)
and start `./h26usb guard`. This starts a separate [H25 session](../h25/README.md)
with fresh discovery, reviews, grants and automatic holds.
Exit a running guard before inspection. Occupied control channels
prevent a fresh plan. No hold or ticket persists between sessions.

## Bounds and checks

Two independent port walks must agree. Each device is pinned in turn
and checked against its planned location before and after two reads.
The device descriptor, configuration bytes and active configuration
must agree. After releasing all pins the planner repeats the topology
walk. It stages all rows until these checks pass. Output contains
only fixed labels, numbers and registered driver names.

The lab accepts up to four direct xHCI ports, one active configuration
per device, up to four interfaces numbered from zero, default alternate
settings and a configuration of at most 109 bytes. The structural
parser checks descriptor bounds, counts, addresses and endpoint
ownership. It skips bounded extensions without interpreting their
contents. It does not validate every class-specific or speed-specific
USB rule. An unsupported layout, unstable read or failed final walk
rejects the whole inspection. Disconnect other devices and retry
when isolating a problem.

The snapshots are sequential. A device can change after a check or
present identical values during both observations. This is neither
persistent identity nor a guarantee of physical compatibility.
There is no new serial, audio, printer or video driver, DMA protection,
or recovery for a hung controller.

## Reproduce

From the checkout root, with the pinned H2 image and fresh output
paths, run

```sh
sh examples/driver-sandbox/h26/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h26/run.sh
python3 -B examples/driver-sandbox/h26/guest_inventory.py 9front.qcow2.gz /tmp/h26-inventory
python3 -B examples/driver-sandbox/h26/guest_composite.py 9front.qcow2.gz /tmp/h26-composite
```

The host suite uses synthetic directory walks and descriptor reads,
then repeats the H25 process tests. Leak detection is disabled in
the sanitizer example. The inventory guest checks ordinary boot refusal,
USB 2, mixed USB 2/3, packet captures and subsequent guard operation.
The composite guest requires QEMU USB redirection. It uses the local
H8 synthetic peripheral, changes one byte during an inspection and
checks recovery on the next invocation. No host USB passthrough is used.
