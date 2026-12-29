<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H28 · Diagnose a USB interface from the terminal

Use the dedicated [H2 pc64 guest](../h2/README.md) with emulated devices,
a trusted operator and nusb/usbd running without class drivers. Stop an
active guard before discovery. From `examples/driver-sandbox/h2` run

```sh
mk -f ../h28/mkfile h28usb
./h28usb diagnose hardware
```

This mode uses the advertised USB descriptors only. It works without
a registry. It reports capabilities associated with a recognized
driver layout, skips all package and module checks and always returns
zero package candidates. An example from the QEMU serial adapter follows.

```text
H28_DIAG slot=3 group=2 hub=3 port=2 interface=0 family=vendor class=255 subclass=255 protocol=255 in=1 out=1 bulk=2 interrupt=0 iso=0 reason=vendor-protocol capability=unknown
H28_HELP Vendor-specific interface. Ask the driver team to review its protocol.
```

Two bulk endpoints tell us how bytes travel. They do not say what the
bytes mean. The terminal leaves the function unknown. It cannot infer a
serial or disk driver from that evidence.

## Check the installed packages

Prepare the [H4 registry as described for H27](../h27/README.md), then run

```sh
./h28usb diagnose
```

The full check uses the same registry lock, package selection and
module approval as `match`. A missing, busy or invalid registry stops
this command before USB reads. Run `diagnose hardware` explicitly if you
only need to check the layout.

| Reason | What to check |
| --- | --- |
| `no-package` | No package for this keyboard or pointer role is installed. Review one for the indicated capability. |
| `different-id` | Packages for this role exist, but they target other devices. Review their declared IDs or a generic package. |
| `module-unavailable` | The selected module could not be loaded, approved and validated. Check its file, approved bytes and protocol. |
| `device-id`, `class-protocol`, `builtin` | A candidate was found. Only a fresh guard session can review and grant access. |
| `hardware-only` | The layout is recognized. This invocation skipped the registry and modules. |
| `no-report` | A vendor interface on a recognized composite device has no eligible HID report. Its peers have their own results. |
| `vendor-protocol`, `unsupported-class` | Ask the driver team to review the protocol or class. A new package alone cannot add a class driver. |
| `hid-protocol`, `hid-endpoints`, `hid-layout` | The lab needs a boot keyboard or pointer role, one interrupt IN endpoint and a supported whole-device layout. |
| `storage-protocol`, `storage-composite`, `storage-endpoints`, `storage-layout` | The capacity probe requires transparent SCSI, bulk-only transport, one interface, separate bulk IN and OUT endpoints and a supported layout. |

Read each `H28_DIAG` with the following `H28_HELP`. The [H26 fields](../h26/README.md)
describe one interface in the active configuration. A reported gap is
one reason for rejection. Other issues may coexist. For example, a
valid-looking keyboard may share a device with an unsupported peer.
The layout reason refers to the entire device. The `capability` field
describes the narrow operation the lab could offer after review.
Only candidate rows include a package. A built-in disk candidate is
limited to a capacity read.

## Safety and limits

Require successful exit and `H28_END` before using any output. A changed
second read or changed final port walk discards the staged report. An
unreadable or structurally invalid configuration can stop the entire
diagnosis. Check connections and isolate one device before retrying.

Both modes request only standard descriptors and the active configuration
on endpoint zero. They never request strings or report contents, change
protocols, start a worker, install packages, read input, issue bulk
commands or grant access. The separate `guard` command repeats discovery
and binding review. Slot numbers are local to one plan. Devices and
module files can change between observations.

The lab covers four occupied direct xHCI ports, up to four default
interfaces per device, one configuration of at most 109 bytes and eight
H4 packages. This adds no driver or physical hardware certification.

## Reproduce

From the checkout root with the pinned H2 image and fresh output paths run

```sh
sh examples/driver-sandbox/h28/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h28/run.sh
python3 -B examples/driver-sandbox/h28/guest_diagnostics.py 9front.qcow2.gz /tmp/h28-diagnose
python3 -B examples/driver-sandbox/h28/guest_roles.py 9front.qcow2.gz /tmp/h28-roles
```

The host suite includes H26, H27 and H25 regressions. The sanitizer
example disables leak detection. The first guest checks ordinary boot
refusal, mixed USB speeds, packet captures and a separate guard session.
The second uses QEMU USB redirection with a synthetic composite device,
a changing descriptor and successive package sets.
