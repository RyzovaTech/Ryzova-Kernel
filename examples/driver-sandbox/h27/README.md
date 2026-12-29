<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H27 · Find installed USB driver packages from the terminal

Use `match` to see which installed packages could serve each interface
before starting the guard. Run it in the dedicated [H2 pc64 lab](../h2/README.md)
with a trusted operator, emulated devices and nusb/usbd without class
drivers. Stop any active guard first.

## Try it

From `examples/driver-sandbox/h2` in the guest, build the tools and
inspect the connected devices.

```sh
mk -f ../h27/mkfile h27usb
mk h4pkg
./h27usb scan
./h27usb inspect
```

For a new lab registry, initialize it once. Only install packages you
have reviewed and approved. These commands use the two bundled
[H4 examples](../h4/README.md).

```sh
./h4pkg init
./h27usb match
./h4pkg install ../h4/packages/keys.rzdrv keys.1.keyboard.any
./h4pkg install ../h4/packages/motion.rzdrv motion.1.pointer.any
./h27usb match
```

With an existing registry, use `./h4pkg list` and `./h27usb match`.
An example from the composite test follows.

```text
H27_SKIP slot=1 group=1 hub=1 port=1 interface=0 reason=no-report
H27_MATCH slot=1 group=1 hub=1 port=1 interface=1 profile=keyboard.v1 package=keys capability=key-counts basis=class-protocol
H27_MATCH slot=1 group=1 hub=1 port=1 interface=2 profile=pointer.v1 package=motion capability=pointer-events basis=class-protocol
H27_END ports=1 groups=1 interfaces=3 candidates=2 auto-bind=no
```

The interface number belongs to the active configuration. Only use a
result with a complete `H27_END` and successful exit. Slot and group
numbers apply to this invocation only.

| Basis or skip reason | Meaning |
| --- | --- |
| `device-id` | A package for this role also matches the vendor and product. |
| `class-protocol` | The installed generic package matches the interface role. |
| `builtin` | The existing storage driver can be considered for a capacity read. |
| `no-driver` | No H11 driver recognizes the complete device layout. |
| `no-report` | This interface on a HID candidate has no eligible report. |
| `no-package` | No installed package matches the interface. |
| `module-unavailable` | The selected role's module failed loading, approval or validation. |

The matcher uses the [H26 paired descriptor reads](../h26/README.md).
It checks the interface role before preferring a device-specific package.
A keyboard and a mouse may share the same vendor and product IDs.
For HID, it checks the same module bytes and protocol as the
[H20 guard](../h20/README.md). It sends only standard descriptor and
active configuration reads on endpoint zero. It never starts a worker,
reads input, runs a module, requests disk capacity, installs a package
or issues a grant.

## Limits

The H4 registry must be initialized and valid even for built-in matches.
It holds up to eight packages. A busy or invalid registry prevents
matching. Use `inspect` for inventory without a registry. A changed
descriptor, failed snapshot or changed final port plan discards the
staged results. The registry lock covers cooperating package operations
during discovery. Module files and USB devices can change independently.

Run `./h27usb guard` separately for the [H25 session](../h25/README.md).
It discovers devices and reviews bindings again. Report layouts still
require runtime validation. A recommendation cannot authorize access
or guarantee that the session will select the same package.

H26 limits still apply, including four occupied direct xHCI ports,
one active configuration of at most 109 bytes per device and four
interfaces numbered from zero with default alternate settings. The
lab provides no persistent device identity or new device drivers.
Physical hardware compatibility remains unverified.

## Reproduce

From the checkout root, use the H2 pinned image and fresh output paths.

```sh
sh examples/driver-sandbox/h27/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h27/run.sh
python3 -B examples/driver-sandbox/h27/guest_match.py 9front.qcow2.gz /tmp/h27-match
python3 -B examples/driver-sandbox/h27/guest_roles.py 9front.qcow2.gz /tmp/h27-roles
```

The host runner includes H26 inventory and H25 process regressions.
The sanitizer example disables leak detection. The first guest checks
ordinary boot refusal, USB 2 and mixed USB 2/3 capture data, package
changes and a separate guard session. The second uses QEMU USB
redirection and a local composite peripheral to change a descriptor
during a read, then exercises exact matching and fallback.
