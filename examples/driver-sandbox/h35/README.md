<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H35 · Follow USB port changes in the terminal

In the [dedicated pc64 lab](../h2/README.md), run these commands from
`examples/driver-sandbox/h2`.

```sh
mk -f ../h35/mkfile h35usb
./h35usb survey watch
```

Leave the command running while you connect or remove devices. Type
`status` for a fresh list or `quit` to stop. EOF also ends the session.
The ordinary boot refuses this lab command.

## Reading the output

An initial frame lists occupied direct xHCI ports. The monitor checks
again about once per second and stays quiet when nothing changes.
Only use complete frames from `H35_BEGIN` through `H35_END`.

| Event | Observation at this hub and port |
| --- | --- |
| `present` | Occupied at baseline or unchanged in a status request. |
| `attached` | Previously absent, now occupied. |
| `detached` | Previously occupied, now absent. |
| `changed` | The kernel device number, address or physical root port changed. |
| `busy`, `idle` | The control endpoint opened or was released with the same mapping. |

The state column gives the latest control endpoint state even if a
mapping also changed. Removals come first. A status request includes
any removals and every currently occupied port. When all 32 locations
change, a frame can have 64 event rows. The idle and busy counts refer
to the current inventory, independently of how many rows were printed.

Three complete walks must agree. An invalid inventory, missing root,
unsupported topology or a 33rd occupied port pauses reporting. Retry
is automatic. A changed root set or port count, recovery after a pause,
a backwards clock or more than three seconds between samples starts a
new baseline (`kind=reset`). No removal is inferred across such gaps.
Here the root port count is the capacity advertised by each root hub.

## Scope and limits

The command reads individual kernel control files. It never opens a USB
data file, requests descriptors, consults packages, starts workers or
grants driver access. Use [survey](../h34/README.md) separately for
interface details. [watch](../h29/README.md) and guard retain their
four-port limit. No production kernel configuration changes are needed.

Polling can miss brief changes or replacements that reuse the same
mapping. A port location cannot establish persistent device identity.
The 32-entry bound is tested with host fixtures. Kernel endpoint limits
can reduce the number of simultaneous devices.

## Reproduce

From the repository root use a fresh output directory and the pinned
[H2 image](../h2/README.md) for the QEMU test.

```sh
sh examples/driver-sandbox/h35/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h35/run.sh
python3 -B examples/driver-sandbox/h35/guest_monitor.py 9front.qcow2.gz /tmp/h35-monitor
```

The sanitizer command disables leak checks. The QEMU runner uses four
controllers, a busy keyboard and up to 24 simultaneous emulated devices.
It cycles a mouse and keyboard through the same port. It checks the
monitor output, ordinary boot refusal and cleanup. All 25 USB captures
must end with the configuration request during enumeration.
