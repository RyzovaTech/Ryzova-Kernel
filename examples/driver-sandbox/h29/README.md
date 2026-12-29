<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H29 · Watch USB changes from the terminal

Use the dedicated [H2 pc64 guest](../h2/README.md) with emulated devices
and nusb/usbd running without class drivers. Stop any guard first.
From `examples/driver-sandbox/h2` build and run the foreground monitor.

```sh
mk -f ../h29/mkfile h29usb
./h29usb watch hardware
```

This mode needs no registry. It shows the advertised layout and the
[H28 explanation](../h28/README.md) for each interface. To check driver
candidates too, quit and run `./h29usb watch` with a valid H4 registry.
The first report includes every occupied port. Later polls are quiet
until something changes. Enter `status` for a fresh report of all ports.
Enter `quit` or close standard input to stop.

For example, an operator watching a keyboard might see
`H29_PORT event=attached hub=1 port=1`. Read the following
`H28_DIAG` and `H28_HELP` lines to see if a keyboard package applies.
The separate `./h29usb guard` command repeats discovery and review.
A candidate never grants access.

## Reading a report

Use only complete frames from `H29_BEGIN` through `H29_END`. The
`ports` and `candidates` counts cover the entire current observation.
The `events` count covers only the port records printed in this frame.
Use hub and logical port together within a continuous run. Slots and
groups are local to a snapshot and can shift as other devices leave.

| Event | Meaning |
| --- | --- |
| `present` | A port in the initial or reset snapshot, or an unchanged port in a status report. |
| `attached` | A previously vacant port is now occupied. |
| `detached` | A previously occupied port is now vacant. Removals print first, without stale diagnoses. |
| `changed` | The same logical port has different physical mapping, address, device number or descriptor bytes. |
| `compatibility` | Hardware observations agree but an H28 reason or selected package changed. A version change can leave the displayed name unchanged. |

Each poll checks two complete bus walks, takes paired descriptor reads
and rechecks the bus. Installed mode also validates the package registry
under its lock. All device pins and the registry lock are released before
publishing or waiting for input. The monitor never opens data endpoints,
starts workers, installs packages or sends input to the terminal.

`H29_PAUSED` invalidates the last snapshot. Check USB connections for
`inventory` or `descriptors`, the USB namespace for `roots`, and H4
files or contention for `registry`. The monitor retries automatically.
It reports a repeated identical error only on request. The next good
frame has `kind=reset` and replaces the entire view, even if empty.
A changed root inventory also resets the view. A gap cannot prove a
removal or replacement. Installed mode never switches to hardware mode.

## Limits

Polling resumes about one second after a check completes. Control timeouts
and output backpressure can delay input and reporting. Short connections
between polls and indistinguishable replacements can go unnoticed.
This is a series of observations, with no persistent hardware identity
or atomic view across devices and module files.

The H26 bounds still apply, including four occupied direct xHCI ports,
four default interfaces per device and a single configuration up to 109
bytes. H4 holds up to eight packages. This opt-in lab adds no boot path,
kernel driver, desktop service or physical hardware certification.

## Reproduce

From the checkout root use fresh evidence directories and the
[pinned bootstrap and QEMU prerequisites](../h2/README.md).

```sh
sh examples/driver-sandbox/h29/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h29/run.sh
python3 -B examples/driver-sandbox/h29/guest_watch.py 9front.qcow2.gz /tmp/h29-watch
python3 -B examples/driver-sandbox/h29/guest_recovery.py 9front.qcow2.gz /tmp/h29-recovery
```

Host tests include the H25–H28 regressions. The sanitizer example disables
leak detection. The first guest test exercises ordinary boot refusal and
QMP insertion and removal of four devices on one port. It checks control
captures. The second uses USB redirection with a changing composite
device and an independent fixture that installs an H4 package.
