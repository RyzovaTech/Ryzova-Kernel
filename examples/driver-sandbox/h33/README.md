<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H33 · Locate USB problems and hold one port

Use the [dedicated H2 pc64 lab](../h2/README.md) with a trusted terminal.
The ordinary boot refuses watch and guard. From examples/driver-sandbox/h2 run

```sh
mk -f ../h33/mkfile h33usb
./h33usb watch
```

## Find the affected port

1. Enter `guide` for all current findings or `guide 1 2` for hub 1, port 2.
2. Read the suggested step and the number of other occupied ports in the same
   recovery group. If several are flagged, inspect shared connections first.
   The group is a conservative estimate of possible shared recovery scope.
3. Compare `follow 1 2` and `history 1 2`. Enter `status` for a fresh
   observation. A scan failure suppresses any earlier port advice until a
   complete sample is available again.

The read-only query uses [H32](../h32/README.md) live states. It also
reports a currently unavailable driver module on the first observation,
before a repeated failure qualifies for a warning. Unmatched packages
or unsupported devices alone do not create a finding. Hardware-only
mode (`./h33usb watch hardware`) skips registry and driver checks.

| Next step | Meaning |
| --- | --- |
| `vacant` | A recent removal warning refers to a currently empty port. No hold is suggested. |
| `wait` | Let USB details settle before assessing the driver. |
| `module` | Check the module and approved profile for this port. |
| `package` | An interface affected by a previous module failure still lacks a candidate. |
| `review` | All affected interfaces have candidates again. A fresh review is required before use. |
| `observe` | The port looks steady after a warning. Keep watching for changes. |

The query combines findings at one coordinate. Link stability takes
priority over driver advice. Each `H33_PORT` reports a snapshot-local
group, the count of occupied peers and the count of those peers with
findings. Group zero means the target is vacant. Filtering affects
the rows shown. The peer counts and total still cover the full view.
`H33_END` terminates the reply. Check paused and skipped counts even
when no rows appear. A quiet query cannot certify health or compatibility.

## Stop new commands to one port

1. Enter `quit` to leave watch. Start `./h33usb guard` separately.
   Guard runs discovery again. Check its H19 plan against the current
   device and hub. Slot and group numbers can change between sessions.
2. To hold hub 1, port 2, enter `hold 1 2` in guard. Use the coordinates
   from this guard's plan. Both numbers must be decimal 1 to 127 without
   leading zeros. An absent coordinate is rejected.
3. Check `H24_ISOLATED` and `H33_HOLD` for the resolved slot. If the
   slot is 3, inspect `health 3` and `history 3`. With pending=1 an
   operation already sent may still finish.
4. After checking the attachment and driver, enter `resume 3` for that
   slot. Wait for `H24_RESUMED` and `DONE` before requesting a fresh
   grant. A denied or unsuccessful review leaves the hold in effect.
   Repeating the hold during review vetoes reopening.

The supervisor uses the existing [H24 isolation path](../h24/README.md)
and [H25 automatic holds](../h25/README.md). A hold stops new operator
commands for the selected slot. It leaves other slots eligible under their
existing rules. Group recovery, independent device failures and control
checks can still affect peers. No power switching or physical disconnection
is performed. A replacement on the same port can inherit the hold.
No watch advice issues a hold, starts a worker, binds a driver or grants access.

## Reproduce

From a clean checkout root with the pinned H2 image and fresh output paths run

```sh
sh examples/driver-sandbox/h33/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h33/run.sh
python3 -B examples/driver-sandbox/h33/guest_guide.py 9front.qcow2.gz /tmp/h33-guide
python3 -B examples/driver-sandbox/h33/guest_hold.py 9front.qcow2.gz /tmp/h33-hold
```

The sanitizer example disables leak detection. The native tests use
emulated controllers, disposable guests and test disk images. The watch
test changes the registry and module through a separate producer. The guard
test exercises two four-device layouts and checks captured disk and HID
traffic. The four occupied direct xHCI port limit still applies. No physical
hardware validation is implied.
