<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H30 · USB event history and health

In the dedicated [H2 pc64 guest](../h2/README.md), stop the guard and
keep nusb/usbd running without class drivers. From
`examples/driver-sandbox/h2` run

```sh
mk -f ../h30/mkfile h30usb
./h30usb watch
```

Use `./h30usb watch hardware` to skip the registry and module checks.
The [H29 live reports](../h29/README.md) continue in both modes.
While the watcher is running, enter one command per line.

| Command | What it tells you |
| --- | --- |
| `history` | The latest 32 events in time order, including the starting view, changes, gaps and resets. |
| `history 1 2` | Events for hub 1, port 2, plus global boundaries that affect this port. Both numbers must be decimal 1–127 without leading zeros. |
| `health` | Last known state, session totals, failed checks by reason, current and longest consecutive failure counts. |
| `status` | Check USB again and display all occupied ports. Unchanged ports do not consume history. |
| `quit` | End this session and discard the journal. EOF also stops monitoring. |

For example, to understand why a mouse became a candidate, look for
`event=compatibility` in its port history. An interface row changing from
`before=no-package previous=-` to `after=class-protocol package=motion`
means a matching generic package became available. An unchanged name
with `selection_changed=1` can indicate a new approval of that name.
A candidate still requires independent guard review before access.

## Interpreting records

- `H30_EVENT` gives a sequence number and milliseconds since this watch
  started. Times describe completion of observations. Several events
  can share a timestamp. If a clock reading moves backward the recorded
  time holds steady until it catches up and `clock_adjusted=1` is set.
- `initial`, `paused` and `reset` have global coordinates 0,0. A reset
  after a gap or a root change starts a new view. `present` establishes
  a baseline. Only `attached` and `detached` count occupancy transitions
  across continuous observations.
- A `changed` reason reports the first observed difference in physical
  mapping, address or device number, then descriptors. It cannot prove
  which physical device is present. Interface numbers identify positions
  in a configuration and can describe different functions after a change.
- `H30_IF` pairs the previous and current [H28 reasons](../h28/README.md)
  and public package names. A dash means no corresponding interface or
  package. `selection_changed` compares H4 selections. The built-in
  capacity probe has no H4 selection.
- When paused, port and candidate counts are unknown and shown as -1.
  `pauses` counts distinct interruptions. `failures` includes every failed
  sample, including repeated retries. Only a changed reason or a new
  interruption adds another pause event. A successful sample clears
  the failure streak. A root change can reset a view without a failure.
- Use a query only after its matching `H30_END`. For history, `shown`
  counts matching events. For health it counts the two summary rows.
  `retained` and `overwritten` always refer to the whole ring. Oldest
  events are evicted together with their interface details. Session
  totals survive eviction. Counters stop at 2,147,483,647 and set
  `saturated=1` on the next increment. The ring remains chronological.

History and health read memory only. The normal polling schedule continues.
The journal never retains approval tokens, raw descriptors, USB IDs, user
input, tickets or reports. It lives only in the foreground process. A new
watch always starts empty. No automatic binding or new driver is added.
The H29 limits on polling, slow output, four occupied direct xHCI ports
and descriptor sizes still apply. Tests use emulated and synthetic devices.

## Reproduce

From a clean checkout use the [pinned bootstrap and prerequisites](../h2/README.md)
and a fresh output directory.

```sh
sh examples/driver-sandbox/h30/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h30/run.sh
python3 -B examples/driver-sandbox/h30/guest_history.py 9front.qcow2.gz /tmp/h30-history
```

The host suite includes H25–H29 regressions, history and failure cases,
clock rollback and saturation. The sanitizer example disables leak checks.
The guest test checks ordinary boot refusal, four successive insertions and
removals with USB captures, a changing composite device and a separate
package installation during monitoring.
