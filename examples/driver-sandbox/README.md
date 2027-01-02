<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Ryzova driver sandbox experiments

The instructions below cover the H1 Linux host experiment. See
[H2 native broker and emulated USB](h2/README.md) for the Ryzova build,
guest tests and opt-in QEMU mouse exercise. See the
[H3 SDK](h3/README.md) for class discovery, four simultaneous worker
leases, and a paired QEMU keyboard and mouse test. The
[H4 package registry](h4/README.md) adds data-only driver profiles,
automatic class matching and explicit installation and session approvals.
The [H5 runtime](h5/README.md) runs bounded event transformations in isolated
workers and tests explicit restart and emulated USB input.
The [H6 USB broker](h6/README.md) selects a boot HID profile by descriptor
and checks device, package and module approvals for one emulated device.
The [H7 report engine](h7/README.md) interprets supported HID layouts in a
separate worker and tests report-mode input on that same guest.
The [H8 composite broker](h8/README.md) runs approved interfaces of a
single emulated USB device in separate H7 workers.
The [H9 hotplug manager](h9/README.md) watches one USB port in the terminal,
invalidates old approvals on detach and recovers after an interrupted batch.
The [H10 multi-device manager](h10/README.md) runs two to four independent
port brokers from a single foreground command.
The [H11 USB class framework](h11/README.md) dispatches approved HID
reports and read-only storage capacity queries from the same terminal tool.
The [H12 block reader](h12/README.md) adds bounded storage reads,
fresh approval after disconnect and emulated USB 2 and USB 3 recovery tests.
The [H13 filesystem sandbox](h13/README.md) adds read-only FAT16 directory
listing and bounded file display on the same foreground monitor.
[H14 partition selection](h14/README.md) extends that monitor to FAT32 and
primary MBR partitions on read-only USB media.
[H15 hardware discovery](h15/README.md) lists PCI functions, finds USB
interfaces by role and reviews driver candidates before explicit approval.
The [H16 guard](h16/README.md) scopes one-use permissions and explicit
worker recovery to individual USB ports.
The [H17 supervisor](h17/README.md) runs independent guarded ports and
coordinates a fresh review after controller disruption.
The [H18 group supervisor](h18/README.md) stops new commands to an
affected set of root ports while other groups continue to serve the terminal.
[H19 discovery](h19/README.md) automatically groups attached direct xHCI
ports for that supervisor and keeps uncertain relationships together.
[H20 profiles](h20/README.md) list per-interface pointer, keyboard presence
and disk capacity operations for one-use terminal approval.
[H21 automatic recovery](h21/README.md) rechecks a failed operation's
attachment and reviews affected USB groups after a disconnect while
keeping every data operation subject to fresh approval.
[H22 broker replacement](h22/README.md) lets an operator replace a lost
idle port process after unplugging its device and reviews the affected
group before reopening it.
[H23 health and history](h23/README.md) shows per-port failures, USB
timeouts, broker loss and recovery events inside the running guard.
[H24 port isolation](h24/README.md) stops new operator commands on one
slot until a fresh review permits new grants.
[H25 automatic containment](h25/README.md) holds a slot after repeated
failed data operations or attachment probes until an operator reviews it.
[H26 inspection](h26/README.md), [H27 matching](h27/README.md) and
[H28 diagnostics](h28/README.md) explain the current USB inventory.
[H29 monitoring](h29/README.md) reports port and package changes in
the foreground without granting access.
[H30 history and health](h30/README.md) keeps the last 32 USB events
and counts failed checks for one foreground watch session.
[H31 reliability warnings](h31/README.md) explain repeated removals,
changing port details, module losses and failed scans.
[H32 warning follow-up](h32/README.md) shows current observations and
why earlier warnings ended.
[H33 port guidance and holds](h33/README.md) locate current findings and
let an operator stop new guard commands to one hub and port.
[H34 USB survey](h34/README.md) lists up to 32 occupied direct ports and
can inspect one idle port without probing its neighbors.
[H35 live survey](h35/README.md) follows attachment, removal and busy
state changes on up to 32 ports using kernel control files only.

This example tests whether two device models can share one decoder, while
separate workers limit the effect of a bad report or a failed decoder. It
operates on hand-built USB interface records and input reports. The H1 runner never opens
a device, injects input, loads third-party code, modifies the terminal, or
changes a registry or kernel configuration.

## Reproduce from a Ryzova checkout

Use a trusted checkout, Linux x86-64 with close_range and seccomp filters,
glibc with close_range, a C11 compiler and Python 3.10+. No root privileges,
downloads or attached devices are required. From the repository root run

```sh
sh examples/driver-sandbox/run.sh
```

The script compiles into a temporary directory, checks every possible
three-byte mouse input, checks individual keyboard slots, runs the isolation
tests and prints a short demonstration. The demo shows two different fixture
IDs using the same pointer decoder. Removing the first device also revokes
its keyboard interface. The second pointer continues to deliver events.

To instrument the standalone decoder checks with AddressSanitizer and
UndefinedBehaviorSanitizer, run

```sh
SANITIZE=1 sh examples/driver-sandbox/run.sh
```

For hosts where LeakSanitizer cannot inspect processes, add
`ASAN_OPTIONS=detect_leaks=0` and record that limitation. The worker stays
uninstrumented because sanitizer runtimes need additional system calls.

## How the experiment works

1. The Python broker consults the repository's M0 CandidateIndex and accepts
   only the two named HID boot profiles. The trusted fixture producer must
   confirm boot mode and request an explicit grant. Registry matches stay
   source candidates with automatic binding and hardware verification false.
2. One grant owns one interface and interrupt IN endpoint on a simulated
   bus. At most four workers can be active in a broker. The opaque grant
   and the original fixture object must both match. Disconnect revokes all
   grants for the address. Reuse of that address requires a fresh grant.
3. Each grant starts a fresh, trusted worker binary with an empty environment.
   Its launcher closes other descriptors, limits address space to 32 MiB
   and lifetime CPU to three seconds, disables core dumps and sets
   no_new_privs. An x86-64 seccomp filter permits read and write on the
   private socket plus exit and exit_group. The worker only signals ready
   after these steps succeed.
4. SOCK_SEQPACKET preserves messages. One request carries an eight-byte
   random correlation tag and exactly one report. The profile is fixed at
   startup. M1 checks the report size in the worker. The reply contains
   the tag, one profile byte and three bounded event bytes. The broker
   rejects unexpected sizes, tags, profiles and fields. An invalid payload,
   broken channel, bad reply or timeout revokes that grant and reaps the
   process. A rejected caller or wrong length never reaches the worker.
5. The single-threaded broker waits up to one second per socket operation.
   A stalled worker can delay other requests during that wait. Each
   successful call returns data to the caller only.

The pointer subset accepts exactly three bytes, three buttons, and relative
axes from -127 through 127. It rejects extensions. The keyboard subset
accepts eight bytes, a zero reserved byte and up to six distinct usages
from 0x04 through 0x65. It returns only counts of keys and modifiers. No
real keyboard data is collected. The report formats follow a narrow subset
of [USB HID 1.11, Appendix B](https://www.usb.org/sites/default/files/hid1_11.pdf).

## What this boundary covers

The checkout, build, launch path, executable startup and Python caller are
trusted. Run the supplied script only with trusted source. The executable
path passed by the script is a build input. Never point it at a downloaded
driver. The launcher applies restrictions after the executable has started.
The [Linux syscall filter](https://docs.kernel.org/userspace-api/seccomp_filter.html)
is one layer. A worker can still fabricate an in-range event or disclose
information through its replies. A tag correlates messages and does not
authenticate their meaning. Output is never forwarded to an OS input queue.

H1 excludes native Ryzova execution, USB enumeration, SET_PROTOCOL exchange,
DMA, MMIO, IRQ, firmware, bus reset, hardware qualification or foreign kernel
driver ABI in this example. All identifiers are synthetic. Verified physical
model count is zero.

## Proposed Core review

- Keep a trusted service responsible for enumeration, endpoint ownership,
  explicit policy and revocation. Trial a private per-interface channel in
  Ryzova user space. The worker should see only bounded report copies, with
  no direct device namespace or unrelated handles. Review namespace,
  descriptor and process isolation before accepting any external code.
- Reuse the same class adapter wherever the interface contract is shared.
  Add a reviewed profile, event validator and fixtures for a distinct
  protocol. Start with QEMU HID attach, unplug, reconnect and worker fault
  tests, then compare captured results on independent physical machines.
- Existing Linux or Windows kernel drivers need their own compatible runtime
  or driver domain. Direct bus mastering is a separate design review covering
  DMA isolation, interrupt teardown, reset, firmware and power. Keep the
  existing M0 safety gates closed until evidence is reviewed.

This is original AI-assisted lab code and documentation. Review covered
the M0 lookup and M1 guard, channel framing, field bounds, worker lifecycle
and syscall policy. The included tests exercise those boundaries. No
existing driver source or third-party binary is packaged in this patch.
