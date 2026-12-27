<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H13 read-only filesystem sandbox

H13 adds directory listing and file display to the [H12 USB monitor](../h12/README.md).
It runs a fresh isolated parser for each command. The first supported format
is FAT16 at sector zero. This experiment never mounts the volume, executes
a file, writes to the disk or registers a system driver.

[H14](../h14/README.md) extends the same executable with FAT32 and explicit
MBR partition numbers. Rebuild the broker and worker together. The examples
and baseline limits here describe the original H13 FAT16 workflow.

## Terminal use

In the dedicated USB test guest, build from examples/driver-sandbox/h2.
Use the hub and port in /dev/usb/ctl. The SuperSpeed fixture uses hub 2
port 3. The high-speed fixture uses hub 1 port 3.

```sh
mk -f ../h13/mkfile h13usb
./h13usb watch 2 3
```

Copy the current H12_ATTACHED ticket into each command in place of TICKET.
Paths are absolute. The command interpreter passes words directly to the
broker and never invokes a shell.

```text
ls TICKET /
ls TICKET /docs
cat TICKET /docs/note.txt
hex TICKET /demo.bin
status
quit
```

- **ls** lists the directory using its short names. H13_DIR marks a
  subdirectory. H13_FILE includes its byte size. Listings stop at 64
  active short entries. Larger directories are rejected as a whole.
- **cat** prints H13_TEXT rows of up to 64 input bytes. A literal
  backslash, control byte or non-ASCII byte is printed as `\xhh`.
  Newlines therefore appear as `\x0a`.
- **hex** prints H13_HEX rows of lowercase hexadecimal. Concatenating the
  payloads yields the file bytes. Empty files have no payload rows.
- Wait for H13_END with the active generation. Missing or unsupported
  entries and malformed metadata produce H13_DENIED. Transfer or worker
  failure aborts the request and invalidates the H12 ticket. After rescan
  or replacement wait for a fresh ticket, even at the same USB address.

## Scope and trust

The parser runs in a fixed H2-isolated worker. It accepts a capacity and
path, requests one logical sector at a time and returns typed results.
The broker pins the control endpoint, checks port and descriptor identity,
uses the H11 capacity guard and limits the worker to 64 sector requests on
that disk. It reads through H12's single-sector READ(10) path. File payload
sectors stay in the broker, which checks the length and waits for the
complete response, worker cleanup and a final attachment check before display.
Directory rows are checked for safe names, distinct names and valid types.
The worker decides which in-range sectors describe the selected file.
Treat a ticket as permission to read the disk. It is not a per-file access
control or a proof of device identity.

The supported subset uses 512-byte sectors, one to eight sectors per
cluster in powers of two, two FATs, up to 512 root slots and up to four
path components. Paths use case-insensitive ASCII 8.3 names with letters,
digits, underscores, hyphens and tildes. Long-name slots are skipped.
Use supported short aliases. Relative components, wildcards, FAT12
and exFAT remain unsupported.

Files up to 4096 bytes are returned whole. The parser validates the
selected chain, compares both copies of visited FAT sectors, checks
subdirectory parent links and rejects repeated clusters on the path.
It does not verify unrelated chains, prevent in-place media changes or
provide a filesystem-wide consistency check. The sector budget can reject
a structurally valid request. Removal can trigger an xHCI recovery and
a USB timeout. Only emulated hardware was tested.

## Reproduce

Use the [H12 prerequisites](../h12/README.md) plus mmd. In a trusted
checkout with the pinned bootstrap, run from the repository root.
Use a fresh evidence directory. Leave physical devices disconnected.

```sh
sh examples/driver-sandbox/h13/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h13/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h13 9front.qcow2.gz /tmp/h13-evidence
```

The 21 H13 host tests use mtools images, real worker processes and synthetic
USB. They include malformed geometry, FAT divergence, duplicate names,
loops, budget exhaustion, invalid worker replies, transport faults and
disconnects. Leak checks are disabled in the sanitizer command.
The same host command also runs the H14 tests.

The guest runner includes H2 through H12. H13 adds two dedicated boots
using USB 2 high speed and USB 3 SuperSpeed. The test creates 16 MiB
volumes, moves the second cluster of two files, independently verifies
their contents with mtype and audits the USB captures. It compares every
byte of a 1027-byte file and tests escaped text and an empty file.
A read-only loopback backend holds a second fragment while QMP removes
the disk. A replacement reuses the same address and path with different
contents. The old ticket must fail and the new one must return the new
text. The test checks for idle endpoints and leftover processes.
