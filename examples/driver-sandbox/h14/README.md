<!-- SPDX-License-Identifier: GPL-3.0-only -->
# H14 read-only USB partition selection and FAT32

The [H13 monitor](../h13/README.md) now reads either FAT16 or FAT32 at
sector zero or in an explicitly selected primary MBR slot. It still runs
only in the dedicated USB test guest. No mounts, writes, boot code execution,
automatic driver binding or persistent approvals are added.

## Try it at the terminal

In the disposable guest, build both binaries from examples/driver-sandbox/h2.
Use the hub and port from /dev/usb/ctl. The example uses the SuperSpeed
test port. The USB 2 high-speed test uses hub 1 port 3.

```sh
mk -f ../h13/mkfile h13usb
./h13usb watch 2 3
```

Replace TICKET with the current H12_ATTACHED value. On the first test disk,
the two partitions have different files at the same path.

```text
parts TICKET
ls TICKET 1 /
cat TICKET 1 /docs/note.txt
ls TICKET 2 /docs
cat TICKET 2 /docs/note.txt
hex TICKET 2 /demo.bin
quit
```

The first command reports the slot, hexadecimal MBR type, first logical
sector, length in sectors and format indicated by the type. It only reads
sector zero. The filesystem worker validates the actual format on a file
command. Wait for H14_END after the map and H13_END after a file command.
Omit the slot for a volume starting at sector zero. The monitor never
selects the first partition implicitly. H12_ABORTED revokes the ticket.
After replacement, request the map again with the new ticket.

## Bounds and trust

- The broker checks four fixed MBR records, the signature, boot flags,
  nonzero ranges, disk bounds and pairwise overlap, including unsupported
  slots. It rejects extended types 05, 0f and 85 and protective type ee.
  Types 04, 06 and 0e select FAT16. Types 0b and 0c select FAT32.
  Other nonzero primary types can be listed only. CHS fields are ignored.
- The worker gets a volume length, expected hidden-sector count and FAT
  width. It issues volume-relative requests. The broker checks each request
  against that length before adding the partition offset. A partition file
  command has at most 64 volume reads plus two sector-zero reads. The broker
  compares the two MBR copies before publishing any file or listing.
- The private worker protocol now starts with `h14ok`. Both executables must
  come from the same build. The worker checks the BPB, selected chains,
  duplicate short names, parent links and both copies of visited FAT sectors.
  FAT32 uses version zero, two mirrored tables, a cluster-chain root, 28-bit
  links and a power of two from 1 to 128 sectors per cluster. The BPB hidden
  sector count must equal the selected start LBA. FSInfo and backup boot
  sectors are unused. The reader performs no disk repair.
- The H13 file limits remain 512-byte logical sectors, 4096 bytes per file,
  four components, printable short aliases and 64 entries per directory.
  Larger or preallocated directories can exceed these limits. GPT, logical
  partitions, exFAT, long-name lookup and 4Kn filesystem reads are outside
  this experiment. H12 can still read a raw 4096-byte block.
- The ticket authorizes disk reads, including the H12 raw command. The
  partition bound constrains the worker for one request. It does not
  authenticate the device or prevent all in-place changes. A disk could
  change contents while retaining the same descriptors and MBR.

## Reproduce

Use the [H8 prerequisites](../h8/README.md), Python 3.11+, mtools with
mformat, mcopy, mmd and mtype, and QEMU with NBD and USB packet capture.
Use the pinned 9front bootstrap and a fresh output directory. From the
checkout root run the following with no physical device attached.

```sh
sh examples/driver-sandbox/h13/run.sh
ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 sh examples/driver-sandbox/h13/run.sh
python3 -B examples/driver-sandbox/h2/qemu_guest.py --h14 9front.qcow2.gz /tmp/h14-evidence
```

The host command runs 21 H13 and 20 H14 tests with real worker processes
and synthetic USB. They cover invalid maps, remapping during a read,
out-of-partition worker requests, FAT32 corruption, a fragmented root,
a 4 KiB file on an unpartitioned FAT32 volume and repeated slot changes.
The Linux test binary uses GNU ld's write wrapper to make an extra
zero-byte send fail deterministically. A single-byte acknowledgement must
finish in one write even if the peer exits immediately. The sanitizer
run disables leak checking.

The cumulative guest run adds two boots to H2–H13. It creates a 58 MiB
disk with 16 MiB and 40 MiB partitions, checks the files independently with
mtype and issues the terminal commands over serial. Both USB speeds must
return the correct 1027-byte fragmented binary. QMP removes the first disk
during a pending second fragment at LBA 106864. The replacement reuses the
USB address with the slots reversed. The old ticket must fail, and the new
one must produce the replacement text. The runner checks worker cleanup,
idle endpoints and binary hashes across boots. It audits bulk commands,
status tags, captured payload prefixes and sector ranges per request.
See parts2.log, parts3.log, the corresponding PCAP files and the h14_parts2
and h14_parts3 read groups in summary.json. These are emulated results.
Physical hardware remains unqualified.
