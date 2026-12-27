# SPDX-License-Identifier: GPL-3.0-only
"""Run the partition commands on real guest processes and audit USB boundaries."""
import re

import filesystem
from partmedia import BINARY, FRAGMENT, HELD, HIGH, N16, N32, OTHER, P16, P32, mixed


def check_groups(groups, old):
    # One empty group for the initial failed capacity probe. A valid parts
    # request reads exactly the MBR. Each completed file command rereads it.
    expected = [None, 0, 0, P16, P32, P32, P32, P32] if old else [None, 0, P32]
    if len(groups) != len(expected):
        raise ValueError(("unexpected number of capacity probes", groups))
    for i, (group, base) in enumerate(zip(groups, expected)):
        if not base:
            if group != ([] if base is None else [0]):
                raise ValueError(("unexpected reads during discovery or denial", group))
            continue
        interrupted = old and i == len(groups)-1
        if group[:2] != [0, base] or group[-1] != (HELD if interrupted else 0):
            raise ValueError(("missing MBR, boot sector or terminal read", group))
        window = group[1:] if interrupted else group[1:-1]
        limit = base+(N16 if base == P16 else N32)
        if len(window) > 64 or any(lba < base or lba >= limit for lba in window):
            raise ValueError(("read outside selected partition", window))
    if HIGH not in groups[-3 if old else -1] or (old and FRAGMENT not in groups[-2]):
        raise ValueError("missing high FAT32 cluster")


class Partitions(filesystem.Fixture):
    held = HELD
    results = 5

    def parts(self, send, expect, ticket, gen):
        send(f"parts {ticket}")
        _, rows = expect(rb"H14_END generation=%d" % gen)
        layout = [f"type=0e start={P16} blocks={N16} format=FAT16",
                  f"type=0c start={P32} blocks={N32} format=FAT32"]
        if gen == 2:
            layout.reverse()
        if re.findall(rb"^H14_PART .*$", rows, re.M) != [
                f"H14_PART {slot} {entry}".encode() for slot, entry in enumerate(layout, 1)]:
            raise ValueError(("wrong partition map", rows))

    def before(self, send, expect, run, ticket):
        self.parts(send, expect, ticket, 1)
        send(f"ls {ticket} 3 /")
        expect(rb"H14_DENIED empty or unsupported partition")
        if rb"H13_TEXT Ryzova TOS\x0aSafe\x1b[2J\x5ctest\x00\xff" not in run(
                f"cat {ticket} 1 /docs/note.txt").splitlines():
            raise ValueError("FAT16 partition text mismatch")
        if b"H13_FILE DEMO.BIN bytes=1027" not in run(f"ls {ticket} 2 /").splitlines():
            raise ValueError("FAT32 root mismatch")
        if rb"H13_TEXT Partition two\x0aSafe\x1b[2J\x5ctest\x00\xff" not in run(
                f"cat {ticket} 2 /docs/note.txt").splitlines():
            raise ValueError("FAT32 high cluster text mismatch")
        rows = re.findall(rb"^H13_HEX ([0-9a-f]+)$", run(f"hex {ticket} 2 /demo.bin"), re.M)
        if bytes.fromhex(b"".join(rows).decode()) != BINARY:
            raise ValueError("partitioned fragmented file mismatch")
        send(f"hex {ticket} 2 /drop.bin")

    def after(self, send, expect, run, ticket, fresh):
        send(f"cat {ticket} 2 /DOCS/NOTE.TXT")
        expect(rb"H12_DENIED stale or missing attachment")
        self.parts(send, expect, fresh, 2)
        note = run(f"cat {fresh} 1 /DOCS/NOTE.TXT", 2)
        if b"H13_TEXT "+OTHER[:-1]+rb"\x0a" not in note.splitlines():
            raise ValueError(note[-240:])

    def audit(self, old, source):
        groups = filesystem.trace(self.capture("old" if old else "new"), old, source, self.held)
        check_groups(groups, old)
        return groups


def run(*args):
    return filesystem.exercise_disks(*args, prefix="parts", suite="h14", make_disk=mixed, case=Partitions)
