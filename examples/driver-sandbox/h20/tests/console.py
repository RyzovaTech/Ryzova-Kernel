# SPDX-License-Identifier: GPL-3.0-only
"""Check that the guest harness cannot echo input into another startup row."""
from itertools import permutations
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guest_profiles as profiles


class FirstWrite(Exception):
    pass


def check(ports, order):
    rows = []
    ordered = sorted((hub, port) for _, hub, port in ports)
    for slot in order:
        hub, port = ordered[slot-1]
        driver = "hid.report.v1 op=sample" if port <= 2 else "storage.capacity.v1 op=size"
        if slot == 1:
            spec = ("keyboard.v1 interface=0 package=keys.1.keyboard.any module=private approval=010104020d0c"
                    if port == 1 else
                    "pointer.v1 interface=0 package=motion.1.pointer.any module=pointer approval=0102010101")
            rows.append(f"H18[1] H20_CAP slot=1 profile={spec}\r\n")
        rows.append(f"H18[{slot}] H16_STATE slot={slot} hub={hub} port={port} id={slot+4} "
                    f"driver={driver} state=ready ticket={slot}-1\r\n")
    data = bytearray()

    def wait(pattern, offset):
        regex = re.compile(pattern, re.M)
        while not (match := regex.search(data, offset)):
            if not rows:
                raise AssertionError(("unexpected startup pattern", pattern))
            data.extend(rows.pop(0).encode())
        return match.end()

    def write(chunk):
        if rows or not chunk.startswith(b"grant 1 "):
            raise AssertionError(("premature or unexpected terminal write", order, chunk, rows))
        raise FirstWrite

    try:
        profiles.Profiles.exercise(SimpleNamespace(ports=ports), None, None, wait, data,
                                   SimpleNamespace(write=write), 0, b"END")
    except FirstWrite:
        return
    raise AssertionError("guest runner never sent a command")


if __name__ == "__main__":
    for topology in (profiles.domains.USB2, profiles.domains.USB3):
        for sequence in permutations(range(1, 5)):
            check(topology, sequence)
    print("PASS H20 first command follows all four ready rows in 48 startup orders")
