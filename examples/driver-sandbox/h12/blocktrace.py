# SPDX-License-Identifier: GPL-3.0-only
"""Audit every bulk transfer of the two emulated read-only disks."""
import struct


def bulk(path):
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1" or int.from_bytes(data[20:24], "little") != 220:
        raise ValueError("expected USB Linux mmap capture")
    pos = 24
    while pos < len(data):
        if len(data)-pos < 16:
            raise ValueError("short pcap header")
        length, full = struct.unpack_from("<II", data, pos+8)
        pos += 16
        if length < 64 or pos+length > len(data) or full < length:
            raise ValueError("invalid USB capture record")
        packet = data[pos:pos+length]
        pos += length
        if packet[9] == 3:
            status, actual = struct.unpack_from("<iI", packet, 28)
            # QEMU captures only the first 256 payload bytes of a large read.
            if status or full != actual+64 or length != min(full, 320):
                raise ValueError("invalid USB bulk record size or status")
            yield packet[8:11], actual, packet[64:]


def audit(path, size, first, old, sectors):
    # None is READ CAPACITY. A fresh medium fails the first one with full residue.
    block = 512 if old else 4096
    steps = ([None, None, None, (0, 1), None, (first, 8), None, (size//block-1, 1),
              None, None, (20000, 1)] if old else [None, None, None, None, (size//block-1, 1)])
    records = iter(bulk(path))
    for i, read in enumerate(steps):
        head, ack, setup = (next(records, None) for _ in range(3))
        if not head or head[:2] != (b"S\x03\x02", 31) or ack != (b"C\x03\x02", 0, b"") or setup != (b"S\x03\x81", 0, b""):
            raise ValueError("unexpected command sequence")
        tag = head[2][4:8]
        if read:
            lba, count = read
            n = count*block
            cdb = struct.pack(">BBIBHB", 0x28, 0, lba, 0, count, 0)
        else:
            n = 8
            cdb = bytes([0x25])+bytes(9)
        cmd = b"USBC"+tag+struct.pack("<IBBB", n, 128, 0, 10)+cdb+bytes(6)
        if head[2] != cmd:
            raise ValueError("unexpected USB command bytes")
        if old and i == len(steps)-1:
            break  # disconnect with a pending bulk IN, no completion
        data, poll, reply = (next(records, None) for _ in range(3))
        if not data or data[:2] != (b"C\x03\x81", n) or poll != (b"S\x03\x81", 0, b""):
            raise ValueError("invalid data stage")
        status = b"USBS"+tag+(bytes(5) if i else bytes([8, 0, 0, 0, 1]))
        if reply != (b"C\x03\x81", 13, status):
            raise ValueError("unexpected command status or tag")
        if i:
            expected = sectors[lba] if read else struct.pack(">II", size//block-1, block)
            if len(expected) != n or data[2] != expected[:256]:
                raise ValueError("payload differs from terminal output")
    if next(records, None) is not None:
        raise ValueError("unexpected additional USB transfer")
    print("H12 audited", path.name, "capacity and read only, commands", len(steps), flush=True)
