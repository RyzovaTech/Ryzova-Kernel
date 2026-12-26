# SPDX-License-Identifier: GPL-3.0-only
"""Mixed MBR media with independent FAT16 and FAT32 files verified by mtools."""
import os
from pathlib import Path
import struct
import subprocess

from volume import BINARY, DROP, NOTE, OTHER, SIZE, make

P16, N16 = 2048, SIZE//512
P32, N32 = 36864, 81920
BLOCKS = P32+N32
HIGH, FRAGMENT, HELD = P32+68000, P32+69000, P32+70000
TEXT = b"Partition two\nSafe\x1b[2J\\test\0\xff"


def fat32(folder, replacement):
    disk = folder/"fat32.img"
    with disk.open("xb") as image:
        image.truncate(N32*512)
    subprocess.run(["mformat", "-i", disk, "-F", "-c", "1", "-H", str(P32),
                    "-N", "45" if replacement else "44", "-v", "RZ32", "::"], check=True)
    subprocess.run(["mmd", "-i", disk, "::DOCS"], check=True)
    files = {"DOCS/NOTE.TXT": OTHER if replacement else TEXT, "EMPTY.TXT": b"",
             "DEMO.BIN": BINARY, "DROP.BIN": DROP}
    for name, content in files.items():
        src = folder/Path(name).name
        src.write_bytes(content)
        os.utime(src, (1700000000, 1700000000))
        subprocess.run(["mcopy", "-m", "-o", "-i", disk, src, "::"+name], check=True)
    b = bytearray(disk.read_bytes())
    reserved = struct.unpack_from("<H", b, 14)[0]
    fat = struct.unpack_from("<I", b, 36)[0]
    data = reserved+2*fat
    if b[13] != 1 or b[16] != 2 or b[82:90] != b"FAT32   " or struct.unpack_from("<I", b, 44)[0] != 2:
        raise ValueError("unexpected FAT32 layout")
    # Move the first text cluster and the second binary clusters above 16 bits.
    for name, lba in [(b"NOTE    TXT", HIGH), (b"DEMO    BIN", FRAGMENT), (b"DROP    BIN", HELD)]:
        entry = b.index(name, data*512, (data+2)*512)
        start = struct.unpack_from("<H", b, entry+26)[0]
        dest = lba-P32-data+2
        old = start if lba == HIGH else start+1
        if dest <= 65535:
            raise ValueError("expected a high cluster")
        for base in (reserved*512, (reserved+fat)*512):
            if b[base+4*dest:base+4*dest+4] != bytes(4):
                raise ValueError("destination occupied")
            if old != start:
                if struct.unpack_from("<I", b, base+4*start)[0] != old:
                    raise ValueError("unexpected chain")
                struct.pack_into("<I", b, base+4*start, dest)
            b[base+4*dest:base+4*dest+4] = b[base+4*old:base+4*old+4]
            struct.pack_into("<I", b, base+4*old, 0)
        if old == start:
            struct.pack_into("<H", b, entry+20, dest >> 16)
            struct.pack_into("<H", b, entry+26, dest & 65535)
        src = (data+old-2)*512
        dst = (lba-P32)*512
        b[dst:dst+512] = b[src:src+512]
        b[src:src+512] = bytes(512)
    return b, files


def mixed(folder, replacement=False):
    folder = Path(folder)/("replacement" if replacement else "original")
    folder.mkdir()
    small = bytearray(make(folder).read_bytes())
    struct.pack_into("<I", small, 28, P16)
    large, files = fat32(folder, replacement)
    mbr = bytearray(512)
    mbr[510:] = b"\x55\xaa"
    slots = [(0x0e, P16, N16), (0x0c, P32, N32)]
    if replacement:
        slots.reverse()
    for i, (kind, base, length) in enumerate(slots):
        struct.pack_into("<B3xII", mbr, 450+16*i, kind, base, length)
    path = folder/"mixed.img"
    with path.open("xb") as image:
        image.write(mbr)
        image.seek(P16*512)
        image.write(small)
        image.seek(P32*512)
        image.write(large)
    for base, contents in [(P16, {"DOCS/NOTE.TXT": NOTE}), (P32, files)]:
        for name, expected in contents.items():
            if subprocess.check_output(["mtype", "-i", f"{path}@@{base*512}", "::"+name]) != expected:
                raise ValueError(("wrong file in partition", base, name))
    return path
