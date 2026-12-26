# SPDX-License-Identifier: GPL-3.0-only
"""Make two FAT16 superfloppies and verify their files with mtools."""
from pathlib import Path
import os
import struct
import subprocess

SIZE = 16 * 1024**2
NOTE = b"Ryzova TOS\nSafe\x1b[2J\\test\x00\xff"
OTHER = b"Replacement media\n"
BINARY = bytes(range(256))*4 + b"end"
DROP = b"pending sector! "*64


def make(work, replacement=False):
    work = Path(work)
    disk = work/("second.img" if replacement else "first.img")
    with disk.open("xb") as f:
        f.truncate(SIZE)
    subprocess.run(["mformat", "-i", disk, "-N", "43" if replacement else "42", "-v", "RYZOVAFS", "::"], check=True)
    subprocess.run(["mmd", "-i", disk, "::DOCS"], check=True)
    files = {"DOCS/NOTE.TXT": OTHER if replacement else NOTE, "EMPTY.TXT": b"",
             "DEMO.BIN": BINARY, "DROP.BIN": DROP}
    for name, data in files.items():
        src = work/Path(name).name
        src.write_bytes(data)
        os.utime(src, (1700000000, 1700000000))
        subprocess.run(["mcopy", "-m", "-i", disk, src, "::"+name], check=True)
    image = bytearray(disk.read_bytes())
    if image[13] != 1 or image[54:62] != b"FAT16   " or image[16] != 2:
        raise ValueError("unexpected volume layout")
    reserved = struct.unpack_from("<H", image, 14)[0]
    fat = struct.unpack_from("<H", image, 22)[0]
    root = reserved+2*fat
    base = root+struct.unpack_from("<H", image, 17)[0]//16
    # Relocate the second cluster of two files without changing their content.
    for name, target in [(b"DEMO    BIN", 19000), (b"DROP    BIN", 20000)]:
        loc = image.index(name, root*512, base*512)
        first = struct.unpack_from("<H", image, loc+26)[0]
        dest = target-base+2
        for copy in (reserved, reserved+fat):
            def offset(c):
                return copy*512+c*2
            second = struct.unpack_from("<H", image, offset(first))[0]
            if second != first+1 or image[offset(dest):offset(dest)+2] != bytes(2):
                raise ValueError("unexpected initial chain")
            image[offset(dest):offset(dest)+2] = image[offset(second):offset(second)+2]
            struct.pack_into("<H", image, offset(first), dest)
            struct.pack_into("<H", image, offset(second), 0)
        src = (base+second-2)*512
        image[target*512:(target+1)*512] = image[src:src+512]
        image[src:src+512] = bytes(512)
    disk.write_bytes(image)
    for name, expected in files.items():
        if subprocess.check_output(["mtype", "-i", disk, "::"+name]) != expected:
            raise ValueError(("unexpected file data", name))
    return disk
