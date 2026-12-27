# SPDX-License-Identifier: GPL-3.0-only
"""Build original freestanding K3 images. Long virtual spans need no padding."""
from pathlib import Path
import struct
import subprocess
import tempfile

from compact_windows_w2 import pe, PREFERRED
from work_pages import build as build_elf

ROOT = Path(__file__).resolve().parents[1]
DATA = PREFERRED + 8192
SIZE = 2 << 30


def entry(stride, from_file=False, *, swap=False):
    with tempfile.TemporaryDirectory() as folder:
        obj = Path(folder) / 'entry.o'
        code = Path(folder) / 'code'
        subprocess.run(['cc', '-c', *(['-DK11_SWAP'] if swap else []), f'-DSTRIDE={stride}', *(['-DFROM_FILE'] if from_file else []),
                        ROOT / 'tests/fixtures/core_demand.S', '-o', obj], check=True)
        subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', obj, code], check=True)
        return code.read_bytes()


def windows(code, offset=0):
    b = bytearray(pe(code, b'x')[:1024])
    struct.pack_into('<I', b, 0x98+56, SIZE+8192)
    struct.pack_into('<4I', b, 0x188+40+8, SIZE, 8192, SIZE if offset else 0, offset)
    struct.pack_into('<I', b, 0x188+40+36, 0xc0000040 if offset else 0xc0000080)
    return b


def macos(code, offset=0):
    def segment(name, va, length, pos, raw, rights):
        return struct.pack('<II16s4Q4I', 0x19, 72, name, va, length, pos, raw, rights, rights, 0, 0)
    commands = (segment(b'__PAGEZERO', 0, 1 << 32, 0, 0, 0)
                + segment(b'__TEXT', PREFERRED, 8192, 0, 4096, 5)
                + segment(b'__DATA', DATA, SIZE, offset, SIZE if offset else 0, 3)
                + struct.pack('<IIQQ', 0x80000028, 24, 512, 0))
    b = bytearray(4096)
    struct.pack_into('<8I', b, 0, 0xfeedfacf, 0x01000007, 3, 2, 4, len(commands), 1, 0)
    b[32:32+len(commands)] = commands
    b[512:512+len(code)] = code
    return b


def guest_images(files):
    code = entry(1 << 20)
    (files/'k3-pe').write_bytes(windows(code))
    (files/'k3-mach').write_bytes(macos(code))
    build_elf(files/'k3-elf', 4096, 2 << 20)


def swap_images(files):
    # Two distant words on each of 512 pages defeat both K8 packing and
    # repeated-word compression. Walk the entire virtual span in reverse.
    code = entry(4 << 20, swap=True)
    (files/'k11-pe').write_bytes(windows(code))
    (files/'k11-mach').write_bytes(macos(code))
    build_elf(files/'k11-elf', 4096, 8 << 20, swap=True)


def fat_header(length, offset=4096, wide=True):
    """Canonical single-slice header. The payload can be sparse."""
    if wide:
        return struct.pack('>IIIIQQII', 0xcafebabf, 1, 0x01000007, 3, offset, length, 12, 0)
    return struct.pack('>7I', 0xcafebabe, 1, 0x01000007, 3, offset, length, 12)
