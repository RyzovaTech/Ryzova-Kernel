# SPDX-License-Identifier: GPL-3.0-only
"""Create a fresh L21 QEMU test image or inspect it offline. Never format a device."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import zlib

META, PAGE, PAGES, SLOTS = 32768, 4096, 4096, 4
SIZE = 2*(META + SLOTS*PAGE*PAGES)
MAGIC = b'RYZ-L21-VOL1'


def create(path):
    header = bytearray(META)
    header[:12] = MAGIC
    struct.pack_into('<I', header, META-4, zlib.crc32(header[:-4]))
    with path.open('xb') as f:
        f.truncate(SIZE)
        f.write(header)
        f.flush()
        os.fsync(f.fileno())


def inspect(path):
    """Decode committed files independently, without exporting untrusted paths."""
    with path.open('rb') as f:
        if os.fstat(f.fileno()).st_size != SIZE:
            raise ValueError('wrong size')
        banks = []
        for i in range(2):
            data = f.read(META)
            if len(data) != META:
                raise ValueError('short read')
            generation, = struct.unpack_from('<I', data, 12)
            if (data.startswith(MAGIC) and generation % 2 == i and
                    data[-4:] == struct.pack('<I', zlib.crc32(data[:-4]))):
                banks.append((generation, data))
        if not banks:
            raise ValueError('no valid generation')
        generation, header = max(banks)
        files = {}
        for i in range(SLOTS):
            raw, size, mode = struct.unpack_from('<64sII', header, 64+128*i)
            name = os.fsdecode(raw.split(b'\0')[0])
            if not name:
                continue
            if (raw[-1] or name in files or name in ('.', '..') or '/' in name or
                    mode > 0o777 or size > PAGE*PAGES):
                raise ValueError('invalid directory')
            content = bytearray()
            for p in range(i*PAGES, i*PAGES+(size+PAGE-1)//PAGE):
                copy = header[PAGE+p]
                if copy > 2:
                    raise ValueError('invalid page')
                if copy:
                    f.seek(2*META+(2*p+copy-1)*PAGE)
                    block = f.read(PAGE)
                    if len(block) != PAGE:
                        raise ValueError('short page')
                    content.extend(block)
                else:
                    content.extend(bytes(PAGE))
            files[name] = bytes(content[:size])
        return generation, files


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'inspect'))
    parser.add_argument('image', type=Path)
    args = parser.parse_args()
    if args.action == 'create':
        create(args.image)
    revision, items = inspect(args.image)
    print('generation', revision)
    for key, value in sorted(items.items()):
        print(ascii(key), len(value), hashlib.sha256(value).hexdigest())
