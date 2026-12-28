# SPDX-License-Identifier: GPL-3.0-only
"""Create a fresh v3 test disk or stream an offline snapshot without loading it into RAM."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import zlib

from compact_linux_l22_store import MAP, META, PAGE, SLOTS, populate

MAGIC = b'RYZ-L23-VOL3'
PAGES = 576*1048576//PAGE
SIZE = 2*(META+PAGE*PAGES*SLOTS)


def seed(path, mib):
    if mib not in (256, 512):
        raise ValueError('expected 256 or 512 MiB')
    return populate(path, mib, indexed=True)


def create(image, database=None):
    header = bytearray(META)
    header[:12] = MAGIC
    with image.open('xb') as dest:
        dest.truncate(SIZE)
        if database is not None:
            with database.open('rb') as source:
                size = os.fstat(source.fileno()).st_size
                if not size or size > PAGE*PAGES or size % PAGE:
                    raise ValueError('bad initial size')
                struct.pack_into('<64sII', header, 64, b'trade.db', size, 0o600)
                for page in range(size//PAGE):
                    data = source.read(PAGE)
                    if len(data) != PAGE:
                        raise ValueError('short seed')
                    dest.seek(2*(META+PAGE*page))
                    dest.write(data)
                    header[MAP+page//4] |= 1 << (2*(page%4))
            dest.flush()
            os.fsync(dest.fileno())
        struct.pack_into('<I', header, META-4, zlib.crc32(header[:-4]))
        dest.seek(0)
        dest.write(header)
        dest.flush()
        os.fsync(dest.fileno())


def directory(src):
    if os.fstat(src.fileno()).st_size != SIZE:
        raise ValueError('wrong volume size')
    banks = []
    for parity in range(2):
        bank = src.read(META)
        if len(bank) != META:
            raise ValueError('short bank')
        generation, = struct.unpack_from('<I', bank, 12)
        if (not bank.startswith(MAGIC) or generation % 2 != parity or
                bank[-4:] != struct.pack('<I', zlib.crc32(bank[:-4]))):
            continue
        if any(b & (b >> 1) & 0x55 for b in bank[MAP:MAP+PAGES*SLOTS//4]):
            continue
        items = {}
        for slot in range(SLOTS):
            raw, size, mode = struct.unpack_from('<64sII', bank, 64+128*slot)
            name = os.fsdecode(raw.split(b'\0')[0])
            if (raw[-1] or name in items or name in ('.', '..') or '/' in name
                    or size > PAGE*PAGES or mode > 0o777):
                break
            if name:
                items[name] = slot, size
        else:
            banks.append((generation, bank, items))
    if not banks:
        raise ValueError('no valid bank')
    return max(banks)


def chunks(src, bank, slot, size):
    for pos in range(0, size, PAGE):
        page = slot*PAGES+pos//PAGE
        selector = (bank[MAP+page//4] >> (2*(page%4))) & 3
        length = min(PAGE, size-pos)
        if selector:
            src.seek(2*META+(2*page+selector-1)*PAGE)
            data = src.read(length)
            if len(data) != length:
                raise ValueError('short data read')
            yield data
        else:
            yield bytes(length)


def inspect(image, database=None):
    """Hash all live files. Only export a clean main DB to a caller-selected new file."""
    with image.open('rb') as src:
        gen, bank, items = directory(src)
        if database is not None and set(items) != {'trade.db'}:
            raise ValueError('expected a single checkpointed database')
        info = {}
        for name, (slot, size) in items.items():
            digest = hashlib.sha256()
            dest = database.open('xb') if database is not None else None
            try:
                for data in chunks(src, bank, slot, size):
                    digest.update(data)
                    if dest:
                        dest.write(data)
            finally:
                if dest:
                    dest.close()
            info[name] = (size, digest.hexdigest())
    return gen, info


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'inspect'))
    parser.add_argument('image', type=Path)
    parser.add_argument('--mib', type=int, choices=(256, 512))
    parser.add_argument('--export', type=Path)
    args = parser.parse_args()
    if args.action == 'create':
        if not args.mib or args.export:
            parser.error('create requires --mib only')
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp)/'trade.db'
            print('settled invoices', seed(db, args.mib))
            create(args.image, db)
    gen, files = inspect(args.image, args.export)
    print('generation', gen)
    for key, (length, sha) in sorted(files.items()):
        print(ascii(key), length, sha)
