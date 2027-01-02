# SPDX-License-Identifier: GPL-3.0-only
"""Provision a new L22 wholesale test volume or inspect it offline."""
import argparse
import hashlib
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
import zlib

from compact_linux_volume import META, SLOTS

PAGE = 32768
PAGES = 5120
MAP = 4096
MAGIC = b'RYZ-L22-VOL2'
SIZE = 2*(META+PAGE*PAGES*SLOTS)
APP = 0x52595A22
SKUS = 4096


def historical(i):
    sku = i % SKUS + 1
    qty = 1 + i % 19
    client = i % 512 + 1
    total = (100+sku)*qty
    line = f'paid invoice {i} account {client} SKU {sku} quantity {qty} total {total}\n'.encode()
    # A fixed-size synthetic archive document per settled invoice.
    return i, client, sku, qty, total, (line*140)[:7168]


def seed(path, mib):
    """Fill real SQLite b-tree pages, with no padding outside SQLite."""
    if mib not in (64, 128):
        raise ValueError('expected 64 or 128 MiB')
    return populate(path, mib, indexed=False)


def populate(path, mib, *, indexed, rollup=False):
    """Shared receipt generator. L23 adds a covering customer index."""
    target = mib*1048576//PAGE
    with path.open('xb'):
        pass
    db = sqlite3.connect(path)
    try:
        sql = db.execute
        sql(f'PRAGMA page_size={PAGE}')
        sql(f'PRAGMA application_id={APP}')
        if sql('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
            raise RuntimeError('WAL unavailable')
        db.executescript('''
            CREATE TABLE archive(id INTEGER PRIMARY KEY, client INTEGER, sku INTEGER,
                qty INTEGER, total INTEGER, receipt BLOB NOT NULL);
            CREATE TABLE stock(sku INTEGER PRIMARY KEY, qty INTEGER NOT NULL CHECK(qty>=0),
                price INTEGER NOT NULL CHECK(price>0));
            CREATE TABLE accounts(client INTEGER PRIMARY KEY,
                due INTEGER NOT NULL CHECK(due BETWEEN 0 AND 1000000000));
            CREATE TABLE entries(ref TEXT PRIMARY KEY, client INTEGER NOT NULL,
                sku INTEGER NOT NULL, qty INTEGER NOT NULL, amount INTEGER NOT NULL) WITHOUT ROWID;
            CREATE INDEX statement ON entries(client, ref);
            CREATE INDEX shipments ON entries(sku);
        ''')
        if indexed:
            sql('CREATE INDEX customer_history ON archive(client,id,qty,total)')
        db.executemany('INSERT INTO stock VALUES(?,?,?)',
                       ((i, 10000, 100+i) for i in range(1, SKUS+1)))
        db.executemany('INSERT INTO accounts VALUES(?,0)', ((i,) for i in range(1, 513)))
        if rollup:
            # Reserve one leaf before sizing. L27 freezes the settled archive
            # and stores a per-client summary in the same SQLite snapshot.
            sql('CREATE TABLE settled(client INTEGER PRIMARY KEY, invoices INTEGER, '
                'units INTEGER, cents INTEGER)')
        db.commit()
        i = 0
        while True:
            missing = target-sql('PRAGMA page_count').fetchone()[0]
            if missing <= 0:
                break
            # Four documents fit in a leaf. Leave space for interior pages.
            count = max(1, (missing-16)*4)
            if indexed:
                # Limit WAL growth and leave room for index splits.
                count = min(count, 4096)
            db.executemany('INSERT INTO archive VALUES(?,?,?,?,?,?)',
                           (historical(n) for n in range(i+1, i+1+count)))
            i += count
            db.commit()
        if rollup:
            sql('INSERT INTO settled SELECT client,count(*),sum(qty),sum(total) '
                'FROM archive INDEXED BY customer_history GROUP BY client')
            for table in ('archive', 'settled'):
                for action in ('INSERT', 'UPDATE', 'DELETE'):
                    sql(f'CREATE TRIGGER freeze_{table}_{action} BEFORE {action} ON {table} '
                        "BEGIN SELECT RAISE(ABORT,'immutable history'); END")
            db.commit()
        if missing or sql('PRAGMA freelist_count').fetchone() != (0,):
            raise RuntimeError('unexpected archive layout')
        if sql('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() != (0, 0, 0):
            raise RuntimeError('archive checkpoint failed')
    finally:
        db.close()
    if path.stat().st_size != mib*1048576:
        raise RuntimeError('wrong database size')
    return i


def create(image, database=None):
    """Initialize an exclusive new image. Install data before the generation-zero bank."""
    header = bytearray(META)
    header[:12] = MAGIC
    with image.open('xb') as dest:
        dest.truncate(SIZE)
        if database is not None:
            with database.open('rb') as source:
                size = os.fstat(source.fileno()).st_size
                if not size or size > PAGE*PAGES or size % PAGE:
                    raise ValueError('invalid database length')
                struct.pack_into('<64sII', header, 64, b'trade.db', size, 0o600)
                for page in range(size//PAGE):
                    data = source.read(PAGE)
                    if len(data) != PAGE:
                        raise ValueError('short database read')
                    dest.seek(2*(META+PAGE*page))
                    dest.write(data)
                    header[MAP+page] = 1
            dest.flush()
            os.fsync(dest.fileno())
        struct.pack_into('<I', header, META-4, zlib.crc32(header[:-4]))
        dest.seek(0)
        dest.write(header)
        dest.flush()
        os.fsync(dest.fileno())


def inspect(image):
    """Return file contents from the highest valid bank, never writing untrusted names."""
    with image.open('rb') as src:
        if os.fstat(src.fileno()).st_size != SIZE:
            raise ValueError('wrong L22 geometry')
        banks = []
        for parity in range(2):
            bank = src.read(META)
            if len(bank) != META:
                raise ValueError('short bank')
            generation, = struct.unpack_from('<I', bank, 12)
            if (not bank.startswith(MAGIC) or generation % 2 != parity or
                    bank[-4:] != struct.pack('<I', zlib.crc32(bank[:-4])) or
                    max(bank[MAP:MAP+PAGES*SLOTS]) > 2):
                continue
            directory = {}
            for slot in range(SLOTS):
                raw, size, mode = struct.unpack_from('<64sII', bank, 64+128*slot)
                name = os.fsdecode(raw.split(b'\0')[0])
                if (raw[-1] or name in directory or name in ('.', '..') or '/' in name
                        or size > PAGE*PAGES or mode > 0o777):
                    break
                if name:
                    directory[name] = slot, size
            else:
                banks.append((generation, bank, directory))
        if not banks:
            raise ValueError('no valid L22 bank')
        generation, bank, directory = max(banks)
        files = {}
        for name, (slot, size) in directory.items():
            data = bytearray(size)
            for pos in range(0, size, PAGE):
                page = slot*PAGES+pos//PAGE
                copy = bank[MAP+page]
                if copy:
                    src.seek(2*META+(2*page+copy-1)*PAGE)
                    view = memoryview(data)[pos:pos+PAGE]
                    if src.readinto(view) != len(view):
                        raise ValueError('short volume read')
            files[name] = bytes(data)
        return generation, files


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'inspect'))
    parser.add_argument('image', type=Path)
    parser.add_argument('--mib', type=int, choices=(64, 128))
    args = parser.parse_args()
    if args.action == 'create':
        if not args.mib:
            parser.error('create requires --mib')
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp)/'trade.db'
            print('settled invoices', seed(db, args.mib))
            create(args.image, db)
    revision, items = inspect(args.image)
    print('generation', revision)
    for key, value in sorted(items.items()):
        print(ascii(key), len(value), hashlib.sha256(value).hexdigest())
