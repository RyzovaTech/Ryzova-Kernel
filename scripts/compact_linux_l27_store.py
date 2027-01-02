# SPDX-License-Identifier: GPL-3.0-only
"""Provision a fresh v7 test disk or verify a stopped volume."""
import argparse
from pathlib import Path
import tempfile

from compact_linux_l22_store import PAGE, populate
import compact_linux_l23_store as packed

V7 = packed.Layout(b'RYZ-L27-VOL7', 327680, 9216*1048576//PAGE, wide=True)


def create(image, database=None):
    packed.create(image, database, layout=V7)


def inspect(image, database=None):
    return packed.inspect(image, database, layout=V7)


def seed(path):
    return populate(path, 8192, indexed=True, rollup=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'inspect'))
    parser.add_argument('image', type=Path)
    parser.add_argument('--export', type=Path)
    args = parser.parse_args()
    if args.action == 'create':
        if args.export:
            parser.error('export is for inspect only')
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp)/'trade.db'
            print('settled invoices', seed(db))
            create(args.image, db)
    gen, files = inspect(args.image, args.export)
    print('generation', gen)
    for key, (length, sha) in files.items():
        print(ascii(key), length, sha)
