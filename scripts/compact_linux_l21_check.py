# SPDX-License-Identifier: GPL-3.0-only
"""Verify two offline L21 images against the identical-ELF Linux run."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile

from compact_linux_l21 import frames, validate
from compact_linux_volume import inspect

WRITERS = [('in-1', 1, 1, 15), ('ship-1', 1, 1, -7)]
DISPATCH = [('order-2', 1, 1, -90), ('order-2', 2, 2, -80), ('order-2', 3, 16384, -4)]


def check(results, cut, final):
    reference = {j['command']: j for j in json.loads(results.read_text())['jobs']}
    before, hot = inspect(cut)
    after, clean = inspect(final)
    # The optional freestanding probe leaves one sentinel in the same store.
    if 'test' in hot and (hot.pop('test') != b'ok' or clean.pop('test', None) != b'ok'):
        raise ValueError('unrelated file changed')
    if (set(hot) != {'stock.db', 'stock.db-wal'} or set(clean) != {'stock.db'}
            or after <= before or frames(hot['stock.db-wal']) != reference['crash']['wal']):
        raise ValueError('unexpected generations, sidecars or WAL')
    validate(hot['stock.db'], [])
    # Work on a copy only. System SQLite must independently recover the
    # same two orders, excluding the uncommitted transaction.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'stock.db'
        for name, data in hot.items():
            (Path(tmp)/name).write_bytes(data)
        db = sqlite3.connect(path)
        try:
            if db.execute('SELECT ticket,line,sku,delta FROM moves ORDER BY seq').fetchall() != WRITERS:
                raise ValueError('recovered orders differ')
            if db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() != (0, 0, 0):
                raise ValueError('independent recovery failed')
        finally:
            db.close()
        recovered = path.read_bytes()
    validate(recovered, WRITERS)
    validate(clean['stock.db'], WRITERS+DISPATCH)
    hashes = {}
    for action, raw in [('crash', hot['stock.db']), ('recover', recovered),
                        ('audit', clean['stock.db'])]:
        hashes[action] = hashlib.sha256(raw).hexdigest()
        if hashes[action] != reference[action]['database']:
            raise ValueError(action+' differs from Linux')
    return dict(cut_generation=before, final_generation=after,
                wal=frames(hot['stock.db-wal']), database_sha256=hashes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('cut', type=Path)
    parser.add_argument('final', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.results, args.cut, args.final), indent=2))
