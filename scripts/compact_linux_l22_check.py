# SPDX-License-Identifier: GPL-3.0-only
"""Check offline copies of the interrupted and restarted L22 test disks."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile

from compact_linux_l22 import ORDERS, WORKERS, validate, wal_layout
from compact_linux_l22_store import inspect


def check(results, cut, after, mib):
    reference, = [w for w in results['workloads'] if w['mib'] == mib]
    crash, imported = reference['jobs'][:2]
    before, files = inspect(cut)
    if set(files) != {'trade.db', 'trade.db-wal'}:
        raise ValueError('expected the database and hot WAL only')
    wal = files['trade.db-wal']
    layout = wal_layout(wal)
    if (len(files['trade.db']) != mib*1048576 or layout != crash['wal']
            or hashlib.sha256(files['trade.db']).hexdigest() != crash['sha256']):
        raise ValueError('wrong seed or unexpected spill')
    # Replay a private copy with the system SQLite. Never attach the original.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)/'trade.db'
        path.write_bytes(files.pop('trade.db'))
        path.with_name('trade.db-wal').write_bytes(wal)
        db = sqlite3.connect(path)
        try:
            if db.execute('SELECT count(*) FROM entries').fetchone() != (3,):
                raise ValueError('unexpected committed count')
            if db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() != (0, 0, 0):
                raise ValueError('WAL replay failed')
        finally:
            db.close()
        validate(path, WORKERS, reference['invoices'])
        end, files = inspect(after)
        if end <= before or set(files) != {'trade.db'}:
            raise ValueError('missing publication or lingering sidecar')
        raw = files['trade.db']
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) != mib*1048576 or digest != imported['sha256']:
            raise ValueError('native import differs from the Linux reference')
        path.write_bytes(raw)
        validate(path, WORKERS+ORDERS, reference['invoices'])
    return dict(mib=mib, generations=[before, end], wal=layout,
                wal_sha256=hashlib.sha256(wal).hexdigest(), database_sha256=digest,
                invoices=reference['invoices'], recovered=len(WORKERS),
                entries=len(WORKERS+ORDERS), integrity_check='ok')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('cut', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--mib', type=int, choices=(64, 128), required=True)
    args = parser.parse_args()
    result = check(json.loads(args.results.read_text()), args.cut, args.after, args.mib)
    print(json.dumps(result, indent=2))
