# SPDX-License-Identifier: GPL-3.0-only
"""Single-client WAL on a launcher-locked store. No automatic durability downgrade."""
import os
import sys

ROWS = 4096


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def barrier(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    raise FileExistsError(path)


def clean(path):
    # Refuse to ignore a journal or an unreadable/oversized sidecar.
    for suffix in ('-wal', '-shm', '-journal'):
        absent(path + suffix)


def uri(path):
    return 'file:' + path.replace('%', '%25').replace('?', '%3F').replace('#', '%23')


def connect(path, full, fresh=False):
    import sqlite3
    if full:
        # Refuse unsupported filesystems before creating a database.
        barrier(os.path.dirname(path))
    if fresh:
        clean(path)
        with open(path, 'xb'):
            pass
    db = sqlite3.connect(uri(path) + '?mode=rw&vfs=unix', uri=True,
                         isolation_level=None, timeout=0)
    sql = db.execute
    require(sql('PRAGMA locking_mode=EXCLUSIVE').fetchone() == ('exclusive',), 'lock mode')
    sql('PRAGMA synchronous=' + ('FULL' if full else 'OFF'))
    require(sql('PRAGMA synchronous').fetchone() == (2 if full else 0,), 'sync mode')
    if fresh:
        sql('PRAGMA page_size=1024')
    require(sql('PRAGMA journal_mode' + ('=WAL' if fresh else '')).fetchone() == ('wal',), 'WAL')
    sql('PRAGMA wal_autocheckpoint=0')
    return db


def write(path, full):
    db = connect(path, full, True)
    sql = db.execute
    sql('BEGIN IMMEDIATE')
    sql('CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER, note BLOB)')
    sql('WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?) '
        'INSERT INTO orders SELECT i,3*i,zeroblob(48) FROM seq', (ROWS,))
    sql('COMMIT')
    sql('BEGIN IMMEDIATE')
    sql('UPDATE orders SET amount=amount+7 WHERE id=1')
    sql('COMMIT')
    wal = path + '-wal'
    if full:
        barrier(wal)
        barrier(os.path.dirname(path))
    size = os.stat(wal).st_size
    require(size > 65536, 'WAL shape')
    absent(path + '-shm')
    sql('PRAGMA cache_size=3')
    sql('BEGIN IMMEDIATE')
    sql('UPDATE orders SET amount=0')
    require(os.stat(wal).st_size > size, 'no spill')
    print('WAL committed 2 transactions, spilled uncommitted frames', flush=True)
    os._exit(17)


def recover(path, full):
    require(os.stat(path + '-wal').st_size > 65536, 'missing WAL')
    db = connect(path, full)
    sql = db.execute
    check_rows(db)
    require(sql('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0), 'checkpoint')
    db.close()
    if full:
        barrier(path)
        barrier(os.path.dirname(path))
    clean(path)
    print('WAL recovered', ROWS, 'rows, checkpoint complete')


def check_rows(db):
    sql = db.execute
    require(sql('PRAGMA integrity_check').fetchall() == [('ok',)], 'integrity')
    require(sql('SELECT count(*),min(id),max(id) FROM orders').fetchone() == (ROWS, 1, ROWS),
            'row set')
    require(sql('SELECT count(*) FROM orders WHERE amount IS NOT (3*id+7*(id=1)) '
                'OR note IS NOT zeroblob(48)').fetchone() == (0,), 'unexpected row')


def snapshot(path, full, restore):
    """Publish a checksummed archive or restore it to an absent database."""
    import _sha2
    import sqlite3
    directory = os.path.dirname(path)
    archive = path + '.backup'
    target = path if restore else archive
    staging = target + '.partial'
    clean(path)
    absent(target)
    if full:
        barrier(directory)
    # Reserve 32 bytes at the start of the archive for the SHA-256.
    # Neither command overwrites a previous snapshot or partial attempt.
    with open(archive if restore else path, 'rb') as src, open(staging, 'xb') as dst:
        if restore:
            expected = src.read(32)
        else:
            dst.write(bytes(32))
        checksum = _sha2.sha256()
        while True:
            data = src.read(16384)
            if not data:
                break
            checksum.update(data)
            require(dst.write(data) == len(data), 'short write')
        if restore:
            require(checksum.digest() == expected, 'snapshot digest mismatch')
        else:
            dst.seek(0)
            require(dst.write(checksum.digest()) == 32, 'short digest')
        dst.flush()
        if full:
            os.fsync(dst.fileno())
    db = sqlite3.connect(uri(staging if restore else path) + '?mode=ro&immutable=1', uri=True)
    try:
        check_rows(db)
    finally:
        db.close()
    os.rename(staging, target)
    if full:
        barrier(directory)
    print('restored' if restore else 'snapshot', checksum.hexdigest())


def report(path, batch):
    import sqlite3
    clean(path)
    db = sqlite3.connect(uri(path) + '?mode=ro&immutable=1', uri=True)
    if batch:
        values = db.execute('SELECT id%16,sum(amount) FROM orders GROUP BY id%16')
        totals = dict(values)
    else:
        totals = {}
        for key, amount in db.execute('SELECT id%16,amount FROM orders'):
            totals[key] = totals.get(key, 0) + amount
    db.close()
    require(sorted(totals) == list(range(16)), 'groups')
    print('totals', *(totals[i] for i in range(16)))


def run(action, path, policy):
    require(policy in ('full', 'reboot'), 'unknown durability policy')
    full = policy == 'full'
    if action == 'write':
        pid = os.fork()
        if not pid:
            write(path, full)
        require(os.waitpid(pid, 0) == (pid, 17 << 8), 'interrupted writer')
        print('WAL writer exited 17', policy)
    elif action == 'recover':
        recover(path, full)
    elif action in ('snapshot', 'restore'):
        snapshot(path, full, action == 'restore')
    elif action in ('report', 'reference'):
        report(path, action == 'report')
    else:
        raise ValueError('unknown command')


if __name__ == '__main__':
    import importlib.util
    action, library, database, policy = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(action, database, policy)
