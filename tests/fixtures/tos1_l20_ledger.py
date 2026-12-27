# SPDX-License-Identifier: GPL-3.0-only
"""Terminal account ledger. Integer units. One cooperating launcher per store."""
import os
import sys

ROWS = 8192
USAGE = ('init | readers | recover | transfer FROM TO UNITS | batch | '
         'show ID | history ID | report | audit')


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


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


def uri(path):
    return 'file:' + path.replace('%', '%25').replace('?', '%3F').replace('#', '%23')


def connect(path, full, fresh=False, reader=False):
    import sqlite3
    if fresh:
        with open(path, 'xb'):
            pass
    db = sqlite3.connect(uri(path)+'?mode=rw&vfs=unix', uri=True,
                         isolation_level=None, timeout=0)
    sql = db.execute
    require(sql('PRAGMA locking_mode').fetchone() == ('normal',), 'lock mode')
    sql('PRAGMA synchronous=' + ('FULL' if full else 'OFF'))
    require(sql('PRAGMA synchronous').fetchone() == (2 if full else 0,), 'sync mode')
    sql('PRAGMA temp_store=MEMORY')
    if fresh:
        sql('PRAGMA page_size=4096')
    require(sql('PRAGMA journal_mode' + ('=WAL' if fresh else '')).fetchone() == ('wal',), 'WAL')
    sql('PRAGMA wal_autocheckpoint=0')
    if reader:
        sql('PRAGMA query_only=ON')
        sql('BEGIN')
    return db


def initialize(db):
    sql = db.execute
    sql('BEGIN IMMEDIATE')
    sql('CREATE TABLE accounts(id INTEGER PRIMARY KEY, balance INTEGER NOT NULL '
        'CHECK(balance>=0), profile BLOB NOT NULL)')
    sql('CREATE TABLE moves(seq INTEGER PRIMARY KEY, src INTEGER NOT NULL, '
        'dst INTEGER NOT NULL, units INTEGER NOT NULL CHECK(units>0 AND src<>dst))')
    sql('CREATE INDEX outgoing ON moves(src, seq)')
    sql('CREATE INDEX incoming ON moves(dst, seq)')
    sql('WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<?) '
        'INSERT INTO accounts SELECT i,100000+i,zeroblob(320) FROM ids', (ROWS,))
    sql('COMMIT')


def post(db, items):
    sql = db.execute
    sql('BEGIN IMMEDIATE')
    try:
        for src, dst, units in items:
            require(1 <= src <= ROWS and 1 <= dst <= ROWS and src != dst, 'invalid accounts')
            require(1 <= units <= 1000000000, 'invalid units')
            require(sql('UPDATE accounts SET balance=balance-? WHERE id=? AND balance>=?',
                        (units, src, units)).rowcount == 1, 'insufficient funds or missing source')
            require(sql('UPDATE accounts SET balance=balance+? WHERE id=?',
                        (units, dst)).rowcount == 1, 'missing destination')
            sql('INSERT INTO moves(src,dst,units) VALUES(?,?,?)', (src, dst, units))
        sql('COMMIT')
    except Exception:
        if db.in_transaction:
            sql('ROLLBACK')
        raise


def snapshot(db):
    return db.execute('SELECT coalesce(max(seq),0),'
                      '(SELECT balance FROM accounts WHERE id=1) FROM moves').fetchone()


def signal_peer(fd):
    require(os.write(fd, b'x') == 1, 'short pipe write')


def wait_peer(fd):
    require(os.read(fd, 1) == b'x', 'unexpected pipe EOF')


def reader_process(path, full, expected, start, ready):
    wait_peer(start)
    reader = connect(path, full, reader=True)
    require(snapshot(reader) == expected, 'initial snapshot')
    signal_peer(ready)
    wait_peer(start)
    require(snapshot(reader) == expected, 'snapshot moved after commit')
    reader.close()
    os._exit(0)


def wal_digest(path):
    import _sha2
    checksum = _sha2.sha256()
    with open(path+'-wal', 'rb') as f:
        while True:
            block = f.read(32768)
            if not block:
                return checksum.digest()
            checksum.update(block)


def overlap(path, full):
    # Fork both readers before opening any SQLite connection. No inherited
    # database descriptors. Pipes order the pins, commits and checkpoints.
    pipes = [(os.pipe(), os.pipe()) for _ in range(2)]
    peers = []
    for i, expected in enumerate(((0, 100001), (1, 99984))):
        (start, send), (ready, reply) = pipes[i]
        pid = os.fork()
        if not pid:
            for pair in pipes:
                for pipe in pair:
                    for fd in pipe:
                        if fd not in (start, reply):
                            os.close(fd)
            reader_process(path, full, expected, start, reply)
        peers.append((pid, send, ready))
    for (start, _), (_, reply) in pipes:
        os.close(start)
        os.close(reply)
    writer = connect(path, full)
    require(snapshot(writer) == (0, 100001), 'expected fresh ledger')
    for (_, send, ready), (dst, units) in zip(peers, ((ROWS, 17), (2, 23))):
        signal_peer(send)
        wait_peer(ready)
        post(writer, [(1, dst, units)])
    require(snapshot(writer) == (2, 99961), 'writer revision')
    progress = []
    for pid, send, ready in peers:
        busy, frames, copied = writer.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        require(busy == 1 and frames > copied, 'checkpoint passed a reader')
        progress.append(copied)
        signal_peer(send)
        require(os.waitpid(pid, 0) == (pid, 0), 'reader failed')
        os.close(send)
        os.close(ready)
    require(progress[0] == 0 and progress[1] > 0, 'checkpoint did not advance')
    # Detect a missing or torn WAL before SQLite can checkpoint its last
    # readable prefix. Only publish the recovery receipt after both commits.
    if full:
        barrier(path+'-wal')
    with open(path+'.pending', 'xb') as receipt:
        receipt.write(wal_digest(path))
        receipt.flush()
        if full:
            os.fsync(receipt.fileno())
    if full:
        barrier(os.path.dirname(path))
    print('snapshots 0=100001 1=99984 2=99961 frames', frames,
          'checkpointed', *progress, flush=True)
    # Leave the last connection open so no automatic checkpoint runs.
    os._exit(0)


def audit(db):
    sql = db.execute
    require(sql('PRAGMA integrity_check').fetchall() == [('ok',)], 'integrity')
    require(sql('SELECT count(*),min(id),max(id),sum(balance) FROM accounts').fetchone() ==
            (ROWS, 1, ROWS, ROWS*100000 + ROWS*(ROWS+1)//2), 'account totals')
    require(sql('SELECT count(*) FROM moves WHERE src NOT BETWEEN 1 AND ? '
                'OR dst NOT BETWEEN 1 AND ?', (ROWS, ROWS)).fetchone() == (0,), 'bad reference')
    require(sql('WITH changes(id,n) AS (SELECT src,-units FROM moves UNION ALL '
                'SELECT dst,units FROM moves), totals AS (SELECT id,sum(n) n FROM changes GROUP BY id) '
                'SELECT count(*) FROM accounts LEFT JOIN totals USING(id) '
                'WHERE balance IS NOT (100000+id+coalesce(n,0)) OR profile IS NOT zeroblob(320)'
                ).fetchone() == (0,), 'ledger mismatch')
    print('verified accounts', ROWS, 'revision', snapshot(db)[0])


def lookup(db, cmd, args):
    sql = db.execute
    if cmd == 'audit':
        audit(db)
    elif cmd == 'report':
        print('group,accounts,balance')
        for row in sql('SELECT id%16,count(*),sum(balance) FROM accounts GROUP BY id%16 ORDER BY 1'):
            print(*row, sep=',')
    else:
        key, = args
        require(1 <= key <= ROWS, 'invalid account')
        balance, = sql('SELECT balance FROM accounts WHERE id=?', (key,)).fetchone()
        print('account', key, 'balance', balance)
        if cmd == 'history':
            print('revision,from,to,units')
            for row in sql('SELECT * FROM moves WHERE src=? OR dst=? ORDER BY seq DESC LIMIT 20',
                           (key, key)):
                print(*row, sep=',')


def numbers(values):
    require(all(s.isascii() and s.isdecimal() and len(s) <= 10 for s in values), USAGE)
    return tuple(map(int, values))


def batch(path):
    # Strict decimal CSV, no header. Bound both line length and transaction size.
    with open(path+'.csv', 'rb') as src:
        for i in range(257):
            line = src.readline(64)
            if not line:
                require(i > 0, 'empty batch')
                return
            require(i < 256 and len(line) < 64, 'batch limit exceeded')
            fields = line.decode('ascii').rstrip('\r\n').split(',')
            require(len(fields) == 3, 'expected source,destination,units')
            yield numbers(fields)


def run(path, policy, argv):
    import sqlite3
    require(policy in ('full', 'reboot'), 'unknown policy')
    full = policy == 'full'
    if not argv or argv == ['help']:
        print(USAGE)
        return
    cmd = argv[0]
    argc = {'init': 0, 'readers': 0, 'recover': 0, 'transfer': 3, 'batch': 0,
            'show': 1, 'history': 1, 'report': 0, 'audit': 0}
    require(argc.get(cmd) == len(argv)-1, USAGE)
    args = numbers(argv[1:])
    absent(path+'-shm')
    absent(path+'-journal')
    if cmd == 'recover':
        require(os.stat(path+'-wal').st_size > 32, 'missing WAL frames')
        with open(path+'.pending', 'rb') as receipt:
            require(receipt.read(33) == wal_digest(path), 'WAL digest mismatch')
    else:
        absent(path+'.pending')
        absent(path+'-wal')
    if cmd in ('report', 'audit', 'show', 'history'):
        db = sqlite3.connect(uri(path)+'?immutable=1&mode=ro', uri=True)
        try:
            lookup(db, cmd, args)
        finally:
            db.close()
        return
    if full:
        barrier(os.path.dirname(path))
    if cmd == 'readers':
        overlap(path, full)
    db = connect(path, full, fresh=cmd == 'init')
    try:
        if cmd == 'init':
            initialize(db)
        elif cmd == 'transfer':
            post(db, [args])
        elif cmd == 'batch':
            post(db, batch(path))
        else:
            require(snapshot(db) == (2, 99961), 'missing commit')
            audit(db)
        revision = snapshot(db)[0]
        require(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0), 'checkpoint')
    finally:
        db.close()
    absent(path+'-wal')
    if full:
        barrier(path)
    if cmd == 'recover':
        os.unlink(path+'.pending')
    if full:
        barrier(os.path.dirname(path))
    print(cmd, 'revision', revision, 'bytes', os.stat(path).st_size)


if __name__ == '__main__':
    import importlib.util
    library, database, policy, *args = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, policy, args)
