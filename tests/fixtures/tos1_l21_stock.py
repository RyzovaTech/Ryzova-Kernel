# SPDX-License-Identifier: GPL-3.0-only
"""Inventory and order fulfilment on a private SQLite store. Whole units and cents."""
import os
import sys

ROWS = 16384
USAGE = ('init | receive ORDER SKU QTY | ship ORDER SKU QTY | dispatch ORDER | '
         'show SKU | history SKU | reorder | audit | writers | crash | cut | recover')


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


def connect(path, fresh=False, report=False):
    import sqlite3
    flags = 'mode=ro&immutable=1' if report else 'mode=rw&vfs=unix'
    if fresh:
        with open(path, 'xb'):
            pass
    db = sqlite3.connect(uri(path)+'?'+flags, uri=True, timeout=0, isolation_level=None)
    sql = db.execute
    sql('PRAGMA temp_store=MEMORY')
    if not report:
        sql('PRAGMA synchronous=FULL')
        require(sql('PRAGMA synchronous').fetchone() == (2,), 'sync unavailable')
        if fresh:
            sql('PRAGMA page_size=4096')
        require(sql('PRAGMA journal_mode'+('=WAL' if fresh else '')).fetchone() == ('wal',),
                'expected WAL')
        sql('PRAGMA wal_autocheckpoint=0')
    return db


def initialize(db):
    db.executescript('''
        BEGIN IMMEDIATE;
        CREATE TABLE stock(sku INTEGER PRIMARY KEY, qty INTEGER NOT NULL
            CHECK(qty BETWEEN 0 AND 1000000000), cents INTEGER NOT NULL, detail BLOB NOT NULL);
        CREATE TABLE moves(seq INTEGER PRIMARY KEY, ticket TEXT NOT NULL, line INTEGER NOT NULL,
            sku INTEGER NOT NULL, delta INTEGER NOT NULL, UNIQUE(ticket,line));
        CREATE INDEX by_sku ON moves(sku,seq);
        WITH RECURSIVE products(i) AS
            (VALUES(1) UNION ALL SELECT i+1 FROM products WHERE i<16384)
            INSERT INTO stock SELECT i,100,100+i%5000,zeroblob(600) FROM products;
        COMMIT;
    ''')


def number(value, limit):
    require(1 <= len(value) <= 10 and value.isascii() and value.isdecimal()
            and 1 <= int(value) <= limit, 'invalid positive integer')
    return int(value)


def dispatch(csv):
    rows = []
    with open(csv, 'rb') as source:
        while True:
            raw = source.readline(65)
            if not raw:
                break
            require(len(raw) <= 64 and len(rows) < 256, 'order too large')
            sku, qty = raw.decode('ascii').rstrip('\r\n').split(',')
            rows.append((number(sku, ROWS), -number(qty, 1000000)))
    require(rows, 'empty dispatch')
    return rows


def post(db, ticket, rows):
    require(0 < len(ticket) <= 32 and ticket.isascii() and
            all(c.isalnum() or c in '-_' for c in ticket), 'bad ticket')
    sql = db.execute
    sql('BEGIN IMMEDIATE')
    try:
        prior = sql('SELECT sku,delta FROM moves WHERE ticket=? ORDER BY line', (ticket,)).fetchall()
        if prior:
            require(prior == rows, 'ticket conflict')
            sql('ROLLBACK')
            return 'replay'
        for line, (sku, delta) in enumerate(rows, 1):
            changed = sql('UPDATE stock SET qty=qty+? WHERE sku=? AND qty+? BETWEEN 0 AND 1000000000',
                          (delta, sku, delta))
            require(changed.rowcount == 1, 'insufficient stock or invalid quantity')
            sql('INSERT INTO moves(ticket,line,sku,delta) VALUES(?,?,?,?)',
                (ticket, line, sku, delta))
        sql('COMMIT')
        return 'posted'
    except Exception:
        if db.in_transaction:
            sql('ROLLBACK')
        raise


def audit(db):
    sql = db.execute
    require(sql('PRAGMA integrity_check').fetchall() == [('ok',)], 'integrity check failed')
    require(sql('SELECT count(*),min(sku),max(sku) FROM stock').fetchone() ==
            (ROWS, 1, ROWS), 'catalogue mismatch')
    require(not sql('SELECT sku FROM moves WHERE sku NOT BETWEEN 1 AND ?', (ROWS,)).fetchone(),
            'unknown SKU')
    require(not sql('SELECT sku FROM stock WHERE qty != 100 + '
                    'coalesce((SELECT sum(delta) FROM moves WHERE sku=stock.sku),0) '
                    'OR cents!=100+sku%5000 OR length(detail)!=600 LIMIT 1').fetchone(),
            'inventory mismatch')
    total, cents = sql('SELECT sum(qty),sum(qty*cents) FROM stock').fetchone()
    print('audit ok skus', ROWS, 'units', total, 'value_cents', cents)


def send(fd):
    require(os.write(fd, b'x') == 1, 'pipe failure')


def wait(fd):
    require(os.read(fd, 1) == b'x', 'writer disconnected')


def contention(db):
    import sqlite3
    try:
        db.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as exc:
        require(exc.sqlite_errorcode == sqlite3.SQLITE_BUSY, 'unexpected lock error')
        return
    raise RuntimeError('two simultaneous writers')


def writers(path, action):
    # Fork without SQLite descriptors. Both connections take turns holding
    # the write lock. Never blindly retry an ambiguous COMMIT.
    start, parent = os.pipe()
    ready, child = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(parent)
        os.close(ready)
        wait(start)
        db = connect(path)
        contention(db)
        send(child)
        wait(start)
        db.execute('BEGIN IMMEDIATE')
        send(child)
        wait(start)
        require(db.execute('SELECT qty FROM stock WHERE sku=1').fetchone() == (115,),
                'lost first writer')
        db.execute('UPDATE stock SET qty=qty-7 WHERE sku=1')
        db.execute("INSERT INTO moves(ticket,line,sku,delta) VALUES('ship-1',1,1,-7)")
        db.execute('COMMIT')
        db.close()
        os._exit(0)
    os.close(start)
    os.close(child)
    db = connect(path)
    sql = db.execute
    require(sql('SELECT count(*) FROM moves').fetchone() == (0,), 'expected fresh store')
    sql('BEGIN IMMEDIATE')
    sql('UPDATE stock SET qty=qty+15 WHERE sku=1')
    sql("INSERT INTO moves(ticket,line,sku,delta) VALUES('in-1',1,1,15)")
    send(parent)
    wait(ready)
    sql('COMMIT')
    send(parent)
    wait(ready)
    contention(db)
    send(parent)
    require(os.waitpid(pid, 0) == (pid, 0), 'second writer failed')
    os.close(parent)
    os.close(ready)
    require(sql('SELECT qty FROM stock WHERE sku=1').fetchone() == (108,), 'lost update')
    print('writers 2 busy 2 commits 2 sku 1 qty 108', flush=True)
    if action == 'writers':
        return db
    # Preserve real uncommitted frames across the cut, even on the COW volume.
    before = os.stat(path+'-wal').st_size
    sql('PRAGMA cache_size=4')
    sql('BEGIN IMMEDIATE')
    sql('UPDATE stock SET qty=0 WHERE sku<=1024')
    require(os.stat(path+'-wal').st_size > before+65536, 'no WAL spill')
    barrier(path+'-wal')
    barrier(os.path.dirname(path))
    print('L21_CUT_READY', flush=True)
    if action == 'crash':
        os._exit(17)
    while True:  # External QEMU harness cuts power on the marker.
        pass


def run(path, args, csv=None):
    if not args or args == ['help']:
        print(USAGE)
        return
    cmd, *params = args
    argc = dict(init=0, receive=3, ship=3, dispatch=1, show=1, history=1,
                reorder=0, audit=0, writers=0, crash=0, cut=0, recover=0)
    require(argc.get(cmd) == len(params), USAGE)
    absent(path+'-shm')
    absent(path+'-journal')
    if cmd == 'recover':
        require(os.stat(path+'-wal').st_size > 32, 'missing WAL')
    else:
        absent(path+'-wal')
    report = cmd in ('show', 'history', 'reorder', 'audit')
    if not report:
        barrier(os.path.dirname(path))
    if cmd in ('writers', 'crash', 'cut'):
        db = writers(path, cmd)
    else:
        db = connect(path, cmd == 'init', report)
    result = cmd
    try:
        sql = db.execute
        if cmd == 'init':
            initialize(db)
        elif cmd in ('ship', 'receive', 'dispatch'):
            if cmd == 'dispatch':
                rows = dispatch(csv)
            else:
                units = number(params[2], 1000000)
                rows = [(number(params[1], ROWS), units if cmd == 'receive' else -units)]
            result += ' '+params[0]+' '+post(db, params[0], rows)
        elif cmd in ('show', 'history'):
            sku = number(params[0], ROWS)
            qty, cents = sql('SELECT qty,cents FROM stock WHERE sku=?', (sku,)).fetchone()
            print('sku', sku, 'qty', qty, 'unit_cents', cents)
            if cmd == 'history':
                print('seq,ticket,line,delta')
                for row in sql('SELECT seq,ticket,line,delta FROM moves WHERE sku=? '
                               'ORDER BY seq DESC LIMIT 20', (sku,)):
                    print(*row, sep=',')
        elif cmd == 'reorder':
            print('sku,qty,replenish')
            for row in sql('SELECT sku,qty,100-qty FROM stock WHERE qty<25 ORDER BY qty,sku LIMIT 100'):
                print(*row, sep=',')
        elif cmd in ('audit', 'recover'):
            if cmd == 'recover':
                require(sql('SELECT ticket,sku,delta FROM moves ORDER BY seq LIMIT 3').fetchall() ==
                        [('in-1', 1, 15), ('ship-1', 1, -7)], 'missing committed order')
            audit(db)
        if report:
            return
        revision = sql('SELECT count(*) FROM moves').fetchone()[0]
        require(sql('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0), 'checkpoint')
    finally:
        db.close()
    absent(path+'-wal')
    barrier(path)
    barrier(os.path.dirname(path))
    print(result, 'lines', revision, 'bytes', os.stat(path).st_size)


if __name__ == '__main__':
    import importlib.util
    library, database, csv_path, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, csv_path)
