# SPDX-License-Identifier: GPL-3.0-only
"""Wholesale fulfilment, accounts receivable and settled invoice reports."""
import os
import sys

USAGE = ('sell REF ACCOUNT SKU QTY | pay REF ACCOUNT CENTS | import | serial | '
         'status | statement ACCOUNT | report | writers | crash | cut')
READ = ('report', 'statement')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def number(text, limit):
    require(0 < len(text) <= 10 and text.isascii() and text.isdecimal()
            and 0 < int(text) <= limit, 'invalid positive integer')
    return int(text)


def reference(text):
    require(0 < len(text) <= 32 and text.isascii() and
            all(c.isalnum() or c in '-_' for c in text), 'invalid reference')
    return text


def order(fields):
    ref, client, sku, qty = fields
    return reference(ref), number(client, 512), number(sku, 4096), number(qty, 10000)


def batch(path):
    rows = []
    with open(path, 'rb') as src:
        while True:
            line = src.readline(97)
            if not line:
                break
            require(len(line) <= 96 and len(rows) < 256, 'CSV limit')
            rows.append(order(line.decode('ascii').rstrip('\r\n').split(',')))
    require(rows, 'empty order file')
    return rows


def exists(path):
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def connect(path, read=False, recovering=False):
    import sqlite3
    uri = 'file:'+path.replace('%', '%25').replace('?', '%3F').replace('#', '%23')
    flags = 'mode=ro&immutable=1' if read else 'mode=rw&vfs=unix'
    db = sqlite3.connect(uri+'?'+flags, uri=True, timeout=0, isolation_level=None)
    try:
        if recovering:
            # Preserve the WAL on a failed identity or consistency check.
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
        sql = db.execute
        sql('PRAGMA temp_store=MEMORY')
        if not read:
            sql('PRAGMA synchronous=FULL')
            require(sql('PRAGMA synchronous').fetchone() == (2,), 'FULL sync required')
            require(sql('PRAGMA journal_mode').fetchone() == ('wal',), 'WAL required')
            sql('PRAGMA wal_autocheckpoint=0')
        require(sql('PRAGMA application_id').fetchone() == (0x52595A22,) and
                sql('PRAGMA page_size').fetchone() == (32768,), 'unknown database')
        return db
    except Exception:
        db.close()
        raise


def checkpoint(db):
    require(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0),
            'checkpoint busy')


def reconcile(db):
    sql = db.execute
    require(sql('SELECT count(*) FROM accounts').fetchone() == (512,) and
            sql('SELECT count(*) FROM stock').fetchone() == (4096,), 'catalogue size')
    require(not sql('SELECT 1 FROM accounts a WHERE due != '
                    'coalesce((SELECT sum(amount) FROM entries WHERE client=a.client),0) '
                    'LIMIT 1').fetchone(), 'unbalanced account')
    require(not sql('SELECT 1 FROM stock s WHERE qty != 10000 - '
                    'coalesce((SELECT sum(qty) FROM entries WHERE sku=s.sku),0) '
                    'OR price!=sku+100 LIMIT 1').fetchone(), 'stock mismatch')
    require(not sql('SELECT 1 FROM entries WHERE client NOT BETWEEN 1 AND 512 OR '
                    'sku NOT BETWEEN 0 AND 4096 OR (sku=0 AND (qty!=0 OR amount>=0)) OR '
                    '(sku>0 AND (qty<=0 OR amount!=(sku+100)*qty)) LIMIT 1').fetchone(),
            'bad journal')


def startup(path, read):
    import sqlite3
    require(not exists(path+'-journal') and not exists(path+'-shm'), 'unexpected sidecar')
    pending = exists(path+'-wal')
    if read:
        require(not pending, 'use status to recover before immutable reporting')
        return
    sync(os.path.dirname(path))
    if not pending:
        return
    # The launcher holds the volume lease. No worker has been forked yet.
    # SQLite validates WAL frame checksums and reconstructs the volatile index.
    db = connect(path, recovering=True)
    try:
        reconcile(db)
        for table in ('accounts', 'stock', 'entries'):
            require(db.execute('PRAGMA quick_check('+table+')').fetchall() == [('ok',)],
                    'damaged operational tables')
        checkpoint(db)
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
    finally:
        db.close()
    sync(path)
    sync(os.path.dirname(path))
    print('auto-recovered', flush=True)


def apply(db, row):
    ref, client, sku, units = row
    sql = db.execute
    prior = sql('SELECT client,sku,qty,amount FROM entries WHERE ref=?', (ref,)).fetchone()
    if prior:
        require(prior[:2] == (client, sku) and (prior[2] if sku else -prior[3]) == units,
                'reference conflict')
        return 0
    if sku:
        require(sql('UPDATE stock SET qty=qty-? WHERE sku=? AND qty>=?',
                    (units, sku, units)).rowcount == 1, 'insufficient stock')
        amount = sql('SELECT price FROM stock WHERE sku=?', (sku,)).fetchone()[0]*units
    else:
        amount, units = -units, 0
    require(sql('UPDATE accounts SET due=due+? WHERE client=? AND due+? BETWEEN 0 AND 1000000000',
                (amount, client, amount)).rowcount == 1, 'credit or payment limit')
    sql('INSERT INTO entries VALUES(?,?,?,?,?)', (ref, client, sku, units, amount))
    return 1


def post(db, rows):
    db.execute('BEGIN IMMEDIATE')
    try:
        count = sum(apply(db, row) for row in rows)
        db.execute('COMMIT')
        return count
    except Exception:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


def send(fd):
    require(os.write(fd, b'x') == 1, 'short signal')


def wait(fd):
    require(os.read(fd, 1) == b'x', 'writer disconnected')


def worker(path, start, ready, index):
    import sqlite3
    wait(start)
    db = connect(path)
    try:
        db.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as exc:
        require(exc.sqlite_errorcode == sqlite3.SQLITE_BUSY, 'unexpected lock error')
    else:
        raise RuntimeError('concurrent write lock')
    send(ready)
    wait(start)
    require(post(db, [('worker-'+str(index), index+2, 1, index+3)]) == 1, 'worker replay')
    db.close()
    os._exit(0)


def writers(path, cmd):
    # No inherited SQLite connection. Two independent children first
    # contend with the parent, then commit while its read snapshot is pinned.
    channels = [(os.pipe(), os.pipe()) for _ in range(2)]
    peers = []
    for i, ((start, go), (ready, reply)) in enumerate(channels):
        pid = os.fork()
        if not pid:
            for pair in channels:
                for pipe in pair:
                    for fd in pipe:
                        if fd not in (start, reply):
                            os.close(fd)
            worker(path, start, reply, i)
        peers.append((pid, go, ready))
    for (start, _), (_, reply) in channels:
        os.close(start)
        os.close(reply)
    db = connect(path)
    sql = db.execute
    sql('BEGIN IMMEDIATE')
    require(sql('SELECT count(*) FROM entries').fetchone() == (0,), 'expected fresh period')
    apply(db, ('parent', 1, 1, 2))
    for _, go, ready in peers:
        send(go)
        wait(ready)
    sql('COMMIT')
    sql('BEGIN')
    query = 'SELECT qty FROM stock WHERE sku=1'
    require(sql(query).fetchone() == (9998,), 'initial snapshot')
    for pid, go, ready in peers:
        send(go)
        require(os.waitpid(pid, 0) == (pid, 0), 'worker failed')
        os.close(go)
        os.close(ready)
        require(sql(query).fetchone() == (9998,), 'snapshot moved')
    sql('COMMIT')
    require(sql(query).fetchone() == (9991,), 'lost sale')
    print('writers 3 busy 2 snapshot 9998 current 9991', flush=True)
    if cmd == 'writers':
        return db
    before = os.stat(path+'-wal').st_size
    sql('PRAGMA cache_size=3')
    sql('BEGIN IMMEDIATE')
    sql('UPDATE archive SET total=0 WHERE id<=128')
    require(os.stat(path+'-wal').st_size > before+65536, 'missing spill')
    sync(path+'-wal')
    sync(os.path.dirname(path))
    print('L22_CUT_READY', flush=True)
    if cmd == 'crash':
        os._exit(17)
    while True:  # Harness powers off the disposable VM on the serial marker.
        pass


def report(db):
    reconcile(db)
    rows, units, paid, documents, invalid = db.execute(
        'SELECT count(*),sum(qty),sum(total),sum(length(receipt)),'
        'sum(total!=(sku+100)*qty OR length(receipt)!=7168) FROM archive NOT INDEXED').fetchone()
    require(not invalid and rows, 'invalid settled invoice')
    print('archive', rows, 'units', units, 'paid_cents', paid, 'document_bytes', documents)
    print('client,due_cents')
    for row in db.execute('SELECT * FROM accounts WHERE due>0 ORDER BY due DESC, client LIMIT 10'):
        print(*row, sep=',')


def run(path, args, csv):
    if not args or args == ['help']:
        print(USAGE)
        return
    cmd, *params = args
    require({'sell': 4, 'pay': 3, 'import': 0, 'serial': 0, 'status': 0, 'report': 0,
             'statement': 1, 'writers': 0, 'crash': 0, 'cut': 0}.get(cmd) == len(params), USAGE)
    read = cmd in READ
    startup(path, read)
    if cmd in ('crash', 'cut', 'writers'):
        db = writers(path, cmd)
    else:
        db = connect(path, read)
    try:
        sql = db.execute
        if cmd in ('sell', 'pay', 'import', 'serial'):
            if cmd == 'sell':
                rows = [order(params)]
            elif cmd == 'pay':
                ref, client, amount = params
                rows = [(reference(ref), number(client, 512), 0, number(amount, 1000000000))]
            else:
                rows = batch(csv)
            # serial is an explicit benchmark with one independent commit per row.
            changed = sum(post(db, [r]) for r in rows) if cmd == 'serial' else post(db, rows)
            print('posted', changed, 'replays', len(rows)-changed)
        elif cmd == 'statement':
            client = number(params[0], 512)
            print('client', client, 'due_cents',
                  sql('SELECT due FROM accounts WHERE client=?', (client,)).fetchone()[0])
            print('reference,sku,quantity,amount_cents')
            for row in sql('SELECT ref,sku,qty,amount FROM entries WHERE client=? '
                           'ORDER BY ref LIMIT 100', (client,)):
                print(*row, sep=',')
        elif cmd == 'report':
            report(db)
        elif cmd == 'status':
            reconcile(db)
        count, due = sql('SELECT count(*),coalesce(sum(amount),0) FROM entries').fetchone()
        if not read:
            checkpoint(db)
    finally:
        db.close()
    if not read:
        require(not exists(path+'-wal'), 'pending WAL after close')
        sync(path)
        sync(os.path.dirname(path))
    print('entries', count, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


if __name__ == '__main__':
    import importlib.util
    library, database, orders, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders)
