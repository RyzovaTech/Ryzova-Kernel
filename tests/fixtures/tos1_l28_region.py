# SPDX-License-Identifier: GPL-3.0-only
"""Regional settlement with 32 WAL writers and single-process recovery."""
import os
import sys

import branch
import district
import firm
import hub
import office
import tos1_l22_trade as trade

require = trade.require


WRITERS = 32
FANOUT = 3


def queues_for(data):
    groups = hub.decode(data)
    q = trade.number(data[4:].split(b'\n', 1)[0].split()[1].decode(), 8)
    queues = [None]*WRITERS
    for till, group in enumerate(groups):
        sales = [r for batch, _ in group for r in batch]
        cash = [r for _, batch in group for r in batch]
        for stripe in range(8):
            a, b = sales[stripe::8], cash[stripe::8]
            require(a, 'need at least 32 pairs')
            queues[till+4*stripe] = [(a[i:i+q], b[i:i+q]) for i in range(0, len(a), q)]
    return queues


def route(peers, index, target):
    require(index < target < WRITERS, 'invalid route')
    child = target
    while (child-1)//FANOUT > index:
        child = (child-1)//FANOUT
    require((child-1)//FANOUT == index, 'wrong subtree')
    _, tx, rx = peers[child-FANOUT*index]
    office.send(tx, target)
    return office.receive(rx)


def start_children(path, queues, index, peers):
    first = FANOUT*index+1
    for child in range(first, min(first+FANOUT, WRITERS)):
        hub.spawn(path, (queues, child), peers, worker)
    for _, tx, rx in peers[1:]:
        trade.send(tx)
        trade.wait(rx)


def worker(path, job, request, respond):
    # Include the parent pipes in spawn's close list. No child inherits an
    # open SQLite connection. Each internal node also owns a writer queue.
    queues, index = job
    peers = [(None, request, respond)]
    token = os.read(request, 1)
    if not token:
        return
    require(token == b'x', 'invalid start')
    try:
        start_children(path, queues, index, peers)
        db = office.connection(path)
        try:
            trade.send(respond)
            cursor = 0
            while True:
                token = os.read(request, 1)
                if not token:
                    break
                target = token[0]
                if target == index:
                    value = hub.attempt(db, queues[index][cursor])
                    if value != hub.BUSY:
                        cursor += 1
                else:
                    value = route(peers, index, target)
                office.send(respond, value)
        finally:
            db.close()
    finally:
        branch.close_group(peers[1:])


def compete(path, db, queues, peers, cut):
    db.execute('BEGIN IMMEDIATE')
    for i in range(1, WRITERS):
        require(route(peers, 0, i) == hub.BUSY, 'simultaneous write locks')
    changes = hub.commit(db, queues[0][0])
    if cut:
        require(changes, 'expected fresh orders')
        print('writers 32 busy 31 committed', changes, flush=True)
        db.execute('PRAGMA cache_size=1')
        db.execute('PRAGMA cache_spill=ON')
        branch.blackout(path, db, queues[1][0])
    done = [1]+[0]*(WRITERS-1)
    retries = [0]+[1]*(WRITERS-1)
    # One round-robin grant per outstanding queue. Retry only a busy BEGIN
    # after another writer advances. No replay of a failed COMMIT.
    total = sum(map(len, queues))
    while sum(done) < total:
        previous = sum(done)
        for turn in range(1, WRITERS+1):
            i = turn % WRITERS
            if done[i] == len(queues[i]):
                continue
            value = route(peers, 0, i) if i else hub.attempt(db, queues[0][done[0]])
            if value == hub.BUSY:
                retries[i] += 1
            else:
                done[i] += 1
                changes += value
        require(sum(done) > previous, 'no writer made progress')
    return changes, done, retries


def settle(path, queues, cut):
    peers = []
    db = None
    try:
        try:
            for i in range(1, FANOUT+1):
                hub.spawn(path, (queues, i), peers, worker)
            db = office.connection(path)
            for _, tx, rx in peers:
                trade.send(tx)
                trade.wait(rx)
            before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            changed, done, retries = compete(path, db, queues, [None]+peers, cut)
        finally:
            branch.close_group(peers)
        rows, due = finish(db, before, changed)
    finally:
        if db is not None:
            db.close()
    print('writers 32 commits', *done, 'busy_retries', *retries)
    return changed, rows, due


def reconcile(db):
    sql = db.execute
    require(sql('SELECT count(*) FROM accounts').fetchone() == (512,) and
            sql('SELECT count(*) FROM stock').fetchone() == (4096,), 'catalogue size')
    require(sql('SELECT count(*) FROM accounts WHERE client BETWEEN 1 AND 512').fetchone()
            == (512,), 'invalid clients')
    require(not sql('SELECT 1 FROM accounts a WHERE due != '
                    'coalesce((SELECT sum(amount) FROM entries WHERE client=a.client),0) '
                    'LIMIT 1').fetchone(), 'unbalanced account')
    # Group only the changed SKUs and posted units. Every item still has
    # its price and key checked, including those with no movement.
    require(not sql('SELECT 1 FROM stock WHERE price!=sku+100 OR sku NOT BETWEEN 1 AND 4096 '
                    'LIMIT 1').fetchone(), 'invalid stock')
    require(not sql('SELECT sku FROM (SELECT sku,qty-10000 delta FROM stock WHERE qty!=10000 '
                    'UNION ALL SELECT sku,qty FROM entries WHERE sku>0) GROUP BY sku '
                    'HAVING sum(delta)!=0 LIMIT 1').fetchone(), 'stock mismatch')
    require(not sql('SELECT 1 FROM entries WHERE client NOT BETWEEN 1 AND 512 OR '
                    'sku NOT BETWEEN 0 AND 4096 OR (sku=0 AND (qty!=0 OR amount>=0)) OR '
                    '(sku>0 AND (qty<=0 OR amount!=(sku+100)*qty)) LIMIT 1').fetchone(),
            'bad journal')


def finish(db, before, changed):
    reconcile(db)
    rows, due = db.execute('SELECT count(*),sum(amount) FROM entries').fetchone()
    require(rows == before+changed, 'lost postings')
    trade.checkpoint(db)
    return rows, due


def resume(path, queues):
    # The exclusive lease covers recovery. Open the WAL once, then apply
    # all missing pairs (at most 256) in one FULL transaction. Keep intent
    # through checkpoint and close so another interruption is replayable.
    import sqlite3
    require(not trade.exists(path+'-journal') and not trade.exists(path+'-shm'),
            'unexpected sidecar')
    trade.sync(os.path.dirname(path))
    sales = [r for queue in queues for batch, _ in queue for r in batch]
    cash = [r for queue in queues for _, batch in queue for r in batch]
    db = trade.connect(path, recovering=True)
    try:
        db.execute('PRAGMA mmap_size=0')
        db.execute('PRAGMA cache_size=16')
        for table in ('accounts', 'stock', 'entries'):
            require(db.execute('PRAGMA quick_check('+table+')').fetchall() == [('ok',)],
                    'damaged operational tables')
        reconcile(db)
        before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
        db.execute('BEGIN IMMEDIATE')
        changed = hub.commit(db, (sales, cash))
        rows, due = finish(db, before, changed)
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
    finally:
        db.close()
    print('auto-recovered pending batch', flush=True)
    return changed, rows, due


def portfolio(path):
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        rows = db.execute(
            'WITH top AS (SELECT client,due FROM accounts WHERE due>0 '
            'ORDER BY due DESC,client LIMIT 10) '
            'SELECT a.client,a.due,count(e.ref),coalesce(sum(e.amount),0),s.cents '
            'FROM top a LEFT JOIN settled s ON a.client=s.client '
            'LEFT JOIN entries e ON a.client=e.client GROUP BY a.client '
            'ORDER BY a.due DESC,a.client')
        print('account,due_cents,postings,archived_cents')
        for client, due, count, balance, history in rows:
            require(balance == due, 'unbalanced account')
            print(client, due, count, history, sep=',')
    finally:
        db.close()


def brief(path, client):
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        sql = db.execute
        history = sql('SELECT invoices,units,cents FROM settled WHERE client=?',
                      (client,)).fetchone() or (0, None, None)
        print('client', client, 'invoices units cents', *history)
        print('client', client, 'due_cents',
              sql('SELECT due FROM accounts WHERE client=?', (client,)).fetchone()[0])
        print('reference,sku,quantity,amount_cents')
        for row in sql('SELECT ref,sku,qty,amount FROM entries WHERE client=? '
                       'ORDER BY ref LIMIT 100', (client,)):
            print(*row, sep=',')
        count, due = sql('SELECT count(*),coalesce(sum(amount),0) FROM entries').fetchone()
        print('entries', count, 'due_cents', due, 'db_bytes', os.stat(path).st_size)
    finally:
        db.close()


def run(path, args, orders, payments):
    pending = path+'.pending'
    saved = trade.exists(pending)
    if len(args) == 2 and args[0] in ('start', 'brief'):
        client = trade.number(args[1], 512)
        if args[0] == 'start':
            run(path, ['status'], orders, payments)
        else:
            require(not saved, 'use start to recover')
        return brief(path, client)
    cut = args[:1] == ['blackout']
    if args == ['status']:
        if not saved:
            return firm.run(path, args, orders, payments)
        data = hub.read(pending, 2*hub.LIMIT+64)
    elif len(args) == 2 and args[0] in ('blackout', 'settle'):
        data = hub.encode(hub.read(orders, hub.LIMIT), hub.read(payments, hub.LIMIT),
                          trade.number(args[1], 8))
        if saved:
            require(not cut and hub.read(pending, 2*hub.LIMIT+64) == data, 'different batch pending')
    else:
        require(not saved, 'use start to recover before reporting')
        if args == ['dashboard']:
            return district.dashboard(path)
        if args == ['portfolio']:
            return portfolio(path)
        return firm.run(path, args, orders, payments)
    queues = queues_for(data)
    if saved:
        changed, rows, due = resume(path, queues)
    else:
        trade.startup(path, False)
        hub.preflight(path, queues)
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            require(os.write(fd, data) == len(data), 'short request')
            os.fsync(fd)
        finally:
            os.close(fd)
        trade.sync(os.path.dirname(path))
        changed, rows, due = settle(path, queues, cut)
    require(not trade.exists(path+'-wal'), 'pending WAL')
    trade.sync(path)
    trade.sync(os.path.dirname(path))
    os.unlink(path+'.pending')
    trade.sync(os.path.dirname(path))
    total = sum(len(a)+len(b) for queue in queues for a, b in queue)
    print('posted', changed, 'replays', total-changed)
    print('entries', rows, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


if __name__ == '__main__':
    import importlib.util
    library, database, orders, deposits, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders, deposits)
