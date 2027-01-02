# SPDX-License-Identifier: GPL-3.0-only
"""Eight independent WAL writers on a leased branch volume."""
import os
import sys

import firm
import hub
import office
import tos1_l22_trade as trade

require = trade.require


def decode(data):
    # Reuse HUB5 validation, then stripe each till's pairs across two workers.
    groups = hub.decode(data)
    q = trade.number(data[4:].split(b'\n', 1)[0].split()[1].decode(), 32)
    queues = []
    for half in (0, 1):
        for group in groups:
            sales = [r for batch, _ in group for r in batch][half::2]
            cash = [r for _, batch in group for r in batch][half::2]
            require(sales, 'need at least eight pairs')
            queues.append([(sales[i:i+q], cash[i:i+q]) for i in range(0, len(sales), q)])
    return queues


def open_group(path, queues, peers):
    # peers[0] is the bridge. Each fork closes every unrelated pipe end.
    for queue in queues[1:4]:
        hub.spawn(path, queue, peers)
    for _, tx, rx in peers[1:]:
        trade.send(tx)
        trade.wait(rx)
    return office.connection(path)


def close_group(peers):
    for _, tx, rx in peers:
        os.close(tx)
        os.close(rx)
    exits = [os.waitpid(pid, 0) for pid, _, _ in peers]
    require(exits == [(pid, 0) for pid, _, _ in peers], 'writer failed')


def dispatch(peers, i):
    _, tx, rx = peers[i if i < 4 else 0]
    office.send(tx, ord('W') if i < 4 else i-3)
    return office.receive(rx)


def bridge(path, queues, request, respond):
    # The second coordinator is itself writer 4. No live SQLite descriptor
    # crosses a fork. Wait for the first group to finish opening its WAL.
    token = os.read(request, 1)
    if not token:
        return
    require(token == b'x', 'invalid bridge start')
    peers = [(None, request, respond)]
    db = None
    try:
        db = open_group(path, queues, peers)
        trade.send(respond)
        index = 0
        while True:
            token = os.read(request, 1)
            if not token:
                return
            i = token[0]-1
            require(0 <= i < 4, 'invalid writer')
            if i:
                value = dispatch(peers, i)
            else:
                value = hub.attempt(db, queues[0][index])
                if value != hub.BUSY:
                    index += 1
            office.send(respond, value)
    finally:
        try:
            close_group(peers[1:])
        finally:
            if db is not None:
                db.close()


def blackout(path, db, batch):
    # Test-only. Leave real SQL changes uncommitted and issue a dirty page
    # after the last FULL commit. The external harness cuts the whole VM.
    db.execute('BEGIN IMMEDIATE')
    require(firm.apply_batch(db, *batch) > 0, 'expected fresh orders')
    fd = os.open(path+'.scratch', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    require(os.write(fd, b'X'*32768) == 32768, 'short test write')
    print('POWER WINDOW OPEN', flush=True)
    while True:
        pass


def compete(path, db, queues, peers, cut):
    _, tx, rx = peers[0]
    trade.send(tx)
    trade.wait(rx)
    db.execute('BEGIN IMMEDIATE')
    for i in range(1, 8):
        require(dispatch(peers, i) == hub.BUSY, 'simultaneous write locks')
    changes = hub.commit(db, queues[0][0])
    if cut:
        blackout(path, db, queues[0][1])
    done = [1]+[0]*7
    retries = [0]+[1]*7
    # One round-robin grant per outstanding queue. Retry only a busy BEGIN
    # after another writer advances. No replay of a failed COMMIT.
    total = sum(map(len, queues))
    while sum(done) < total:
        previous = sum(done)
        for i in (1, 2, 3, 4, 5, 6, 7, 0):
            if done[i] == len(queues[i]):
                continue
            value = dispatch(peers, i) if i else hub.attempt(db, queues[0][done[0]])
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
            hub.spawn(path, queues[4:], peers, bridge)
            db = open_group(path, queues, peers)
            before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            changed, done, retries = compete(path, db, queues, peers, cut)
        finally:
            close_group(peers)
        trade.reconcile(db)
        rows, due = db.execute('SELECT count(*),sum(amount) FROM entries').fetchone()
        require(rows == before+changed, 'lost postings')
        trade.checkpoint(db)
    finally:
        if db is not None:
            db.close()
    require(not trade.exists(path+'-wal'), 'pending WAL')
    trade.sync(path)
    trade.sync(os.path.dirname(path))
    os.unlink(path+'.pending')
    trade.sync(os.path.dirname(path))
    total = sum(len(a)+len(b) for queue in queues for a, b in queue)
    print('writers 8 commits', *done, 'busy_retries', *retries)
    print('posted', changed, 'replays', total-changed)
    print('entries', rows, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


def brief(path, client):
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        sql = db.execute
        history = sql('SELECT count(*),sum(qty),sum(total) FROM archive '
                      'INDEXED BY customer_history WHERE client=?', (client,)).fetchone()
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


def dashboard(path):
    # Walk the covering index once without grouping 522k rows. Check which
    # of the 512 registered clients have history with bounded index seeks.
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        data = db.execute(
            'SELECT (SELECT count(*) FROM accounts a WHERE EXISTS '
            '(SELECT 1 FROM archive h INDEXED BY customer_history WHERE h.client=a.client)),'
            'count(*),sum(qty),sum(total) FROM archive INDEXED BY customer_history').fetchone()
        print('accounts invoices units cents', *data)
    finally:
        db.close()


def run(path, args, orders, payments):
    pending = path+'.pending'
    resume = trade.exists(pending)
    if len(args) == 2 and args[0] in ('start', 'brief'):
        client = trade.number(args[1], 512)
        if args[0] == 'start':
            run(path, ['status'], orders, payments)
        else:
            require(not resume, 'use start to recover')
        return brief(path, client)
    cut = args[:1] == ['blackout']
    if args == ['status']:
        if not resume:
            return firm.run(path, args, orders, payments)
        data = hub.read(pending, 2*hub.LIMIT+64)
    elif len(args) == 2 and args[0] in ('blackout', 'settle'):
        data = hub.encode(hub.read(orders, hub.LIMIT), hub.read(payments, hub.LIMIT),
                          trade.number(args[1], 32))
        if resume:
            require(hub.read(pending, 2*hub.LIMIT+64) == data, 'different batch pending')
    else:
        require(not resume, 'use start to recover before reporting')
        if args == ['dashboard']:
            return dashboard(path)
        return firm.run(path, args, orders, payments)
    queues = decode(data)
    require(not cut or (not resume and len(queues[0]) > 1), 'need fresh multi-batch test')
    trade.startup(path, False)
    hub.preflight(path, queues)
    if resume:
        print('resumed pending batch', flush=True)
    else:
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            require(os.write(fd, data) == len(data), 'short request')
            os.fsync(fd)
        finally:
            os.close(fd)
        trade.sync(os.path.dirname(path))
    settle(path, queues, cut)


if __name__ == '__main__':
    import importlib.util
    library, database, orders, deposits, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders, deposits)
