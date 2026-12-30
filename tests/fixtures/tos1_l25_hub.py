# SPDX-License-Identifier: GPL-3.0-only
"""Four wholesale tills, durable settlement requests and restartable posting."""
import binascii
import os
import sys

import firm
import office
import tos1_l22_trade as trade

require = trade.require
BUSY = 255                 # A successful reply counts at most 128 entries.
LIMIT = 256*96


def read(path, limit):
    with open(path, 'rb') as source:
        data = source.read(limit+1)
    require(0 < len(data) <= limit, 'input size')
    return data


def encode(orders, payments, quantum):
    body = f'HUB5 {quantum} {len(orders)}\n'.encode()+orders+payments
    return binascii.crc32(body).to_bytes(4, 'little')+body


def lines(data):
    rows = data.splitlines(keepends=True)
    require(4 <= len(rows) <= 256 and all(len(r) <= 96 for r in rows), 'CSV limit')
    return [r.decode('ascii').rstrip('\r\n').split(',') for r in rows]


def decode(data):
    body = data[4:]
    require(binascii.crc32(body) == int.from_bytes(data[:4], 'little'), 'request checksum')
    header, records = body.split(b'\n', 1)
    magic, batch_size, length = header.decode('ascii').split(' ')
    quantum = trade.number(batch_size, 64)
    n = trade.number(length, LIMIT)
    require(magic == 'HUB5' and 0 < len(records)-n <= LIMIT, 'invalid request')
    sales = [trade.order(r) for r in lines(records[:n])]
    cash = [(trade.reference(r), trade.number(c, 512), 0, trade.number(a, 1000000000))
            for r, c, a in lines(records[n:])]
    require(len(sales) == len(cash), 'unpaired orders')
    require(len({row[0] for row in sales+cash}) == 2*len(sales), 'duplicate reference')
    for (_, client, sku, qty), (_, payer, _, amount) in zip(sales, cash):
        require(client == payer and amount <= (sku+100)*qty, 'unmatched deposit')
    return [[(sales[i:i+4*quantum:4], cash[i:i+4*quantum:4])
             for i in range(till, len(sales), 4*quantum)] for till in range(4)]


def preflight(path, queues):
    # The launcher owns the lease. Reject unsatisfiable requests before
    # recording intent. Each pair has nonnegative net credit and stock use.
    db = office.connection(path, True)

    def lookup(query, keys):
        if not keys:
            return {}
        sql = query+' IN ('+','.join('?' for _ in keys)+')'
        return {r[0]: r[1:] for r in db.execute(sql, list(keys))}

    try:
        pairs = [pair for queue in queues for sales, cash in queue for pair in zip(sales, cash)]
        prior = lookup('SELECT * FROM entries WHERE ref', [r[0] for p in pairs for r in p])
        stock, credit = {}, {}
        for (ref, client, sku, qty), (receipt, _, _, amount) in pairs:
            price = (sku+100)*qty
            if ref in prior or receipt in prior:
                require(prior.get(ref) == (client, sku, qty, price) and
                        prior.get(receipt) == (client, 0, 0, -amount), 'reference conflict')
                continue
            stock[sku] = stock.get(sku, 0)+qty
            credit[client] = credit.get(client, 0)+price-amount
        have = lookup('SELECT sku,qty FROM stock WHERE price=sku+100 AND sku', stock)
        room = lookup('SELECT client,1000000000-due FROM accounts WHERE client', credit)
        require(all(k in have and have[k][0] >= v for k, v in stock.items()), 'stock or price')
        require(all(k in room and room[k][0] >= v for k, v in credit.items()), 'credit limit')
    finally:
        db.close()


def commit(db, batch):
    try:
        added = firm.apply_batch(db, *batch)
        db.execute('COMMIT')
        return added
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


def attempt(db, batch):
    import sqlite3
    try:
        db.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as exc:
        if getattr(exc, 'sqlite_errorcode', None) == sqlite3.SQLITE_BUSY and not db.in_transaction:
            return BUSY
        raise
    return commit(db, batch)


def worker(path, queue, request, respond):
    token = os.read(request, 1)
    if not token:
        return
    require(token == b'x', 'invalid start request')
    db = office.connection(path)
    try:
        trade.send(respond)
        index = 0
        while True:
            token = os.read(request, 1)
            if not token:
                return
            require(token == b'W' and index < len(queue), 'invalid posting request')
            value = attempt(db, queue[index])
            if value != BUSY:
                index += 1
            office.send(respond, value)
    finally:
        db.close()


def spawn(path, queue, peers, target=worker):
    request, submit = os.pipe()
    try:
        reply, respond = os.pipe()
        try:
            pid = os.fork()
        except BaseException:
            os.close(reply)
            os.close(respond)
            raise
    except BaseException:
        os.close(request)
        os.close(submit)
        raise
    if not pid:
        try:
            os.close(submit)
            os.close(reply)
            for _, tx, rx in peers:
                os.close(tx)
                os.close(rx)
            target(path, queue, request, respond)
        except BaseException as exc:
            os.write(2, ('till failed: '+str(exc)+'\n').encode())
            os._exit(1)
        os._exit(0)
    os.close(request)
    os.close(respond)
    peers.append((pid, submit, reply))


def compete(db, queues, peers, cut):
    for _, tx, rx in peers:
        trade.send(tx)
        trade.wait(rx)
    # Force one real lock collision on each independent connection.
    db.execute('BEGIN IMMEDIATE')
    for _, tx, _ in peers:
        office.send(tx, ord('W'))
    for _, _, rx in peers:
        require(office.receive(rx) == BUSY, 'simultaneous write locks')
    changes = commit(db, queues[0][0])
    if cut:
        print('interrupted after first commit', flush=True)
        os._exit(86)
    done = [1, 0, 0, 0]
    retries = [0, 1, 1, 1]
    total = sum(map(len, queues))
    # No sleeping or unbounded lock loop. Dispatch all unfinished tills,
    # then require at least one commit before another round can begin.
    while sum(done) < total:
        active = [i for i in range(4) if done[i] < len(queues[i])]
        for i in active:
            if i:
                office.send(peers[i-1][1], ord('W'))
        progress = 0
        for i in active:
            value = office.receive(peers[i-1][2]) if i else attempt(db, queues[0][done[0]])
            if value == BUSY:
                retries[i] += 1
            else:
                done[i] += 1
                changes += value
                progress += 1
        require(progress, 'no writer made progress')
    return changes, done, retries


def settle(path, queues, cut):
    peers = []
    db = None
    try:
        try:
            for queue in queues[1:]:
                spawn(path, queue, peers)
            db = office.connection(path)
            before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            changed, done, retries = compete(db, queues, peers, cut)
        finally:
            for _, tx, rx in peers:
                os.close(tx)
                os.close(rx)
            exits = [os.waitpid(pid, 0) for pid, _, _ in peers]
        require(exits == [(pid, 0) for pid, _, _ in peers], 'writer failed')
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
    print('writers 4 commits', *done, 'busy_retries', *retries)
    print('posted', changed, 'replays', total-changed)
    print('entries', rows, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


def run(path, args, orders, payments):
    pending = path+'.pending'
    resume = trade.exists(pending)
    if args == ['status']:
        if not resume:
            return firm.run(path, args, orders, payments)
        data = read(pending, 2*LIMIT+64)
    elif len(args) == 2 and args[0] in ('cut', 'settle'):
        data = encode(read(orders, LIMIT), read(payments, LIMIT), trade.number(args[1], 64))
        if resume:
            require(read(pending, 2*LIMIT+64) == data, 'different batch pending, run status')
    else:
        require(not resume, 'use status to recover before reporting')
        if len(args) == 2 and args[0] == 'brief':
            # Reuse the interpreter and the same volume lease for both reports.
            office.report(path, 'history', args[1:])
            return firm.run(path, ['statement', args[1]], orders, payments)
        return firm.run(path, args, orders, payments)
    queues = decode(data)
    trade.startup(path, False)
    preflight(path, queues)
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
    settle(path, queues, args[0] == 'cut')


if __name__ == '__main__':
    import importlib.util
    library, database, orders, deposits, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders, deposits)
