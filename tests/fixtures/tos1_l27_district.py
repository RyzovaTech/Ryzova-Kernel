# SPDX-License-Identifier: GPL-3.0-only
"""District settlement with sixteen WAL writers and single-process recovery."""
import os
import sys

import branch
import firm
import hub
import office
import tos1_l22_trade as trade

require = trade.require


def queues_for(data):
    # Reuse HUB5 validation, then stripe each till's pairs across four workers.
    groups = hub.decode(data)
    q = trade.number(data[4:].split(b'\n', 1)[0].split()[1].decode(), 16)
    queues = []
    for stripe in range(4):
        for group in groups:
            sales = [r for batch, _ in group for r in batch][stripe::4]
            cash = [r for _, batch in group for r in batch][stripe::4]
            require(sales, 'need at least sixteen pairs')
            queues.append([(sales[i:i+q], cash[i:i+q]) for i in range(0, len(sales), q)])
    return queues


def request(peers, writer):
    group, local = divmod(writer-1, 4)
    _, tx, rx = peers[group]
    office.send(tx, local+1)
    return office.receive(rx)


def compete(path, db, queues, peers, cut):
    for _, tx, rx in peers:
        trade.send(tx)
        trade.wait(rx)
    db.execute('BEGIN IMMEDIATE')
    for i in range(1, 16):
        require(request(peers, i) == hub.BUSY, 'simultaneous write locks')
    changes = hub.commit(db, queues[0][0])
    if cut:
        require(changes, 'expected fresh orders')
        print('writers 16 busy 15 committed', changes, flush=True)
        db.execute('PRAGMA cache_size=1')
        db.execute('PRAGMA cache_spill=ON')
        branch.blackout(path, db, queues[1][0])
    done = [1]+[0]*15
    retries = [0]+[1]*15
    # One round-robin grant per outstanding queue. Retry only a busy BEGIN
    # after another writer advances. No replay of a failed COMMIT.
    total = sum(map(len, queues))
    while sum(done) < total:
        previous = sum(done)
        for turn in range(1, 17):
            i = turn % 16
            if done[i] == len(queues[i]):
                continue
            value = request(peers, i) if i else hub.attempt(db, queues[0][done[0]])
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
            # Four bridges also write, keeping each process below its fd cap.
            for first in range(1, 16, 4):
                hub.spawn(path, queues[first:first+4], peers, branch.bridge)
            db = office.connection(path)
            before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            changed, done, retries = compete(path, db, queues, peers, cut)
        finally:
            branch.close_group(peers)
        rows, due = finish(db, before, changed)
    finally:
        if db is not None:
            db.close()
    print('writers 16 commits', *done, 'busy_retries', *retries)
    return changed, rows, due


def finish(db, before, changed):
    trade.reconcile(db)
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
        trade.reconcile(db)
        before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
        db.execute('BEGIN IMMEDIATE')
        changed = hub.commit(db, (sales, cash))
        rows, due = finish(db, before, changed)
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
    finally:
        db.close()
    print('auto-recovered pending batch', flush=True)
    return changed, rows, due


def dashboard(path):
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        data = db.execute('SELECT count(*),sum(invoices),sum(units),sum(cents) '
                          'FROM settled').fetchone()
        print('accounts invoices units cents', *data)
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
        return branch.brief(path, client)
    cut = args[:1] == ['blackout']
    if args == ['status']:
        if not saved:
            return firm.run(path, args, orders, payments)
        data = hub.read(pending, 2*hub.LIMIT+64)
    elif len(args) == 2 and args[0] in ('blackout', 'settle'):
        data = hub.encode(hub.read(orders, hub.LIMIT), hub.read(payments, hub.LIMIT),
                          trade.number(args[1], 16))
        if saved:
            require(not cut and hub.read(pending, 2*hub.LIMIT+64) == data, 'different batch pending')
    else:
        require(not saved, 'use start to recover before reporting')
        if args == ['dashboard']:
            return dashboard(path)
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
