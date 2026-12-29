# SPDX-License-Identifier: GPL-3.0-only
"""Two wholesale tills sharing one WAL. Each sale includes its deposit."""
import os
import sys

import office
import tos1_l22_trade as trade

require = trade.require


def batches(orders, payments, quantum):
    require(1 <= quantum <= 64, 'invalid quantum')
    sales = trade.batch(orders)
    cash = office.payments(payments)
    require(2 <= len(sales) == len(cash), 'expected paired orders and deposits')
    seen = set()
    for (ref, client, sku, qty), (receipt, payer, _, amount) in zip(sales, cash):
        require(client == payer and amount <= (sku+100)*qty, 'unmatched deposit')
        require(ref != receipt and ref not in seen and receipt not in seen, 'duplicate reference')
        seen.update((ref, receipt))
    # Each till owns whole sale/deposit pairs. Both can touch the same SKU.
    return [[(sales[i:i+2*quantum:2], cash[i:i+2*quantum:2])
             for i in range(till, len(sales), 2*quantum)] for till in range(2)]


def apply_batch(db, sales, deposits):
    # One indexed lookup per quantum instead of a query per reference.
    rows = sales + deposits
    refs = [row[0] for row in rows]
    previous = {r[0]: r[1:] for r in db.execute(
        'SELECT * FROM entries WHERE ref IN ('+','.join('?' for _ in refs)+')', refs)}
    for sale, receipt in zip(sales, deposits):
        require((sale[0] in previous) == (receipt[0] in previous), 'partial pair replay')
    changes = []
    stock = {}
    due = {}
    for ref, client, sku, units in rows:
        amount = (100+sku)*units if sku else -units
        qty = units if sku else 0
        if ref in previous:
            require(previous[ref] == (client, sku, qty, amount), 'reference conflict')
            continue
        changes.append((ref, client, sku, qty, amount))
        if sku:
            stock[sku] = stock.get(sku, 0)+qty
        due[client] = due.get(client, 0)+amount
    if not changes:
        return 0
    # Credit is checked on the net change of this atomic settlement.
    require(db.executemany(
        'UPDATE stock SET qty=qty-? WHERE sku=? AND qty>=? AND price=sku+100',
        [(q, sku, q) for sku, q in stock.items()]).rowcount == len(stock), 'stock or price')
    require(db.executemany(
        'UPDATE accounts SET due=due+? WHERE client=? AND due+? BETWEEN 0 AND 1000000000',
        [(n, client, n) for client, n in due.items()]).rowcount == len(due), 'credit limit')
    db.executemany('INSERT INTO entries VALUES(?,?,?,?,?)', changes)
    return len(changes)


def begin(db, on_busy, limit):
    """Retry only a failed admission, before executing any business SQL."""
    import sqlite3
    for attempt in range(limit+1):
        try:
            db.execute('BEGIN IMMEDIATE')
            return attempt
        except sqlite3.OperationalError as exc:
            if (getattr(exc, 'sqlite_errorcode', None) != sqlite3.SQLITE_BUSY or
                    db.in_transaction or attempt == limit):
                raise
            on_busy()


def compete(db, queues, till, inbox, outbox):
    # Both connections are open before the first race. The first holder
    # waits for proof of contention. Subsequent transactions run freely.
    other = len(queues[1-till])
    changes = retries = 0
    commits = []

    def wait_commit():
        require(len(commits) < other, 'no pending peer commit')
        if till and not commits:
            trade.send(outbox)
        commits.append(office.receive(inbox))

    if till:
        trade.send(outbox)
        trade.wait(inbox)
    else:
        trade.wait(inbox)
    for index, (orders, deposits) in enumerate(queues[till]):
        retries += begin(db, wait_commit, other-len(commits))
        try:
            if till and not index:
                require(retries, 'simultaneous write locks')
            if not till and not index:
                trade.send(outbox)
                trade.wait(inbox)
            added = apply_batch(db, orders, deposits)
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        changes += added
        # One byte per successful commit. At most 128 batches per till.
        # A stale notification can only cause another bounded BEGIN.
        office.send(outbox, added)
    office.send(outbox, retries)
    while len(commits) < other:
        commits.append(office.receive(inbox))
    retries += office.receive(inbox)
    require(retries > 0, 'expected competing writers')
    return changes+sum(commits), retries


def settle(path, queues):
    trade.startup(path, False)
    child_in, parent_out = os.pipe()
    try:
        parent_in, child_out = os.pipe()
    except OSError:
        os.close(child_in)
        os.close(parent_out)
        raise
    try:
        pid = os.fork()
    except BaseException:
        for fd in (child_in, parent_out, parent_in, child_out):
            os.close(fd)
        raise
    if not pid:
        try:
            os.close(parent_in)
            os.close(parent_out)
            trade.wait(child_in)
            db = office.connection(path)
            try:
                compete(db, queues, 1, child_in, child_out)
            finally:
                db.close()
        except BaseException as exc:
            os.write(2, ('till failed: '+str(exc)+'\n').encode())
            os._exit(1)
        os._exit(0)
    os.close(child_in)
    os.close(child_out)
    db = None
    try:
        try:
            db = office.connection(path)
            before = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            trade.send(parent_out)
            changed, retries = compete(db, queues, 0, parent_in, parent_out)
        finally:
            os.close(parent_out)
            os.close(parent_in)
            status = os.waitpid(pid, 0)
        require(status == (pid, 0), 'second till failed')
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
    total = sum(len(a)+len(b) for queue in queues for a, b in queue)
    print('writers 2 commits', len(queues[0]), len(queues[1]), 'busy_retries', retries)
    print('posted', changed, 'replays', total-changed)
    print('entries', rows, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


def portfolio(path):
    trade.startup(path, True)
    db = office.connection(path, True)
    try:
        rows = db.execute(
            'SELECT a.client,a.due,count(e.ref),coalesce(sum(e.amount),0),'
            '(SELECT sum(total) FROM archive INDEXED BY customer_history WHERE client=a.client) '
            'FROM accounts a LEFT JOIN entries e ON e.client=a.client WHERE a.due>0 '
            'GROUP BY a.client ORDER BY a.due DESC,a.client LIMIT 10')
        print('account,due_cents,postings,archived_cents')
        for client, due, count, balance, history in rows:
            require(balance == due, 'unbalanced account')
            print(client, due, count, history, sep=',')
    finally:
        db.close()


def run(path, args, orders, deposits):
    if len(args) == 2 and args[0] == 'settle':
        settle(path, batches(orders, deposits, trade.number(args[1], 64)))
    elif args == ['portfolio']:
        portfolio(path)
    elif args and args[0] in ('statement', 'dashboard', 'history', 'status'):
        office.run(path, args, orders, deposits)
    else:
        raise ValueError('settle QUANTUM | portfolio | dashboard | history N | statement N | status')


if __name__ == '__main__':
    import importlib.util
    library, database, orders, deposits, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders, deposits)
