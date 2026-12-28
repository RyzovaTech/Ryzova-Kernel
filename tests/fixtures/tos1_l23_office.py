# SPDX-License-Identifier: GPL-3.0-only
"""Wholesale fulfilment, collections and WAL maintenance in one terminal job."""
import os
import sys

import tos1_l22_trade as trade

require = trade.require
USAGE = ('dispatch QUANTUM | history CLIENT | window CLIENT | scan CLIENT | '
         'dashboard | statement CLIENT | status')


def payments(path):
    rows = []
    with open(path, 'rb') as source:
        while True:
            line = source.readline(97)
            if not line:
                break
            require(len(line) <= 96 and len(rows) < 256, 'payment CSV limit')
            ref, client, amount = line.decode('ascii').rstrip('\r\n').split(',')
            rows.append((trade.reference(ref), trade.number(client, 512), 0,
                         trade.number(amount, 1000000000)))
    require(rows, 'empty payment file')
    return rows


def connection(path, read=False):
    db = trade.connect(path, read)
    try:
        # Bound each connection's suggested page cache to eight 32 KiB pages.
        db.execute('PRAGMA mmap_size=0')
        db.execute('PRAGMA cache_size=8')
        require(db.execute('PRAGMA cache_size').fetchone() == (8,), 'cache budget')
        return db
    except Exception:
        db.close()
        raise


def send(fd, value):
    require(os.write(fd, bytes((value,))) == 1, 'short command')


def receive(fd):
    token = os.read(fd, 1)
    require(len(token) == 1, 'worker disconnected')
    return token[0]


def worker(path, rows, quantum, request, reply):
    # The child owns its SQLite connection. EOF also stops an abandoned child.
    db = None
    offset = 0
    try:
        while True:
            token = os.read(request, 1)
            if not token:
                return
            if db is None:
                db = connection(path)
            if rows is not None:
                require(token == b'P' and offset < len(rows), 'bad collections request')
                changed = trade.post(db, rows[offset:offset+quantum])
                offset += quantum
                send(reply, changed)
            elif token == b'C':
                busy, frames, copied = db.execute('PRAGMA wal_checkpoint(PASSIVE)').fetchone()
                require(not busy and 0 <= copied <= frames, 'passive checkpoint failed')
                send(reply, 2 if copied < frames else int(copied > 0))
            else:
                require(token == b'T', 'bad maintenance request')
                trade.checkpoint(db)
                send(reply, 0)
    finally:
        if db is not None:
            db.close()


def launch(path, rows, quantum, peers):
    request, submit = os.pipe()
    reply, respond = os.pipe()
    try:
        pid = os.fork()
    except BaseException:
        for fd in (request, submit, reply, respond):
            os.close(fd)
        raise
    if not pid:
        try:
            os.close(submit)
            os.close(reply)
            for _, other_submit, other_reply in peers:
                os.close(other_submit)
                os.close(other_reply)
            worker(path, rows, quantum, request, respond)
        except BaseException as exc:
            os.write(2, ('office worker: '+str(exc)+'\n').encode())
            os._exit(1)
        os._exit(0)
    os.close(request)
    os.close(respond)
    peers.append((pid, submit, reply))
    return submit, reply


def dispatch(path, sales, receipts, quantum):
    """One committed quantum per live queue per round. A failed round is retryable."""
    require(1 <= quantum <= 64, 'invalid quantum')
    trade.startup(path, False)
    peers = []
    writer = reader = None
    sold = paid = deferred = copied = passes = turns = 0
    try:
        # No SQLite handle crosses fork. Both children are persistent for this job.
        submit, result = launch(path, receipts, quantum, peers)
        maintain, progress = launch(path, None, quantum, peers)
        writer = connection(path)
        reader = connection(path)
        count = 'SELECT count(*) FROM entries'
        reader.execute('BEGIN')
        initial = reader.execute(count).fetchone()[0]
        for start in range(0, max(len(sales), len(receipts)), quantum):
            turns += 1
            if start < len(sales):
                sold += trade.post(writer, sales[start:start+quantum])
            if start < len(receipts):
                send(submit, ord('P'))
                paid += receive(result)
            # The maintenance process never waits on a pinned reader. Overlap
            # its PASSIVE checkpoint with a foreground portfolio read, with
            # at most one outstanding request and no competing checkpoint.
            pending = os.stat(path+'-wal').st_size >= 4*32768
            if pending:
                send(maintain, ord('C'))
                passes += 1
            observed = reader.execute(count).fetchone()[0]
            if pending:
                state = receive(progress)
                require(state <= 2, 'invalid checkpoint response')
                deferred += state == 2
                copied += state == 1
            if not start:
                require(observed == initial, 'snapshot moved')
                reader.execute('COMMIT')
            else:
                require(observed == initial+sold+paid, 'journal visibility')
        trade.reconcile(writer)
        entries, due = writer.execute(
            'SELECT count(*),coalesce(sum(amount),0) FROM entries').fetchone()
        require(entries == initial+sold+paid, 'lost posting')
        # A drain also covers a short final batch below the trigger.
        send(maintain, ord('T'))
        require(receive(progress) == 0, 'drain failed')
    finally:
        failed = False
        for pid, submit_fd, reply_fd in peers:
            os.close(submit_fd)
            failed |= os.waitpid(pid, 0) != (pid, 0)
            os.close(reply_fd)
        for db in (reader, writer):
            if db is not None:
                db.close()
        require(not failed, 'worker failed')
    require(not trade.exists(path+'-wal'), 'pending WAL')
    trade.sync(path)
    trade.sync(os.path.dirname(path))
    print('turns', turns, 'sales', sold, 'payments', paid,
          'replays', len(sales)+len(receipts)-sold-paid)
    print('passive', passes, 'deferred', deferred, 'complete', copied, 'drained')
    print('entries', entries, 'due_cents', due, 'db_bytes', os.stat(path).st_size)


def report(path, cmd, params):
    trade.startup(path, True)
    db = connection(path, True)
    try:
        if cmd == 'dashboard':
            # One covering aggregation replaces per-account Python queries.
            result = db.execute(
                'SELECT count(*),sum(n),sum(units),sum(paid) FROM ('
                'SELECT client,count(*) n,sum(qty) units,sum(total) paid FROM archive '
                'INDEXED BY customer_history GROUP BY client)').fetchone()
            print('accounts invoices units cents', *result)
        else:
            client = trade.number(params[0], 512)
            access = 'NOT INDEXED' if cmd == 'scan' else 'INDEXED BY customer_history'
            window = '' if cmd == 'history' else ' AND id<=8192'
            result = db.execute('SELECT count(*),sum(qty),sum(total) FROM archive '+
                                access+' WHERE client=?'+window, (client,)).fetchone()
            print('client', client, 'invoices units cents', *result)
    finally:
        db.close()


def run(path, args, sales, receipts):
    if not args or args == ['help']:
        print(USAGE)
        return
    cmd, *params = args
    require({'dispatch': 1, 'history': 1, 'scan': 1, 'window': 1, 'dashboard': 0,
             'statement': 1, 'status': 0}.get(cmd) == len(params), USAGE)
    if cmd == 'dispatch':
        dispatch(path, trade.batch(sales), payments(receipts), trade.number(params[0], 64))
    elif cmd in ('statement', 'status'):
        trade.run(path, args, sales)
    else:
        report(path, cmd, params)


if __name__ == '__main__':
    import importlib.util
    library, database, orders, collections, *arguments = sys.argv[1:]
    spec = importlib.util.spec_from_file_location('_sqlite3', library+'/_sqlite3.so')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules['_sqlite3'] = module
    run(database, arguments, orders, collections)
