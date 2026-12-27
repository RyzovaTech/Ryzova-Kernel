# SPDX-License-Identifier: GPL-3.0-only
"""Run inside one exclusive directory, with no external database clients."""
import importlib.util
import os
from pathlib import Path
import sys


def load(directory, name):
    spec = importlib.util.spec_from_file_location(name, directory / (name + '.so'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules[name] = module


def connect(path, mode='rw'):
    import sqlite3
    db = sqlite3.connect(path.as_uri() + '?mode=' + mode + '&vfs=unix',
                         uri=True, timeout=0, isolation_level=None)
    if mode != 'ro':
        db.execute('PRAGMA synchronous=OFF')
        if db.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
            raise RuntimeError('rollback journal required')
    return db


def total(db):
    return db.execute('SELECT count(*),sum(amount) FROM orders').fetchone()


def writer(path, ready, resume):
    reader, sender = ready
    receive, output = resume
    os.close(reader)
    os.close(output)
    db = connect(path)
    db.execute('BEGIN IMMEDIATE')
    db.execute('UPDATE orders SET amount=amount+1 WHERE id=1')
    os.write(sender, b'R')
    if os.read(receive, 1) != b'C':
        os._exit(4)
    db.execute('COMMIT')
    db.close()


def interrupt(path):
    db = connect(path)
    db.execute('PRAGMA cache_size=2')
    db.execute('BEGIN IMMEDIATE')
    db.execute('UPDATE orders SET amount=0')
    # Exit without close or rollback. A tiny cache forces dirty page spill.
    os._exit(17)


def exercise(path):
    import multiprocessing as mp
    import sqlite3
    with path.open('xb'):
        pass
    db = connect(path)
    db.execute('PRAGMA page_size=1024')
    db.execute('BEGIN')
    db.execute('CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER, note TEXT)')
    db.executemany('INSERT INTO orders VALUES(?,?,?)',
                   ((i, i*3, 'x'*48) for i in range(1, 257)))
    db.execute('COMMIT')
    db.close()
    before = path.read_bytes()
    ctx = mp.get_context('fork')
    ready, resume = os.pipe(), os.pipe()
    p = ctx.Process(target=writer, args=(path, ready, resume))
    p.start()
    os.close(ready[1])
    os.close(resume[0])
    try:
        if os.read(ready[0], 1) != b'R':
            raise RuntimeError('worker not ready')
        db = connect(path)
        if total(db) != (256, 98688):
            raise RuntimeError('dirty read')
        try:
            db.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                raise
        else:
            raise RuntimeError('conflicting writer admitted')
        db.close()
        os.write(resume[1], b'C')
    finally:
        os.close(ready[0])
        os.close(resume[1])
        p.join()
    if p.exitcode != 0:
        raise RuntimeError('commit failed')
    p.close()
    db = connect(path)
    if total(db) != (256, 98689):
        raise RuntimeError('commit not visible')
    db.close()
    committed = path.read_bytes()
    if before == committed:
        raise RuntimeError('unchanged database')
    print('multiprocessing fork, reader isolation, SQLITE_BUSY, commit OK', flush=True)
    p = ctx.Process(target=interrupt, args=(path,))
    p.start()
    p.join()
    if p.exitcode != 17 or path.read_bytes() == committed or not journal(path).stat().st_size:
        raise RuntimeError('expected interrupted write with dirty pages')
    p.close()
    print('writer exited 17 with hot journal')


def journal(path):
    return path.with_name(path.name + '-journal')


def report(path, recover):
    from report_db import summary
    if recover != journal(path).exists():
        raise RuntimeError('unexpected journal state')
    db = connect(path, 'rw' if recover else 'ro')
    if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
        raise RuntimeError('integrity check failed')
    rows = db.execute('SELECT * FROM orders ORDER BY id').fetchall()
    if rows != [(i, 3*i + (i == 1), 'x'*48) for i in range(1, 257)]:
        raise RuntimeError('incorrect recovery')
    count, amount = total(db)
    db.close()
    if journal(path).exists():
        raise RuntimeError('journal still present')
    print('recovered' if recover else 'read-only', count, summary(amount))


if __name__ == '__main__':
    action, lib, site, filename = sys.argv[1:]
    from environment import verify
    verify(Path(__file__).parent, Path(site))
    sys.path.append(site)
    load(Path(lib), 'array')
    load(Path(lib), '_sqlite3')
    if action == 'exercise':
        exercise(Path(filename))
    elif action in ('recover', 'report'):
        report(Path(filename), action == 'recover')
    else:
        raise SystemExit('unknown action')
