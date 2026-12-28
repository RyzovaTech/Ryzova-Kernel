# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild the L22 wholesale CLI and check it against the identical ELF on Linux."""
import argparse
import json
import hashlib
import statistics
import time
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import tempfile

import compact_linux_l19 as base
from compact_linux_l13 import ROOT, digest
from compact_linux_l22_store import create, inspect, historical, seed

READ = ('help', 'report', 'statement')
WRITE = ('import', 'serial', 'sell', 'pay', 'status', 'writers', 'crash', 'cut')
SAMPLE = ''.join(f'S{i:04},{1+i%32},{1+i%64},{1+i%5}\n' for i in range(128)).encode()


def command(out, store, args):
    if not args or args[0] not in READ+WRITE:
        raise ValueError('invalid command')
    access = 'r' if args[0] in READ else 'rw'
    options = ['-r', '--vm-cow', '536870912', '--job-locks', '--store-lock', '/data',
               '--store-mib', '160', '--volume', '--volume-wait']
    if access == 'rw':
        options += ['--wal-index', 'trade.db-shm']
    options += ['-M', f'r:/py={out}/py', '-M', f'{access}:/data={store}',
                '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    for name in base.LIBS:
        options += ['-x', f'/lib/{name}={out}/{name}']
    return options + [str(out/'python'), '-B', '-S', '/py/trade.pyc',
                      '/lib', '/data/trade.db', '/py/orders.csv', *args]


def prepare(out):
    for stage in base.STAGES:
        (out/(stage+'.rc')).unlink(missing_ok=True)
    for name in ('wal.py', 'wal.pyc'):
        (out/'py'/name).unlink(missing_ok=True)
    source = out/'py/trade.py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l22_trade.py', source)
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[1]+'c', dfile='/py/trade.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', source], check=True)
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        options = command(Path('/usr/glenda/l22'), Path('/dev/sd01'),
                          [modes[0]])
        lines += ['case '+' '.join(modes),
                  '    compact-linux --drive ' + ' '.join(
                      "'"+s+"'" if '=' in s else s for s in options[:-1])+' $*']
    lines += ['case *', '    echo usage: rc trade.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'trade.rc').write_text('\n'.join(lines)+'\n')
    (out/'py/orders.csv').write_bytes(SAMPLE)


def wal_layout(raw):
    frame = 32768+24
    if (int.from_bytes(raw[:4], 'big') not in (0x377f0682, 0x377f0683)
            or int.from_bytes(raw[8:12], 'big') != 32768 or (len(raw)-32) % frame):
        raise ValueError('invalid WAL layout')
    offsets = range(32, len(raw), frame)
    commits = [i+1 for i, off in enumerate(offsets) if any(raw[off+4:off+8])]
    if len(commits) != 3 or len(offsets) <= commits[-1]:
        raise ValueError('expected three commits and uncommitted spill')
    return dict(frames=len(offsets), commits=commits, uncommitted=len(offsets)-commits[-1])


WORKERS = [('parent', 1, 1, 2), ('worker-0', 2, 1, 3), ('worker-1', 3, 1, 4)]
ORDERS = [(f'S{i:04}', 1+i % 32, 1+i % 64, 1+i % 5) for i in range(128)]


def validate(path, moves, count):
    """Verify complete settled documents, order journal, stock and credit balances."""
    db = sqlite3.connect(path.resolve().as_uri()+'?immutable=1&mode=ro', uri=True)
    try:
        sql = db.execute
        if sql('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('integrity failure')
        rows = sql('SELECT * FROM archive ORDER BY id')
        for i in range(1, count+1):
            if rows.fetchone() != historical(i):
                raise ValueError(f'settled invoice {i} changed')
        if rows.fetchone() is not None:
            raise ValueError('unexpected archive rows')
        accounts = [0]*512
        stock = [10000]*4096
        expected = []
        for ref, client, sku, qty in moves:
            amount = qty*(sku+100) if sku else -qty
            expected.append((ref, client, sku, qty if sku else 0, amount))
            if sku:
                stock[sku-1] -= qty
            accounts[client-1] += amount
        if (sql('SELECT * FROM entries ORDER BY ref').fetchall() != sorted(expected)
                or sql('SELECT * FROM accounts ORDER BY client').fetchall() !=
                list(enumerate(accounts, 1))
                or sql('SELECT * FROM stock ORDER BY sku').fetchall() !=
                [(i, q, i+100) for i, q in enumerate(stock, 1)]):
            raise ValueError('journal, stock or balance differs')
    finally:
        db.close()


def compact(out, store, args):
    start = time.perf_counter_ns()
    p = sp.run([out/'runner', *command(out, store, args)], timeout=240,
               text=True, capture_output=True)
    elapsed = time.perf_counter_ns()-start
    crash = args == ['crash']
    if (p.returncode != (2 if crash else 0) or
            f'status=0 exited=1 exit={17 if crash else 0} ' not in p.stderr):
        raise RuntimeError(p.stdout+p.stderr)
    fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    keys = ['exit', 'steps', 'syscalls', 'peak_pages', 'forks', 'peak', 'pipebytes']
    if not crash:
        keys.extend(['barriers', 'reads', 'writes', 'waits', 'generation'])
    return dict(command=args, stdout=p.stdout, elapsed_ns=elapsed,
                **{k: fields[k] for k in keys})


def compare(out, root, mib):
    host, store = root/'linux', root/'compact'
    host.mkdir()
    store.mkdir()
    db = host/'trade.db'
    count = seed(db, mib)
    image = store/'volume.img'
    create(image, db)
    moves, jobs = [], []
    for line in ('crash', 'import', 'report', 'import', 'pay PAY1 1 100',
                 'sell SALE1 1 3 2', 'statement 1', 'status'):
        args = line.split()
        direct = sp.run([out/'ld.so', '--library-path', out, out/'python', '-B', '-S',
                         out/'py/trade.pyc', out, db, out/'py/orders.csv', *args],
                        timeout=90, text=True, capture_output=True,
                        env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
        if direct.returncode != (17 if line == 'crash' else 0):
            raise RuntimeError(direct.stdout+direct.stderr)
        job = compact(out, store, args)
        generation, files = inspect(image)
        raw = files.pop('trade.db')
        if (raw != db.read_bytes() or job['stdout'] != direct.stdout
                or len(raw) != mib*1048576):
            raise RuntimeError(line+' differs from Linux')
        job['sha256'] = hashlib.sha256(raw).hexdigest()
        if line == 'crash':
            (host/'trade.db-shm').unlink()  # Both processes exited. Rebuild on restart.
            job['wal'] = wal_layout(files.pop('trade.db-wal'))
            if (job['wal'] != wal_layout((host/'trade.db-wal').read_bytes())
                    or (job['forks'], job['peak'], job['pipebytes']) != (2, 3, 6)):
                raise RuntimeError('wrong writer overlap or WAL layout')
            moves.extend(WORKERS)
        else:
            if line == 'import' and len(moves) == 3:
                if 'auto-recovered' not in direct.stdout:
                    raise RuntimeError('expected automatic recovery')
                moves.extend(ORDERS)
            elif line.startswith('pay'):
                moves.append(('PAY1', 1, 0, 100))
            elif line.startswith('sell'):
                moves.append(('SALE1', 1, 3, 2))
            if job['generation'] != generation:
                raise RuntimeError('wrong generation')
            if line == 'report' and (job['reads'] < mib*32 or job['writes'] or job['barriers']):
                raise RuntimeError('expected a full read-only archive scan')
            validate(db, moves, count)
        if files:
            raise RuntimeError('unexpected durable sidecars')
        print(mib, line, job['steps'], generation, flush=True)
        jobs.append(job)
    return dict(mib=mib, invoices=count, jobs=jobs)


def bench(out, root, repeats=3):
    db = root/'seed.db'
    count = seed(db, 128)
    image = root/'volume.img'
    observations = {'serial': [], 'import': []}
    # Seed and validation are outside the timed interval. Include all interpreter
    # startup, SQLite FULL barriers, checkpoint and shutdown inside it.
    for i in range(repeats):
        for name in (('serial', 'import') if i % 2 == 0 else ('import', 'serial')):
            create(image, db)
            job = compact(out, root, [name])
            _, files = inspect(image)
            if set(files) != {'trade.db'} or 'posted 128 replays 0' not in job['stdout']:
                raise RuntimeError('benchmark incomplete')
            path = root/'verify.db'
            path.write_bytes(files['trade.db'])
            validate(path, ORDERS, count)
            image.unlink()
            observations[name].append(job)
            print(name, job['elapsed_ns'], job['barriers'], flush=True)
    if max(j['barriers'] for j in observations['import']) >= min(
            j['barriers'] for j in observations['serial']):
        raise RuntimeError('batching did not reduce barriers')
    rates = {k: len(ORDERS)*1e9/statistics.median(j['elapsed_ns'] for j in v)
             for k, v in observations.items()}
    return dict(samples=observations, orders_per_second=rates,
                ratio=rates['import']/rates['serial'])


def verify(out):
    base.compile_runner(out)
    results = dict(python=digest(out/'python'), workloads=[])
    for mib in (64, 128):
        with tempfile.TemporaryDirectory(dir=out) as root:
            results['workloads'].append(compare(out, Path(root), mib))
    with tempfile.TemporaryDirectory(dir=out) as root:
        results['benchmark'] = bench(out, Path(root))
    (out/'results.json').write_text(json.dumps(results, indent=2, sort_keys=True)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--zlib', type=Path, required=True)
    parser.add_argument('--sqlite', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    out = args.output.resolve()
    base.build_kit(args.source.resolve(), out, args.zlib.resolve(), args.sqlite.resolve(), args.jobs)
    prepare(out)
    verify(out)


if __name__ == '__main__':
    main()
