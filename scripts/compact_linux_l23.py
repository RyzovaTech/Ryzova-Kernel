# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild and verify the L23 office workload on Linux and Compact Linux."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import tempfile
import time

import compact_linux_l19 as base
from compact_linux_l13 import ROOT, digest
from compact_linux_l22 import ORDERS, SAMPLE, validate
from compact_linux_l23_store import create, inspect, seed

READ = ('help', 'history', 'scan', 'window', 'dashboard', 'statement')
WRITE = ('dispatch', 'status')
RECEIPTS = [(f'P{i:04}', 1+i % 32, 0, 10+i % 20) for i in range(128)]


def command(out, store, args, cache=True):
    if not args or args[0] not in READ+WRITE:
        raise ValueError('invalid command')
    access = 'r' if args[0] in READ else 'rw'
    options = ['-r', '--vm-cow', '536870912', '--job-locks', '--store-lock', '/data',
               '--store-mib', '576', '--volume', '--volume-wait']
    if cache:
        options += ['--volume-cache']
    if access == 'rw':
        options += ['--wal-index', 'trade.db-shm']
    options += ['-M', f'r:/py={out}/py', '-M', f'{access}:/data={store}',
                '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    for name in base.LIBS:
        options += ['-x', f'/lib/{name}={out}/{name}']
    return options + [str(out/'python'), '-B', '-S', '/py/office.pyc',
                      '/lib', '/data/trade.db', '/py/orders.csv', '/py/payments.csv', *args]


def prepare(out):
    for stage in base.STAGES:
        (out/(stage+'.rc')).unlink(missing_ok=True)
    for name in ('wal.py', 'wal.pyc'):
        (out/'py'/name).unlink(missing_ok=True)
    # Imported source next to a legacy .pyc would take precedence and
    # force a fresh compile under -B. Keep readable sources outside /py.
    (out/'sources').mkdir(exist_ok=True)
    for fixture, target in [('tos1_l22_trade', 'tos1_l22_trade'), ('tos1_l23_office', 'office')]:
        source = out/'py'/(target+'.py')
        shutil.copyfile(ROOT/'tests/fixtures'/(fixture+'.py'), source)
        sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[1]+'c', dfile='/py/'+sys.argv[2]+'.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', source, target], check=True)
        source.replace(out/'sources'/source.name)
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        options = command(Path('/usr/glenda/l23'), Path('/dev/sd01'), [modes[0]])
        lines += ['case '+' '.join(modes),
                  '    compact-linux --drive ' + ' '.join(
                      "'"+s+"'" if '=' in s else s for s in options[:-1])+' $*']
    lines += ['case *', '    echo usage: rc office.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'office.rc').write_text('\n'.join(lines)+'\n')
    (out/'py/orders.csv').write_bytes(SAMPLE)
    (out/'py/payments.csv').write_text(''.join(f'{ref},{client},{amount}\n'
                                             for ref, client, _, amount in RECEIPTS))


def compact(out, store, args, cache=True, source_dir=None):
    options = command(out, store, args, cache)
    if source_dir is not None:
        options[options.index(f'r:/py={out}/py')] = f'r:/py={source_dir}'
    start = time.perf_counter_ns()
    p = sp.run([out/'runner', *options], timeout=300,
               text=True, capture_output=True)
    elapsed = time.perf_counter_ns()-start
    if p.returncode or 'status=0 exited=1 exit=0 ' not in p.stderr:
        raise RuntimeError(p.stdout+p.stderr)
    fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    keys = ['steps', 'syscalls', 'peak_pages', 'forks', 'peak', 'pipebytes',
            'barriers', 'reads', 'writes', 'generation', 'hits', 'evictions', 'cache_bytes']
    return dict(command=args, stdout=p.stdout, elapsed_ns=elapsed,
                **{k: fields[k] for k in keys})


def direct(out, db, args):
    p = sp.run([out/'ld.so', '--library-path', out, out/'python', '-B', '-S',
                out/'py/office.pyc', out, db, out/'py/orders.csv', out/'py/payments.csv', *args],
               timeout=90, text=True, capture_output=True,
               env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
    if p.returncode:
        raise RuntimeError(p.stdout+p.stderr)
    return p.stdout


def file_hash(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def sample(path):
    """Independent expected output for the ELF probe's page walk."""
    value = count = 0
    with path.open('rb') as source:
        while data := source.read(32768):
            if len(data) != 32768:
                raise ValueError('partial page')
            count += 1
            value = (value*33+data[0]*256+data[-1]) & 0xffffffff
    return f'pages {count:05} sample {value:08x}'


def check_disk(image, expected, size):
    gen, files = inspect(image)
    if files != {'trade.db': (size, expected)}:
        raise ValueError('main database differs from Linux or lingering sidecars')
    return gen


def compare(out, root, mib):
    host = root/'linux'
    store = root/'compact'
    host.mkdir()
    store.mkdir()
    db = host/'trade.db'
    count = seed(db, mib)
    size = mib*1048576
    initial = file_hash(db)
    page_walk = sample(db)
    image = store/'volume.img'
    create(image, db)
    dispatch = ['dispatch', '32']
    cold = compact(out, store, dispatch, cache=False)
    _, uncached = inspect(image)
    image.unlink()
    create(image, db)
    jobs = []
    for line in ('dispatch 32', 'dispatch 32', 'dashboard', 'history 1', 'window 1', 'scan 1',
                 'statement 1', 'status'):
        args = line.split()
        reference = direct(out, db, args)
        job = compact(out, store, args)
        if job['stdout'] != reference or job['cache_bytes'] != 524288:
            raise RuntimeError(f'{line} differs from the Linux workload')
        if args[0] in READ:
            if job['writes'] or job['barriers']:
                raise RuntimeError('read-only operation published data')
        if not jobs:
            final = file_hash(db)
            if (uncached != {'trade.db': (size, final)} or cold['stdout'] != reference or
                    cold['cache_bytes'] or cold['hits'] or not job['hits'] or
                    job['reads'] >= cold['reads'] or job['writes'] != cold['writes'] or
                    job['barriers'] != cold['barriers']):
                raise RuntimeError('cache did not reduce reads while preserving publication')
            if ((job['forks'], job['peak'], job['pipebytes']) != (2, 3, 18) or
                    'turns 4 sales 128 payments 128 replays 0' not in reference or
                    'passive 4 deferred 1 complete 3 drained' not in reference):
                raise RuntimeError('expected two queues and a deferred passive checkpoint')
            if check_disk(image, final, size) != job['generation']:
                raise RuntimeError('generation mismatch')
        elif line == 'dispatch 32':
            if 'sales 0 payments 0 replays 256' not in reference or job['writes']:
                raise RuntimeError('duplicate postings')
        print(mib, line, job['steps'], job['reads'], job['hits'], flush=True)
        jobs.append(job)
    if check_disk(image, final, size) != jobs[-1]['generation'] or file_hash(db) != final:
        raise RuntimeError('replay changed data')
    validate(db, ORDERS+RECEIPTS, count)
    # Deliberately supply the source beside its legacy pyc as a control.
    alternate = root/'source'
    shutil.copytree(out/'py', alternate)
    shutil.copyfile(out/'sources/tos1_l22_trade.py', alternate/'tos1_l22_trade.py')
    source = compact(out, store, ['window', '1'], source_dir=alternate)
    window, scan = jobs[4:6]
    if (window['stdout'] != scan['stdout'] or window['stdout'] != source['stdout'] or
            scan['reads'] < 2048 or window['reads'] >= scan['reads'] or
            window['steps'] >= source['steps']):
        raise RuntimeError('index or bytecode control failed')
    return dict(mib=mib, invoices=count, initial=initial, final=final, probe=page_walk,
                uncached=cold, source=source, jobs=jobs)


def verify(out):
    base.compile_runner(out)
    results = dict(python=digest(out/'python'), workloads=[])
    for mib in (256, 512):
        with tempfile.TemporaryDirectory(dir=out) as root:
            results['workloads'].append(compare(out, Path(root), mib))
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
