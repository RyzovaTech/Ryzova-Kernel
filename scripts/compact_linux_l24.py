# SPDX-License-Identifier: GPL-3.0-only
"""Build and compare the 1 GiB settlement application on AMD64 Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import statistics
import subprocess as sp
import tempfile
import threading
import time

import compact_linux_l19 as base
from compact_linux_l13 import ROOT, digest
from compact_linux_l22 import validate
import compact_linux_l23 as office
from compact_linux_l24_store import create, inspect, seed

READ = ('portfolio', 'dashboard', 'history', 'statement')
WRITE = ('settle', 'status')
SALES = [(f'I{i:04}', 1+i % 32, 1+(i//2) % 64, 1+i % 5) for i in range(256)]
CASH = [(f'D{i:04}', 1+i % 32, 0, 10+i % 20) for i in range(256)]


def command(out, store, args):
    if not args or args[0] not in READ+WRITE:
        raise ValueError('unknown command')
    # Reuse the L23 grant policy. Only the explicit v4 disk accepts long retry.
    mode = 'status' if args[0] in WRITE else 'dashboard'
    options = office.command(out, store, [mode])[:-1]
    options[options.index('576')] = '1152'
    options[options.index('--volume-wait')] = '--volume-retry'
    options[options.index('/py/office.pyc')] = '/py/firm.pyc'
    return options+args


def prepare(out):
    office.prepare(out)
    (out/'office.rc').unlink()
    target = out/'sources/firm.py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l24_firm.py', target)
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[2], dfile='/py/firm.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', target, out/'py/firm.pyc'], check=True)
    (out/'py/orders.csv').write_text(''.join(f'{r},{c},{s},{q}\n' for r,c,s,q in SALES))
    (out/'py/payments.csv').write_text(''.join(f'{r},{c},{n}\n' for r,c,_,n in CASH))
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        parts = command(Path('/usr/glenda/l24'), Path('/dev/sd01'), [modes[0]])
        lines += ['case '+' '.join(modes), '    compact-linux --drive ' +
                  ' '.join("'"+s+"'" if '=' in s else s for s in parts[:-1])+' $*']
    lines += ['case *', '    echo usage: rc firm.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'firm.rc').write_text('\n'.join(lines)+'\n')


def compact(out, store, args):
    start = time.perf_counter_ns()
    p = sp.run([out/'runner', *command(out, store, args)], timeout=900,
               text=True, capture_output=True)
    elapsed = time.perf_counter_ns()-start
    if p.returncode or 'status=0 exited=1 exit=0 ' not in p.stderr:
        raise RuntimeError(p.stdout+p.stderr)
    fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    keys = ('steps', 'syscalls', 'peak_pages', 'forks', 'peak', 'pipebytes', 'waits',
            'barriers', 'reads', 'writes', 'generation', 'hits', 'evictions', 'cache_bytes')
    return dict(command=args, stdout=p.stdout, elapsed_ns=elapsed,
                **{k: fields[k] for k in keys})


def direct(out, db, args):
    p = sp.run([out/'ld.so', '--library-path', out, out/'python', '-B', '-S',
                out/'py/firm.pyc', out, db, out/'py/orders.csv', out/'py/payments.csv', *args],
               timeout=90, text=True, capture_output=True,
               env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
    if p.returncode:
        raise RuntimeError(p.stdout+p.stderr)
    return p.stdout


def check_output(text, quantum, replay=False):
    commits = (128+quantum-1)//quantum
    marker = 'posted 0 replays 512' if replay else 'posted 512 replays 0'
    match = re.fullmatch(
        f'writers 2 commits {commits} {commits} busy_retries ([1-9][0-9]*)\n'
        f'{marker}\nentries 512 due_cents 96535 db_bytes 1073741824\n', text)
    if not match or int(match[1]) > 2*commits:
        raise ValueError('wrong admission or accounting result: '+text)


def check_disk(image, count):
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp)/'trade.db'
        gen, files = inspect(image, db)
        length, sha = files['trade.db']
        if length != 2**30:
            raise ValueError('wrong database length')
        validate(db, SALES+CASH, count)
    return dict(generation=gen, sha256=sha, integrity_check='ok')


def measure(out, store, db, count, quantum):
    image = store/'volume.img'
    create(image, db)
    job = compact(out, store, ['settle', str(quantum)])
    check_output(job['stdout'], quantum)
    if (job['peak'], job['forks'], job['waits'], job['cache_bytes']) != (2, 1, 0, 524288):
        raise ValueError('wrong writer profile')
    result = check_disk(image, count)
    if job['generation'] != result['generation']:
        raise ValueError('wrong generation')
    image.unlink()
    print(quantum, job['elapsed_ns'], job['steps'], job['writes'], job['barriers'], flush=True)
    return dict(quantum=quantum, job=job, disk=result)


def contention(out, store, db, count):
    # Exactly two launches, with the same references. A waiting launcher must
    # reload both banks after taking the lease and see all earlier commits.
    image = store/'volume.img'
    create(image, db)
    gate = threading.Barrier(2, timeout=15)

    def start(_):
        gate.wait()
        return compact(out, store, ['settle', '64'])

    with ThreadPoolExecutor(2) as pool:
        first, second = sorted(pool.map(start, range(2)), key=lambda j: j['generation'])
    check_output(first['stdout'], 64)
    check_output(second['stdout'], 64, True)
    if (first['waits'] or not second['waits'] or not first['writes'] or second['writes']
            or first['generation'] >= second['generation']):
        raise ValueError('missing contention, lock handoff or duplicate suppression')
    disk = check_disk(image, count)
    if disk['generation'] != second['generation']:
        raise ValueError('stale disk')
    return [first, second], disk


def compare(out, root, repeats):
    db = root/'seed.db'
    count = seed(db)
    store = root/'store'
    store.mkdir()
    result = dict(python=digest(out/'python'), invoices=count, probe=office.sample(db),
                  initial=office.file_hash(db), runs=[], summary={})
    for index in range(repeats):
        for quantum in ((64, 4) if index % 2 else (4, 64)):
            result['runs'].append(measure(out, store, db, count, quantum))
    summary = result['summary']
    for quantum in (4, 64):
        group = [r['job'] for r in result['runs'] if r['quantum'] == quantum]
        stats = {k: statistics.median(j[k] for j in group)
                 for k in ('elapsed_ns', 'steps', 'writes', 'barriers', 'reads')}
        stats['postings_per_second'] = 512e9/stats['elapsed_ns']
        summary[str(quantum)] = stats
    if any(summary['64'][k] >= summary['4'][k] for k in ('writes', 'barriers', 'steps')):
        raise ValueError('expected less work for larger batches')
    jobs, disk = contention(out, store, db, count)
    result.update(jobs=jobs, disk=disk, linux=[])
    # Run the same executable directly on the now expendable seed.
    for index, line in enumerate(('settle 64', 'settle 64', 'portfolio', 'statement 1',
                                  'history 1', 'dashboard', 'status')):
        args = line.split()
        ref = direct(out, db, args)
        result['linux'].append(ref)
        if index < 2:
            check_output(ref, 64, index == 1)
        else:
            job = compact(out, store, args)
            if job['stdout'] != ref or job['writes'] or (args[0] in READ and job['barriers']):
                raise ValueError('report mismatch: '+line)
            jobs.append(job)
    validate(db, SALES+CASH, count)
    result['linux_final'] = office.file_hash(db)
    if inspect(store/'volume.img')[1]['trade.db'][1] != disk['sha256']:
        raise ValueError('report changed main database')
    return result


def verify(out, repeats):
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        result = compare(out, Path(tmp), repeats)
    (out/'results.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--zlib', type=Path, required=True)
    parser.add_argument('--sqlite', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--repeats', type=int, choices=range(1, 10), default=3)
    args = parser.parse_args()
    out = args.output.resolve()
    base.build_kit(args.source.resolve(), out, args.zlib.resolve(), args.sqlite.resolve(), args.jobs)
    prepare(out)
    base.compile_runner(out)
    verify(out, args.repeats)
