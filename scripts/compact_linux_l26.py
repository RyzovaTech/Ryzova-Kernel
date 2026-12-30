# SPDX-License-Identifier: GPL-3.0-only
"""Build and compare the 4 GiB settlement application on AMD64 Linux."""
import argparse
import json
from pathlib import Path
import re
import select
import shutil
import statistics
import subprocess as sp
import tempfile
import time

import compact_linux_l19 as base
from compact_linux_l13 import ROOT, digest
from compact_linux_l22 import validate
import compact_linux_l23 as office
import compact_linux_l25 as prev
from compact_linux_l26_store import create, inspect, seed

READ = prev.READ
WRITE = ('settle', 'blackout', 'status', 'start')
SALES, CASH, DUE = prev.SALES, prev.CASH, prev.DUE


def command(out, store, args):
    if not args or args[0] not in READ+WRITE:
        raise ValueError('unknown command')
    mode = 'status' if args[0] in WRITE else 'dashboard'
    options = prev.command(out, store, [mode])[:-1]
    options[options.index('2304')] = '4608'
    options[options.index('134217728')] = '67108864'
    options[options.index('/py/hub.pyc')] = '/py/branch.pyc'
    return options+args


def prepare(out):
    prev.prepare(out)
    (out/'hub.rc').unlink()
    target = out/'sources/branch.py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l26_branch.py', target)
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[2], dfile='/py/branch.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', target, out/'py/branch.pyc'], check=True)
    (out/'py/orders.csv').write_text(''.join(f'{r},{c},{s},{q}\n' for r,c,s,q in SALES))
    (out/'py/payments.csv').write_text(''.join(f'{r},{c},{n}\n' for r,c,_,n in CASH))
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        parts = command(Path('/usr/glenda/l26'), Path('/dev/sd01'), [modes[0]])
        lines += ['case '+' '.join(modes), '    compact-linux --drive ' +
                  ' '.join("'"+s+"'" if '=' in s else s for s in parts[:-1])+' $*']
    lines += ['case *', '    echo usage: rc branch.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'branch.rc').write_text('\n'.join(lines)+'\n')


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
    if fields['waits'] or fields['cache_bytes'] != 524288:
        raise ValueError('unexpected lease wait or cache size')
    if args[0] == 'settle' or 'resumed pending batch' in p.stdout:
        if (fields['forks'], fields['peak'], fields['arena_peak']) != (7, 8, 536870912):
            raise ValueError('writer profile mismatch')
    return dict(command=args, arena_peak=fields['arena_peak'], stdout=p.stdout, elapsed_ns=elapsed,
                **{k: fields[k] for k in keys})


def direct(out, db, args):
    p = sp.run([out/'ld.so', '--library-path', out, out/'python', '-B', '-S',
                out/'py/branch.pyc', out, db, out/'py/orders.csv', out/'py/payments.csv', *args],
               timeout=90, text=True, capture_output=True,
               env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
    if p.returncode:
        raise RuntimeError(p.stdout+p.stderr)
    return p.stdout


def check_output(text, quantum, replay=0):
    commits = (32+quantum-1)//quantum
    expected = ('writers 8 commits '+(' '.join([str(commits)]*8))+
                ' busy_retries 0 1 1 1 1 1 1 1\n'
                f'posted {512-replay} replays {replay}\n'
                f'entries 512 due_cents {DUE} db_bytes 4294967296\n')
    if text != expected:
        raise ValueError('unexpected accounting or writer output: '+text)


def check_disk(image, count):
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp)/'trade.db'
        gen, files = inspect(image, db)
        length, sha = files['trade.db']
        if length != 2**32:
            raise ValueError('wrong database length')
        validate(db, SALES+CASH, count)
    return dict(generation=gen, sha256=sha, integrity_check='ok')


def measure(out, store, db, count, quantum):
    image = store/'volume.img'
    create(image, db)
    job = compact(out, store, ['settle', str(quantum)])
    check_output(job['stdout'], quantum)
    result = check_disk(image, count)
    if job['generation'] != result['generation']:
        raise ValueError('wrong generation')
    image.unlink()
    print(quantum, job['elapsed_ns'], job['steps'], job['writes'], job['barriers'], flush=True)
    return dict(quantum=quantum, job=job, disk=result)


def benchmark(out, store, db, count, repeats):
    runs = []
    for index in range(repeats):
        for quantum in ((32, 4) if index % 2 else (4, 32)):
            runs.append(measure(out, store, db, count, quantum))
    summary = {}
    for quantum in (4, 32):
        group = [r['job'] for r in runs if r['quantum'] == quantum]
        stats = {k: statistics.median(j[k] for j in group)
                 for k in ('elapsed_ns', 'steps', 'writes', 'barriers', 'reads')}
        stats['postings_per_second'] = 512e9/stats['elapsed_ns']
        summary[str(quantum)] = stats
    if any(summary['32'][k] >= summary['4'][k] for k in ('writes', 'barriers', 'steps')):
        raise ValueError('expected less work for larger batches')
    return dict(runs=runs, summary=summary)


def interrupt(out, store):
    # Separate from the VM test of volatile drive-cache loss. Kill only our
    # hosted child and only after the second transaction has begun.
    args = ['blackout', '16']
    with sp.Popen([out/'runner', *command(out, store, args)], stdout=sp.PIPE,
                  stderr=sp.PIPE) as child:
        try:
            if not select.select([child.stdout], [], [], 300)[0]:
                raise TimeoutError('no cut signal')
            marker = child.stdout.readline()
        finally:
            child.kill()
            _, errors = child.communicate()
        if child.returncode != -9 or marker != b'POWER WINDOW OPEN\n':
            raise ValueError((marker, errors))
    return dict(command=args, signal=9, stdout=marker.decode())


def recover(out, store, db, count):
    image = store/'volume.img'
    create(image, db)
    initial = office.file_hash(db)
    jobs = [interrupt(out, store)]
    generation, files = inspect(image)
    if (set(files) != {'trade.db', 'trade.db-wal', 'trade.db.pending'} or
            files['trade.db'] != (2**32, initial) or files['trade.db-wal'][0] <= 32 or
            files['trade.db.pending'][0] <= 4):
        raise ValueError('expected unchanged main database, pending request and WAL')
    prefix = 'auto-recovered\nresumed pending batch\n'
    resumed = compact(out, store, ['start', '1'])
    if not resumed['stdout'].startswith(prefix) or resumed['generation'] <= generation:
        raise ValueError('expected recovery and restart')
    check_output(resumed['stdout'][len(prefix):].split('client ', 1)[0], 16, 32)
    disk = check_disk(image, count)
    if disk['generation'] != resumed['generation']:
        raise ValueError('stale recovery')
    replay = compact(out, store, ['settle', '32'])
    check_output(replay['stdout'], 32, 512)
    if inspect(image)[1] != {'trade.db': (2**32, disk['sha256'])}:
        raise ValueError('replay changed the database')
    jobs.extend([resumed, replay])
    return dict(python=digest(out/'python'), invoices=count, initial=initial,
                probe=office.sample(db), interrupted=files, jobs=jobs, disk=disk)


def reports(out, store, db, count, result):
    # The caller passes an expendable seed. Use the identical ELF on Linux.
    linux = {}
    for line in ('settle 32', 'portfolio', 'statement 1', 'history 1', 'brief 1',
                 'dashboard', 'status'):
        args = line.split()
        ref = direct(out, db, args)
        linux[line] = ref
        if args[0] == 'settle':
            check_output(ref, 32)
            continue
        job = compact(out, store, args)
        if job['stdout'] != ref or job['writes'] or (args[0] in READ and job['barriers']):
            raise ValueError('report mismatch: '+line)
        result['jobs'].append(job)
        print(line, job['steps'], job['elapsed_ns'], flush=True)
    if linux['brief 1'] != linux['history 1']+linux['statement 1']:
        raise ValueError('incomplete brief')
    if not result['jobs'][1]['stdout'].endswith(linux['brief 1']):
        raise ValueError('recovered brief mismatch')
    work = {' '.join(j['command']): j['steps'] for j in result['jobs']}
    if work['brief 1'] >= work['statement 1']+work['history 1']:
        raise ValueError('brief did not reduce instructions')
    validate(db, SALES+CASH, count)
    result.update(linux=linux, linux_final=office.file_hash(db))
    if inspect(store/'volume.img')[1] != {'trade.db': (2**32, result['disk']['sha256'])}:
        raise ValueError('reports changed database')


def verify(out, repeats):
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        db = root/'seed.db'
        count = seed(db)
        store = root/'store'
        store.mkdir()
        stats = benchmark(out, store, db, count, repeats)
        result = recover(out, store, db, count)
        reports(out, store, db, count, result)
        result.update(stats)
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
