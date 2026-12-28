# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild the L21 inventory CLI and check it against the identical ELF on Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import tempfile

import compact_linux_l19 as base
from compact_linux_l13 import ROOT, digest
from compact_linux_volume import create, inspect

READ = ('help', 'audit', 'reorder', 'show', 'history')
WRITE = ('init', 'ship', 'receive', 'dispatch', 'writers', 'cut', 'crash', 'recover')
SAMPLE = b'1,90\n2,80\n16384,4\n'


def command(out, store, args):
    if not args or args[0] not in READ+WRITE:
        raise ValueError('invalid command')
    access = 'r' if args[0] in READ else 'rw'
    options = ['-r', '--vm-cow', '536870912', '--job-locks', '--store-lock', '/data',
               '--store-mib', '16', '--volume']
    if access == 'rw':
        options += ['--wal-index', 'stock.db-shm']
    options += ['-M', f'r:/py={out}/py', '-M', f'{access}:/data={store}',
                '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    for name in base.LIBS:
        options += ['-x', f'/lib/{name}={out}/{name}']
    return options + [str(out/'python'), '-B', '-S', '/py/stock.pyc',
                      '/lib', '/data/stock.db', '/py/order.csv', *args]


def prepare(out):
    for stage in base.STAGES:
        (out/(stage+'.rc')).unlink(missing_ok=True)
    for name in ('wal.py', 'wal.pyc'):
        (out/'py'/name).unlink(missing_ok=True)
    source = out/'py/stock.py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l21_stock.py', source)
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[1]+'c', dfile='/py/stock.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', source], check=True)
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        options = command(Path('/usr/glenda/l21'), Path('/dev/sd01'),
                          [modes[0]])
        lines += ['case '+' '.join(modes),
                  '    compact-linux --drive ' + ' '.join(
                      "'"+s+"'" if '=' in s else s for s in options[:-1])+' $*']
    lines += ['case *', '    echo usage: rc stock.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'stock.rc').write_text('\n'.join(lines)+'\n')
    (out/'py/order.csv').write_bytes(SAMPLE)


def frames(raw):
    if (int.from_bytes(raw[:4], 'big') not in (0x377f0682, 0x377f0683) or
            int.from_bytes(raw[8:12], 'big') != 4096 or (len(raw)-32) % 4120):
        raise ValueError('wrong WAL layout')
    offsets = range(32, len(raw), 4120)
    commits = [i+1 for i, off in enumerate(offsets) if any(raw[off+4:off+8])]
    if len(commits) != 2 or len(offsets)-commits[-1] < 16:
        raise ValueError('expected two commits and a spilled incomplete transaction')
    return {'frames': len(offsets), 'commits': commits, 'uncommitted': len(offsets)-commits[-1]}


def validate(raw, moves):
    # Independently check every stock row and movement using system SQLite.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp).resolve()/'check.db'
        path.write_bytes(raw)
        db = sqlite3.connect(path.as_uri()+'?immutable=1&mode=ro', uri=True)
        try:
            counts = [100]*16384
            for _, _, sku, delta in moves:
                counts[sku-1] += delta
            if (len(raw) <= 8*1024*1024 or db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]
                    or db.execute('SELECT ticket,line,sku,delta FROM moves ORDER BY seq').fetchall() != moves
                    or db.execute('SELECT * FROM stock ORDER BY sku').fetchall() !=
                    [(i, q, 100+i % 5000, bytes(600)) for i, q in enumerate(counts, 1)]):
                raise RuntimeError('independent inventory check failed')
        finally:
            db.close()


def verify(out):
    runner = base.compile_runner(out)
    denied = base.compile_runner(out, True)
    results = {'python_sha256': digest(out/'python'), 'jobs': []}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        host, store = Path(tmp)/'linux', Path(tmp)/'compact'
        host.mkdir()
        store.mkdir()
        image = store/'volume.img'
        create(image)
        p = sp.run([denied, *command(out, store, ['init'])], capture_output=True, timeout=180)
        if p.returncode != 2 or b'[Errno 5]' not in p.stderr or inspect(image) != (0, {}):
            raise RuntimeError('denied barrier did not prevent initialization')
        results['failed_sync_refused'] = True
        moves = []
        for cmd in ('init', 'crash', 'recover', 'ship ship-1 1 7', 'dispatch order-2',
                    'dispatch order-2', 'history 1', 'reorder', 'audit', 'receive in-3 2 30', 'show 2'):
            args = cmd.split()
            if cmd == 'crash':
                moves.extend([('in-1', 1, 1, 15), ('ship-1', 1, 1, -7)])
            elif cmd == 'dispatch order-2' and len(moves) == 2:
                moves.extend([('order-2', 1, 1, -90), ('order-2', 2, 2, -80), ('order-2', 3, 16384, -4)])
            elif args[0] == 'receive':
                moves.append(('in-3', 1, 2, 30))
            direct = sp.run([out/'ld.so', '--library-path', out, out/'python', '-B', '-S',
                             out/'py/stock.pyc', out, host/'stock.db', out/'py/order.csv', *args],
                            timeout=60, text=True, capture_output=True,
                            env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
            p = sp.run([runner, *command(out, store, args)], timeout=240, text=True, capture_output=True)
            exitcode = 17 if cmd == 'crash' else 0
            if (direct.returncode != exitcode or p.returncode != (2 if exitcode else 0)
                    or f'status=0 exited=1 exit={exitcode} ' not in p.stderr
                    or p.stdout != direct.stdout):
                raise RuntimeError(cmd+' '+direct.stdout+direct.stderr+p.stdout+p.stderr)
            generation, files = inspect(image)
            if files['stock.db'] != (host/'stock.db').read_bytes():
                raise RuntimeError(cmd+' database differs from Linux')
            fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
            job = dict(command=cmd, stdout=p.stdout, generation=generation,
                       database=digest(host/'stock.db'), size=len(files['stock.db']),
                       **{k: fields[k] for k in ('steps', 'syscalls', 'peak_pages', 'forks',
                                                'peak', 'pipebytes', 'exit')})
            if exitcode:
                # No live host connections. Discard the reference index to
                # require both engines to rebuild it on the next invocation.
                (host/'stock.db-shm').unlink()
                state = frames(files['stock.db-wal'])
                if (state != frames((host/'stock.db-wal').read_bytes()) or
                        set(files) != {'stock.db', 'stock.db-wal'} or
                        (job['forks'], job['peak'], job['pipebytes']) != (1, 2, 5)):
                    raise RuntimeError('incorrect writer overlap or WAL spill')
                job['wal'] = state
            else:
                if set(files) != {'stock.db'} or fields['generation'] != generation:
                    raise RuntimeError('unexpected sidecar or generation')
                job['barriers'] = fields['barriers']
                validate(files['stock.db'], moves)
            results['jobs'].append(job)
            print(cmd, job['steps'], generation, flush=True)
    (out/'results.json').write_text(json.dumps(results, sort_keys=True, indent=2)+'\n')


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
