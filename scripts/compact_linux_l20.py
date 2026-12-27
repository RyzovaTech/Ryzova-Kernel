# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild the L20 terminal ledger and check it against the identical ELF on Linux."""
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

READ = ('help', 'audit', 'report', 'show', 'history')
WRITE = ('init', 'readers', 'recover', 'transfer', 'batch')
SAMPLE = b'2,1,100\n1,3,11\n3,8192,7\n'


def command(out, store, args, policy='full', native=False):
    if not args or args[0] not in READ+WRITE or policy not in ('full', 'reboot'):
        raise ValueError('invalid command or durability policy')
    access = 'r' if args[0] in READ else 'rw'
    options = ['-r', '--vm-cow', '536870912', '--job-locks', '--store-lock', '/data',
               '--store-mib', '8']
    if access == 'rw':
        options += ['--wal-index', 'bank.db-shm']
        if native:
            options.append('--hjfs-sync')
    options += ['-M', f'r:/py={out}/py', '-M', f'{access}:/data={store}',
                '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    for name in base.LIBS:
        options += ['-x', f'/lib/{name}={out}/{name}']
    return options + [str(out/'python'), '-B', '-S', '/py/ledger.pyc',
                      '/lib', '/data/bank.db', policy, *args]


def prepare(out):
    for stage in base.STAGES:
        (out/(stage+'.rc')).unlink(missing_ok=True)
    for name in ('wal.py', 'wal.pyc'):
        (out/'py'/name).unlink(missing_ok=True)
    source = out/'py/ledger.py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l20_ledger.py', source)
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[1]+'c', dfile='/py/ledger.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', source], check=True)
    lines = ['# SPDX-License-Identifier: GPL-3.0-only', 'switch($1){']
    for modes in (WRITE, READ):
        options = command(Path('/usr/glenda/l20'), Path('/usr/glenda/l20-data'),
                          [modes[0]], 'reboot', True)
        lines += ['case '+' '.join(modes),
                  '    compact-linux --drive ' + ' '.join(
                      "'"+s+"'" if '=' in s else s for s in options[:-1])+' $*']
    lines += ['case *', '    echo usage: rc ledger.rc '+' '.join(READ+WRITE), '    exit usage', '}']
    (out/'ledger.rc').write_text('\n'.join(lines)+'\n')
    (out/'sample.csv').write_bytes(SAMPLE)


def validate(path, moves):
    balances = [100000+i for i in range(1, 8193)]
    for src, dst, units in moves:
        balances[src-1] -= units
        balances[dst-1] += units
    db = sqlite3.connect(path.as_uri()+'?immutable=1&mode=ro', uri=True)
    try:
        if (path.stat().st_size < 2*1024*1024 or
                db.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or
                db.execute('SELECT src,dst,units FROM moves ORDER BY seq').fetchall() != moves or
                db.execute('SELECT * FROM accounts ORDER BY id').fetchall() !=
                [(i, b, bytes(320)) for i, b in enumerate(balances, 1)]):
            raise RuntimeError('independent ledger check failed')
    finally:
        db.close()


def verify(out):
    normal = base.compile_runner(out)
    denied = base.compile_runner(out, True)
    evidence = {'python_sha256': digest(out/'python'), 'jobs': []}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        host, full, reboot = [Path(tmp)/name for name in ('linux', 'full', 'reboot')]
        for store in (host, full, reboot):
            store.mkdir()

        def compact(store, args, policy, fail=None):
            runner = denied if store == reboot else normal
            job = sp.run([runner, *command(out, store, args, policy)],
                         capture_output=True, text=True, timeout=240)
            if fail:
                if job.returncode != 2 or fail not in job.stderr or job.stdout:
                    raise RuntimeError('expected '+fail+' '+job.stdout+job.stderr)
                return
            if job.returncode or 'status=0 exited=1 exit=0' not in job.stderr:
                raise RuntimeError(job.stdout+job.stderr)
            fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', job.stderr)}
            return dict(command=args, policy=policy, stdout=job.stdout,
                        **{k: fields[k] for k in ('steps', 'syscalls', 'peak_pages',
                                                 'forks', 'peak', 'pipebytes')})

        compact(reboot, ['init'], 'full', '[Errno 95]')
        if list(reboot.iterdir()):
            raise RuntimeError('unsupported sync modified store')
        evidence['full_refused_without_sync'] = True
        moves = []
        for args in (['init'], ['readers'], ['recover'], ['transfer', '1', '2', '5'],
                     ['batch'], ['history', '1'], ['show', '8192'], ['report'], ['audit']):
            action = args[0]
            if action == 'readers':
                moves.extend([(1, 8192, 17), (1, 2, 23)])
            elif action == 'transfer':
                moves.append((1, 2, 5))
            elif action == 'batch':
                moves.extend([(2, 1, 100), (1, 3, 11), (3, 8192, 7)])
                for store in (host, full, reboot):
                    (store/'bank.db.csv').write_bytes(SAMPLE)
            direct = sp.check_output([out/'ld.so', '--library-path', out, out/'python',
                                      '-B', '-S', out/'py/ledger.pyc', out, host/'bank.db',
                                      'full', *args], text=True, timeout=60,
                                     env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'})
            if action == 'readers':
                # All Linux processes have exited. Discard the reference
                # index to require reconstruction on the next invocation.
                index = host/'bank.db-shm'
                if index.stat().st_size != 32768:
                    raise RuntimeError('unexpected index size')
                index.unlink()
            for store in (full, reboot):
                db = store/'bank.db'
                stats = compact(store, args, store.name)
                if stats['stdout'] != direct or db.read_bytes() != (host/'bank.db').read_bytes():
                    raise RuntimeError(action+' differs from Linux')
                if (store/'bank.db-shm').exists():
                    raise RuntimeError('volatile index was persisted')
                stats['database'] = digest(db)
                wal = store/'bank.db-wal'
                receipt = store/'bank.db.pending'
                if action == 'readers':
                    if ((stats['forks'], stats['peak'], stats['pipebytes']) != (2, 3, 6) or
                            'frames 9 checkpointed 0 5' not in direct or
                            wal.stat().st_size != 32+9*(4096+24) or
                            receipt.read_bytes() != bytes.fromhex(digest(wal))):
                        raise RuntimeError('unexpected reader or WAL state')
                    stats['wal'] = digest(wal)
                    compact(store, ['report'], store.name, 'FileExistsError')
                    raw = wal.read_bytes()
                    wal.write_bytes(raw[:-1])
                    compact(store, ['recover'], store.name, 'WAL digest mismatch')
                    if wal.read_bytes() != raw[:-1] or digest(db) != stats['database']:
                        raise RuntimeError('torn WAL was modified')
                    wal.write_bytes(raw)
                else:
                    if wal.exists() or receipt.exists():
                        raise RuntimeError('unexpected sidecar')
                    validate(db, moves)
                print(store.name, *args, stats['steps'], flush=True)
                evidence['jobs'].append(stats)
        for store in (full, reboot):
            db = store/'bank.db'
            before = digest(db)
            (store/'bank.db.csv').write_bytes(b'1,2,3\n1,3,9999999\n')
            compact(store, ['batch'], store.name, 'insufficient funds')
            if digest(db) != before:
                raise RuntimeError('partial batch applied')
            validate(db, moves)
    evidence['torn_wal_refused'] = evidence['failed_batch_rolled_back'] = True
    (out/'results.json').write_text(json.dumps(evidence, indent=2, sort_keys=True)+'\n')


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
