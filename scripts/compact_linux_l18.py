# SPDX-License-Identifier: GPL-3.0-only
"""Build a locked CPython environment and verify process and journal recovery."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import tempfile

import compact_linux_l16 as base
import compact_linux_l17 as prior
from compact_linux_l13 import ROOT, digest, pack_runtime
from compact_linux_wheels import wheel_plan

ROOTS = ['report-db>=1,<2', 'release-report!=2', 'pyhumps==3.8.0']
LIB = ['array.so', '_sqlite3.so', 'libsqlite3.so']
STAGES = ('install', 'reuse', 'exercise', 'recover', 'report')


def command(mode, out, state):
    if mode not in STAGES:
        raise ValueError('unknown stage')
    rights = 'rw' if mode == 'install' else 'r'
    argv = ['-r', '--vm-cow', prior.LIMIT, '-M', f'r:/py={out}/py',
            '-M', f'{rights}:/store={state}/store',
            '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    python = [str(out/'python'), '-B', '-S']
    if mode in ('install', 'reuse'):
        if mode == 'install':
            argv += ['-M', f'r:/wheels={out}/wheels', '-x', f'/lib/zlib.so={out}/zlib.so']
        return argv + python + ['/py/environment.py', '/lib', '/store/site', '/wheels']
    rights = 'r' if mode == 'report' else 'rw'
    argv += ['--job-locks', '-M', f'{rights}:/data={state}/data']
    for name in LIB:
        argv += ['-x', f'/lib/{name}={out}/{name}']
    return argv + python + ['/py/ledger.py', mode, '/lib', '/store/site', '/data/orders.db']


def prepare(src, out):
    home = out/'py'
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import py_compile, sys
from pathlib import Path
src, dest = map(Path, sys.argv[1:])
modules = ['_compat_pickle', 'pickle', 'socket']
modules.extend('multiprocessing/' + name for name in
               ('__init__', 'context', 'popen_fork', 'process', 'reduction', 'util'))
for name in modules:
    target = dest / (name + '.pyc')
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(str(src / (name + '.py')), cfile=str(target),
                       dfile='/py/lib/python3.12/' + name + '.py', doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src/'Lib', home/'lib/python3.12'], check=True)
    for name in ('ledger', 'environment'):
        shutil.copyfile(ROOT/f'tests/fixtures/tos1_l18_{name}.py', home/(name+'.py'))
    shutil.copyfile(ROOT/'scripts/compact_linux_wheels.py', home/'install.py')
    lock = out/'wheels/lock.txt'
    selected, files = wheel_plan(lock, ROOTS)
    spec = dict(lock=digest(lock), roots=ROOTS, selected=selected,
                files={k: hashlib.sha256(v).hexdigest() for k, v in files.items()})
    (home/'environment.json').write_text(json.dumps(spec, sort_keys=True, indent=2)+'\n')
    pack_runtime(out)
    for mode in STAGES:
        path = Path('/usr/glenda/l18')
        args = command(mode, path, Path('/usr/glenda/l18-state'))
        line = ' '.join("'" + arg + "'" if '=' in arg else arg for arg in args)
        (out/(mode+'.rc')).write_text('# SPDX-License-Identifier: GPL-3.0-only\n'
                                     'compact-linux --drive ' + line + '\n')


def host_command(mode, out, state):
    python = [out/'ld.so', '--library-path', out, out/'python', '-B', '-S']
    site = state/'store/site'
    if mode in ('install', 'reuse'):
        return python + [out/'py/environment.py', out, site, out/'wheels']
    return python + [out/'py/ledger.py', mode, out, site, state/'data/orders.db']


def verify(out):
    parts = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    runner = out/'runner'
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(ROOT/f'ryzova/compat/linux/{name}.c' for name in parts),
            ROOT/'tests/fixtures/tos1_l18_nosync.c', '-Wl,--wrap=fsync', '-o', runner],
           check=True)
    stages = {'mount_fsync': 'EOPNOTSUPP'}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        host, guest = Path(tmp)/'host', Path(tmp)/'guest'
        for directory in (host, guest):
            (directory/'store').mkdir(parents=True)
            (directory/'data').mkdir()
        db = guest/'data/orders.db'
        journal = guest/'data/orders.db-journal'
        for mode in STAGES:
            reference = sp.check_output(host_command(mode, out, host),
                                        env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'},
                                        text=True, timeout=60)
            run = sp.run([runner, *command(mode, out, guest)], capture_output=True,
                         timeout=300, text=True)
            if run.returncode or run.stdout != reference or 'status=0 exited=1 exit=0' not in run.stderr:
                raise RuntimeError(mode + ': ' + run.stdout + run.stderr)
            fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', run.stderr)}
            stages[mode] = dict(fields, stdout=run.stdout)
            if mode in ('install', 'reuse'):
                label = 'reused' if mode == 'reuse' else 'installed'
                if 'verified 18 package files' not in run.stdout or not run.stdout.startswith(label):
                    raise RuntimeError('unexpected environment')
                continue
            if db.read_bytes() != (host/'data/orders.db').read_bytes():
                raise RuntimeError('database differs from Linux')
            stages[mode]['database'] = digest(db)
            if mode == 'exercise':
                if (fields['forks'] != 2 or fields['pipebytes'] != 2 or not fields['shared_pages']
                        or 'SQLITE_BUSY' not in run.stdout or journal.stat().st_size <= 512):
                    raise RuntimeError('missing worker, contention or journal evidence')
                stages[mode]['journal_bytes'] = journal.stat().st_size
            elif (journal.exists() or '256 pageChecksum=98689' not in run.stdout
                  or digest(db) == stages['exercise']['database']
                  or digest(db) != stages['recover']['database']):
                raise RuntimeError('recovery or report changed the expected state')
        reader = sqlite3.connect(db.as_uri()+'?mode=ro', uri=True)
        try:
            rows = reader.execute('SELECT * FROM orders ORDER BY id').fetchall()
            if rows != [(i, i*3+(i == 1), 'x'*48) for i in range(1, 257)]:
                raise RuntimeError('incorrect recovered rows')
        finally:
            reader.close()
        # Compare interpreter work for the same report with site startup enabled.
        args = command('report', out, guest)
        args.remove('-S')
        normal = sp.run([runner, *args], text=True, capture_output=True, timeout=300)
        if normal.returncode or normal.stdout != stages['report']['stdout']:
            raise RuntimeError(normal.stdout + normal.stderr)
        stages['report_with_site_steps'] = int(re.search(r'steps=(\d+)', normal.stderr)[1])
        (guest/'store/site/report_db.py').write_bytes(b'raise AssertionError("modified")\n')
        bad = sp.run([runner, *command('report', out, guest)], text=True, capture_output=True,
                     timeout=300)
        if (bad.returncode != 2 or 'ValueError: package digest mismatch' not in bad.stderr
                or bad.stdout or digest(db) != stages['report']['database']):
            raise RuntimeError('changed package was not rejected cleanly: '+bad.stderr)
        stages['mutation_rejected'] = True
    data = json.dumps(stages, indent=2, sort_keys=True)
    (out/'results.json').write_text(data+'\n')
    print(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    for arg in ('packaging', 'humps-root', 'sqlite', 'zlib'):
        parser.add_argument('--'+arg, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, out = args.source.resolve(), args.output.resolve()
    if out.exists() or out.is_relative_to(src) or args.jobs < 1:
        parser.error('expected a fresh output outside CPython and a positive job count')
    musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
    prior.build(src, out, musl, args.jobs, base.jobs.MODULES)
    base.vm.link(src, out, musl)
    base.vm.library(src, out, args.packaging.resolve())
    base.modules(src, out, musl, args.zlib.resolve(), args.sqlite.resolve(), offline_recovery=True)
    base.payload(out, args.humps_root.resolve())
    prior.prepare(src, out, musl)
    prepare(src, out)
    verify(out)


if __name__ == '__main__':
    main()
