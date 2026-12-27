# SPDX-License-Identifier: GPL-3.0-only
"""Build a small CPython WAL runtime and compare it to the same ELF on Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import statistics
import subprocess as sp
import tempfile

from compact_linux_l13 import ROOT, build, digest
import compact_linux_l16 as base

LIBS = ('_sqlite3.so', 'libsqlite3.so')
STAGES = ('write', 'recover', 'report', 'snapshot', 'restore')


def command(stage, out, store, policy='full', source=False):
    if stage not in (*STAGES, 'reference') or policy not in ('full', 'reboot'):
        raise ValueError('invalid stage or policy')
    access = 'r' if stage in ('report', 'reference') else 'rw'
    args = ['-r', '--vm-cow', '536870912', '--job-locks', '--store-lock', '/data',
            '-M', f'r:/py={out}/py', '-M', f'{access}:/data={store}',
            '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    for name in LIBS:
        args += ['-x', f'/lib/{name}={out}/{name}']
    script = '/py/wal.py' if source else '/py/wal.pyc'
    return args + [str(out/'python'), '-B', '-S', script, stage, '/lib', '/data/orders.db', policy]


def prepare(src, out):
    """Compile the application and its import closure with target Python."""
    home = out/'py'
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l19_wal.py', home/'wal.py')
    sp.run([out/'build/python', '-I', '-B', '-S', '-c', '''
import collections.abc, datetime, importlib.util, sys
from pathlib import Path
root, home = map(Path, sys.argv[1:])
dest = home/'lib/python3.12'
modules = {Path(m.__file__).resolve().relative_to(root.resolve()) for m in sys.modules.values()
           if getattr(m, '__file__', None) and m.__spec__ and m.__spec__.origin != 'frozen'
           and m.__file__.endswith('.py')}
modules.update(map(Path, ('encodings/ascii.py', 'encodings/latin_1.py', 'importlib/util.py',
                         'sqlite3/__init__.py', 'sqlite3/dbapi2.py')))
import py_compile, shutil
shutil.copyfile(root/'os.py', dest/'os.py')
for name in sorted(modules):
    target = dest/name.with_suffix('.pyc')
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(str(root/name), cfile=str(target), dfile='/py/lib/python3.12/'+str(name),
                       doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
py_compile.compile(str(home/'wal.py'), cfile=str(home/'wal.pyc'), dfile='/py/wal.py',
                   doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src/'Lib', home], check=True)
    for path in (home/'lib/python3.12/sqlite3').glob('*.py'):
        path.unlink()
    for stage in STAGES:
        args = command(stage, Path('/usr/glenda/l19'), Path('/usr/glenda/l19-data'), 'reboot')
        line = ' '.join("'" + s + "'" if '=' in s else s for s in args)
        (out/(stage+'.rc')).write_text('# SPDX-License-Identifier: GPL-3.0-only\n'
                                      'compact-linux --drive ' + line + '\n')


def compile_runner(out, denied=False):
    core = ROOT/'ryzova/compat/linux'
    names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    runner = out/('deny-sync' if denied else 'runner')
    extra = ([ROOT/'tests/fixtures/tos1_l18_nosync.c', '-Wl,--wrap=fsync'] if denied else [])
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(core/(name+'.c') for name in names), *extra, '-o', runner], check=True)
    return runner


def build_kit(src, out, zlib, sqlite, jobs):
    musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
    if out.exists() or out.is_relative_to(src) or jobs < 1:
        raise ValueError('use a new output directory outside CPython and a positive job count')
    build(src, out, musl, jobs, base.jobs.MODULES)
    base.vm.link(src, out, musl)
    (out/'py/lib/python3.12/lib-dynload').mkdir(parents=True)
    base.modules(src, out, musl, zlib, sqlite)
    prepare(src, out)


def inspect_wal(path):
    raw = path.read_bytes()
    page = int.from_bytes(raw[8:12], 'big')
    if (int.from_bytes(raw[:4], 'big') not in (0x377f0682, 0x377f0683) or
            page != 1024 or len(raw) <= 65536 or (len(raw)-32) % (page+24)):
        raise RuntimeError('unexpected WAL framing')
    offsets = range(32, len(raw), page+24)
    commits = [i for i, off in enumerate(offsets) if any(raw[off+4:off+8])]
    if len(commits) != 2 or commits[-1] == len(offsets)-1:
        raise RuntimeError('expected two commits followed by uncommitted frames')
    return dict(bytes=len(raw), frames=len(offsets), commits=len(commits),
                uncommitted=len(offsets)-1-commits[-1])


def validate(path):
    reader = sqlite3.connect(path.as_uri()+'?immutable=1&mode=ro', uri=True)
    try:
        rows = reader.execute('SELECT * FROM orders ORDER BY id').fetchall()
        if rows != [(i, i*3 + (7 if i == 1 else 0), bytes(48)) for i in range(1, 4097)]:
            raise RuntimeError('ledger differs from committed rows')
    finally:
        reader.close()


def verify(out, repeats=3):
    if not 1 <= repeats <= 10:
        raise ValueError('expected 1 to 10 trials')
    normal = compile_runner(out)
    denied = compile_runner(out, True)
    evidence = {'python_sha256': digest(out/'python'), 'trials': []}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        host, full, reboot = [Path(tmp)/d for d in ('linux', 'compact', 'reboot')]
        for store in (host, full, reboot):
            store.mkdir()

        def compact(stage, store, policy, source=False, fail=None):
            runner = denied if store == reboot else normal
            job = sp.run([runner, *command(stage, out, store, policy, source)],
                         capture_output=True, timeout=240, text=True)
            if fail:
                if job.returncode != 2 or fail not in job.stderr or job.stdout:
                    raise RuntimeError('expected refusal '+fail+' '+job.stderr)
                return
            if job.returncode or 'status=0 exited=1 exit=0' not in job.stderr:
                raise RuntimeError(job.stdout + job.stderr)
            fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', job.stderr)}
            return dict(stdout=job.stdout, **{k: fields[k] for k in
                        ('steps', 'syscalls', 'file_bytes', 'peak_pages', 'forks')})

        compact('write', reboot, 'full', fail='[Errno 95]')
        if list(reboot.iterdir()):
            raise RuntimeError('unsupported sync modified store')
        evidence['unsupported_full_rejected'] = True
        for stage in STAGES:
            if stage == 'restore':
                for store in (host, full, reboot):
                    (store/'orders.db').rename(store/'previous.db')
            direct = sp.check_output([out/'ld.so', '--library-path', out, out/'python',
                                      '-B', '-S', out/'py/wal.pyc', stage, out, host/'orders.db', 'full'],
                                     text=True, env={'PYTHONHOME': str(out/'py'), 'LC_ALL': 'C'},
                                     timeout=60)
            for policy, store in [('full', full), ('reboot', reboot)]:
                db = store/'orders.db'
                stats = compact(stage, store, policy)
                if stats['stdout'] != direct.replace('17 full', '17 '+policy):
                    raise RuntimeError(stage+' output differs from Linux')
                if db.read_bytes() != (host/'orders.db').read_bytes():
                    raise RuntimeError(stage+' database differs from Linux')
                stats['database'] = digest(db)
                if stage == 'write':
                    stats['wal'] = inspect_wal(store/'orders.db-wal')
                    if stats['forks'] != 1 or stats['wal'] != inspect_wal(host/'orders.db-wal'):
                        raise RuntimeError('writer or WAL differs')
                else:
                    if (store/'orders.db-wal').exists() or (store/'orders.db-shm').exists():
                        raise RuntimeError('unexpected sidecar')
                    validate(db)
                    if stage == 'snapshot':
                        archive = store/'orders.db.backup'
                        stats['snapshot'] = digest(archive)
                        if archive.read_bytes() != bytes.fromhex(digest(db))+db.read_bytes():
                            raise RuntimeError('snapshot mismatch')
                    if stage == 'restore' and digest(store/'previous.db') != digest(db):
                        raise RuntimeError('restored data changed')
                evidence.setdefault(policy, {})[stage] = stats
                print(policy, stage, stats['steps'], flush=True)

        # Rotate order to reduce bias from warm caches. Compare identical reports.
        variants = [('rows', 'reference', True), ('sql', 'report', True), ('pyc', 'report', False)]
        for i in range(repeats):
            for label, stage, source in variants[i % 3:] + variants[:i % 3]:
                stats = compact(stage, full, 'full', source)
                if (stats.pop('stdout') != evidence['full']['report']['stdout'] or
                        digest(full/'orders.db') != evidence['full']['recover']['database']):
                    raise RuntimeError('report mismatch')
                evidence['trials'].append(dict(round=i+1, variant=label, **stats))
        evidence['median_steps'] = {
            name: statistics.median(row['steps'] for row in evidence['trials'] if row['variant'] == name)
            for name, _, _ in variants}
        archive = full/'orders.db.backup'
        restored = full/'orders.db'
        compact('restore', full, 'full', fail='FileExistsError')
        if digest(restored) != evidence['full']['recover']['database']:
            raise RuntimeError('overwrote active database')
        restored.unlink()
        archive.write_bytes(archive.read_bytes()[:-1])
        compact('restore', full, 'full', fail='snapshot digest mismatch')
        if restored.exists():
            raise RuntimeError('published damaged archive')
        evidence['damaged_restore_rejected'] = True
    (out/'results.json').write_text(json.dumps(evidence, indent=2, sort_keys=True)+'\n')
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--zlib', type=Path, required=True)
    parser.add_argument('--sqlite', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--repeats', type=int, default=3)
    args = parser.parse_args()
    out = args.output.resolve()
    build_kit(args.source.resolve(), out, args.zlib.resolve(), args.sqlite.resolve(), args.jobs)
    print(verify(out, args.repeats)['median_steps'])


if __name__ == '__main__':
    main()
