# SPDX-License-Identifier: GPL-3.0-only
"""Compare a Linux CSV-to-SQLite CLI on Linux and the Compact COW runner."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import tempfile

import compact_linux_l16 as prior
from compact_linux_l13 import ROOT, build, digest, pack_runtime
from phase9_shell import DIGEST

LIMIT = '536870912'
EXPECTED = {
    'install': 'zlib 1.3.1\ninstalled pyhumps==3.8.0 release-report==1.0 report-db==1.0\n',
    'import': 'child exec OK\n896 MiB snapshot OK\nSQLite 3.46.1 rw 256 pageChecksum=98688\n',
    'report': 'SQLite 3.46.1 ro 256 pageChecksum=98688\n',
}


def prepare(src, out, musl):
    sp.run([musl/'install/bin/musl-gcc', '-Os', '-shared', '-fPIC', '-fno-tree-vectorize',
            '-fcf-protection=none', '-I', src/'Include', '-I', out/'build',
            '-I', src/'Include/internal', '-DPy_BUILD_CORE_MODULE',
            src/'Modules/arraymodule.c', '-o', out/'array.so'], check=True)
    home = out/'py'
    sp.run([out/'build/python', '-B', '-I', '-S', '-c', '''
from pathlib import Path
import py_compile, sys
src, dest = map(Path, sys.argv[1:])
for name in ('argparse', 'gettext'):
    py_compile.compile(str(src/(name+'.py')), cfile=str(dest/(name+'.pyc')),
                       dfile='/py/lib/python3.12/'+name+'.py', doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src/'Lib', home/'lib/python3.12'], check=True)
    shutil.copyfile(ROOT/'tests/fixtures/tos1_l17_orders.py', home/'orders.py')
    (home/'orders.csv').write_text(''.join(f'{i},{3*i}\n' for i in range(1, 257)))
    pack_runtime(out)
    for mode in EXPECTED:
        argv = command(mode, Path('/tmp/l17'), Path('/tmp'), Path('/tmp/busybox'))
        args = ' '.join("'" + s + "'" if '=' in s else s for s in argv)
        (out/(mode+'.rc')).write_text('# SPDX-License-Identifier: GPL-3.0-only\n'
                                      'compact-linux --drive ' + args + '\n')


def command(mode, out, work, busybox):
    """Use the same mounts and grants on the native terminal and host probe."""
    argv = ['-r', '--vm-cow', LIMIT, '-M', f'r:/py={out}/py',
            '-x', f'/lib/ld-musl-x86_64.so.1={out}/ld.so']
    python = [str(out/'python'), '-B']
    if mode == 'install':
        return argv + ['-M', f'r:/wheels={out}/wheels', '-M', f'rw:/store={work}/store',
                       '-x', f'/lib/zlib.so={out}/zlib.so', *python, '/py/l16_install.py']
    rights = 'rw' if mode == 'import' else 'r'
    argv.extend(['-M', f'r:/store={work}/store', '-M', f'{rights}:/data={work}/data'])
    for name in ('_sqlite3.so', 'libsqlite3.so', 'array.so'):
        argv.extend(['-x', f'/lib/{name}={out}/{name}'])
    args = [*python, '/py/orders.py', '/store/site', '/lib', '/data/orders.db']
    if mode == 'import':
        argv.extend(['-x', f'/lib/mmap.so={out}/mmap.so', '-x', f'/bin/busybox={busybox}'])
        args.extend(['--import-csv', '/py/orders.csv', '--fork-check', '/bin/busybox'])
    return argv + args


def verify(out, busybox):
    if digest(busybox) != DIGEST:
        raise ValueError('expected the pinned Phase 9 BusyBox')
    source = ROOT/'ryzova/compat/linux'
    sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    runner = out/'runner'
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(source/(f+'.c') for f in sources), '-o', runner], check=True)
    binary = out/'python'
    report = {f: digest(out/f) for f in ('python', 'ld.so', 'array.so', '_sqlite3.so',
                                         'libsqlite3.so', 'mmap.so', 'zlib.so', 'py.tar.gz',
                                         'wheels/lock.txt', 'py/orders.csv')}
    with tempfile.TemporaryDirectory(dir=out) as directory:
        tmp = Path(directory)
        (tmp/'data').mkdir()
        (tmp/'store').mkdir()
        native = tmp/'native.db'
        db = tmp/'data/orders.db'
        home = out/'py'
        for mode, expected in EXPECTED.items():
            if mode != 'install':
                args = [out/'ld.so', '--library-path', out, binary, '-B', home/'orders.py',
                        tmp/'store/site', out, native]
                if mode == 'import':
                    args.extend(['--import-csv', home/'orders.csv', '--fork-check', busybox])
                linux = sp.check_output(args, text=True, timeout=60,
                                        env={'PYTHONHOME': str(home), 'LC_ALL': 'C'})
                if linux != expected:
                    raise RuntimeError(linux)
            job = sp.run([runner, *command(mode, out, tmp, busybox)], text=True,
                         capture_output=True, timeout=300)
            if job.returncode or job.stdout != expected or 'status=0 exited=1 exit=0' not in job.stderr:
                raise RuntimeError(job.stdout + job.stderr)
            fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', job.stderr)}
            if fields['span'] != 1 << 30 or not 0 < fields['file_bytes'] < binary.stat().st_size:
                raise RuntimeError(job.stderr)
            if mode == 'import' and not (fields['forks'] == fields['execs'] == 1
                                         and fields['mapped_peak'] > 896*1024*1024
                                         and fields['shared_pages'] >= 8192
                                         and fields['copied_pages'] == 0
                                         and 0 < fields['write_copies'] < 512
                                         and fields['read_copies'] < 512):
                raise RuntimeError(job.stderr)
            if mode != 'install':
                if db.read_bytes() != native.read_bytes():
                    raise RuntimeError('database differs from Linux')
                if mode == 'import':
                    report['database_sha256'] = digest(db)
                elif digest(db) != report['database_sha256']:
                    raise RuntimeError('report changed the database')
            report[mode] = dict(fields, stdout=job.stdout)
        # A repeated import must not truncate an existing database. Opening
        # a missing file on the report mount must not create a database.
        for mode, error in (('import', 'FileExistsError:'), ('report', 'sqlite3.OperationalError:')):
            args = command(mode, out, tmp, busybox)
            if mode == 'import':
                args = args[:args.index('--fork-check')]
            else:
                args[args.index('/data/orders.db')] = '/data/missing.db'
            job = sp.run([runner, *args], text=True, capture_output=True, timeout=300)
            if (job.returncode != 2 or 'status=0 exited=1 exit=1' not in job.stderr
                    or error not in job.stderr or digest(db) != report['database_sha256']
                    or (tmp/'data/missing.db').exists()):
                raise RuntimeError(job.stdout + job.stderr)
            report[mode + '_rejected'] = error.rstrip(':')
        # Independent reader, including every value, after the guest closed its file.
        reader = sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)
        try:
            rows = reader.execute('SELECT * FROM orders ORDER BY id').fetchall()
            if rows != [(i, 3*i) for i in range(1, 257)]:
                raise RuntimeError('incorrect persisted rows')
        finally:
            reader.close()
    data = json.dumps(report, indent=2, sort_keys=True)
    (out/'results.json').write_text(data+'\n')
    print(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    for arg in ('packaging', 'humps-root', 'sqlite', 'zlib', 'busybox'):
        parser.add_argument('--'+arg, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, out = args.source.resolve(), args.output.resolve()
    if out.exists() or out.is_relative_to(src) or args.jobs < 1:
        parser.error('expected a fresh output outside CPython and a positive job count')
    musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
    build(src, out, musl, args.jobs, prior.jobs.MODULES)
    prior.vm.link(src, out, musl)
    prior.vm.library(src, out, args.packaging.resolve())
    prior.modules(src, out, musl, args.zlib.resolve(), args.sqlite.resolve())
    prior.payload(out, args.humps_root.resolve())
    prepare(src, out, musl)
    verify(out, args.busybox.resolve())


if __name__ == '__main__':
    main()
