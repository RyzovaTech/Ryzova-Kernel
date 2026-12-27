# SPDX-License-Identifier: GPL-3.0-only
"""Build and compare a Linux CPython workload using zlib, SQLite and fork."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import zipfile

import compact_linux_l13 as base
import compact_linux_l14 as jobs
import compact_linux_l15 as vm

ROOT = base.ROOT
ZLIB = '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf'
SQLITE = {
    'c': '955d1499fc1ca2b5419065a7be5a7f0f8e05291e9f04296796e9ab788129ef09',
    'h': 'ae1e3c0b7832b7ce4fdf5b688c9cb94b719156b807cfca3a83db93330af8bd88',
}


def modules(src, out, musl, zlib, sqlite, *, offline_recovery=False):
    """Build unmodified CPython modules against external pinned inputs."""
    if (sp.check_output(['git', '-C', zlib, 'rev-parse', 'HEAD'], text=True).strip() != ZLIB
            or sp.check_output(['git', '-C', zlib, 'status', '--porcelain'])):
        raise ValueError('expected clean zlib v1.3.1')
    for ext, expected in SQLITE.items():
        path = sqlite / ('sqlite3-binding.' + ext)
        if base.digest(path) != expected:
            raise ValueError('expected SQLite 3.46.1 amalgamation from go-sqlite3 v1.14.24')
        shutil.copyfile(path, out / ('sqlite3.' + ext))
    shared = [musl / 'install/bin/musl-gcc', '-Os', '-shared', '-fPIC',
              '-fno-tree-vectorize', '-fcf-protection=none']
    python = [*shared, '-I', src / 'Include', '-I', out / 'build',
              '-I', src / 'Include/internal', '-DPy_BUILD_CORE_MODULE']
    sources = 'adler32 compress crc32 deflate infback inffast inflate inftrees trees uncompr zutil'
    sp.run([*python, '-I', zlib, src / 'Modules/zlibmodule.c',
            *(zlib / (name+'.c') for name in sources.split()), '-o', out / 'zlib.so'], check=True)
    # Only the disposable L18 ledger opts out of sync at initial open.
    # SQLite may replay a hot journal before the first PRAGMA takes effect.
    defaults = ['-DSQLITE_DEFAULT_SYNCHRONOUS=0'] if offline_recovery else []
    sp.run([*shared, '-DSQLITE_THREADSAFE=1', '-DSQLITE_TEMP_STORE=3',
            '-DSQLITE_OMIT_LOAD_EXTENSION', *defaults, '-Wl,-soname,libsqlite3.so',
            out / 'sqlite3.c', '-o', out / 'libsqlite3.so'], check=True)
    sp.run([*python, src / 'Modules/mmapmodule.c', '-o', out / 'mmap.so'], check=True)
    sp.run([*python, '-DPY_SQLITE_HAVE_SERIALIZE', '-I', out, *sorted((src/'Modules/_sqlite').glob('*.c')),
            '-L', out, '-lsqlite3', '-o', out / '_sqlite3.so'], check=True)
    if 'libsqlite3.so' not in sp.check_output(['readelf', '-d', out / '_sqlite3.so'], text=True):
        raise ValueError('expected dynamic SQLite')
    dest = out / 'py/lib/python3.12/sqlite3'
    dest.mkdir()
    for name in ('__init__.py', 'dbapi2.py'):
        shutil.copyfile(src / 'Lib/sqlite3' / name, dest / name)


def payload(out, humps):
    fixtures = ROOT / 'tests/fixtures'
    for mode in ('project', 'install'):
        shutil.copyfile(fixtures / f'tos1_l16_{mode}.py', out / 'py' / f'l16_{mode}.py')
    shutil.copyfile(ROOT/'scripts/compact_linux_wheels.py', out/'py/install.py')
    base.pack_runtime(out)
    directory = out / 'wheels'
    vm.wheels(directory, humps)
    # The newest release-report cannot use the only available pyhumps.
    # The resolver must fall back to 1.0 before publishing any files.
    for name, ver, dep, data in (
        ('report_db', '1.0', 'release-report>=1,<3', 'from release_report import summary\n'),
        ('release_report', '2.0', 'pyhumps>=4', 'raise RuntimeError("wrong dependency")\n'),
    ):
        prefix = name + '-' + ver
        vm.wheel(directory, prefix, {
            name+'.py': ('# SPDX-License-Identifier: GPL-3.0-only\n'+data).encode(),
            prefix+'.dist-info/METADATA': ('Metadata-Version: 2.1\nName: '+name.replace('_','-')+
                                            '\nVersion: '+ver+'\nRequires-Dist: '+dep+'\n\n').encode(),
            prefix+'.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
        })
    with (directory/'lock.txt').open('w') as lock:
        for path in sorted(directory.glob('*.whl')):
            with zipfile.ZipFile(path) as src:
                entries = [(n, src.read(n)) for n in src.namelist()]
            with zipfile.ZipFile(path, 'w') as archive:
                for n, data in entries:
                    archive.writestr(zipfile.ZipInfo(n), data, compress_type=zipfile.ZIP_DEFLATED)
            lock.write(base.digest(path)+'  '+path.name+'\n')


def launchers(out):
    common = ("compact-linux --drive -r --vm-fork 536870912 -M 'r:/py=/tmp/l16/py' "
              "-x '/lib/ld-musl-x86_64.so.1=/tmp/l16/ld.so' ")
    run = '/tmp/l16/python -B '
    db = ("-M 'r:/store=/tmp/store' -x '/lib/_sqlite3.so=/tmp/l16/_sqlite3.so' "
          "-x '/lib/libsqlite3.so=/tmp/l16/libsqlite3.so' ")
    project = run + '/py/l16_project.py /store/site /lib /bin/busybox /data/demo.db '
    commands = {
        'install': ("-x '/lib/zlib.so=/tmp/l16/zlib.so' -M 'r:/wheels=/tmp/l16/wheels' "
                    "-M 'rw:/store=/tmp/store' " + run + '/py/l16_install.py'),
        'create': db + ("-x '/lib/mmap.so=/tmp/l16/mmap.so' -x '/bin/busybox=/tmp/busybox' "
                        "-M 'rw:/data=/tmp/data' " + project + 'create'),
        'reload': db + "-M 'r:/data=/tmp/data' " + project + 'reload',
    }
    for name, args in commands.items():
        (out / (name+'.rc')).write_text('# SPDX-License-Identifier: GPL-3.0-only\n'+common+args+'\n')


def verify(out, busybox):
    """Use independent database files and compare Linux and VM outputs."""
    from phase9_shell import DIGEST
    if base.digest(busybox) != DIGEST:
        raise ValueError('expected pinned Phase 9 BusyBox')
    runner, exe, home = out/'runner', out/'python', out/'py'
    source = ROOT/'ryzova/compat/linux'
    sources = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    sp.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pthread', '-O2',
            *(source/(f+'.c') for f in sources), '-o', runner], check=True)
    prefix = [runner, '-r', '--vm-fork', vm.LIMIT, '-M', 'r:/py='+str(home),
              '-x', '/lib/ld-musl-x86_64.so.1='+str(out/'ld.so')]
    report = {f: base.digest(out/f) for f in ('python', 'ld.so', '_sqlite3.so', 'libsqlite3.so',
                                              'mmap.so', 'zlib.so', 'py.tar.gz', 'wheels/lock.txt')}

    def run(label, grants, flags, args, expected):
        files = [arg for name in grants for arg in ('-x', '/lib/'+name+'='+str(out/name))]
        job = sp.run([*prefix, *files, *flags, exe, '-B', *args],
                     text=True, capture_output=True, timeout=300)
        if (job.returncode or job.stdout != expected or 'status=0 exited=1 exit=0' not in job.stderr):
            raise RuntimeError(job.stdout+job.stderr)
        fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', job.stderr)}
        if fields['span'] != 512*1024*1024 or not 0 < fields['file_bytes'] < exe.stat().st_size:
            raise RuntimeError(job.stderr)
        if label == 'create' and not (fields['forks'] == fields['execs'] == 1
                                     and 0 < fields['copied_pages'] < 4096
                                     and fields['mapped_peak'] > 448*1024*1024):
            raise RuntimeError(job.stderr)
        report[label] = dict(fields, stdout=job.stdout)

    with tempfile.TemporaryDirectory(dir=out) as tmp:
        store, data = Path(tmp)/'store', Path(tmp)/'data'
        store.mkdir()
        data.mkdir()
        run('install', ['zlib.so'], ['-M', 'r:/wheels='+str(out/'wheels'), '-M', 'rw:/store='+str(store)],
            ['/py/l16_install.py'],
            'zlib 1.3.1\ninstalled pyhumps==3.8.0 release-report==1.0 report-db==1.0\n')
        for mode in ('create', 'reload'):
            expected = ('child exec OK\nprivate mapping 448 MiB OK\n' if mode == 'create' else '')
            expected += f'SQLite 3.46.1 {mode} 128 pageChecksum=24768\n'
            native = Path(tmp)/'native.db'
            reference = sp.check_output([out/'ld.so', '--library-path', out, exe, '-B',
                                         home/'l16_project.py', store/'site', out, busybox, native, mode],
                                        env={'PYTHONHOME': str(home), 'LC_ALL': 'C'}, text=True, timeout=60)
            if reference != expected:
                raise RuntimeError(reference)
            grants = ['_sqlite3.so', 'libsqlite3.so']
            flags = ['-M', 'r:/store='+str(store)]
            if mode == 'create':
                flags += ['-x', '/bin/busybox='+str(busybox)]
                grants.append('mmap.so')
            rights = 'rw' if mode == 'create' else 'r'
            run(mode, grants, [*flags, '-M', rights+':/data='+str(data)],
                ['/py/l16_project.py', '/store/site', '/lib', '/bin/busybox', '/data/demo.db', mode],
                expected)
            if (data/'demo.db').read_bytes() != native.read_bytes():
                raise RuntimeError('serialized database differs from Linux')
        report['database_sha256'] = base.digest(data/'demo.db')
    text = json.dumps(report, indent=2, sort_keys=True)
    (out/'results.json').write_text(text+'\n')
    print(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('source', 'output'):
        parser.add_argument(arg, type=Path)
    for arg in ('packaging', 'humps-root', 'zlib', 'sqlite', 'busybox'):
        parser.add_argument('--'+arg, type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, out = args.source.resolve(), args.output.resolve()
    if out.exists() or out.is_relative_to(src) or args.jobs < 1:
        parser.error('expected a fresh output outside CPython and a positive job count')
    musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
    base.build(src, out, musl, args.jobs, jobs.MODULES)
    vm.link(src, out, musl)
    vm.library(src, out, args.packaging.resolve())
    modules(src, out, musl, args.zlib.resolve(), args.sqlite.resolve())
    payload(out, args.humps_root.resolve())
    launchers(out)
    verify(out, args.busybox.resolve())


if __name__ == '__main__':
    main()
