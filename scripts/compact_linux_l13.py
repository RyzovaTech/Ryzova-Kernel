# SPDX-License-Identifier: GPL-3.0-only
"""Build an upstream Linux CPython and compare the same ELF on Linux and Compact."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tarfile

from phase9_dynamic import SOURCE_SHA256

ROOT = Path(__file__).resolve().parents[1]
COMMIT = '0cc81280367df838c4b199f8f0378837165071c2'
MODULES = set('math _random _struct _json binascii _bisect _sha1 _sha2 _sha3 '
              '_md5 _blake2 _csv _datetime'.split())
EPOCH = 1744070400
LIMIT = 134217728


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(src, work, musl, jobs, recipes=MODULES):
    def git(*args):
        return sp.check_output(['git', '-C', src, *args], text=True).strip()

    if git('rev-parse', 'HEAD') != COMMIT or git('status', '--porcelain'):
        raise SystemExit('Supply a clean CPython v3.12.10 checkout at ' + COMMIT)
    if digest(musl / 'musl-1.2.6.tar.gz') != SOURCE_SHA256:
        raise SystemExit('Unexpected musl source archive')
    directory = work / 'build'
    directory.mkdir(parents=True)
    wrapper = directory / 'cc-musl'
    # The distro GCC behind musl-gcc otherwise advertises a glibc multiarch path.
    wrapper.write_text('''#!/bin/sh
if [ "$1" = "--print-multiarch" ]; then echo x86_64-linux-musl; exit 0; fi
exec musl-gcc "$@"
''')
    wrapper.chmod(0o755)
    env = dict(PATH=str(musl / 'install/bin') + os.pathsep + os.environ['PATH'],
               LC_ALL='C', SOURCE_DATE_EPOCH=str(EPOCH), CC=str(wrapper),
               GIT_WORK_TREE=str(src), PKG_CONFIG='/bin/false',
               CFLAGS='-Os -g0 -fno-pie -fno-tree-vectorize -fcf-protection=none',
               LDFLAGS='-static -no-pie')
    with (work / 'build.log').open('w') as log:
        def run(*args):
            sp.run(args, cwd=directory, env=env, check=True, stdout=log, stderr=sp.STDOUT)

        run(src / 'configure', '--prefix=/py', '--without-ensurepip', '--disable-test-modules',
            '--disable-ipv6', '--disable-shared')
        modules = directory / 'Modules'
        lines = [line for line in (modules / 'Setup.stdlib').read_text().splitlines()
                 if line.split() and line.split()[0] in recipes]
        if {line.split()[0] for line in lines} != recipes:
            raise SystemExit('Missing built-in module recipes')
        (modules / 'Setup.local').write_text('*static*\n' + '\n'.join(lines) + '\n')
        run('make', '-j' + str(jobs), 'python')
    if git('status', '--porcelain'):
        raise SystemExit('Source checkout changed during build')
    exe = work / 'python'
    shutil.copy2(directory / 'python', exe)
    headers = sp.check_output(['readelf', '-lW', exe], text=True)
    if (exe.stat().st_size <= 4*1024*1024 or 'TLS ' not in headers or
            'INTERP ' in headers or 'DYNAMIC ' in headers or 'EXEC ' not in headers):
        raise SystemExit('Expected large static ET_EXEC with PT_TLS')
    return exe


def package(src, work):
    # Generate ordinary sourceless modules with the exact target interpreter.
    # Collect imports before py_compile adds its own build-time dependencies.
    lib = work / 'py/lib/python3.12'
    (lib / 'lib-dynload').mkdir(parents=True)
    sp.run([work / 'build/python', '-I', '-S', '-B', '-c', '''
import json, pathlib, sys, tempfile
from pathlib import Path
src, dest = map(Path, sys.argv[1:])
files = {Path(m.__file__).resolve().relative_to(src) for m in sys.modules.values()
         if getattr(m, "__file__", None) and m.__spec__ and m.__spec__.origin != "frozen"}
files.update(map(Path, ["encodings/ascii.py", "encodings/latin_1.py"]))
import py_compile
for rel in sorted(files):
    target = dest / rel.with_suffix(".pyc")
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(str(src / rel), cfile=str(target), dfile="/py/lib/python3.12/" + str(rel),
                       doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src / 'Lib', lib], check=True)
    shutil.copyfile(src / 'Lib/os.py', lib / 'os.py')
    for name in ('demo', 'calc'):
        file = 'tos1_l13_' + name + '.py'
        shutil.copyfile(ROOT / 'tests/fixtures' / file, work / 'py' / file)
    pack_runtime(work)


def pack_runtime(work):
    def normalize(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        info.mode = 0o755 if info.isdir() else 0o644
        info.mtime = EPOCH
        return info

    with (work / 'py.tar.gz').open('wb') as output:
        with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=EPOCH) as stream:
            with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                archive.add(work / 'py', arcname='py', filter=normalize)


def verify(work):
    runner, exe, home = work / 'runner', work / 'python', work / 'py'
    source = ROOT / 'ryzova/compat/linux'
    names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(source / (name + '.c') for name in names), '-o', runner], check=True)
    report = {'source': COMMIT, 'musl_source': SOURCE_SHA256, 'elf_sha256': digest(exe),
              'elf_bytes': exe.stat().st_size, 'runtime_sha256': digest(work / 'py.tar.gz'),
              'host_comparisons': [], 'guest_verified_by_this_script': False}
    prefix = [runner, '-r', '--large', str(LIMIT), '-M', 'r:/py=' + str(home), exe]
    demo = '/py/tos1_l13_demo.py'
    for args in [['-V'], ['-c', 'print(sum(i*i for i in range(101)))'],
                 ['-B', demo, '100'], ['-B', demo, '17']]:
        native = sp.run([exe, *(str(home / Path(a).name) if a == demo else a for a in args)],
                        env={'PYTHONHOME': str(home), 'PYTHONDONTWRITEBYTECODE': '1',
                             'LC_ALL': 'C'}, capture_output=True, timeout=30, check=True)
        guest = sp.run([*prefix, *args], capture_output=True, timeout=90)
        result = re.fullmatch(rb'COMPACT_JOBS_RESULT status=0 exited=1 exit=0 steps=(\d+) '
                              rb'syscalls=(\d+) [^\n]*\nCOMPACT_RESOURCE_STATS '
                              rb'arena_peak=16777216 shared_peak=0\n', guest.stderr)
        if (guest.returncode or not result or not native.stdout or native.stderr or
                guest.stdout != native.stdout or not 0 < int(result[1]) <= LIMIT):
            raise RuntimeError((args, guest.stderr, guest.stdout, native.stderr, native.stdout))
        report['host_comparisons'].append(dict(args=args, stdout=guest.stdout.decode(),
                                               steps=int(result[1]), syscalls=int(result[2])))
    commands = b'x = 6\nprint(x * 7)\nraise SystemExit(0)\n'
    repl = sp.run([runner, '--console', *prefix[1:], '-B'], input=commands,
                  capture_output=True, timeout=90)
    if (repl.returncode or repl.stdout != b'42\r\n' or repl.stderr.count(b'>>> ') != 3 or
            b'Python 3.12.10' not in repl.stderr or b'status=0 exited=1 exit=0 ' not in repl.stderr):
        raise RuntimeError((repl.stdout, repl.stderr))
    report['host_console'] = {'prompts': 3, 'input': commands.decode(), 'output': repl.stdout.decode()}
    for options, expected in [(['-b', '16777216', '-M', 'r:/py=' + str(home)],
                               b'status=4 exited=0 exit=0 steps=16777216 '),
                              (['--large', str(LIMIT)], b'status=0 exited=1 exit=1 ')]:
        failed = sp.run([runner, '-r', *options, exe, '-c', 'print(42)'],
                        capture_output=True, timeout=90)
        if failed.returncode != 2 or failed.stdout or expected not in failed.stderr:
            raise RuntimeError((options, failed.stdout, failed.stderr))
    if digest(exe) != report['elf_sha256']:
        raise RuntimeError('The interpreter changed during qualification')
    report['rejected'] = ['ordinary instruction ceiling', 'missing library mount']
    text = json.dumps(report, indent=2)
    (work / 'results.json').write_text(text + '\n')
    print(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='clean CPython v3.12.10 Git checkout')
    parser.add_argument('output', type=Path, help='new build directory outside the checkout')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, work = args.source.resolve(), args.output.resolve()
    if work.exists() or work.is_relative_to(src) or args.jobs < 1:
        parser.error('choose a fresh output directory outside CPython and a positive job count')
    build(src, work, Path(os.environ['COMPACT_MUSL_DIR']).resolve(), args.jobs)
    package(src, work)
    verify(work)


if __name__ == '__main__':
    main()
