# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild the static Python jobs workload and compare it with Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp

import compact_linux_l13 as base
from phase9_shell import DIGEST

MODULES = base.MODULES | set('_posixsubprocess select fcntl _socket _statistics '
                             '_pickle _heapq _queue _contextvars'.split())
PACKAGING = {  # packaging 26.4, only the two source files used by this job
    '__init__.py': 'bc96e831f89f2d4dad2c2b71cb6ac4cd174bdd94f8e65ec84e4e988c30c1f6ee',
    'version.py': 'd3cd6d9d4b20aa3e85e6a768a3fdc4c799862055d3e16ad3c544e9495e54f859',
}
DEMO = 'tos1_l14_project.py'
LIMIT = 536870912


def package(src, work, package_dir):
    # Import only the pinned source copy. Ignore the host's site and bytecode.
    vendor = work / 'deps' / 'packaging'
    vendor.mkdir(parents=True)
    for name, sha in PACKAGING.items():
        dest = vendor / name
        shutil.copyfile(package_dir / name, dest)
        if base.digest(dest) != sha:
            raise SystemExit('Expected packaging 26.4 source file ' + name)
    lib = work / 'py/lib/python3.12'
    (lib / 'lib-dynload').mkdir(parents=True)
    sp.run([work / 'build/python', '-I', '-S', '-B', '-c', '''
import sys, pathlib, json, queue, threading, subprocess, tempfile, csv, datetime, contextlib
from pathlib import Path
src, deps, dest = map(Path, sys.argv[1:])
sys.path.append(str(deps))
from packaging.version import Version
files = {Path(m.__file__).resolve() for m in sys.modules.values()
         if getattr(m, "__file__", None) and m.__spec__ and m.__spec__.origin != "frozen"}
files.update(src / name for name in ("encodings/ascii.py", "encodings/latin_1.py",
             "traceback.py", "linecache.py", "token.py", "tokenize.py", "textwrap.py",
             "ast.py", "_sitebuiltins.py"))
import py_compile
for file in sorted(files):
    rel = file.relative_to(src if file.is_relative_to(src) else deps)
    target = dest / rel.with_suffix(".pyc")
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(str(file), cfile=str(target), dfile="/py/lib/python3.12/" + str(rel),
                       doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src / 'Lib', vendor.parent, lib], check=True)
    shutil.copyfile(src / 'Lib/os.py', lib / 'os.py')
    for name in (DEMO, 'tos1_l13_demo.py', 'tos1_l13_calc.py'):
        shutil.copyfile(base.ROOT / 'tests/fixtures' / name, work / 'py' / name)
    base.pack_runtime(work)


def verify(work, busybox):
    runner, exe, home = work / 'runner', work / 'python', work / 'py'
    if base.digest(busybox) != DIGEST:
        raise SystemExit('Expected the Phase 9 BusyBox ELF')
    source = base.ROOT / 'ryzova/compat/linux'
    names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(source / (name + '.c') for name in names), '-o', runner], check=True)
    report = dict(source=base.COMMIT, musl_source=base.SOURCE_SHA256,
                  elf_sha256=base.digest(exe), elf_bytes=exe.stat().st_size,
                  runtime_sha256=base.digest(work / 'py.tar.gz'), busybox_sha256=DIGEST,
                  packaging=PACKAGING, modules=len(list(home.rglob('*.pyc'))),
                  guest_verified_by_this_script=False)
    native = sp.run([exe, '-B', home / DEMO, busybox], env={'PYTHONHOME': str(home),
                    'LC_ALL': 'C'}, capture_output=True, timeout=30, check=True)
    prefix = [runner, '-r', '--app', str(LIMIT), '-M', 'r:/py=' + str(home)]
    run = sp.run([*prefix, '-x', '/bin/busybox=' + str(busybox), exe, '-B',
                  '/py/' + DEMO, '/bin/busybox'], capture_output=True, timeout=180)
    stats = re.fullmatch(
        rb'COMPACT_JOBS_RESULT status=0 exited=1 exit=0 steps=(\d+) syscalls=(\d+) '
        rb'forks=4 execs=1 peak=(\d+) blocked=\d+ pipebytes=74 rip=[0-9a-f]+\n'
        rb'COMPACT_RESOURCE_STATS arena_peak=(\d+) shared_peak=0\n'
        rb'COMPACT_APP_STATS span=50331648 mapped_peak=(\d+) unmapped=(\d+)\n', run.stderr)
    if (run.returncode or native.stderr or native.stdout != run.stdout or not stats or
            not run.stdout.endswith(b'RELEASE 2.0RC1 2024-02-29 TOTAL 2112\n') or
            not 0 < int(stats[1]) <= LIMIT or not 2 <= int(stats[3]) <= 4 or
            not 2*50331648 <= int(stats[4]) <= 3*50331648 or
            not 20971520 < int(stats[5]) <= 50331648 or int(stats[6]) < 41943040):
        raise RuntimeError((run.returncode, run.stderr, run.stdout, native.stdout, native.stderr))
    report.update(stdout=run.stdout.decode(), compact=run.stderr.decode())
    # The executable grant must be required even though the interpreter was
    # itself loaded from a file. Test a recoverable Python exception.
    denied = sp.run([*prefix, exe, '-B', '-c', '''
import subprocess
try:
    subprocess.run(["/bin/busybox", "true"], check=True)
except FileNotFoundError:
    print("no grant")
else:
    raise RuntimeError("unexpected exec")
'''], capture_output=True, timeout=180)
    if denied.returncode or denied.stdout != b'no grant\n' or b' execs=0 ' not in denied.stderr:
        raise RuntimeError((denied.returncode, denied.stderr, denied.stdout))
    if base.digest(exe) != report['elf_sha256'] or base.digest(busybox) != DIGEST:
        raise RuntimeError('An input ELF changed')
    report['ungranted_exec'] = denied.stdout.decode().strip()
    text = json.dumps(report, indent=2)
    (work / 'results.json').write_text(text + '\n')
    print(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='clean CPython v3.12.10 Git checkout')
    parser.add_argument('output', type=Path, help='fresh directory outside the checkout')
    parser.add_argument('--packaging', required=True, type=Path, help='packaging 26.4 package directory')
    parser.add_argument('--busybox', required=True, type=Path, help='Phase 9 Linux BusyBox ELF')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, work = args.source.resolve(), args.output.resolve()
    if work.exists() or work.is_relative_to(src) or args.jobs < 1:
        parser.error('choose a fresh output directory outside CPython and a positive job count')
    base.build(src, work, Path(os.environ['COMPACT_MUSL_DIR']).resolve(), args.jobs, MODULES)
    package(src, work, args.packaging.resolve())
    verify(work, args.busybox.resolve())


if __name__ == '__main__':
    main()
