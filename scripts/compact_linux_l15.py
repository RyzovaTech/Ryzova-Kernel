# SPDX-License-Identifier: GPL-3.0-only
"""Build a dynamic Linux CPython, offline wheels and a dependent C extension."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import zipfile

import compact_linux_l14 as prior
from compact_linux_l13 import ROOT, build, digest, pack_runtime

LIMIT = '536870912'
HUMPS = {
    'humps/__init__.py': '8b563c07812d6cbe32553144d8f03f60f77a20a669bb04b12a410d1622480c99',
    'humps/__init__.pyi': '1987532b3116bf0041fc2652fd7eea9d0c7f42871fdf20eef3ea3f21a737a8c2',
    'humps/main.py': 'd026ffe1c1642424f4195ed52b17569e802f32ebef664061181aa28adad7bb43',
    'humps/main.pyi': 'ebedbb637d1fd0f5c6451040d9bfe8dac07d4c8ee0240d6598ab90b4a08ccd15',
    'humps/py.typed': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'pyhumps-3.8.0.dist-info/LICENSE': 'ca2abdf695884c77ea4b4a5b64ca7b732d9d9dbade4eebc1c2e76c53e9e3bc83',
    'pyhumps-3.8.0.dist-info/METADATA': 'cfa29d624edf0f52cb1fab1dd612fe24640c3e2f99faf74de840c793fa400a4a',
    'pyhumps-3.8.0.dist-info/WHEEL': '1b5e87e00dc87a84269cead8578b9e6462928e18a95f1f3373c9eef451a5bcc0',
    'pyhumps-3.8.0.dist-info/top_level.txt': '8f2c6dd60f3f0dea23735cfb4337192a291e054fa0fa3e7572b44ac22274a361',
}


def wheel(directory, name, entries):
    """Write deterministic ZIP_STORED members and regenerate the RECORD."""
    record = name + '.dist-info/RECORD'
    path = directory / (name + '-py3-none-any.whl')
    rows = []
    with zipfile.ZipFile(path, 'w') as archive:
        for file, data in sorted(entries.items()):
            encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
            rows.append(f'{file},sha256={encoded},{len(data)}\n')
            archive.writestr(zipfile.ZipInfo(file), data)
        archive.writestr(zipfile.ZipInfo(record), ''.join(rows) + record + ',,\n')
    return digest(path) + '  ' + path.name + '\n'


def wheels(directory, source):
    directory.mkdir()
    entries = {}
    for file, expected in HUMPS.items():
        data = (source / file).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('expected pyhumps 3.8.0 file ' + file)
        entries[file] = data
    dependency = wheel(directory, 'pyhumps-3.8.0', entries)
    project = wheel(directory, 'release_report-1.0', {
        'release_report.py': b'# SPDX-License-Identifier: GPL-3.0-only\nimport humps\n'
                             b'def summary(value):\n    return humps.camelize("page_checksum") + "=" + str(value)\n',
        'release_report-1.0.dist-info/METADATA': b'Metadata-Version: 2.1\nName: release-report\n'
                                                b'Version: 1.0\nRequires-Dist: pyhumps==3.8.0\n\n',
        'release_report-1.0.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    })
    (directory / 'lock.txt').write_text(project + dependency)


def link(src, work, musl):
    obj = work / 'build'
    cc = musl / 'install/bin/musl-gcc'
    # Reuse the upstream archive and static built-ins. The ELF now imports
    # musl dynamically and exports the CPython API for ordinary dlopen.
    sp.run([cc, '-no-pie', '-Wl,--export-dynamic', '-Wl,--dynamic-linker=/lib/ld-musl-x86_64.so.1',
            '-o', work / 'python', obj / 'Programs/python.o', obj / 'libpython3.12.a',
            obj / 'Modules/_hacl/libHacl_Hash_SHA2.a', '-ldl', '-lm'], check=True)
    shutil.copyfile(musl / 'install/lib/libc.so', work / 'ld.so')
    (work / 'ld.so').chmod(0o755)
    flags = [cc, '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror']
    fixtures = ROOT / 'tests/fixtures'
    sp.run([*flags, '-o', work / 'libmetrics.so', fixtures / 'tos1_l15_metrics.c'], check=True)
    sp.run([*flags, '-I', src / 'Include', '-I', obj, '-o', work / '_l15.so',
            fixtures / 'tos1_l15_extension.c', '-L', work, '-lmetrics'], check=True)
    headers = sp.check_output(['readelf', '-lW', work / 'python'], text=True)
    deps = sp.check_output(['readelf', '-d', work / '_l15.so'], text=True)
    if ('/lib/ld-musl-x86_64.so.1' not in headers or 'libmetrics.so' not in deps
            or (work / 'python').stat().st_size <= 4*1024*1024):
        raise RuntimeError('missing dynamic ABI')


def library(src, work, packaging):
    prior.package(src, work, packaging)
    lib = work / 'py/lib/python3.12'
    sp.run([work / 'build/python', '-B', '-I', '-S', '-c', '''
import tempfile
import zipfile, importlib.util, importlib.machinery, hashlib, base64, csv, json, pathlib, sys
from pathlib import Path
src, dest = map(Path, sys.argv[1:])
files = {Path(m.__file__).resolve().relative_to(src) for m in sys.modules.values()
         if getattr(m, "__file__", None) and m.__spec__ and m.__spec__.origin != "frozen"}
files.update(map(Path, ["encodings/cp437.py", "importlib/util.py", "importlib/machinery.py",
                        "importlib/_abc.py"]))
import py_compile
for file in sorted(files):
    target = dest / file.with_suffix(".pyc")
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(str(src / file), cfile=str(target), dfile="/py/lib/python3.12/"+str(file),
                       doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
''', src / 'Lib', lib], check=True)
    shutil.copyfile(ROOT / 'scripts/compact_linux_wheels.py', work / 'py/install.py')
    shutil.copyfile(ROOT / 'tests/fixtures/tos1_l15_project.py', work / 'py/project.py')
    pack_runtime(work)


def verify(work):
    runner, exe, home = work / 'runner', work / 'python', work / 'py'
    source = ROOT / 'ryzova/compat/linux'
    names = 'elf64 namespace syscall subset_vm memory process cpu jobs jobs_probe'.split()
    sp.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            *(source / (name + '.c') for name in names), '-o', runner], check=True)
    prefix = [runner, '-r', '--vm', LIMIT, '-M', 'r:/py=' + str(home),
              '-x', '/lib/ld-musl-x86_64.so.1=' + str(work / 'ld.so')]
    libs = ['-x', '/lib/_l15.so=' + str(work / '_l15.so'),
            '-x', '/lib/libmetrics.so=' + str(work / 'libmetrics.so')]
    project = [exe, '-B', '/py/project.py', '/store/site', '/lib/_l15.so']
    report = {f: digest(work / f) for f in ('python', 'ld.so', 'libmetrics.so',
                                            '_l15.so', 'py.tar.gz', 'wheels/lock.txt')}

    def run(command, error=None):
        proc = sp.run(command, capture_output=True, text=True, timeout=240)
        trace = proc.stdout + proc.stderr
        if error:
            if not proc.returncode or error not in trace:
                raise RuntimeError(trace)
            return
        if proc.returncode or 'status=0 exited=1 exit=0' not in trace:
            raise RuntimeError(trace)
        stats = re.search(r'COMPACT_VM_STATS (.*)', trace)
        return trace, {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', stats[1])}

    with tempfile.TemporaryDirectory(dir=work) as store:
        trace, report['install'] = run([*prefix, '-M', 'r:/wheels=' + str(work / 'wheels'),
                                        '-M', 'rw:/store=' + store, exe, '-B',
                                        '/py/install.py', '/wheels/lock.txt', '/store/site'])
        if 'installed pyhumps==3.8.0 release-report==1.0' not in trace:
            raise RuntimeError(trace)
        prefix += ['-M', 'r:/store=' + store]
        for mode, checksum in [('sparse', 12881), ('dense', 3668006)]:
            reference = sp.check_output([work / 'ld.so', '--library-path', work, exe, '-B',
                                         home / 'project.py', Path(store) / 'site',
                                         work / '_l15.so', mode], text=True, timeout=60,
                                        env={'PYTHONHOME': str(home), 'LC_ALL': 'C'})
            trace, stats = run([*prefix, *libs, *project, mode])
            if (reference != f'CPython 3.12.10 _l15 {mode}\npageChecksum={checksum}\n'
                    or not trace.startswith(reference) or not stats['grants']
                    or not 0 < stats['file_bytes'] < exe.stat().st_size
                    or not stats['elf'] or not stats['discarded']
                    or (mode == 'sparse' and stats['peak_pages'] >= 4096)
                    or (mode == 'dense' and stats['peak_pages'] < 224 * 256)):
                raise RuntimeError(trace)
            report[mode] = dict(stats, output=reference)
        run([*prefix, *libs[:2], *project, 'sparse'], 'libmetrics.so')
        run([*prefix, *libs, '-B', '67108864', *project, 'dense'], 'MemoryError')
    text = json.dumps(report, sort_keys=True, indent=2)
    (work / 'results.json').write_text(text + '\n')
    print(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--packaging', type=Path, required=True)
    parser.add_argument('--humps-root', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    src, work = args.source.resolve(), args.output.resolve()
    if work.exists() or work.is_relative_to(src) or args.jobs < 1:
        parser.error('choose a new output outside the source tree and a positive job count')
    musl = Path(os.environ['COMPACT_MUSL_DIR']).resolve()
    build(src, work, musl, args.jobs, prior.MODULES)
    link(src, work, musl)
    library(src, work, args.packaging.resolve())
    wheels(work / 'wheels', args.humps_root.resolve())
    verify(work)


if __name__ == '__main__':
    main()
