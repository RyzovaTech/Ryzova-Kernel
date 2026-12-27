# SPDX-License-Identifier: GPL-3.0-only
"""Compare a pinned Windows ripgrep on native Windows and the paged interpreter."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
from zipfile import ZipFile

from compact_windows_w13_vscode import ARCHIVE, COMMIT, verify

ROOT = Path(__file__).resolve().parents[1]
RG = (5440864, 'f39c0e914468f0825675073449c4682f8ccdf8c51efb407c6c64093603fe0b08')
MEMBER = (COMMIT[:10] + '/resources/app/node_modules.asar.unpacked/'
          '@vscode/ripgrep-universal/bin/win32-x64/rg.exe')
VERSION = b'ripgrep 15.0.0 (rev 3a612f88b8)'
OPTIONS = ['-cli', '-stdin', '-b', '16777216', '-swap', 'rg.swap']
# Fields are command arguments, input, expected stdout and process status.
STDERR = {'badflag': b'rg: unrecognized flag --not-an-option\n'}
CASES = {
    'badflag': (['--not-an-option'], b'', b'', 2),
    'literal': (['-n','-F','abc','-'], b'abc\ndef\nabc\n', b'1:abc\n3:abc\n', 0),
    'unicode': (['-n','-F','සිංහල','-'], 'සිංහල 42\n東京\nසිංහල\n'.encode(),
                '1:සිංහල 42\n3:සිංහල\n'.encode(), 0),
    'case': (['-i','-n','hello','-'], b'hello\nworld\nHELLoo\n', b'1:hello\n3:HELLoo\n', 0),
    'regex': (['-n','^[a-z]+[0-9]{2}$','-'], b'a15\na4\nabc42\n', b'1:a15\n3:abc42\n', 0),
    'numbers': (['-o','[0-9]+','-'], b'x123\na45\n', b'123\n45\n', 0),
    'count': (['-c','-F','error','-'], b'error1\npass\nerror2\nerror error\n', b'3\n', 0),
    'empty': (['-n','-F','nope','-'], b'abc\ndef\n', b'', 1),
    'replace': (['-F','-r','Ryzova','old','-'], b'old name\nother\n', b'Ryzova name\n', 0),
    'quote': (['-n','-F','a"b','-'], b'a"b\na b\n', b'1:a"b\n', 0),
    'space': (['-n','-F','a b','-'], b'a b\nxyz\n', b'1:a b\n', 0),
    'limit': (['-n','-F','abc','-'], b'abcdef\n'+b'x'*65528+b'\n', b'1:abcdef\n', 0),
    'boundary': (['-o','-F','abcdef','-'], b'X'*8190+b'abcdef\n', b'abcdef\n', 0),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(archive, target):
    with archive.open('rb') as source:
        verify(source, ARCHIVE)
        with ZipFile(source) as package:
            if package.getinfo(MEMBER).file_size != RG[0]:
                raise ValueError('wrong member size')
            data = package.read(MEMBER)
    if digest(data) != RG[1]:
        raise ValueError('wrong ripgrep digest')
    with target.open('xb') as out:
        out.write(data)


def build(target, w=ROOT/'ryzova/compat/windows'):
    sources = [w/(name+'.c') for name in ('scale','api','cpu','loader','crt','files','sync_objects')]
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror','-O2',
                    *sources,'-o',target], check=True)


def compare(exe, work, native):
    with exe.open('rb') as source:
        verify(source, RG)
    if native:
        if os.name != 'nt' or platform.machine().lower() != 'amd64':
            raise ValueError('Windows x64 control required')
        command = [str(exe)]
    else:
        runtime = work/'scale'
        build(runtime)
        command = [str(runtime), *OPTIONS, '-stdio', '-argv', str(exe)]
    record = {'source': os.environ.get('GITHUB_SHA'), 'sha256': RG[1], 'cases': {}}
    env = os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH', None)
    for label,(args,data,expected,code) in CASES.items():
        proc = subprocess.run(command+args, cwd=work, input=data, capture_output=True, timeout=90, env=env)
        if (proc.returncode,proc.stdout,proc.stderr) != (code,expected,STDERR.get(label,b'')):
            raise ValueError((label,proc.returncode,proc.stdout[:200],proc.stderr[:400]))
        if (work/'rg.swap').exists():
            raise ValueError('scratch leak')
        record['cases'][label] = dict(exit=proc.returncode, stdout=digest(proc.stdout),
                                      stderr=digest(proc.stderr), stdin=digest(data))
    version = subprocess.run(command+['--version'], cwd=work, input=b'', capture_output=True,
                             env=env, timeout=60, check=True)
    if version.stdout.splitlines()[:1] != [VERSION] or version.stderr:
        raise ValueError('version check failed')
    if not native:
        args, data, _, _ = CASES['limit']
        over = subprocess.run(command+args, cwd=work, input=data+b'!', capture_output=True,
                              env=env, timeout=90)
        if (over.returncode != 3 or over.stdout or b'status=bounds ' not in over.stderr or
                b'stdin=65536 ' not in over.stderr or (work/'rg.swap').exists()):
            raise ValueError('overlength stdin was not rejected cleanly')
        # CLI output can exceed a single interpreter transfer and the W19 cap.
        help_text = subprocess.run(command+['--help'], cwd=work, input=b'', capture_output=True,
                                   env=env, timeout=180, check=True)
        if (help_text.stderr or len(help_text.stdout) != 74445 or
                digest(help_text.stdout) != '61096fcf75a83620d08128c929819531f3c6d3127f465137bc1e59ae054bdd0a'):
            raise ValueError('help output changed')
    # The runtime SIMD line varies with the Windows runner CPU.
    record['version'] = version.stdout.splitlines()[0].decode('ascii')
    with exe.open('rb') as source:
        verify(source, RG)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('--archive',type=Path)
    src.add_argument('--exe',type=Path)
    parser.add_argument('--windows',action='store_true')
    parser.add_argument('--reference',type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        if args.archive:
            exe = work/'rg.exe'
            extract(args.archive,exe)
        else:
            exe = args.exe.resolve()
        record = compare(exe,work,args.windows)
        if args.reference and json.loads(args.reference.read_text()) != record:
            raise ValueError('Windows receipt does not match this revision')
        print(json.dumps(record,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
