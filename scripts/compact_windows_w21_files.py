# SPDX-License-Identifier: GPL-3.0-only
"""Compare the same Windows ripgrep on native files and CLI snapshots."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from compact_windows_w20_rg import RG, build, digest, extract, verify

FILES = {
    'src/main.txt': b'abc\ndef\nabc\n',
    'src/sub/a b.txt': 'abc 42\nසිංහල\n'.encode(),
    'src/sub/wide.md': b'\xff\xfe' + 'start\nabc wide\n'.encode('utf-16-le'),
    'src/.ignore': b'excluded.txt\n',
    'src/excluded.txt': b'abc skipped\n',
    'src/empty.txt': b'',
    'patterns': b'^abc [0-9]+$\nwide$\n',
    'limit': b'x'*65529 + b'needle\n',
}
ORDER = ['--sort','path','--path-separator','/','--no-ignore-parent']
MAIN = b'src/main.txt:1:abc\nsrc/main.txt:3:abc\n'
SPACE = b'src/sub/a b.txt:1:abc 42\n'
WIDE = b'src/sub/wide.md:2:abc wide\n'
# Arguments, exact stdout, status and optional independent stdin.
CASES = {
    'single': (['-n','-F','abc','src/main.txt'], b'1:abc\n3:abc\n', 0, None),
    'case': (['-n','-F','abc',r'SRC\MAIN.TXT'], b'1:abc\n3:abc\n', 0, None),
    'space': (['-F','සිංහල','src/sub/a b.txt'], 'සිංහල\n'.encode(), 0, None),
    'utf16': (['-n','-F','wide','src/sub/wide.md'], b'2:abc wide\n', 0, None),
    'tree': (ORDER+['-n','-F','abc','src'], MAIN+SPACE+WIDE, 0, None),
    'all': (ORDER+['-n','--no-ignore','--hidden','-F','abc','src'],
            b'src/excluded.txt:1:abc skipped\n'+MAIN+SPACE+WIDE, 0, None),
    'glob': (ORDER+['-g','*.md','-n','-F','abc','src'], WIDE, 0, None),
    'list': (ORDER+['--files','src'],
             b'src/empty.txt\nsrc/main.txt\nsrc/sub/a b.txt\nsrc/sub/wide.md\n', 0, None),
    'patterns': (ORDER+['-n','-f','patterns','src'], SPACE+WIDE, 0, None),
    'empty': (['-F','abc','src/empty.txt'], b'', 1, None),
    'none': (ORDER+['-F','absent','src'], b'', 1, None),
    'edge': (['-o','-F','needle','limit'], b'needle\n', 0, None),
    'mixed': (['-j1','--path-separator','/','-n','-F','abc','-','src/main.txt'],
              b'<stdin>:1:abc pipe\n'+MAIN, 0, b'abc pipe\n'),
}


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
        command = [str(runtime), '-cli', '-b', '16777216', '-swap', 'private']
    sources = {}
    for i,(alias,data) in enumerate(FILES.items()):
        path = work/(alias if native else 'input'+str(i))
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
        sources[alias] = path
        if not native:
            command += ['-input-file',alias,path.name]
    record = dict(source=os.environ.get('GITHUB_SHA'), sha256=RG[1], cases={},
                  files={k:digest(v) for k,v in FILES.items()})
    env = os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH', None)
    for label,(args,expected,code,data) in CASES.items():
        flags = ['-stdin'] if data is not None else []
        prefix = command if native else command+flags+['-stdio','-argv',str(exe)]
        p = subprocess.run(prefix+args, cwd=work, input=data or b'', capture_output=True,
                           timeout=120, env=env)
        if (p.returncode,p.stdout,p.stderr) != (code,expected,b''):
            raise ValueError((label,p.returncode,p.stdout[:300],p.stderr[:500]))
        if (work/'private').exists():
            raise ValueError('scratch leak')
        record['cases'][label] = dict(exit=p.returncode, stdout=digest(p.stdout),
                                      stderr=digest(p.stderr), stdin=None if data is None else digest(data))
    if not native:
        # input0 exists in the working directory but is never a guest alias.
        for name,error in [('input0',2),('../input0',123),('D:\\input0',123)]:
            p = subprocess.run(command+['-stdio','-argv',str(exe),'-F','abc',name],
                               cwd=work, input=b'', capture_output=True, timeout=120, env=env)
            if (p.returncode != 2 or p.stdout or f'(os error {error})'.encode() not in p.stderr
                    or b'CW_' in p.stderr or (work/'private').exists()):
                raise ValueError((name,p.returncode,p.stderr[:500]))
    for alias,path in sources.items():
        if path.read_bytes() != FILES[alias]:
            raise ValueError('changed source '+alias)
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
