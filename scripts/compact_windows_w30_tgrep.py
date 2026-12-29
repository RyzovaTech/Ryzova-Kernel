# SPDX-License-Identifier: GPL-3.0-only
"""Compare stock Windows tgrep on native x64 and the paged CLI."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
from zipfile import ZipFile

from compact_windows_w13_vscode import COMMIT, verify
from compact_windows_w20_rg import build, digest, extract, RG
from compact_windows_w29_children import Parent, NAME, CMD, EXIT, wide

APP = 'tgrep.exe'
MEMBER = (COMMIT[:10] + '/resources/app/node_modules.asar.unpacked/'
          '@microsoft/copilot-sdk-win32-x64/tgrep/bin/win32-x64/tgrep.exe')
TG = (15618408, 'f3b5569ea0fcce7833ca2690e948b3fa211cfa8dbc644a24ebe769dc56f76ef4')
NOTE = 'සිංහල notes.txt'
FILES = {
    NOTE: 'alpha\nසිංහල එක\n東京 012\nසිංහල දෙක\n'.encode(),
    'src/code.txt': 'test 41\nසිංහල වාර්තාව\n'.encode(),
    'ignored.md': 'සිංහල skip\n'.encode(),
}
TREE = ('.\\src\\code.txt:2:සිංහල වාර්තාව\n'
        '.\\සිංහල notes.txt:2:සිංහල එක\n'
        '.\\සිංහල notes.txt:3:東京 012\n'
        '.\\සිංහල notes.txt:4:සිංහල දෙක\n').encode()
ERROR = (b'tgrep: regex error: regex parse error:\n    [\n    ^\n'
         b'error: unclosed character class; PCRE-style fallback failed: '
         b'Parsing error at position 1: Invalid character class\n')
# Arguments, stdout, stderr and exit status, independent of the native control.
CASES = {
    'version': (['--version'], b'tgrep 1.3.0\n', b'', 0),
    'tree': (['--no-index','--sort','path','--threads','1','-n','-g','*.txt','සිංහල|東京','.'],
             TREE, b'', 0),
    'regex': (['--no-index','-n','^(alpha|東京 [0-9]+)$',NOTE], '1:alpha\n3:東京 012\n'.encode(), b'', 0),
    'context': (['--no-index','-n','-C','1','東京',NOTE],
                '2-සිංහල එක\n3:東京 012\n4-සිංහල දෙක\n'.encode(), b'', 0),
    'miss': (['--no-index','-n','nothing',NOTE], b'', b'', 1),
    'invalid': (['--no-index','[',NOTE], b'', ERROR, 2),
    'delegate': ([], '2:සිංහල එක\n4:සිංහල දෙක\n'.encode(), b'', 0),
}
JSON_ARGS = ['--no-index','--json','-F','සිංහල',NOTE]
FILTER = ['-F','"type":"match"','-']
OPTIONS = ['-cli','-b','16777216','-swap','private']


def unpack(archive, root):
    extract(archive, root/'rg.exe')  # Verifies the pinned archive and rg.
    with ZipFile(archive) as z:
        if z.getinfo(MEMBER).file_size != TG[0]:
            raise ValueError('wrong tgrep size')
        data = z.read(MEMBER)
    if digest(data) != TG[1]:
        raise ValueError('wrong tgrep hash')
    with (root/APP).open('xb') as f:
        f.write(data)


def parent():
    p = Parent().put(NAME,wide(APP)).put(CMD,wide(f'"{APP}" --no-index -n -F සිංහල "{NOTE}"'))
    p.prepare().launch().collect(0,1,2).forward(1).eof(2)
    return p.rip('8b05',EXIT).finish()


def grants(delegate=False):
    if delegate:
        return ['-cli','-b','16777216','-child',APP,APP,'-child-input',NOTE,'data0']
    opts = [*OPTIONS,'-workdir','work']
    for i, name in enumerate(FILES):
        opts.extend(['-input-file','work/'+name,'data'+str(i)])
    return opts


def validate_matches(data):
    rows = [json.loads(line) for line in data.splitlines()]
    lines = FILES[NOTE].splitlines(keepends=True)
    expected = []
    for n in (2,4):
        expected.append(dict(type='match', data=dict(
            absolute_offset=sum(map(len,lines[:n-1])), line_number=n,
            path=dict(text=NOTE), lines=dict(text=lines[n-1].decode()),
            submatches=[dict(start=0,end=len('සිංහල'.encode()),match=dict(text='සිංහල'))])))
    if rows != expected:
        raise ValueError('unexpected JSON lines, path, byte offsets or submatches',rows)


def compare(work,native):
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 control required')
    root = work/'corpus'
    root.mkdir()
    runner = work/'scale'
    if not native:
        build(runner)
    for name, identity in ((APP,TG),('rg.exe',RG)):
        with (work/name).open('rb') as f:
            verify(f,identity)
    (root/APP).write_bytes((work/APP).read_bytes())
    (root/'delegate.exe').write_bytes(parent())
    paths = {}
    for i,(name,data) in enumerate(FILES.items()):
        path = root/(name if native else 'data'+str(i))
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        paths[path] = data

    def run(app,opts,args,stdin=b''):
        cmd = [app] if native else [runner,*opts,'-stdio','-argv',app]
        return subprocess.run([*cmd,*args],cwd=root,input=stdin,capture_output=True,timeout=150)

    result = dict(source=os.environ.get('GITHUB_SHA'),tgrep=TG[1],rg=RG[1],parent=digest(parent()),
                  inputs=[digest(data) for data in FILES.values()],cases={})
    for label,(args,out,err,code) in CASES.items():
        delegated = label=='delegate'
        p = run(root/('delegate.exe' if delegated else APP),grants(delegated),args)
        if (p.returncode,p.stdout,p.stderr)!=(code,out,err):
            raise ValueError(label,p.returncode,p.stdout[:400],p.stderr[:512])
        result['cases'][label] = dict(exit=p.returncode,out=digest(p.stdout),err=digest(p.stderr))
    p = run(root/APP,grants(),JSON_ARGS)
    if p.returncode or p.stderr or [json.loads(line)['type'] for line in p.stdout.splitlines()] != [
            'begin','match','match','end','summary']:
        raise ValueError('JSON events',p.returncode,p.stderr[:512])
    filtered = run(work/'rg.exe',[*OPTIONS,'-stdin'],FILTER,p.stdout)
    if filtered.returncode or filtered.stderr:
        raise ValueError('rg filter',filtered.returncode,filtered.stderr[:512])
    validate_matches(filtered.stdout)
    result['matches'] = digest(filtered.stdout)
    if not native:
        help_run = run(root/APP,grants(),['--help'])
        if (help_run.returncode or help_run.stderr or digest(help_run.stdout) !=
                'c5e0443fc000381b5a94bb31023cbcffd829f6efd00d33df5d03ecfd48238855'):
            raise ValueError('help',help_run.returncode,help_run.stderr[:512])
    if set(p for p in root.rglob('*') if p.is_file()) != {*paths,root/APP,root/'delegate.exe'}:
        raise ValueError('unexpected files including scratch')
    for path,data in paths.items():
        if path.read_bytes()!=data:
            raise ValueError(path)
    if (root/'delegate.exe').read_bytes()!=parent() or digest((root/APP).read_bytes())!=TG[1]:
        raise ValueError('executable changed')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--windows',action='store_true')
    parser.add_argument('--reference',type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        unpack(args.archive,work)
        result = compare(work,args.windows)
        if args.reference and result!=json.loads(args.reference.read_text()):
            raise ValueError('different Windows results or revision')
        print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
