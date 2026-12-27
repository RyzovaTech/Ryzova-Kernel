# SPDX-License-Identifier: GPL-3.0-only
"""Compare Windows x64 Unicode working directories, enumeration and searches."""
import argparse
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

from compact_windows_w15_link import Program, image
from compact_windows_w20_rg import RG, build, digest, extract, verify

CWD = 'කේත/📦 Work'
SUB = '資料😀'
LEAF = 'සිංහල 📄.TXT'
CHILD = SUB+'/'+LEAF
OTHER = SUB+'/Résumé.md'
TOP = '主 File.txt'
FIRST = 'hello සිංහල\n'.encode()
FILES = {
    CWD+'/'+CHILD: FIRST+b'abc\n',
    CWD+'/'+OTHER: b'\xff\xfe'+'東京\nabc second\n'.encode('utf-16le'),
    CWD+'/'+TOP: (b'x'*4095+b'abc\n')*17,
    'කේත/外.txt': b'abc parent\n',
    CWD+'/café.txt': b'composed\n',
    CWD+'/cafe\u0301.txt': b'decomposed\n',
    CWD+'/規則.lst': 'සිංහල\nsecond$\n'.encode(),
}
OPTS = ['-cli','-b','16777216','-swap','private','-workdir',CWD]
ORDER = ['--sort','path','--path-separator','/','--no-ignore']
CASES = {
    'relative': (['--mmap','-n','-F','සිංහල',CHILD], b'1:'+FIRST,0),
    'buffered': (['--no-mmap','-n','-F','සිංහල',CHILD], b'1:'+FIRST,0),
    'parent': (['-F','abc','../外.txt'], b'abc parent\n',0),
    'mixedcase': (['--mmap','-c','-F','abc','主 fILE.TXT'], b'17\n',0),
    'accent': (['-F','composed','café.txt'], b'composed\n',0),
    'combining': (['-F','composed','cafe\u0301.txt'], b'decomposed\n',0),
    'tree': (ORDER+['--mmap','-n','-F','abc',SUB],
             (OTHER+':2:abc second\n'+CHILD+':2:abc\n').encode(),0),
    'list': (ORDER+['--files',SUB], (OTHER+'\n'+CHILD+'\n').encode(),0),
    'patterns': (ORDER+['-n','-f','規則.lst',SUB],
                 (OTHER+':2:abc second\n'+CHILD+':1:').encode()+FIRST,0),
    'missing': (ORDER+['-F','absent',SUB], b'',1),
}
API = ('SetCurrentDirectoryW','GetCurrentDirectoryW','GetFullPathNameW','FindFirstFileW',
       'FindClose','CreateFileW','ReadFile','CloseHandle','GetStdHandle','WriteFile','ExitProcess')


def grants():
    result=[]
    for i,name in enumerate(FILES):
        flag='-map-file' if i in (0,2,3) else '-input-file'
        result.extend([flag,name,'in'+str(i)])
    return result


def wide(name):
    return name.encode('utf-16le')


# Only path tails are portable. The real Windows temporary directory differs.
EXPECTED = wide(SUB)+wide(LEAF)*2+FIRST+wide(CWD.split('/')[-1])


def fixture():
    """A PE32+ client writes actual wide name fields and relative file bytes."""
    c=Program().emit('4883ec38')
    branches=[]
    data=bytearray(0x700)
    sub,leaf,parent,buf,part,count=0x2600,0x2640,0x26c0,0x2700,0x2a00,0x2a10
    for at,name in ((sub,SUB),(leaf,LEAF),(parent,'..')):
        data[at-sub:at-sub+len(wide(name))]=wide(name)

    def call(name):
        c.invoke(API.index(name))

    def require(op='0f84'):
        c.emit(op)
        branches.append(len(c.bytes))
        c.emit('00000000')

    def success():
        c.emit('85c0')
        require()

    def output(n):
        # RDX points to the returned buffer. RBX holds stdout.
        c.emit('4889d9 41b8').emit(struct.pack('<I',n)).lea('r9',count)
        c.emit('48c744242000000000')
        call('WriteFile')
        success()

    def change(target,tail):
        c.lea('rcx',target)
        call('SetCurrentDirectoryW')
        success()
        c.emit('b904010000').lea('rdx',buf)
        call('GetCurrentDirectoryW')
        c.emit('3d').emit(struct.pack('<I',len(wide(tail))//2))
        require('0f82')  # shorter than the expected final component
        c.emit('3d04010000')
        require('0f83')  # required size returned instead of a string
        c.lea('rdx',buf-len(wide(tail))).emit('4801c2 4801c2')
        output(len(wide(tail)))

    c.emit('b9f5ffffff')
    call('GetStdHandle')
    c.emit('4889c3')
    change(sub,SUB)
    c.lea('rcx',leaf).emit('ba04010000').lea('r9',buf).emit('4d89c8').lea('r9',part)
    call('GetFullPathNameW')
    success()
    c.rip('488b15',part)
    output(len(wide(LEAF)))
    c.lea('rcx',leaf).lea('rdx',buf)
    call('FindFirstFileW')
    c.emit('4889c1')
    call('FindClose')
    success()
    c.lea('rdx',buf+44)  # WIN32_FIND_DATAW.cFileName
    output(len(wide(LEAF)))
    c.lea('rcx',leaf).emit('ba00000080 41b807000000 4531c9')
    c.emit('48c744242003000000 48c744242800000000 48c744243000000000')
    call('CreateFileW')
    c.emit('4889c7 4889c1').lea('rdx',buf).emit('41b8').emit(struct.pack('<I',len(FIRST)))
    c.lea('r9',count).emit('48c744242000000000')
    call('ReadFile')
    success()
    c.emit('4889f9')
    call('CloseHandle')
    success()
    c.lea('rdx',buf)
    output(len(FIRST))
    change(parent,CWD.split('/')[-1])
    c.emit('31c9')
    call('ExitProcess')
    for pos in branches:
        struct.pack_into('<i',c.bytes,pos,len(c.bytes)-pos-4)
    c.emit('b92a000000')
    call('ExitProcess')
    return image(c.bytes,(('KERNEL32.dll',API),),data)


def receipt(label,log):
    if b'CW_SCALE status=ok ' not in log or b'stderr=0\n' not in log:
        return False
    if label=='buffered':
        size=len(FILES[CWD+'/'+CHILD])
        return (b'maps=0 views=0 ' in log and b'reads=0 ' not in log and
                f'bytes={size} listed=0'.encode() in log)
    n=2 if label=='tree' else 1
    return (f'maps={n} views={n} unmapped={n} '.encode() in log and
            b'reads=0 bytes=0 ' in log and b' loads=0 ' not in log)


def compare(exe, work, native):
    with exe.open('rb') as stream:
        verify(stream,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runtime=work/'scale'
    if not native:
        build(runtime)
    env=os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH',None)
    control=work/'paths.exe'
    control.write_bytes(fixture())
    sources={}
    for i,(name,data) in enumerate(FILES.items()):
        path=work/(name if native else 'in'+str(i))
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as out:
            out.write(data)
        sources[name]=path
    record=dict(source=os.environ.get('GITHUB_SHA'),binary=RG[1],client=digest(fixture()),
                cases={},files={name:digest(buf) for name,buf in FILES.items()})
    for label,(args,expected,code) in dict(CASES,paths=([],EXPECTED,0)).items():
        program=control if label=='paths' else exe
        for diag in ([False,True] if not native and label in ('tree','relative','buffered') else [False]):
            cmd=[program] if native else [runtime,*OPTS,*grants(),*(() if diag else ['-stdio']),'-argv',program]
            p=subprocess.run(cmd+args,cwd=work/CWD if native else work,env=env,
                             capture_output=True,input=b'',timeout=180)
            if (p.returncode!=code or p.stdout!=expected or (work/'private').exists() or
                    (not receipt(label,p.stderr) if diag else p.stderr)):
                raise ValueError((label,p.returncode,p.stdout[:180],p.stderr[:480]))
            if not diag:
                record['cases'][label]=dict(exit=code,stdout=digest(p.stdout),stderr=digest(p.stderr))
    if any(path.read_bytes()!=FILES[name] for name,path in sources.items()):
        raise ValueError('source changed')
    with exe.open('rb') as stream:
        verify(stream,RG)
    if control.read_bytes()!=fixture():
        raise ValueError('client changed')
    return record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--archive',type=Path)
    source.add_argument('--exe',type=Path)
    parser.add_argument('--windows',action='store_true')
    parser.add_argument('--reference',type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        if args.archive:
            exe=work/'rg.exe'
            extract(args.archive,exe)
        else:
            exe=args.exe.resolve()
        record=compare(exe,work,args.windows)
        if args.reference and json.loads(args.reference.read_text())!=record:
            raise ValueError('different Windows comparison or revision')
        print(json.dumps(record,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
