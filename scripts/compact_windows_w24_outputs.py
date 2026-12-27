# SPDX-License-Identifier: GPL-3.0-only
"""Compare a Windows file-writing PE and a redirected ripgrep pipeline."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

from compact_windows_w15_link import Program, image
from compact_windows_w20_rg import RG, build, digest, extract, verify

CWD = 'වැඩ 📦'
NAME = 'වාර්තාව.bin'
SOURCE = '資料.txt'
RESULT = '検索.txt'
OPTS = ['-cli','-b','16777216','-swap','private','-workdir',CWD]
INPUT = (b'abc '+b'x'*4091+b'\n')*40
REPLACED = INPUT.replace(b'abc',b'Ryzova')
TAIL = 'සිංහල 東京\n'.encode()
EXPECTED = b'W24'+bytes(5)+TAIL
API = ('CreateFileW','WriteFile','SetFilePointerEx','SetEndOfFile','FlushFileBuffers',
       'DuplicateHandle','CloseHandle','ReadFile','GetStdHandle','ExitProcess','GetLastError',
       'GetFileSizeEx','GetFileType')
REPLACE = ['--mmap','-F','-r','Ryzova','abc',SOURCE]
SEARCH = ['--mmap','-F','-c','Ryzova',RESULT]
GRANT = ['-output-file',CWD+'/'+NAME,'client.bin']
REDIRECT = ['-map-file',CWD+'/'+SOURCE,'input.dat','-stdout-file',CWD+'/'+RESULT,'matches.txt']
REOPEN = ['-map-file',CWD+'/'+RESULT,'matches.txt']


def dword(n):
    return struct.pack('<I',n)


def fixture():
    """Truncate via a duplicate, leave a gap, read back via a fresh handle."""
    c=Program().emit('4883ec38')
    branches=[]
    path,first,tail,buf,count,dup=0x2600,0x2680,0x26a0,0x2700,0x2780,0x2790
    data=bytearray(0x200)
    for at,value in ((path,NAME.encode('utf-16le')),(first,b'W24-erase-me'),(tail,TAIL)):
        data[at-path:at-path+len(value)]=value

    def call(name):
        c.invoke(API.index(name))

    def fail(jump='0f84'):
        c.emit(jump)
        branches.append(len(c.bytes))
        c.emit('00000000')

    def checked(name):
        call(name)
        c.emit('85c0')
        fail()

    def require(n):
        c.emit('3d').emit(dword(n))
        fail('0f85')

    def create(mode):
        c.lea('rcx',path).emit('ba000000c0 41b803000000 4531c9')
        c.emit('48c7442420').emit(dword(mode))
        c.emit('48c744242880000000 48c744243000000000')
        call('CreateFileW')
        c.emit('4883f8ff')
        fail()
        c.emit('4889c7')  # RDI = active handle

    def io(name,at,n):
        c.emit('4889f9').lea('rdx',at).emit('41b8').emit(dword(n)).lea('r9',count)
        c.emit('48c744242000000000')
        checked(name)
        c.rip('8b05',count)
        require(n)

    def seek(n):
        c.emit('4889f9 ba').emit(dword(n)).emit('4531c0 4531c9')
        checked('SetFilePointerEx')

    create(1)
    c.emit('4889f9')
    call('GetFileType')
    require(1)
    io('WriteFile',first,12)
    c.emit('48c7c1ffffffff 4889fa 4989c8').lea('r9',dup)
    c.emit('48c744242000000000 48c744242800000000 48c744243002000000')
    checked('DuplicateHandle')
    seek(3)
    c.rip('488b0d',dup)
    checked('SetEndOfFile')
    c.rip('488b0d',dup)
    checked('CloseHandle')
    seek(8)
    io('WriteFile',tail,len(TAIL))
    c.emit('4889f9')
    checked('FlushFileBuffers')
    c.emit('4889f9')
    checked('CloseHandle')
    create(4)
    call('GetLastError')
    require(183)
    c.emit('4889f9').lea('rdx',count)
    checked('GetFileSizeEx')
    c.rip('8b05',count)
    require(len(EXPECTED))
    io('ReadFile',buf,len(EXPECTED))
    c.emit('4889f9')
    checked('CloseHandle')
    c.emit('b9f5ffffff')
    call('GetStdHandle')
    c.emit('4889c7')
    io('WriteFile',buf,len(EXPECTED))
    c.emit('31c9')
    call('ExitProcess')
    for pos in branches:
        struct.pack_into('<i',c.bytes,pos,len(c.bytes)-pos-4)
    c.emit('b92a000000')
    call('ExitProcess')
    return image(c.bytes,(('KERNEL32.dll',API),),data)


def compare(exe,work,native):
    with exe.open('rb') as stream:
        verify(stream,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    cwd=work/CWD if native else work
    cwd.mkdir(exist_ok=True)
    runtime=work/'scale'
    if not native:
        build(runtime)
    env=os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH',None)
    control=work/'write.exe'
    control.write_bytes(fixture())
    source=cwd/(SOURCE if native else 'input.dat')
    source.write_bytes(INPUT)
    result=cwd/(NAME if native else 'client.bin')
    matches=cwd/(RESULT if native else 'matches.txt')
    record=dict(source=os.environ.get('GITHUB_SHA'),binary=RG[1],client=digest(fixture()),
                files={'input':digest(INPUT)},cases={})

    def run(label,program,flags,args,expected,output=None,code=0,redirect=False):
        cmd=[program] if native else [runtime,*OPTS,*flags,'-stdio','-argv',program]
        with (matches.open('xb') if native and redirect else
              nullcontext(subprocess.PIPE)) as stdout:
            proc=subprocess.run(cmd+args,cwd=cwd,env=env,input=b'',stdout=stdout,
                                stderr=subprocess.PIPE,timeout=180)
        used=proc.stdout or b''
        if (proc.returncode!=code or used!=expected or proc.stderr or (work/'private').exists()):
            raise ValueError((label,proc.returncode,used[:100],proc.stderr[:400]))
        if output:
            path,want=output
            if path.read_bytes()!=want:
                raise ValueError(label+' output mismatch')
            record['files'][label]=digest(path.read_bytes())
        record['cases'][label]=dict(exit=code,stdout=digest(used),stderr=digest(proc.stderr))

    run('write',control,GRANT,[],EXPECTED,(result,EXPECTED))
    run('replace',exe,REDIRECT,REPLACE,b'',(matches,REPLACED),redirect=True)
    run('search',exe,REOPEN,SEARCH,b'40\n')
    run('absent',exe,REOPEN,['--no-mmap','-F','abc',RESULT],b'',code=1)
    if (source.read_bytes()!=INPUT or result.read_bytes()!=EXPECTED or
            matches.read_bytes()!=REPLACED or control.read_bytes()!=fixture()):
        raise ValueError('unexpected mutation')
    with exe.open('rb') as stream:
        verify(stream,RG)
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
