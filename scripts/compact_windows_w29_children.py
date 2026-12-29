# SPDX-License-Identifier: GPL-3.0-only
"""A Windows AMD64 parent chains two unmodified Windows ripgrep processes."""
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

APP = 'rg.exe'
KEY = 'RIPGREP_CONFIG_PATH'
FIRST, SECOND, RULES = 'මුල් 📗.cfg', 'දෙවන 📘.cfg', 'පද 📄.lst'
FILES = {
    FIRST: ('--fixed-strings\n--only-matching\n--file='+RULES+'\n').encode(),
    SECOND: b'--fixed-strings\n--line-number\n--byte-offset\n--only-matching\n',
    RULES: 'සිංහල\n東京\n'.encode(),
}
TEXT = 'drop\nA 東京\nB සිංහල\nignore\nC 東京\nD සිංහල!\n'.encode()
BRIDGE = '東京\nසිංහල\n東京\nසිංහල\n'.encode()
HITS = '2:7:සිංහල\n4:30:සිංහල\n'.encode()
CASES = {
    'chain': ('"rg.exe" "සිංහල" -', HITS, b'', 0),
    'miss': ('"rg.exe" absent -', b'', b'', 1),
    'bad': ('"rg.exe" --no-config --not-an-option -', b'', b'rg: unrecognized flag --not-an-option\n', 2),
}
API = ('CreatePipe','SetHandleInformation','GetHandleInformation','WriteFile','CloseHandle',
       'CreateProcessW','WaitForSingleObject','GetExitCodeProcess','GetProcessId','GetThreadId',
       'GetCurrentProcessId','GetLastError','ReadFile','GetStdHandle','ExitProcess',
       'SetEnvironmentVariableW','GetEnvironmentVariableW','GetFileType')
SA, SI, PI, PIPES, COUNT, EXIT = 0x2600, 0x2620, 0x2690, 0x26b0, 0x2700, 0x2708
NAME, CMD, KEY_PTR, VAL, BLOCK, INPUT, BUF = 0x2710,0x27a0,0x28a0,0x28e0,0x2960,0x2b00,0x2c00


def grants(exe=APP):
    result=['-cli','-b','16777216','-child',APP,str(exe)]
    for i,name in enumerate(FILES):
        result.extend(['-child-input',name,'src'+str(i)])
    return result


def wide(text):
    return (text+'\0').encode('utf-16le')


def dword(n):
    return struct.pack('<I',n)


def pipe(i,write=False):
    return PIPES+16*i+8*write


class Parent(Program):
    """Small PE builder shared by the native proof and focused ABI tests."""
    def __init__(self):
        super().__init__()
        self.data=bytearray(0xa00)
        self.branches=[]
        self.emit('4883ec58')
        self.put(SA,struct.pack('<I4xQI4x',24,0,1))
        self.put(SI,dword(104))
        self.put(SI+60,dword(0x100))
        self.put(NAME,wide(APP))
        self.put(CMD,wide('"rg.exe" -'))
        self.put(KEY_PTR,wide(KEY))
        self.put(VAL,wide(FIRST))
        self.put(BLOCK,wide(KEY+'='+SECOND+'\0'))
        self.put(INPUT,TEXT)

    def put(self,at,data):
        if not SA<=at<=SA+len(self.data)-len(data):
            raise ValueError('data range')
        self.data[at-SA:at-SA+len(data)]=data
        return self

    def call(self,name):
        return self.invoke(API.index(name))

    def fail(self,op='0f84'):
        self.emit(op)
        self.branches.append(len(self.bytes))
        return self.emit('00000000')

    def check(self,name):
        return self.call(name).emit('85c0').fail()

    def expect(self,x):
        return self.emit('3d').emit(dword(x)).fail('0f85')

    def close(self,addr):
        return self.rip('488b0d',addr).check('CloseHandle')

    def channel(self,i):
        self.lea('rcx',pipe(i)).lea('rdx',pipe(i,True)).rip('4c8d05',SA).emit('4531c9')
        return self.check('CreatePipe')

    def inherit(self,addr,enabled):
        self.rip('488b0d',addr).emit('ba01000000 41b8').emit(dword(enabled))
        self.check('SetHandleInformation').rip('488b0d',addr).lea('rdx',COUNT)
        return self.check('GetHandleInformation').rip('8b05',COUNT).expect(enabled)

    def feed(self,n=len(TEXT)):
        self.rip('488b0d',pipe(0,True)).lea('rdx',INPUT).emit('41b8').emit(dword(n))
        self.lea('r9',COUNT).emit('48c744242000000000').check('WriteFile')
        return self.rip('8b05',COUNT).expect(n)

    def prepare(self):
        for i in range(3):
            self.channel(i)
        self.inherit(pipe(0,True),0).inherit(pipe(1),0).inherit(pipe(2),0)
        return self.feed().close(pipe(0,True))

    def launch(self,src=0,out=1,err=2,cmd=CMD,app=NAME,flags=0,env=0,inherit=1,
               cwd=0,si=SI,pi=PI):
        for i,handle in enumerate((pipe(src),pipe(out,True),pipe(err,True))):
            self.rip('488b05',handle).rip('488905',SI+80+8*i)
        for offset,value in [(32,inherit),(40,flags)]:
            self.emit(bytes([0x48,0xc7,0x44,0x24,offset])).emit(dword(value))
        for offset,addr in [(48,env),(56,cwd),(64,si),(72,pi)]:
            if addr:
                self.rip('488d05',addr)
            else:
                self.emit('31c0')
            self.emit(bytes([0x48,0x89,0x44,0x24,offset]))
        self.lea('rcx',app) if app else self.emit('31c9')
        self.lea('rdx',cmd) if cmd else self.emit('31d2')
        return self.emit('4531c0 4531c9').call('CreateProcessW')

    def collect(self,src,out,err):
        self.emit('85c0').fail()
        self.close(pipe(src)).close(pipe(out,True)).close(pipe(err,True))
        self.rip('488b0d',PI).call('GetProcessId').rip('3b05',PI+16).fail('0f85')
        self.call('GetCurrentProcessId').rip('3b05',PI+16).fail()
        self.rip('488b0d',PI+8).call('GetThreadId').rip('3b05',PI+20).fail('0f85')
        self.close(PI+8).rip('488b0d',PI).emit('ba30750000').call('WaitForSingleObject').expect(0)
        self.rip('488b0d',PI).lea('rdx',EXIT).check('GetExitCodeProcess')
        return self.close(PI)

    def read(self,i):
        self.rip('488b0d',pipe(i)).lea('rdx',BUF).emit('41b800040000').lea('r9',COUNT)
        return self.emit('48c744242000000000').call('ReadFile')

    def eof(self,i):
        self.read(i).expect(0).call('GetLastError').expect(109)
        return self.rip('8b05',COUNT).expect(0).close(pipe(i))

    def forward(self,i,stderr=False):
        self.read(i).emit('85c0').fail()
        self.emit('b9').emit(dword(0xfffffff4 if stderr else 0xfffffff5))
        self.call('GetStdHandle').emit('4889c1').lea('rdx',BUF)
        self.rip('448b05',COUNT).lea('r9',COUNT+4).emit('48c744242000000000')
        self.check('WriteFile').rip('8b05',COUNT+4).rip('3b05',COUNT).fail('0f85')
        return self.eof(i)

    def finish(self):
        self.emit('89c1').call('ExitProcess')
        for pos in self.branches:
            struct.pack_into('<i',self.bytes,pos,len(self.bytes)-pos-4)
        self.emit('b92a000000').call('ExitProcess')
        if len(self.bytes)>4096:
            raise ValueError('text range')
        return image(self.bytes,(('KERNEL32.dll',API),),self.data)


def fixture(label):
    cmd,out,err,_=CASES[label]
    p=Parent().put(0x2a00,wide(cmd))
    p.lea('rcx',KEY_PTR).lea('rdx',VAL).check('SetEnvironmentVariableW')
    p.prepare().launch().collect(0,1,2).rip('8b05',EXIT).expect(0)
    p.eof(2).inherit(pipe(1),1)
    # Reuse the first stdout reader directly as the second stdin. No parent
    # read, host pipeline, temporary intermediate file or synthesized matches.
    p.channel(3).channel(4).inherit(pipe(3),0).inherit(pipe(4),0)
    p.launch(1,3,4,cmd=0x2a00,flags=0x400,env=BLOCK).collect(1,3,4)
    p.lea('rcx',KEY_PTR).lea('rdx',BUF).emit('41b880000000')
    p.call('GetEnvironmentVariableW').expect(len(wide(FIRST))//2-1)
    p.forward(3) if out else p.eof(3)
    p.forward(4,True) if err else p.eof(4)
    return p.rip('8b05',EXIT).finish()


def compare(rg,work,native):
    with rg.open('rb') as f:
        verify(f,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runner=work/'scale'
    if not native:
        build(runner)
    root=work/'දත්ත 📂'
    root.mkdir()
    child=root/APP
    child.write_bytes(rg.read_bytes())
    paths={root/(name if native else 'src'+str(i)):data for i,(name,data) in enumerate(FILES.items())}
    for path,data in paths.items():
        path.write_bytes(data)
    results=dict(source=os.environ.get('GITHUB_SHA'),rg=RG[1],input=digest(TEXT),
                 inputs=[digest(data) for data in FILES.values()],cases={})
    env=dict(os.environ)
    env.pop(KEY,None)
    for label,(_,out,err,code) in CASES.items():
        parent=root/(label+'.exe')
        data=fixture(label)
        parent.write_bytes(data)
        cmd=[parent] if native else [runner,*grants(),'-stdio','-argv',parent]
        p=subprocess.run(cmd,cwd=root,env=env,input=b'ignored host input\n',capture_output=True,timeout=120)
        if (p.returncode,p.stdout,p.stderr)!=(code,out,err):
            raise ValueError(label,p.returncode,p.stdout[:180],p.stderr[:320])
        if parent.read_bytes()!=data:
            raise ValueError('modified parent')
        results['cases'][label]=dict(parent=digest(data),exit=p.returncode,
                                     out=digest(p.stdout),err=digest(p.stderr))
        parent.unlink()
    if set(root.iterdir())!={child,*paths} or digest(child.read_bytes())!=RG[1]:
        raise ValueError('changed files')
    for path,data in paths.items():
        if path.read_bytes()!=data:
            raise ValueError(path.name)
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    src=parser.add_mutually_exclusive_group(required=True)
    src.add_argument('--exe',type=Path)
    src.add_argument('--archive',type=Path)
    parser.add_argument('--windows',action='store_true')
    parser.add_argument('--reference',type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        if args.archive:
            rg=work/APP
            extract(args.archive,rg)
        else:
            rg=args.exe.resolve()
        result=compare(rg,work,args.windows)
        if args.reference and result!=json.loads(args.reference.read_text()):
            raise ValueError('different Windows results or revision')
        print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
