# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the same mapped PE and pinned ripgrep on Windows x64 and Compact."""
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

HIGH = (1 << 32) + 65536
PREFIX = bytes(4094) + b'W22!'
TAIL = b'above 4 GiB\n'
SIZE = HIGH + len(TAIL)
API = ('CreateFileW','GetFileSizeEx','CreateFileMappingW','MapViewOfFile',
       'CloseHandle','GetStdHandle','WriteFile','UnmapViewOfFile','ExitProcess')
OPTS = ['-cli','-b','16777216','-swap','private']
# Each large record ends with LF, including the final literal.
LARGE = (b'x'*32767+b'\n')*127+b'x'*(32768-7)+b'needle\n'
BOUNDARY = (b'y'*4093+b'needle\n'+b'x'*(65533-4100)+b'needle\n')
FILES = {'src/main.txt': LARGE, 'src/nested/split.txt': BOUNDARY,
         'src/skip.bin': b'needle\n', 'src/nested/tiny.txt': b'needle small\n',
         'src/nested/wide.md': b'\xff\xfe'+'abc\nසිංහල\n'.encode('utf-16-le')}
ORDER = ['--sort','path','--path-separator','/','--no-ignore']
CASES = {
    'large': (['--mmap','-o','-F','needle','src/main.txt'], b'needle\n',0),
    'stream': (['--no-mmap','-o','-F','needle','src/main.txt'], b'needle\n',0),
    'cross': (['--mmap','-o','-n','-F','needle','src/nested/split.txt'], b'1:needle\n2:needle\n',0),
    'miss': (['--mmap','-F','missing','src/nested/split.txt'], b'',1),
    'wide': (['--mmap','-n','-F','සිංහල','src/nested/wide.md'], '2:සිංහල\n'.encode(),0),
    'tree': (ORDER+['--mmap','-g','*.txt','-c','-F','needle','src'],
             b'src/main.txt:1\nsrc/nested/split.txt:2\nsrc/nested/tiny.txt:1\n',0),
}


def fixture():
    """Two live views. Read the first across a page and the other above 4 GiB."""
    code = Program().emit('4883ec38')
    branches = []

    def fail_if(op):
        code.emit(op)
        branches.append(len(code.bytes))
        code.emit('00000000')

    def call(name):
        code.invoke(API.index(name))

    def success():
        code.emit('4885c0 0f94c1 84c9')  # SETE CL, then test for a null result.
        fail_if('0f85')

    # Open source.bin for GENERIC_READ and require the exact 64-bit length.
    code.lea('rcx',0x2600).emit('ba00000080 41b801000000 4531c9')
    code.emit('48c744242003000000 48c744242800000000 48c744243000000000')
    call('CreateFileW')
    code.emit('4889c3 4889c1').lea('rdx',0x2640)
    call('GetFileSizeEx')
    success()
    code.emit('48b8').emit(struct.pack('<Q',SIZE))
    code.rip('483b05',0x2640)
    fail_if('0f85')
    code.emit('4889d9 31d2 41b802000000 4531c9 48c744242000000000')
    call('CreateFileMappingW')
    success()
    code.emit('4889c6')  # RSI holds the section.
    for hi,lo,n,save in [(0,0,len(PREFIX),'4889c7'),(1,65536,0,'4989c4')]:
        code.emit('4889f1 ba04000000 41b8').emit(struct.pack('<I',hi))
        code.emit('41b9').emit(struct.pack('<I',lo))
        code.emit('48c7442420').emit(struct.pack('<I',n))
        call('MapViewOfFile')
        success()
        code.emit(save)
    for register in ('4889f1','4889d9'):
        code.emit(register)
        call('CloseHandle')
        success()
    # A CPU load straddles a 4 KiB boundary. WriteFile consumes a view
    # directly, proving the API memory path sees the same guest bytes.
    code.emit('81bffe0f0000 57323221')
    fail_if('0f85')
    code.emit('b9f5ffffff')
    call('GetStdHandle')
    code.emit('4889c1 4c89e2 41b8').emit(struct.pack('<I',len(TAIL))).lea('r9',0x2648)
    call('WriteFile')
    success()
    for register in ('4889f9','4c89e1'):
        code.emit(register)
        call('UnmapViewOfFile')
        success()
    code.emit('31c9')
    call('ExitProcess')
    for pos in branches:
        struct.pack_into('<i',code.bytes,pos,len(code.bytes)-pos-4)
    code.emit('b92a000000')
    call('ExitProcess')
    return image(code.bytes,(('KERNEL32.dll',API),),('source.bin\0').encode('utf-16-le')+bytes(64))


def sparse(path):
    with path.open('xb') as stream:
        if os.name=='nt':
            import ctypes
            import msvcrt
            returned = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.DeviceIoControl(
                ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno())),0x900c4,
                None,0,None,0,ctypes.byref(returned),None)
            if not ok:
                raise ctypes.WinError()
        stream.write(PREFIX)
        stream.seek(HIGH)
        stream.write(TAIL)


def compare(exe, work, native):
    with exe.open('rb') as stream:
        verify(stream,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runtime = work/'scale'
    if not native:
        build(runtime)
    env = os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH',None)
    control = work/'views.exe'
    control.write_bytes(fixture())
    backing = work/('source.bin' if native else 'high')
    sparse(backing)
    record = dict(source=os.environ.get('GITHUB_SHA'),binary=RG[1],client=digest(fixture()),
                  size=SIZE,prefix=digest(PREFIX),tail=digest(TAIL),cases={},
                  files={name:digest(buf) for name,buf in FILES.items()})

    def run(label,program,flags,args,expected,code,diagnostics=False):
        cmd = [program] if native else [runtime,*OPTS,*flags,*([] if diagnostics else ['-stdio']),'-argv',program]
        proc = subprocess.run(cmd+args,cwd=work,env=env,capture_output=True,input=b'',timeout=180)
        if proc.returncode!=code or proc.stdout!=expected or (work/'private').exists():
            raise ValueError((label,proc.returncode,proc.stdout[:160],proc.stderr[:400]))
        if diagnostics:
            return proc.stderr
        if proc.stderr:
            raise ValueError((label,proc.stderr[:400]))
        record['cases'][label]=dict(exit=code,stdout=digest(proc.stdout),stderr=digest(proc.stderr))

    flags = ['-map-file','source.bin','high']
    run('sparse',control,flags,[],TAIL,0)
    if not native:
        diag=run('sparse',control,flags,[],TAIL,0,True)
        if MAP_RECEIPT not in diag or b'reads=0 bytes=0 ' not in diag:
            raise ValueError(diag)
    flags=[]
    sources={}
    for i,(name,data) in enumerate(FILES.items()):
        path=work/(name if native else 'in'+str(i))
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        sources[name]=path
        grant='-input-file' if name.endswith('/tiny.txt') else '-map-file'
        flags += [grant,name,path.name]
    for label,(args,expected,code) in CASES.items():
        run(label,exe,flags,args,expected,code)
    if not native:
        for label in ('large','stream','tree'):
            diag=run(label,exe,flags,*CASES[label],diagnostics=True)
            if not receipt(label,diag):
                raise ValueError((label,diag[:400]))
    if any(path.read_bytes()!=FILES[name] for name,path in sources.items()):
        raise ValueError('source changed')
    with backing.open('rb') as stream:
        if backing.stat().st_size!=SIZE or stream.read(len(PREFIX))!=PREFIX:
            raise ValueError('sparse prefix changed')
        stream.seek(HIGH)
        if stream.read()!=TAIL:
            raise ValueError('sparse tail changed')
    with exe.open('rb') as stream:
        verify(stream,RG)
    if control.read_bytes()!=fixture():
        raise ValueError('client changed')
    return record


MAP_RECEIPT = (b'CW_MAP files=1 maps=1 views=2 unmapped=2 peak=2 bytes=16 '
               b'loads=3 fetched=8204\n')


def receipt(label,log):
    if label=='stream':
        return (b'CW_MAP files=4 maps=0 views=0 unmapped=0 peak=0 bytes=0 ' in log and
                b'bytes=4194304 listed=0' in log)
    count=3 if label=='tree' else 1
    return (f'CW_MAP files=4 maps={count} views={count} unmapped={count} peak=1 '.encode() in log
            and b'reads=0 bytes=0 ' in log and b' loads=0 ' not in log)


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
