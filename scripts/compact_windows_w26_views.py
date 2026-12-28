# SPDX-License-Identifier: GPL-3.0-only
"""Compare a mapped Windows editor and two stock Windows ripgrep launches."""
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

CWD = 'කේත 📦'
SRC, EDIT, PROOF = 'මුල.txt', 'සටහන්.txt', '確認.bin'
MARK = 'සිංහල'
PATCH = MARK.encode()+b' '
OFFSET = 4091
HIGH = 65536
INPUT = (b'x'*8191+b'\n')*16
CHANGED = bytearray(INPUT)
for index in (OFFSET,HIGH+OFFSET):
    CHANGED[index:index+len(PATCH)] = PATCH
EXPECTED = bytes(CHANGED)
OPTS = ['-cli','-b','16777216','-swap','private','-workdir',CWD]
GRANTS = ['-map-file',CWD+'/'+SRC,'source',
          '-mapped-output',CWD+'/'+EDIT,'text','-mapped-output',CWD+'/'+PROOF,'proof']
SEARCH = ['--mmap','-j1','-n','-b','-o','-F',MARK,EDIT]
HITS = (f'1:{OFFSET}:{MARK}\n9:{HIGH+OFFSET}:{MARK}\n').encode()
COUNT = ['--no-mmap','-c','-F',MARK,EDIT]
API = ('CopyFileW','CreateFileW','CreateFileMappingW','MapViewOfFile','CloseHandle',
       'FlushViewOfFile','UnmapViewOfFile','ExitProcess')


def dword(n):
    return struct.pack('<I',n)


def fixture(abort=False):
    """An AMD64 PE with three overlapping views. No host-side edits."""
    c = Program().emit('4883ec38')
    failed = []
    data = bytearray(0x180)
    for i,name in enumerate((SRC,EDIT,PROOF)):
        b = (name+'\0').encode('utf-16le')
        data[64*i:64*i+len(b)] = b

    def fail_if(condition):
        c.emit(condition)
        failed.append(len(c.bytes))
        c.emit('00000000')

    def call(name):
        c.invoke(API.index(name))
        if name=='CreateFileW':
            c.emit('4883f8ff')
            fail_if('0f84')
        elif name!='ExitProcess':
            c.emit('4885c0')
            fail_if('0f84')

    def section(name,mode,size):
        c.lea('rcx',name).emit('ba000000c0 41b803000000 4531c9')
        c.emit('48c7442420').emit(dword(mode))
        c.emit('48c744242880000000 48c744243000000000')
        call('CreateFileW')
        # RDI is the disk handle, RSI the section handle.
        c.emit('4889c7 4889c1 31d2 41b804000000 4531c9')
        c.emit('48c7442420').emit(dword(size)).emit('48c744242800000000')
        call('CreateFileMappingW')
        c.emit('4889c6 4889f9')
        call('CloseHandle')

    def view(access,offset,length,save):
        c.emit('4889f1 ba').emit(dword(access)).emit('4531c0 41b9').emit(dword(offset))
        c.emit('48c7442420').emit(dword(length))
        call('MapViewOfFile')
        c.emit(save)

    def flush_and_unmap():
        c.emit('4889d9 31d2')
        call('FlushViewOfFile')
        c.emit('4889d9')
        call('UnmapViewOfFile')

    c.lea('rcx',0x2600).lea('rdx',0x2640).emit('41b801000000')
    call('CopyFileW')
    section(0x2640,3,0)
    view(2,0,0,'4889c3')          # RBX, entire file
    view(2,HIGH,8192,'4889c7')    # RDI, second writable view
    view(4,0,0,'4889c5')          # RBP, independent read-only view
    c.emit('4889f1')
    call('CloseHandle')
    # After both handles close, write two UTF-8 matches spanning page edges.
    # Check each half via the other views and retain the observed bytes.
    for i in (0,8):
        c.emit('48b8').emit(PATCH[i:i+8])
        c.emit('488983').emit(dword(OFFSET+i))
        c.emit('488987').emit(dword(OFFSET+i))
        c.emit('483b85').emit(dword(OFFSET+i))
        fail_if('0f85')
        c.emit('483b83').emit(dword(HIGH+OFFSET+i))
        fail_if('0f85')
        c.emit('488b85').emit(dword(HIGH+OFFSET+i)).rip('488905',0x2700+i)
    c.emit('4889f9 ba00200000')
    call('FlushViewOfFile')
    for reg in ('4889f9','4889e9'):
        c.emit(reg)
        call('UnmapViewOfFile')
    flush_and_unmap()

    # Extend a new zero-length result with an explicit maximum.
    section(0x2680,1,len(PATCH))
    view(2,0,0,'4889c3')
    c.emit('4889f1')
    call('CloseHandle')
    for i in (0,8):
        c.rip('488b05',0x2700+i).emit('488943').emit(bytes([i]))
    flush_and_unmap()
    c.emit('b9').emit(dword(23 if abort else 0))
    call('ExitProcess')
    for pos in failed:
        struct.pack_into('<i',c.bytes,pos,len(c.bytes)-pos-4)
    c.emit('b92a000000')
    call('ExitProcess')
    return image(c.bytes,(('KERNEL32.dll',API),),data)


def compare(rg,work,native):
    with rg.open('rb') as stream:
        verify(stream,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runner = work/'scale'
    if not native:
        build(runner)
    env = os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH',None)
    client = work/'edit.exe'
    client.write_bytes(fixture())
    source = work/(SRC if native else 'source')
    source.write_bytes(INPUT)
    result = dict(source=os.environ.get('GITHUB_SHA'),rg=RG[1],client=digest(fixture()),
                  input=digest(INPUT),cases={})

    def run(label,exe,grants,args,expected=b''):
        cmd = [exe] if native else [runner,*OPTS,*grants,'-stdio','-argv',exe]
        p = subprocess.run(cmd+args,cwd=work,input=b'',capture_output=True,env=env,timeout=150)
        if p.returncode or p.stdout!=expected or p.stderr or (work/'private').exists():
            raise ValueError(label,p.returncode,p.stdout[:128],p.stderr[:300])
        result['cases'][label] = dict(exit=p.returncode,out=digest(p.stdout),err=digest(p.stderr))

    run('edit',client,['-output-dir','saved',*GRANTS],[])
    text = work/EDIT if native else work/'saved/text'
    proof = work/PROOF if native else work/'saved/proof'
    if not native and set(text.parent.iterdir())!={text,proof}:
        raise ValueError('unexpected results')
    grant = ['-map-file',CWD+'/'+EDIT,str(text)]
    run('search',rg,grant,SEARCH,HITS)
    run('count',rg,grant,COUNT,b'2\n')
    for key,path,want in [('text',text,EXPECTED),('proof',proof,PATCH),
                          ('client',client,fixture()),('input',source,INPUT)]:
        if path.read_bytes()!=want:
            raise ValueError(key)
        result[key] = digest(want)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--archive',type=Path)
    source.add_argument('--exe',type=Path)
    parser.add_argument('--windows',action='store_true')
    parser.add_argument('--reference',type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        if args.archive:
            rg = work/'rg.exe'
            extract(args.archive,rg)
        else:
            rg = args.exe.resolve()
        record = compare(rg,work,args.windows)
        if args.reference and json.loads(args.reference.read_text())!=record:
            raise ValueError('different Windows results or revision')
        print(json.dumps(record,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
