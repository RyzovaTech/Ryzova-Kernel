# SPDX-License-Identifier: GPL-3.0-only
"""Compare isolated private edits above 4 GiB and three stock Windows ripgrep launches."""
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
from compact_windows_w22_maps import HIGH, PREFIX, sparse
from compact_windows_w26_views import CWD, SRC, EDIT, INPUT, MARK, OFFSET, OPTS, PATCH, dword

OTHER, CONTROL = 'වෙනත්.txt', '確認.bin'
SECOND = b'other-view-only!'
TAIL = INPUT+b'original tail\n'
SIZE = HIGH+len(TAIL)
NAMES = (EDIT,OTHER,CONTROL)
OUTPUTS = ('first','second','control')
GRANTS = ['-cow-file',CWD+'/'+SRC,'high']
for name,leaf in zip(NAMES,OUTPUTS):
    GRANTS += ['-output-file',CWD+'/'+name,leaf]
CASES = {
    'first': (['--mmap','-j1','-n','-b','-o','-F',MARK,EDIT],f'1:{OFFSET}:{MARK}\n'.encode(),0),
    'second': (['--no-mmap','-c','-F',SECOND.decode(),OTHER],b'1\n',0),
    'control': (['--mmap','-c','-F',MARK,CONTROL],b'',1),
}
API = ('CreateFileW','CreateFileMappingW','MapViewOfFile','MapViewOfFileEx',
       'FlushViewOfFile','CloseHandle','WriteFile','UnmapViewOfFile','ExitProcess')
RECEIPT = b'CW_COW views=2 pages=4 live=0 peak=4 stored=32\n'


def patched(data):
    return TAIL[:OFFSET]+data+TAIL[OFFSET+len(data):]


EXPECTED = dict(zip(OUTPUTS,(patched(PATCH),patched(SECOND),TAIL)))


def backing(path):
    sparse(path)
    with path.open('r+b') as f:
        f.seek(HIGH)
        f.write(TAIL)


def check_backing(path):
    with path.open('rb') as f:
        if path.stat().st_size!=SIZE or f.read(len(PREFIX))!=PREFIX:
            raise ValueError('source length or prefix')
        f.seek(HIGH)
        if f.read()!=TAIL:
            raise ValueError('source window')


def fixture(abort=False):
    """Two private copies and one read-only control above the 32-bit boundary."""
    c = Program().emit('4883ec38')
    failed = []
    data = bytearray(0x180)
    for i,name in enumerate((SRC,*NAMES)):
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

    def disk(index):
        c.lea('rcx',0x2600+64*index).emit('ba').emit(dword(0x40000000 if index else 0x80000000))
        c.emit('41b801000000 4531c9 48c7442420').emit(dword(1 if index else 3))
        c.emit('48c744242880000000 48c744243000000000')
        call('CreateFileW')
        c.emit('4889c6')  # RSI

    def section(protection):
        c.emit('4889f1 31d2 41b8').emit(dword(protection)).emit('4531c9')
        c.emit('48c744242000000000 48c744242800000000')
        call('CreateFileMappingW')
        c.emit('4989c4')  # R12

    def view(access,save,extended=False):
        c.emit('4c89e1 ba').emit(dword(access)).emit('41b8').emit(dword(HIGH>>32))
        c.emit('41b9').emit(dword(HIGH & 0xffffffff))
        c.emit('48c744242000000000 48c744242800000000')
        call('MapViewOfFileEx' if extended else 'MapViewOfFile')
        c.emit(save)

    disk(0)
    section(2)
    view(4,'4889c5')                 # RBP, independent control
    c.emit('4c89e1')
    call('CloseHandle')
    section(8)
    view(1,'4889c3')                 # RBX
    view(1,'4889c7',True)            # RDI
    for reg in ('4c89e1','4889f1'):
        c.emit(reg)
        call('CloseHandle')

    # Cross a 4 KiB page in both views at precisely the same file position.
    for reg,op,patch in [('4889d9','488983',PATCH),('4889f9','488987',SECOND)]:
        for i in (0,8):
            c.emit('48b8').emit(patch[i:i+8]).emit(op).emit(dword(OFFSET+i))
        c.emit(reg).emit('31d2')
        call('FlushViewOfFile')

    # Export each entire view through WriteFile after both flushes.
    for index,(src,base) in enumerate([('4889da','4889d9'),('4889fa','4889f9'),('4889ea','4889e9')],1):
        disk(index)
        c.emit('4889f1').emit(src).emit('41b8').emit(dword(len(TAIL))).lea('r9',0x2700)
        c.emit('48c744242000000000')
        call('WriteFile')
        c.rip('8b05',0x2700).emit('3d').emit(dword(len(TAIL)))
        fail_if('0f85')
        c.emit('4889f1')
        call('CloseHandle')
        c.emit(base)
        call('UnmapViewOfFile')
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
    source = work/(SRC if native else 'high')
    backing(source)
    check_backing(source)
    result = dict(source=os.environ.get('GITHUB_SHA'),rg=RG[1],client=digest(fixture()),
                  prefix=digest(PREFIX),tail=digest(TAIL),size=SIZE,cases={},exports={})

    def run(label,exe,grants,args,expected=b'',code=0):
        cmd = [exe] if native else [runner,*OPTS,*grants,'-stdio','-argv',exe]
        p = subprocess.run(cmd+args,cwd=work,input=b'',capture_output=True,env=env,timeout=150)
        if p.returncode!=code or p.stdout!=expected or p.stderr or (work/'private').exists():
            raise ValueError(label,p.returncode,p.stdout[:128],p.stderr[:300])
        result['cases'][label] = dict(exit=p.returncode,out=digest(p.stdout),err=digest(p.stderr))

    run('edit',client,['-output-dir','saved',*GRANTS],[])
    check_backing(source)
    paths = [work/name if native else work/'saved'/leaf for name,leaf in zip(NAMES,OUTPUTS)]
    if not native and set(paths[0].parent.iterdir())!=set(paths):
        raise ValueError('unexpected results')
    for name,leaf,path in zip(NAMES,OUTPUTS,paths):
        if path.read_bytes()!=EXPECTED[leaf]:
            raise ValueError(leaf)
        result['exports'][leaf] = digest(path.read_bytes())
        run(leaf,rg,['-map-file',CWD+'/'+name,str(path)],*CASES[leaf])
    if client.read_bytes()!=fixture():
        raise ValueError('client changed')
    check_backing(source)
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
