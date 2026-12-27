# SPDX-License-Identifier: GPL-3.0-only
"""Run a Unicode file client and the W20 Windows ripgrep with two disk streams."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

from compact_windows_w15_link import Program, image
from compact_windows_w20_rg import RG, build, digest, extract, verify

CWD = 'වැඩ 📦'
SRC, TMP, FINAL, BACKUP, TRASH = ('මුල.txt', '作業.tmp', 'අවසන්.txt', 'copy.txt', 'old.tmp')
TEXT = 'සිංහල'
INPUT = (b'TOKEN '+b'x'*4090+b'\n')*40
REPLACED = INPUT.replace(b'TOKEN', TEXT.encode())
OUT, ERR = b'created two copies\n', 'සාර්ථකයි\n'.encode()
OPTS = ['-cli','-b','16777216','-swap','private','-workdir',CWD]
STREAMS = ['-stdout-file',CWD+'/out.txt','out','-stderr-file',CWD+'/err.txt','err']
GRANTS = ['-map-file',CWD+'/'+SRC,'source']+STREAMS
CLIENT = GRANTS + [s for name,leaf in [(TMP,'temp'),(FINAL,'final'),(BACKUP,'backup'),(TRASH,'old')]
                   for s in ('-output-file',CWD+'/'+name,leaf)]
SEARCH = ['--debug','--mmap','-j1','-F','-r',TEXT,'TOKEN',FINAL]
REOPEN = ['--no-mmap','-c','-F',TEXT,'out.txt']
API = ('CopyFileW','MoveFileW','MoveFileExW','DeleteFileW','GetStdHandle',
       'WriteFile','GetFileType','ExitProcess','CreateFileW','CloseHandle')


def fixture():
    """Copy an input, replace an empty file by rename and discard a temporary."""
    data = bytearray(0x300)
    names = {}
    for i,name in enumerate((SRC,TMP,FINAL,BACKUP,TRASH)):
        b = (name+'\0').encode('utf-16le')
        names[name] = 0x2600+64*i
        data[64*i:64*i+len(b)] = b
    c = Program().emit('4883ec38')
    failed = []

    def call(name):
        c.invoke(API.index(name))

    def require_one():
        c.emit('83f801 0f85')
        failed.append(len(c.bytes))
        c.emit('00000000')

    def change(op,src,dst=None):
        c.lea('rcx',names[src])
        if dst:
            c.lea('rdx',names[dst]).emit('41b801000000')
        call(op)
        require_one()

    def stream(index,b):
        pos = 0x180+index*64
        data[pos:pos+len(b)] = b
        c.emit('b9').emit(struct.pack('<i',-11-index))
        call('GetStdHandle')
        c.emit('4889c7 4889c1')
        call('GetFileType')
        require_one()  # FILE_TYPE_DISK
        c.emit('4889f9').lea('rdx',0x2600+pos).emit('41b8').emit(struct.pack('<I',len(b)))
        c.lea('r9',0x2820).emit('48c744242000000000')
        call('WriteFile')
        require_one()

    change('CopyFileW',SRC,TMP)
    change('CopyFileW',TMP,TRASH)
    change('MoveFileW',TRASH,BACKUP)
    # CREATE_NEW, GENERIC_WRITE. A missing replacement leaves a zero-byte file.
    c.lea('rcx',names[FINAL]).emit('ba00000040 4531c0 4531c9')
    c.emit('48c744242001000000 48c744242880000000 48c744243000000000')
    call('CreateFileW')
    c.emit('4889c1')
    call('CloseHandle')
    require_one()
    change('MoveFileExW',TMP,FINAL)
    change('CopyFileW',FINAL,TRASH)
    change('DeleteFileW',TRASH)
    stream(0,OUT)
    stream(1,ERR)
    c.emit('31c9')
    call('ExitProcess')
    for pos in failed:
        struct.pack_into('<i',c.bytes,pos,len(c.bytes)-pos-4)
    c.emit('b92a000000')
    call('ExitProcess')
    return image(c.bytes,(('KERNEL32.dll',API),),data)


def trace(data):
    # The path and computer name come from each machine. Compare every
    # other byte, including all other fields of those two log lines.
    for field in (b'read CWD from environment: ',b'found hostname for hyperlink configuration: '):
        data,n = re.subn(re.escape(field)+rb'[^\r\n]+',field+b'<local>',data)
        if n!=1:
            raise ValueError('missing or repeated debug field',field)
    if b'number of paths given to search: 1' not in data or b'using 1 thread(s)' not in data:
        raise ValueError('incomplete debug file')
    return data


def compare(exe,work,native):
    with exe.open('rb') as stream:
        verify(stream,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runner = work/'scale'
    if not native:
        build(runner)
    client = work/'files.exe'
    client.write_bytes(fixture())
    env = os.environ.copy()
    env.pop('RIPGREP_CONFIG_PATH',None)
    record = dict(source=os.environ.get('GITHUB_SHA'),binary=RG[1],client=digest(fixture()),
                  input=digest(INPUT),cases={})

    def run(label,program,flags,args,source,alias,expected):
        cwd = work/label
        cwd.mkdir()
        target = cwd if native else cwd/'results'
        if native:
            (cwd/alias).write_bytes(source.read_bytes())
        cmd = [program] if native else [runner,*OPTS,'-output-dir','results',*flags,
                                       '-stdio','-argv',program]
        with (target/'out').open('xb') if native else nullcontext(subprocess.PIPE) as stdout, \
             (target/'err').open('xb') if native else nullcontext(subprocess.PIPE) as stderr:
            p = subprocess.run(cmd+args,input=b'',stdout=stdout,stderr=stderr,cwd=cwd,
                               env=env,timeout=180)
        if p.returncode or p.stdout or p.stderr or (cwd/'private').exists():
            raise ValueError(label,p.returncode,p.stdout,(p.stderr or b'')[:500])
        if native:
            if (cwd/alias).read_bytes()!=source.read_bytes():
                raise ValueError('mutated input')
            # Translate only the two launcher-selected file names.
            if label=='client':
                (cwd/FINAL).rename(cwd/'final')
                (cwd/BACKUP).rename(cwd/'backup')
        paths = {f.name for f in target.iterdir()}
        if paths!=set(expected)|({alias} if native else set()):
            raise ValueError(label,paths)
        result = {}
        for name,want in expected.items():
            data = (target/name).read_bytes()
            if want is None:
                result['normalized_debug'] = digest(trace(data))
            elif data!=want:
                raise ValueError(label,name,len(data))
            else:
                result[name] = digest(data)
        record['cases'][label] = dict(exit=p.returncode,files=result)
        return target

    source = work/'source'
    source.write_bytes(INPUT)
    flags = CLIENT.copy()
    flags[2] = str(source)
    first = run('client',client,flags,[],source,SRC,
                {'final':INPUT,'backup':INPUT,'out':OUT,'err':ERR})
    second = run('replace',exe,['-map-file',CWD+'/'+FINAL,str(first/'final')]+STREAMS,
                 SEARCH,first/'final',FINAL,{'out':REPLACED,'err':None})
    run('count',exe,['-map-file',CWD+'/out.txt',str(second/'out'),
                     '-stdout-file',CWD+'/count','out','-stderr-file',CWD+'/diag','err'],
        REOPEN,second/'out','out.txt',{'out':b'40\n','err':b''})
    if (source.read_bytes()!=INPUT or (first/'final').read_bytes()!=INPUT or
            (second/'out').read_bytes()!=REPLACED or client.read_bytes()!=fixture()):
        raise ValueError('unexpected mutation')
    with exe.open('rb') as stream:
        verify(stream,RG)
    return record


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
            exe = work/'rg.exe'
            extract(args.archive,exe)
        else:
            exe = args.exe.resolve()
        record = compare(exe,work,args.windows)
        if args.reference and json.loads(args.reference.read_text())!=record:
            raise ValueError('different Windows results or revision')
        print(json.dumps(record,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
