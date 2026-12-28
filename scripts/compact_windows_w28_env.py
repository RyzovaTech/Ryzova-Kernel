# SPDX-License-Identifier: GPL-3.0-only
"""Build a configuration in a Windows process and run stock Windows ripgrep."""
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

CWD = 'කේත 🧰'
CONFIG = 'සැකසුම් 📘.cfg'
RULES = 'පද 📄.lst'
DOC = 'සටහන.txt'
PATH_KEY = 'RIPGREP_CONFIG_PATH'
MODE = 'W28_MODE'
LAUNCH = {PATH_KEY:CONFIG, MODE:'--no-mmap', 'W28_RULES':RULES}
TEMPLATE = '%w28_mode%\n--fixed-strings\n--line-number\n--byte-offset\n--only-matching\n--file=%W28_RULES%\n'
PROFILE = ('--mmap\n--fixed-strings\n--line-number\n--byte-offset\n--only-matching\n--file='+RULES+'\n').encode()
PATTERNS = 'සිංහල\n東京\n'.encode()
TEXT = b'x'*4091+'සිංහල!\nabc\n東京\n'.encode()
HITS = '1:4091:සිංහල\n3:4112:東京\n'.encode()
OPTS = ['-cli','-b','16777216','-swap','private','-workdir',CWD]
CASES = {
    'configured': ([DOC],HITS,0),
    'override': (['--count','--no-mmap',DOC],b'2\n',0),
    'bypass': (['--no-config','-F','abc',DOC],b'abc\n',0),
    'isolated': (['-F','abc',DOC],b'abc\n',0),
    'negative': (['--no-config','-F','absent',DOC],b'',1),
}
API = ('GetEnvironmentVariableW','GetEnvironmentVariableA','SetEnvironmentVariableA',
       'GetEnvironmentStringsW','FreeEnvironmentStringsW','ExpandEnvironmentStringsW',
       'SetEnvironmentVariableW','GetLastError','WideCharToMultiByte',
       'CreateFileW','WriteFile','CloseHandle','ExitProcess')


def grants(values):
    return [s for k,v in values.items() for s in ('-env',k,v)]


def writer(destination='profile'):
    return [*grants(LAUNCH),'-output-file',CWD+'/'+CONFIG,destination]


def reader(case):
    env = {} if case=='isolated' else {PATH_KEY:CONFIG}
    return [*grants(env),'-input-file',CWD+'/'+CONFIG,'profile',
            '-input-file',CWD+'/'+RULES,'list','-map-file',CWD+'/'+DOC,'doc']


def dword(n):
    return struct.pack('<I',n)


def wide(text):
    return (text+'\0').encode('utf-16le')


def fixture(abort=False):
    """AMD64 client. All lookups, expansion, conversion and writing run in the PE."""
    data = bytearray(0x900)
    c = Program().emit('4883ec48')
    failed = []
    key,mode,ascii_key,value,old,template = 0x2600,0x2640,0x2680,0x26a0,0x26c0,0x2700
    path,expanded,encoded,count = 0x2800,0x2900,0x2b00,0x2e00
    for addr,b in [(key,wide(PATH_KEY.lower())),(mode,wide(MODE)),(ascii_key,MODE.encode()+b'\0'),
                   (value,b'--mmap\0'),(old,wide(MODE+'='+LAUNCH[MODE])),(template,wide(TEMPLATE))]:
        data[addr-0x2600:addr-0x2600+len(b)] = b

    def fail(op='0f84'):
        c.emit(op)
        failed.append(len(c.bytes))
        c.emit('00000000')

    def call(name):
        c.invoke(API.index(name))

    def checked(name):
        call(name)
        c.emit('85c0')
        fail()

    def require(n):
        c.emit('3d').emit(dword(n))
        fail('0f85')

    def query(name,addr,dst,cap,n):
        c.lea('rcx',addr)
        if dst:
            c.lea('rdx',dst)
        else:
            c.emit('31d2')
        c.emit('41b8').emit(dword(cap))
        call(name)
        require(n)

    # Query the capacity including NUL first. The successful read excludes it.
    units = len(wide(CONFIG))//2
    query('GetEnvironmentVariableW',key,0,0,units)
    query('GetEnvironmentVariableW',key,path,128,units-1)
    query('GetEnvironmentVariableA',ascii_key,encoded,32,len(LAUNCH[MODE]))
    call('GetEnvironmentStringsW')
    c.emit('4885c0')
    fail()
    c.emit('4889c3')  # RBX holds the snapshot while the process changes.
    c.lea('rcx',ascii_key).lea('rdx',value)
    checked('SetEnvironmentVariableA')

    # Find W28_MODE=--no-mmap in the old snapshot, even when Windows
    # supplies extra system entries. Compare whole, NUL-terminated records.
    c.emit('4889df')
    start = len(c.bytes)
    c.emit('66833f00')
    fail()
    c.lea('rdx',old)
    compare = len(c.bytes)
    c.emit('0fb707 663b02 0f85')
    skip = len(c.bytes)
    c.emit('00000000 85c0 0f84')
    match = len(c.bytes)
    c.emit('00000000 4883c702 4883c202 e9')
    c.emit(struct.pack('<i',compare-len(c.bytes)-4))
    struct.pack_into('<i',c.bytes,skip,len(c.bytes)-skip-4)
    next_unit = len(c.bytes)
    c.emit('66833f00 488d7f02 75')
    c.emit(struct.pack('<b',next_unit-len(c.bytes)-1)).emit('e9')
    c.emit(struct.pack('<i',start-len(c.bytes)-4))
    struct.pack_into('<i',c.bytes,match,len(c.bytes)-match-4)
    c.emit('4889d9')
    checked('FreeEnvironmentStringsW')

    n = len(PROFILE.decode().encode('utf-16le'))//2
    query('ExpandEnvironmentStringsW',template,0,0,n+1)
    query('ExpandEnvironmentStringsW',template,expanded,256,n+1)
    c.lea('rcx',mode).emit('31d2')
    checked('SetEnvironmentVariableW')
    query('GetEnvironmentVariableW',mode,0,0,0)
    call('GetLastError')
    require(203)

    # Convert just the expanded content, excluding the UTF-16 terminator.
    c.emit('b9e9fd0000 31d2').rip('4c8d05',expanded).emit('41b9').emit(dword(n))
    c.rip('488d05',encoded).emit('4889442420 48c744242800020000')
    c.emit('48c744243000000000 48c744243800000000')
    call('WideCharToMultiByte')
    require(len(PROFILE))
    c.lea('rcx',path).emit('ba00000040 4531c0 4531c9')
    c.emit('48c744242001000000 48c744242880000000 48c744243000000000')
    call('CreateFileW')
    c.emit('4883f8ff')
    fail()
    c.emit('4889c3 4889c1').lea('rdx',encoded).emit('41b8').emit(dword(len(PROFILE)))
    c.lea('r9',count).emit('48c744242000000000')
    checked('WriteFile')
    c.rip('8b05',count)
    require(len(PROFILE))
    c.emit('4889d9')
    checked('CloseHandle')
    c.emit('b9').emit(dword(23 if abort else 0))
    call('ExitProcess')
    for pos in failed:
        struct.pack_into('<i',c.bytes,pos,len(c.bytes)-pos-4)
    c.emit('b92a000000')
    call('ExitProcess')
    return image(c.bytes,(('KERNEL32.dll',API),),data)


def compare(rg,work,native):
    with rg.open('rb') as f:
        verify(f,RG)
    if native and (os.name!='nt' or platform.machine().lower()!='amd64'):
        raise ValueError('Windows x64 reference required')
    runner = work/'scale'
    if not native:
        build(runner)
    root = work/CWD
    root.mkdir()
    client = root/'setup.exe'
    client.write_bytes(fixture())
    paths = [root/n for n in ((CONFIG,RULES,DOC) if native else ('profile','list','doc'))]
    profile,rules,doc = paths
    rules.write_bytes(PATTERNS)
    doc.write_bytes(TEXT)
    result = dict(source=os.environ.get('GITHUB_SHA'),client=digest(fixture()),rg=RG[1],
                  patterns=digest(PATTERNS),text=digest(TEXT),cases={})

    def run(label,exe,flags,args,values,out=b'',code=0):
        cmd = [exe] if native else [runner,*OPTS,*flags,'-stdio','-argv',exe]
        env = os.environ.copy()
        for k in LAUNCH:
            env.pop(k,None)
        if native:
            env.update(values)
        else:
            # A host-only variable must never populate the Windows environment.
            env.update({PATH_KEY:CONFIG,MODE:'--invalid-host-option'})
        p = subprocess.run(cmd+args,cwd=root,input=b'',capture_output=True,env=env,timeout=150)
        if p.returncode!=code or p.stdout!=out or p.stderr or (root/'private').exists():
            raise ValueError(label,p.returncode,p.stdout[:100],p.stderr[:400])
        result['cases'][label]=dict(exit=p.returncode,out=digest(p.stdout),err=digest(p.stderr))

    run('setup',client,writer(),[],LAUNCH)
    if profile.read_bytes()!=PROFILE:
        raise ValueError('wrong generated configuration')
    result['profile']=digest(profile.read_bytes())
    for label,(args,out,code) in CASES.items():
        run(label,rg,reader(label),args,{} if label=='isolated' else {PATH_KEY:CONFIG},out,code)
    for path,data in [(profile,PROFILE),(rules,PATTERNS),(doc,TEXT),(client,fixture())]:
        if path.read_bytes()!=data:
            raise ValueError(path.name)
    if set(root.iterdir())!={profile,rules,doc,client}:
        raise ValueError('unexpected file')
    return result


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
            rg=work/'rg.exe'
            extract(args.archive,rg)
        else:
            rg=args.exe.resolve()
        result=compare(rg,work,args.windows)
        if args.reference and result!=json.loads(args.reference.read_text()):
            raise ValueError('different Windows results or revision')
        print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
