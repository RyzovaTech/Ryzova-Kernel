# SPDX-License-Identifier: GPL-3.0-only
"""Boot a rebuilt pc64 and compare Windows file searches through ryz run."""
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from compact_windows_w21_files import CASES, FILES, RG, digest, verify


def quote(word):
    return "'" + word.replace("'", "''") + "'"


def check(image, out, url, runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src, RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs = {'f'+str(i): data for i,data in enumerate(FILES.values())}
    inputs['pipein'] = CASES['mixed'][3]
    inputs['oversize'] = FILES['limit']+b'!'
    inputs['plain.exe'] = pe(bytes.fromhex('31c0 c3'))
    for name,data in inputs.items():
        (out/name).write_bytes(data)
    hashes = 'sha1sum -2 256 rg.exe '+' '.join(inputs)
    opts = '-scale -cli -b 16777216 -swap private'
    grants = ' '.join(f'-input-file {quote(alias)} f{i}' for i,alias in enumerate(FILES))
    tree = ' '.join(quote(a) for a in CASES['tree'][0])
    script = ['. /rc/lib/ryz-env', 'ryz env windows', hashes,
              f'compact-windows {opts} {grants} -argv rg.exe {tree} && echo W21_DIRECT',
              f'ryz run {opts} {grants} -argv rg.exe {tree} && echo W21_TERMINAL']
    for name,(args,_,code,data) in CASES.items():
        flags = '-stdin' if data is not None else ''
        redirect = '<pipein' if data is not None else ''
        quoted = ' '.join(quote(a) for a in args)
        line = (f'ryz run {opts} {grants} {flags} -stdio -argv rg.exe {quoted} '
                f'{redirect} >{name}.out >[2]{name}.err')
        if code:
            script.extend([line, f'echo EXIT_{name} $status'])
        else:
            script.append(line+' && echo OK_'+name)
    script += ['sha1sum -2 256 *.out *.err',
               f'ryz run {opts} {grants} -argv rg.exe -F abc f0 || echo W21_UNLISTED',
               f'ryz run {opts} {grants} -argv rg.exe -F abc ../f0 || echo W21_PARENT',
               f'ryz run {opts} -input-file a oversize -argv rg.exe -F abc a || echo W21_LIMIT',
               f'ryz run {opts} -input-file a f0 -input-file A f1 -argv rg.exe --version || echo W21_ALIAS',
               f'ryz run {opts} {grants} -argv rg.exe -F abc - <pipein || echo W21_STDIN',
               'if(! test -e private) echo W21_CLEAN',
               'ryz open ./plain.exe && echo W21_RECOVER', hashes, 'echo W21_DONE']
    (out/'run.rc').write_text('\n'.join(script)+'\n', encoding='utf-8')
    names = ' '.join(['rg.exe','run.rc',*inputs])
    log = session(image, [
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w21; cd w21',
        f'for(i in {names}) hget {url}/$i >$i',
        'rc run.rc'], out, 'files', 1600, {3:'W21_DONE'})
    def check_digest(name, sha, count=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern, log)) != count:
            raise ValueError(name+' digest')
    check_digest('/amd64/bin/compact-windows',runtime.decode())
    check_digest('rg.exe',RG[1],2)
    for name,data in inputs.items():
        check_digest(name,digest(data),2)
    for label in [b'DIRECT',b'TERMINAL']:
        if not re.search(rb'CW_FILES inputs=8 opened=\d+ reads=[1-9]\d* bytes=80 listed=7\n'
                         rb'CW_CLI callbacks=1 heap_peak=\d+ stdin=0 stdout=\d+ stderr=0\n'
                         rb'CW_SCALE status=ok steps=\d+ code=0 imports=129 bound=0 peak=64 .*'
                         rb'spills=[1-9]\d* restored=[1-9]\d* .*\n'+re.escape(CASES['tree'][1])+
                         b'W21_'+label+b'\n',log):
            raise ValueError(label)
    for name,(_,expected,code,_) in CASES.items():
        marker = f'EXIT_{name} .*guest exit {code}' if code else 'OK_'+name
        if not re.search(rb'(?m)^'+marker.encode()+rb'$',log):
            raise ValueError(name+' exit')
        check_digest(name+'.out',digest(expected))
        check_digest(name+'.err',digest(b''))
    for label,code in [(b'UNLISTED',b'2'),(b'PARENT',b'123')]:
        if not re.search(rb'CW_FILES inputs=8 opened=0 reads=0 bytes=0 listed=0\n'
                         rb'CW_CLI .* stdout=0 stderr=\d+\nCW_SCALE status=ok .* code=2 .*\n'
                         rb'rg: .*\(os error '+code+rb'\)\nW21_'+label+rb'\n',log):
            raise ValueError(label)
    for label,steps in [('LIMIT','0'),('ALIAS','0'),('STDIN','[1-9][0-9]*')]:
        if not re.search(fr'CW_SCALE status=api-policy steps={steps} .*\nW21_{label}\n'.encode(),log):
            raise ValueError(label)
    if b'W21_CLEAN\nW21_RECOVER\n' not in log:
        raise ValueError('cleanup or recovery')
    print('TOS1-W21 passed pc64 direct and terminal tree searches,',len(CASES),
          'comparisons, five negative checks, cleanup, recovery and source integrity.')


if __name__ == '__main__':
    main(check)
