# SPDX-License-Identifier: GPL-3.0-only
"""Prove true mapped I/O, independent view lifetimes and fallback on booted pc64."""
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w22_maps import (CASES, FILES, HIGH, MAP_RECEIPT, OPTS, PREFIX, RG,
                                      SIZE, TAIL, digest, fixture, receipt, verify)


def check(image, out, url, runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as f:
        verify(f,RG)
        f.seek(0)
        (out/'rg.exe').write_bytes(f.read())
    inputs = {'in'+str(i):data for i,data in enumerate(FILES.values())}
    inputs.update({'views.exe':fixture(), 'plain.exe':pe(bytes.fromhex('31c0 c3')),
                   'prefix':PREFIX,'tailbytes':TAIL})
    for name,data in inputs.items():
        (out/name).write_bytes(data)
    opts = '-scale '+' '.join(OPTS)
    grants = ' '.join(('-input-file' if name.endswith('/tiny.txt') else '-map-file')+
                      f' {quote(name)} in{i}' for i,name in enumerate(FILES))
    high = f'{opts} -map-file source.bin high -argv views.exe'
    hashes = 'sha1sum -2 256 rg.exe '+' '.join(inputs)
    script = ['. /rc/lib/ryz-env','ryz env windows', hashes,
              'cp prefix high',
              f'dd -if tailbytes -of high -trunc 0 -bs 65536 -seek {HIGH//65536}',
              'ls -l high',
              f'compact-windows {high} && echo W22_DIRECT',
              f'ryz run {high} && echo W22_ROUTE',
              f'ryz run {opts} -map-file source.bin high -stdio -argv views.exe >sparse.out >[2]sparse.err && echo OK_sparse']
    for name,(args,_,code) in CASES.items():
        line=(f'ryz run {opts} {grants} -stdio -argv rg.exe '+
              ' '.join(quote(a) for a in args)+f' >{name}.out >[2]{name}.err')
        if code:
            script += [line,f'echo EXIT_{name} $status']
        else:
            script.append(line+f' && echo OK_{name}')
    script.append('sha1sum -2 256 *.out *.err')
    for label in ('large','stream','tree'):
        args=' '.join(quote(a) for a in CASES[label][0])
        script += [f'echo BEGIN_{label}',f'ryz run {opts} {grants} -argv rg.exe {args} && echo END_{label}']
    # Only read the two marker ranges from the sparse file.
    script += [f'dd -if high -of headcheck -bs {len(PREFIX)} -count 1',
               f'dd -if high -of tailcheck -bs 65536 -iseek {HIGH//65536} -count 1',
               'ls -l high','sha1sum -2 256 headcheck tailcheck',
               f'ryz run {opts} -input-file source.bin high -argv views.exe || echo W22_COPY_LIMIT',
               f'ryz run {opts} -map-file path in0 -input-file PATH/file in2 -argv views.exe || echo W22_CONFLICT',
               f'ryz run {opts} -map-file source.bin . -argv views.exe || echo W22_DIR',
               'if(! test -e private) echo W22_CLEAN',
               'ryz open ./plain.exe && echo W22_RECOVER',hashes,'echo W22_DONE']
    (out/'run.rc').write_text('\n'.join(script)+'\n',encoding='utf-8')
    names=' '.join(['rg.exe','run.rc',*inputs])
    log=session(image,[
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w22; cd w22',
        f'for(i in {names}) hget {url}/$i >$i',
        'rc run.rc'],out,'maps',1750,{3:'W22_DONE'})

    def check_digest(name,sha,count=1):
        pattern=rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=count:
            raise ValueError(name+' digest')

    check_digest('/amd64/bin/compact-windows',runtime.decode())
    check_digest('rg.exe',RG[1],2)
    for name,data in inputs.items():
        check_digest(name,digest(data),2)
    if len(re.findall(rb'(?m)^.*\s'+str(SIZE).encode()+rb'\s.*\shigh$',log))!=2:
        raise ValueError('sparse length')
    check_digest('headcheck',digest(PREFIX))
    check_digest('tailcheck',digest(TAIL))
    for label in (b'DIRECT',b'ROUTE'):
        if not re.search(re.escape(MAP_RECEIPT)+rb'CW_FILES .* reads=0 bytes=0 listed=0\n'
                         rb'CW_CLI .* stderr=0\nCW_SCALE status=ok steps=\d+ code=0 .*\n'+
                         re.escape(TAIL)+b'W22_'+label+b'\n',log):
            raise ValueError(label)
    for name,(_,expected,code) in dict(CASES,sparse=([],TAIL,0)).items():
        marker=f'EXIT_{name} .*guest exit {code}' if code else 'OK_'+name
        if not re.search(rb'(?m)^'+marker.encode()+rb'$',log):
            raise ValueError(name+' exit')
        check_digest(name+'.out',digest(expected))
        check_digest(name+'.err',digest(b''))
    for label in ('large','stream','tree'):
        match=re.search(fr'BEGIN_{label}\n(.*?)END_{label}\n'.encode(),log,re.S)
        if (not match or not receipt(label,match[1]) or not match[1].endswith(CASES[label][1]) or
                b'CW_SCALE status=ok ' not in match[1]):
            raise ValueError(label+' mapping counters')
    for label in ('COPY_LIMIT','CONFLICT','DIR'):
        if not re.search(fr'CW_SCALE status=api-policy steps=0 .*\nW22_{label}\n'.encode(),log):
            raise ValueError(label)
    if b'W22_CLEAN\nW22_RECOVER\n' not in log:
        raise ValueError('cleanup or recovery')
    print('TOS1-W22 passed pc64 direct and terminal sparse views, six rg cases,',
          'mapped and stream counters, grant refusals, cleanup and recovery.')


if __name__=='__main__':
    main(check)
