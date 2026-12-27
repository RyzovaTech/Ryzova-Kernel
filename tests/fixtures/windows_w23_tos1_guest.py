# SPDX-License-Identifier: GPL-3.0-only
"""Verify the installed interpreter on a fresh boot, including rc argument transport."""
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w23_paths import (CASES, CWD, EXPECTED, FILES, OPTS, RG, digest,
                                       fixture, grants, receipt, verify)


def check(image, out, url, runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs={'in'+str(i):data for i,data in enumerate(FILES.values())}
    inputs.update({'paths.exe':fixture(),'plain.exe':pe(bytes.fromhex('31c0 c3'))})
    for name,data in inputs.items():
        (out/name).write_bytes(data)
    flags='-scale '+' '.join(quote(s) for s in OPTS+grants())
    hashes='sha1sum -2 256 rg.exe '+' '.join(inputs)
    script=['. /rc/lib/ryz-env','ryz env windows',hashes,
            f'compact-windows {flags} -stdio -argv paths.exe >direct.out >[2]direct.err && echo OK_direct']
    cases=dict(CASES,paths=([],EXPECTED,0))
    for label,(args,_,code) in cases.items():
        program='paths.exe' if label=='paths' else 'rg.exe'
        line=(f'ryz run {flags} -stdio -argv {program} '+
              ' '.join(quote(a) for a in args)+f' >{label}.out >[2]{label}.err')
        if code:
            script += [line,f'echo EXIT_{label} $status']
        else:
            script.append(line+f' && echo OK_{label}')
    script.append('sha1sum -2 256 *.out *.err')
    for label in ('relative','buffered','tree'):
        args=' '.join(quote(a) for a in CASES[label][0])
        script += [f'echo BEGIN_{label}',f'ryz run {flags} -argv rg.exe {args} && echo END_{label}']
    refusals={
        'legacy': ['-map-file',CWD+'/x','in0'],
        'escape': ['-workdir','.','-map-file','../外','in0'],
        'device': ['-workdir','.','-input-file','資料/COM¹.log','in1'],
        'conflict': ['-workdir','.','-input-file','📁/A','in1','-map-file','📁/a','in2'],
        'absent': ['-workdir','資料','-map-file','外','in0'],
        'file': ['-workdir','外','-map-file','外','in0'],
    }
    for name,opts in refusals.items():
        flags=' '.join(quote(s) for s in opts)
        script.append(f'ryz run -scale -cli {flags} -argv plain.exe || echo BAD_{name}')
    script+=['if(! test -e private) echo W23_CLEAN',
             'ryz open ./plain.exe && echo W23_RECOVER',hashes,'echo W23_DONE']
    (out/'run.rc').write_text('\n'.join(script)+'\n',encoding='utf-8')
    names=' '.join(['rg.exe','run.rc',*inputs])
    log=session(image,[
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w23; cd w23',
        f'for(i in {names}) hget {url}/$i >$i',
        'rc run.rc'],out,'paths',1750,{3:'W23_DONE'})

    def check_digest(name,sha,count=1):
        pattern=rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=count:
            raise ValueError(name+' digest')

    check_digest('/amd64/bin/compact-windows',runtime.decode())
    check_digest('rg.exe',RG[1],2)
    for name,data in inputs.items():
        check_digest(name,digest(data),2)
    for label,(_,expected,code) in dict(cases,direct=([],EXPECTED,0)).items():
        marker=f'EXIT_{label} .*guest exit {code}' if code else 'OK_'+label
        if not re.search(rb'(?m)^'+marker.encode()+rb'$',log):
            raise ValueError(label+' exit')
        check_digest(label+'.out',digest(expected))
        check_digest(label+'.err',digest(b''))
    for label in ('relative','buffered','tree'):
        match=re.search(fr'BEGIN_{label}\n(.*?)END_{label}\n'.encode(),log,re.S)
        if not match or not receipt(label,match[1]) or not match[1].endswith(CASES[label][1]):
            raise ValueError(label+' file counters or output')
    for name in refusals:
        if not re.search(fr'CW_SCALE status=api-policy steps=0 .*\nBAD_{name}\n'.encode(),log):
            raise ValueError(name)
    if b'W23_CLEAN\nW23_RECOVER\n' not in log:
        raise ValueError('cleanup or recovery')
    print('TOS1-W23 passed pc64 direct and routed path PE, ten rg cases,',
          'three counter checks, six refusals, input integrity, cleanup and recovery.')


if __name__=='__main__':
    main(check)
