# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild pc64, publish Windows results, then re-grant one to another PE."""
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w24_outputs import (CWD, EXPECTED, GRANT, INPUT, OPTS, REDIRECT, REOPEN,
                                         REPLACE, REPLACED, RESULT, RG, SEARCH, digest,
                                         fixture, verify)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs={'input.dat':INPUT,'write.exe':fixture(),'plain.exe':pe(bytes.fromhex('31c0 c3')),
            'keep':b'unchanged\n'}
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def command(flags,args=None,direct=False,diag=False,opts=OPTS):
        exe='write.exe' if args is None else 'rg.exe'
        line=[*opts,*flags,*(() if diag else ['-stdio']),'-argv',exe,*(args or [])]
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,line))

    hashes='sha1sum -2 256 rg.exe '+' '.join(inputs)
    script=['. /rc/lib/ryz-env','ryz env windows',hashes]
    for label,line in [
            ('direct',command(GRANT[:-1]+['direct.bin'],direct=True)),
            ('client',command(GRANT)),('replace',command(REDIRECT,REPLACE)),
            ('search',command(REOPEN,SEARCH))]:
        script.append(f'{line} >{label}.out >[2]{label}.err && echo OK_{label}')
    script+=['sha1sum -2 256 direct.bin client.bin matches.txt *.out *.err',
             command(GRANT[:-1]+['keep'],diag=True)+' >[1]/dev/null || echo KEPT',
             command(REDIRECT[:-1]+['check.txt'],REPLACE,diag=True)+' && echo W24_COUNTER',
             'sha1sum -2 256 check.txt',
             command(REOPEN+['-stdout-file',CWD+'/empty','none'],['-F','abc',RESULT]),
             'echo EXIT_none $status',
             command(GRANT[:-1]+['short'],diag=True,opts=['50' if a=='16777216' else a for a in OPTS])
             +' || echo STOPPED',
             'if(! test -e private && ! test -e none && ! test -e short) echo W24_CLEAN',
             'ryz open ./plain.exe && echo W24_RECOVER',hashes,'echo W24_DONE']
    (out/'run.rc').write_text('\n'.join(script)+'\n',encoding='utf-8')
    names=' '.join(['rg.exe','run.rc',*inputs])
    log=session(image,[
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w24; cd w24',
        f'for(i in {names}) hget {url}/$i >$i',
        'rc run.rc'],out,'outputs',1400,{3:'W24_DONE'})

    def check_digest(name,sha,count=1):
        pattern=rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=count:
            raise ValueError(name+' digest')

    check_digest('/amd64/bin/compact-windows',runtime.decode())
    check_digest('rg.exe',RG[1],2)
    for name,data in inputs.items():
        check_digest(name,digest(data),2)
    for label,expected in [('direct',EXPECTED),('client',EXPECTED),('replace',b''),('search',b'40\n')]:
        if not re.search(fr'(?m)^OK_{label}$'.encode(),log):
            raise ValueError(label+' exit')
        check_digest(label+'.out',digest(expected))
        check_digest(label+'.err',digest(b''))
    for name,data in [('direct.bin',EXPECTED),('client.bin',EXPECTED),
                      ('matches.txt',REPLACED),('check.txt',REPLACED)]:
        check_digest(name,digest(data))
    for pattern in (rb'CW_OUTPUT created=1 writes=2 .* published=0\n(?:.*\n){0,3}KEPT',
                    rb'CW_OUTPUT created=1 writes=[1-9]\d* bytes=163960 charged=163960 size=163960 published=1\nW24_COUNTER',
                    rb'EXIT_none .*guest exit 1',rb'CW_SCALE status=instruction-budget.*\nCW_OUTPUT created=1 writes=1 .* published=0\n(?:.*\n){0,3}STOPPED',
                    rb'W24_CLEAN\nW24_RECOVER'):
        if not re.search(pattern,log):
            raise ValueError(pattern)
    print('TOS1-W24 passed pc64 direct and routed writes, redirected rg, re-grant,',
          'no-clobber, nonzero exit, interruption, digest checks and recovery.')


if __name__=='__main__':
    main(check)
