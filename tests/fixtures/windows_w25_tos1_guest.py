# SPDX-License-Identifier: GPL-3.0-only
"""Build pc64 and check directory publication and split streams through ryz run."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, pe, session
from windows_w21_tos1_guest import quote
from compact_windows_w25_results import (CLIENT, CWD, ERR, FINAL, INPUT, OPTS, OUT, REOPEN,
                                         REPLACED, RG, SEARCH, STREAMS, digest, fixture,
                                         trace, verify)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs = {'source':INPUT,'files.exe':fixture(),'plain.exe':pe(bytes.fromhex('31c0 c3'))}
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def command(dest,grants=CLIENT,args=None,direct=False,quiet=True):
        program = 'files.exe' if args is None else 'rg.exe'
        line = [*OPTS,'-output-dir',dest,*grants,*(['-stdio'] if quiet else []),
                '-argv',program,*(args or [])]
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,line))

    replace = ['-map-file',CWD+'/'+FINAL,'client/final',*STREAMS]
    count = ['-map-file',CWD+'/out.txt','replace/out',
             '-stdout-file',CWD+'/count','out','-stderr-file',CWD+'/diag','err']
    hashes = 'sha1sum -2 256 rg.exe '+' '.join(inputs)
    script = ['. /rc/lib/ryz-env','ryz env windows',hashes,
              'mkdir taken',command('taken',quiet=False)+' || echo COLLISION',
              'if(! test -e taken/final && ! test -e taken/out) echo EMPTY_KEPT',
              command('direct',direct=True,quiet=False)+' && echo DIRECT_OK',
              command('client')+' >c.out >[2]c.err && echo CLIENT_OK',
              command('replace',replace,SEARCH)+' >r.out >[2]r.err && echo REPLACE_OK',
              command('count',count,REOPEN)+' >n.out >[2]n.err && echo COUNT_OK',
              'sha1sum -2 256 direct/* client/* replace/* count/* *.out *.err',
              'echo DEBUG_BEGIN; cat replace/err; echo DEBUG_END',
              command('none',count,['-F','TOKEN','out.txt']),'echo ABSENT $status',
              command('client',quiet=False)+' || echo EXISTING_KEPT',
              'sha1sum -2 256 client/final',
              'if(! test -e private && ! test -e none && ! test -e client/temp && ! test -e client/old) echo W25_CLEAN',
              'ryz open ./plain.exe && echo W25_RECOVER',hashes,'echo W25_DONE']
    (out/'run.rc').write_text('\n'.join(script)+'\n',encoding='utf-8')
    log = session(image,[
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w25; cd w25',
        f'for(i in rg.exe run.rc source files.exe plain.exe) hget {url}/$i >$i',
        'rc run.rc'],out,'results',1400,{3:'W25_DONE'})

    def check_digest(name,sha,n=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=n:
            raise ValueError(name+' digest')

    check_digest('/amd64/bin/compact-windows',runtime.decode())
    check_digest('rg.exe',RG[1],2)
    for name,data in inputs.items():
        check_digest(name,digest(data),2)
    for prefix in ('direct','client'):
        for name,data in [('out',OUT),('err',ERR),('final',INPUT),('backup',INPUT)]:
            check_digest(prefix+'/'+name,digest(data),2 if (prefix,name)==('client','final') else 1)
        paths = re.findall(rb'(?m)^[0-9a-f]{64}\s+'+prefix.encode()+rb'/(\S+)$',log)
        if set(paths)!={b'out',b'err',b'final',b'backup'}:
            raise ValueError(paths)
    for step in 'crn':
        for suffix in ('.out','.err'):
            check_digest(step+suffix,digest(b''))
    for name,data in [('replace/out',REPLACED),('count/out',b'40\n'),('count/err',b'')]:
        check_digest(name,digest(data))
    debug = re.search(rb'(?ms)^DEBUG_BEGIN\n(.*?)^DEBUG_END$',log)
    if not debug:
        raise ValueError('no rg trace')
    check_digest('replace/err',digest(debug[1]))
    normalized = digest(trace(debug[1]))
    if os.environ.get('CW_W25_REFERENCE'):
        reference = json.loads(Path(os.environ['CW_W25_REFERENCE']).read_text())
        if normalized!=reference['cases']['replace']['files']['normalized_debug']:
            raise ValueError('different Windows and pc64 debug traces')
    print('Normalized rg debug SHA-256',normalized)
    for marker in ('COLLISION','EMPTY_KEPT','DIRECT_OK','CLIENT_OK','REPLACE_OK','COUNT_OK',
                   'EXISTING_KEPT','W25_CLEAN','W25_RECOVER'):
        if log.splitlines().count(marker.encode())!=1:
            raise ValueError(marker)
    if (not re.search(rb'(?m)^ABSENT .*guest exit 1$',log) or
            len(re.findall(rb'(?m)^CW_OUTPUT created=4 .* published=0$',log))!=2 or
            not re.search(rb'(?m)^CW_OUTPUT created=4 .* published=4$',log)):
        raise ValueError('unexpected exit or publication counters')
    print('TOS1-W25 passed pc64 direct and terminal results, copy/move/delete, two collisions,',
          'real rg debug and output, re-grant, nonzero discard, input digests and recovery.')


if __name__=='__main__':
    main(check)
