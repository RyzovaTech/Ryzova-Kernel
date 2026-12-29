# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild pc64 and run a PE-to-PE Windows pipeline through the terminal."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w29_children import (BRIDGE, CASES, FILES, HITS, RG, TEXT,
                                          digest, fixture, grants, verify)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs={'src'+str(i):data for i,data in enumerate(FILES.values())}
    inputs.update({k+'.exe':fixture(k) for k in CASES})
    inputs['plain.exe']=pe(bytes.fromhex('31c0 c3'))
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def run(label,extra=(),direct=False,denied=False):
        opts=grants()
        if denied:
            opts[4]='other.exe'
        line=[*opts,*extra,*([] if direct else ['-stdio']),'-argv',label+'.exe']
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,line))

    init=['. /rc/lib/ryz-env','ryz env windows']
    hashes='sha1sum -2 256 /amd64/bin/compact-windows rg.exe '+' '.join(inputs)
    save=init+[hashes,run('chain',direct=True)+' && echo DIRECT_OK',
               run('chain',['-stdout-file','result','saved'])+' >empty >[2]err && echo SAVED_OK',
               run('chain',['-stdout-file','result','discard'],denied=True),
               'echo DENIED $status',
               'if(! test -e discard) echo NO_DISCARD',
               hashes+' saved empty err','echo sync >>/srv/hjfs.cmd; sleep 5','echo W29_SAVE']
    read=init+[hashes+' saved empty err']
    for label,(_,_,_,code) in CASES.items():
        suffix='' if code else f' && echo OK_{label}'
        read.append(run(label)+f' >{label}.out >[2]{label}.err'+suffix)
        if code:
            read.append(f'echo EXIT_{label} $status')
        read.append(f'sha1sum -2 256 {label}.out {label}.err')
    read+=['ryz run -scale -cli -b 16777216 -swap private -input-file result saved -stdio '
           '-argv rg.exe -c -F සිංහල result >count >[2]errors && echo COUNT_OK',
           'sha1sum -2 256 saved count errors',
           'if(! test -e private && ! test -e discard) echo REBOOT_CLEAN',
           'ryz open ./plain.exe && echo RECOVER_OK',
           'echo sync >>/srv/hjfs.cmd; sleep 5','echo W29_DONE']
    for name,lines in [('save.rc',save),('read.rc',read)]:
        (out/name).write_text('\n'.join(lines)+'\n',encoding='utf-8')
    names=' '.join(['rg.exe','save.rc','read.rc',*inputs])
    a=session(image,['ip/ipconfig -d ether /net/ether0; webfs',
                     'cd /usr/glenda; mkdir w29; cd w29',
                     f'for(i in {names}) hget {url}/$i >$i',
                     'rc save.rc'],out,'save',1200,{3:'W29_SAVE'})
    b=session(image,['cd /usr/glenda/w29; rc read.rc'],out,'reopen',1200,{0:'W29_DONE'})

    def confirm(log,name,sha,n=1):
        if len(re.findall(rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$',log))!=n:
            raise ValueError(name+' digest')

    for log,markers,n in [(a,'DIRECT_OK SAVED_OK NO_DISCARD',2),
                          (b,'COUNT_OK REBOOT_CLEAN RECOVER_OK',1)]:
        for marker in markers.split():
            if log.splitlines().count(marker.encode())!=1:
                raise ValueError(marker)
        confirm(log,'/amd64/bin/compact-windows',runtime.decode(),n)
        confirm(log,'rg.exe',RG[1],n)
        for name,data in inputs.items():
            confirm(log,name,digest(data),n)
        confirm(log,'saved',digest(HITS),3-n)
        for name in ('empty','err'):
            confirm(log,name,digest(b''))
        if b'hjfs: sync' not in log:
            raise ValueError('sync')
    pattern=(rb'CW_CHILD runs=2 waits=2 pipes=5 live=0 steps=[1-9]\d* '+
             f'stdin={len(TEXT)+len(BRIDGE)} stdout={len(BRIDGE)+len(HITS)} stderr=0'.encode())
    if (not re.search(pattern,a) or HITS+b'DIRECT_OK\n' not in a or
            not re.search(rb'(?m)^DENIED .*guest exit 42$',a)):
        raise ValueError('child accounting, pipe data or refusal')
    confirm(b,'count',digest(b'2\n'))
    confirm(b,'errors',digest(b''))
    ref=json.loads(Path(os.environ['CW_W29_REFERENCE']).read_text())
    if (ref['rg']!=RG[1] or ref['input']!=digest(TEXT) or
            ref['inputs']!=[digest(data) for data in FILES.values()]):
        raise ValueError('wrong reference')
    for label,(_,want,err,code) in CASES.items():
        case=ref['cases'][label]
        if case!=dict(parent=digest(fixture(label)),exit=code,out=digest(want),err=digest(err)):
            raise ValueError(label+' reference')
        confirm(b,label+'.out',case['out'])
        confirm(b,label+'.err',case['err'])
        marker=f'EXIT_{label} .*guest exit {code}' if code else 'OK_'+label
        if not re.search(fr'(?m)^{marker}$'.encode(),b):
            raise ValueError(label+' exit')
    print('TOS1-W29 passed two-child pipeline, handle cleanup, terminal publication,',
          'refusal, reboot, exits 0/1/2, saved search and recovery.')


if __name__=='__main__':
    main(check)
