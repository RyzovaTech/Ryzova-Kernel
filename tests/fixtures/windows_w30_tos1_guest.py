# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild pc64, run Windows tgrep, pipe JSON to rg and check after reboot."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w30_tgrep import (APP, CASES, FILES, FILTER, JSON_ARGS, OPTIONS,
                                      RG, TG, TREE, digest, grants, parent, unpack)


def check(image,out,url,runtime):
    ref = json.loads(Path(os.environ['CW_W30_REFERENCE']).read_text())
    inputs = {'data'+str(i):data for i,data in enumerate(FILES.values())}
    if (ref['source']!=os.environ.get('GITHUB_SHA') or ref['tgrep']!=TG[1] or ref['rg']!=RG[1]
            or ref['parent']!=digest(parent()) or ref['inputs']!=[digest(v) for v in inputs.values()]):
        raise ValueError('wrong revision, executables or data')
    unpack(Path(os.environ['CW_W30_ARCHIVE']),out)
    inputs.update({'delegate.exe':parent(),'plain.exe':pe(bytes.fromhex('31c0 c3'))})
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def run(args,delegate=False,direct=False):
        command = 'compact-windows' if direct else 'ryz run'
        line = [*grants(delegate),*([] if direct else ['-stdio']),
                '-argv','delegate.exe' if delegate else APP,*args]
        return command+' -scale '+' '.join(map(quote,line))

    init = ['. /rc/lib/ryz-env','ryz env windows']
    names = 'tgrep.exe rg.exe '+' '.join(inputs)
    hashes = 'sha1sum -2 256 /amd64/bin/compact-windows '+names
    save = init+[hashes,run(CASES['tree'][0],direct=True)+' && echo DIRECT_OK']
    for label,(args,_,_,code) in CASES.items():
        line = run(args,label=='delegate')+f' >{label}.out >[2]{label}.err'
        save.append(line+('' if code else f' && echo OK_{label}'))
        if code:
            save.append(f'echo EXIT_{label} $status')
        save.append(f'sha1sum -2 256 {label}.out {label}.err')
    # Only the two match events should reach disk. End and summary events
    # include elapsed time and are excluded by the actual Windows filter.
    select = [*OPTIONS[:-1],'second','-stdin','-stdio','-stdout-file','result','saved','-argv','rg.exe',*FILTER]
    save += [run(JSON_ARGS)+' >[2]producer.err | ryz run -scale '+' '.join(map(quote,select))+
             ' >empty >[2]filter.err && echo PIPE_OK',
             'sha1sum -2 256 saved producer.err filter.err empty',
             'if(! test -e private && ! test -e second) echo CLEAN',
             'echo sync >>/srv/hjfs.cmd; sleep 5','echo W30_SAVE']
    read = init+[hashes+' saved',
                 'ryz run -scale -cli -b 16777216 -swap private -input-file result saved -stdio '
                 '-argv tgrep.exe --no-index -c -F සිංහල result >count >[2]errors && echo COUNT_OK',
                 'sha1sum -2 256 count errors saved',
                 'if(! test -e private && ! test -e second) echo CLEAN',
                 'ryz open ./plain.exe && echo RECOVER_OK','echo W30_DONE']
    for name,lines in [('save.rc',save),('read.rc',read)]:
        (out/name).write_text('\n'.join(lines)+'\n',encoding='utf-8')
    a = session(image,['ip/ipconfig -d ether /net/ether0; webfs',
                       'cd /usr/glenda; mkdir w30; cd w30',
                       f'for(i in {names} save.rc read.rc) hget {url}/$i >$i',
                       'rc save.rc'],out,'save',1300,{3:'W30_SAVE'})
    b = session(image,['cd /usr/glenda/w30; rc read.rc'],out,'reopen',350,{0:'W30_DONE'})

    def confirm(log,name,sha,n=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=n:
            raise ValueError(name+' digest')

    for log,markers,n in [(a,'DIRECT_OK PIPE_OK CLEAN',1),(b,'RECOVER_OK COUNT_OK CLEAN',2)]:
        for marker in markers.split():
            if log.splitlines().count(marker.encode())!=1:
                raise ValueError(marker)
        confirm(log,'/amd64/bin/compact-windows',runtime.decode())
        confirm(log,APP,TG[1])
        confirm(log,'rg.exe',RG[1])
        confirm(log,'saved',ref['matches'],n)
        for name,data in inputs.items():
            confirm(log,name,digest(data))
    if (TREE+b'DIRECT_OK\n' not in a or b'hjfs: sync' not in a or
            b'CW_THREADS started=2 returned=1 joins=1 live=1\n' not in a):
        raise ValueError('direct search, nested worker join or sync')
    for label,(_,out_bytes,err,code) in CASES.items():
        case = ref['cases'][label]
        if case!=dict(exit=code,out=digest(out_bytes),err=digest(err)):
            raise ValueError(label+' reference')
        confirm(a,label+'.out',case['out'])
        confirm(a,label+'.err',case['err'])
        marker = f'EXIT_{label} .*guest exit {code}' if code else 'OK_'+label
        if not re.search(fr'(?m)^{marker}$'.encode(),a):
            raise ValueError(label+' exit')
    for name in ('producer.err','filter.err','empty'):
        confirm(a,name,digest(b''))
    confirm(b,'count',digest(b'2\n'))
    confirm(b,'errors',digest(b''))
    print('TOS1-W30 passed tgrep workers, directory and regex search, context, exits 0/1/2,',
          'PE parent, JSON pipe to rg, reboot count and terminal recovery.')


if __name__=='__main__':
    main(check)
