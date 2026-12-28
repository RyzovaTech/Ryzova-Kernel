# SPDX-License-Identifier: GPL-3.0-only
"""Generate an rg configuration on pc64 and consume it on a separate boot."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w28_env import (CASES, CONFIG, OPTS, PATTERNS, PROFILE, RG,
                                     TEXT, digest, fixture, reader, verify, writer)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs = {'setup.exe':fixture(),'abort.exe':fixture(True),'list':PATTERNS,'doc':TEXT,
              'plain.exe':pe(bytes.fromhex('31c0 c3'))}
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def run(flags,exe,*args,direct=False,quiet=True):
        line = [*OPTS,*flags,*(['-stdio'] if quiet else []),'-argv',exe,*args]
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,line))

    init = ['. /rc/lib/ryz-env','ryz env windows']
    hashes = 'sha1sum -2 256 /amd64/bin/compact-windows rg.exe '+' '.join(inputs)
    results = hashes+' direct profile setup.out setup.err'
    save = init+[hashes,run(writer('direct'),'setup.exe',direct=True,quiet=False)+' && echo DIRECT_OK',
                 run(writer(),'setup.exe')+' >setup.out >[2]setup.err && echo SETUP_OK',
                 run(writer('discard'),'abort.exe'),'echo ABORT $status',
                 run(writer(),'setup.exe',quiet=False)+' || echo KEPT',
                 'if(! test -e private && ! test -e discard) echo SAVE_CLEAN',
                 results,'echo sync >>/srv/hjfs.cmd; sleep 5','echo SAVED']
    # The shell and the emulated process have independent environments.
    read = init+[results,'RIPGREP_CONFIG_PATH='+quote(CONFIG)]
    for label,(args,_,code) in CASES.items():
        line = run(reader(label),'rg.exe',*args)+f' >{label}.out >[2]{label}.err'
        read += [line,f'echo EXIT_{label} $status'] if code else [line+f' && echo OK_{label}']
        read.append(f'sha1sum -2 256 {label}.out {label}.err')
    for label in ('configured','override'):
        read += ['echo BEGIN_'+label,
                 run(reader(label),'rg.exe',*CASES[label][0],quiet=False)+' && echo END_'+label]
    read += ['sha1sum -2 256 profile list doc',
             'ryz open ./plain.exe && echo RECOVER_OK',
             'if(! test -e private && ! test -e discard) echo REBOOT_CLEAN',
             'echo sync >>/srv/hjfs.cmd; sleep 5','echo W28_DONE']
    for name,lines in [('save.rc',save),('read.rc',read)]:
        (out/name).write_text('\n'.join(lines)+'\n',encoding='utf-8')
    names = ' '.join(['rg.exe','save.rc','read.rc',*inputs])
    a = session(image,['ip/ipconfig -d ether /net/ether0; webfs',
                       'cd /usr/glenda; mkdir w28; cd w28',
                       f'for(i in {names}) hget {url}/$i >$i',
                       'rc save.rc'],out,'save',750,{3:'SAVED'})
    b = session(image,['cd /usr/glenda/w28; rc read.rc'],out,'reopen',1200,{0:'W28_DONE'})

    def confirm(log,name,sha,n=1):
        if len(re.findall(rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$',log))!=n:
            raise ValueError(name+' digest')

    for log in (a,b):
        copies = 2 if log is a else 1
        confirm(log,'/amd64/bin/compact-windows',runtime.decode(),copies)
        confirm(log,'rg.exe',RG[1],copies)
        for name,data in inputs.items():
            confirm(log,name,digest(data),2 if name in ('list','doc') else copies)
        confirm(log,'direct',digest(PROFILE))
        confirm(log,'profile',digest(PROFILE),1 if log is a else 2)
        confirm(log,'setup.out',digest(b''))
        confirm(log,'setup.err',digest(b''))
        if b'hjfs: sync' not in log:
            raise ValueError('sync')
    for log,markers in [(a,'DIRECT_OK SETUP_OK KEPT SAVE_CLEAN'),(b,'RECOVER_OK REBOOT_CLEAN')]:
        for marker in markers.split():
            if log.splitlines().count(marker.encode())!=1:
                raise ValueError(marker)
    if (not re.search(rb'(?m)^ABORT .*guest exit 23$',a) or
            a.count(b'CW_ENV entries=2 queries=4 changes=2 expands=2 snapshots=1 live=0 ')!=2 or
            not re.search(rb'(?m)^CW_OUTPUT created=1 .* published=0$',a) or
            not re.search(rb'(?m)^CW_OUTPUT created=1 .* published=1$',a)):
        raise ValueError('environment or publication')
    for label,(_,want,code) in CASES.items():
        confirm(b,label+'.out',digest(want))
        confirm(b,label+'.err',digest(b''))
        marker = f'EXIT_{label} .*guest exit {code}' if code else 'OK_'+label
        if not re.search(fr'(?m)^{marker}$'.encode(),b):
            raise ValueError(label+' exit')
    for label,count in [('configured',1),('override',0)]:
        part=re.search(fr'BEGIN_{label}\n(.*?)END_{label}\n'.encode(),b,re.S)
        if (not part or not part[1].endswith(CASES[label][1]) or
                b'CW_ENV entries=1 ' not in part[1] or
                f'CW_MAP files=1 maps={count} views={count} unmapped={count} '.encode() not in part[1]):
            raise ValueError(label+' mapping or environment')
    if os.environ.get('CW_W28_REFERENCE'):
        ref=json.loads(Path(os.environ['CW_W28_REFERENCE']).read_text())
        if (ref['client']!=digest(fixture()) or ref['rg']!=RG[1] or ref['text']!=digest(TEXT)
                or ref['patterns']!=digest(PATTERNS)):
            raise ValueError('wrong reference')
        confirm(b,'profile',ref['profile'],2)
        for label in ['setup',*CASES]:
            case=ref['cases'][label]
            if case['exit']!=(0 if label=='setup' else CASES[label][2]):
                raise ValueError(label+' reference exit')
            confirm(b,label+'.out',case['out'])
            confirm(b,label+'.err',case['err'])
    print('TOS1-W28 passed pc64 direct and terminal configuration, exit 23, collision, sync,',
          'reboot, five Windows rg cases, mapped and buffered counters and recovery.')


if __name__=='__main__':
    main(check)
