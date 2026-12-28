# SPDX-License-Identifier: GPL-3.0-only
"""Publish mapped results on pc64, sync, reboot and search the saved bytes."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w27_cow import (CASES, CWD, EXPECTED, GRANTS, HIGH, NAMES, OPTS,
                                      OUTPUTS, PREFIX, RECEIPT, RG, SIZE, TAIL,
                                      digest, fixture, verify)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs = {'prefix':PREFIX,'tailbytes':TAIL,'edit.exe':fixture(),'abort.exe':fixture(True),
              'plain.exe':pe(bytes.fromhex('31c0 c3'))}
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def edit(dest,exe='edit.exe',direct=False,quiet=True):
        flags = [*OPTS,'-output-dir',dest,*GRANTS,*(['-stdio'] if quiet else []),'-argv',exe]
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,flags))

    def search(name,leaf,args):
        flags = [*OPTS,'-map-file',CWD+'/'+name,'saved/'+leaf,'-stdio','-argv','rg.exe',*args]
        return 'ryz run -scale '+' '.join(map(quote,flags))

    setup = ['. /rc/lib/ryz-env','ryz env windows']
    hashes = 'sha1sum -2 256 /amd64/bin/compact-windows rg.exe '+' '.join(inputs)
    results = hashes+' direct/* saved/* edit.out edit.err'
    sample = ['ls -l high',f'dd -if high -of headcheck -bs {len(PREFIX)} -count 1',
              f'dd -if high -of tailcheck -bs 65536 -iseek {HIGH//65536} -count 3',
              'sha1sum -2 256 headcheck tailcheck']
    save = setup+[hashes,'cp prefix high',
                  f'dd -if tailbytes -of high -trunc 0 -bs 65536 -seek {HIGH//65536}',
                  *sample,edit('direct',direct=True,quiet=False)+' && echo DIRECT_OK',
                  edit('saved')+' >edit.out >[2]edit.err && echo SAVED_OK',
                  edit('discard','abort.exe'),'echo ABORT $status',
                  edit('saved',quiet=False)+' || echo EXISTING_KEPT',
                  'if(! test -e discard && ! test -e private) echo CLEAN_OK',
                  results,*sample,'echo sync >>/srv/hjfs.cmd; sleep 5','echo SAVE_DONE']
    read = setup+[results,*sample]
    for name,leaf in zip(NAMES,OUTPUTS):
        cmd = search(name,leaf,CASES[leaf][0])+f' >{leaf}.out >[2]{leaf}.err'
        read += [cmd,f'echo EXIT_{leaf} $status'] if CASES[leaf][2] else [cmd+f' && echo OK_{leaf}']
        read.append(f'sha1sum -2 256 {leaf}.out {leaf}.err')
    read += ['sha1sum -2 256 saved/*','cat first.out; cat second.out',
             'ryz open ./plain.exe && echo RECOVER_OK',
             'if(! test -e private && ! test -e discard) echo REBOOT_CLEAN',
             'echo W27_DONE']
    for name,lines in [('save.rc',save),('read.rc',read)]:
        (out/name).write_text('\n'.join(lines)+'\n',encoding='utf-8')
    names = ' '.join(['rg.exe','save.rc','read.rc',*inputs])
    a = session(image,['ip/ipconfig -d ether /net/ether0; webfs',
                       'cd /usr/glenda; mkdir w27; cd w27',
                       f'for(i in {names}) hget {url}/$i >$i',
                       'rc save.rc'],out,'save',750,{3:'SAVE_DONE'})
    # New VM process on the same disk. No second download or network setup.
    b = session(image,['cd /usr/glenda/w27; rc read.rc'],out,'reopen',750,{0:'W27_DONE'})

    def check_digest(log,name,sha,n=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=n:
            raise ValueError(name+' digest')

    for log in (a,b):
        check_digest(log,'/amd64/bin/compact-windows',runtime.decode(),2 if log is a else 1)
        check_digest(log,'rg.exe',RG[1],2 if log is a else 1)
        for name,data in inputs.items():
            check_digest(log,name,digest(data),2 if log is a else 1)
        copies = 2 if log is a else 1
        if len(re.findall(rb'(?m)^.*\s'+str(SIZE).encode()+rb'\s.*\shigh$',log))!=copies:
            raise ValueError('sparse length')
        check_digest(log,'headcheck',digest(PREFIX),copies)
        check_digest(log,'tailcheck',digest(TAIL),copies)
        for prefix in ('direct','saved'):
            for leaf,data in EXPECTED.items():
                check_digest(log,prefix+'/'+leaf,digest(data),2 if log is b and prefix=='saved' else 1)
            paths = re.findall(rb'(?m)^[0-9a-f]{64}\s+'+prefix.encode()+rb'/(\S+)$',log)
            if set(paths)!={leaf.encode() for leaf in OUTPUTS}:
                raise ValueError(paths)
        for name in ('edit.out','edit.err'):
            check_digest(log,name,digest(b''))
    for leaf,(_,expected,code) in CASES.items():
        check_digest(b,leaf+'.out',digest(expected))
        check_digest(b,leaf+'.err',digest(b''))
        marker = f'EXIT_{leaf} .*guest exit {code}' if code else 'OK_'+leaf
        if not re.search(fr'(?m)^{marker}$'.encode(),b):
            raise ValueError(leaf+' exit')
    for log,markers in [(a,'DIRECT_OK SAVED_OK EXISTING_KEPT CLEAN_OK'),
                        (b,'RECOVER_OK REBOOT_CLEAN')]:
        for marker in markers.split():
            if log.splitlines().count(marker.encode())!=1:
                raise ValueError(marker)
    if (not re.search(rb'(?m)^ABORT .*guest exit 23$',a) or b'hjfs: sync' not in a or
            a.count(RECEIPT)!=2 or
            a.count(b'maps=2 views=3 unmapped=3 peak=3 ')!=2 or
            not re.search(rb'(?m)^CW_OUTPUT created=3 .* published=0$',a) or
            not re.search(rb'(?m)^CW_OUTPUT created=3 .* published=3$',a)):
        raise ValueError('unexpected exit, sync or publication counters')
    if os.environ.get('CW_W27_REFERENCE'):
        ref = json.loads(Path(os.environ['CW_W27_REFERENCE']).read_text())
        if ref['size']!=SIZE or ref['client']!=digest(fixture()) or ref['rg']!=RG[1]:
            raise ValueError('wrong reference')
        check_digest(b,'headcheck',ref['prefix'])
        check_digest(b,'tailcheck',ref['tail'])
        for leaf in OUTPUTS:
            check_digest(b,'saved/'+leaf,ref['exports'][leaf],2)
            check_digest(b,leaf+'.out',ref['cases'][leaf]['out'])
            check_digest(b,leaf+'.err',ref['cases'][leaf]['err'])
            if ref['cases'][leaf]['exit']!=CASES[leaf][2]:
                raise ValueError(leaf+' reference exit')
    print('TOS1-W27 passed pc64 private views above 4 GiB, direct and terminal, exit 23 discard,',
          'collision, sparse samples, sync, new boot, three Windows rg checks and recovery.')


if __name__=='__main__':
    main(check)
