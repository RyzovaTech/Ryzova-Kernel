# SPDX-License-Identifier: GPL-3.0-only
"""Publish mapped results on pc64, sync, reboot and search the saved bytes."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from windows_w21_tos1_guest import quote
from compact_windows_w26_views import (COUNT, CWD, EDIT, EXPECTED, GRANTS, HITS,
                                        INPUT, OPTS, PATCH, RG, SEARCH, digest,
                                        fixture, verify)


def check(image,out,url,runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src,RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    inputs = {'source':INPUT,'edit.exe':fixture(),'abort.exe':fixture(True),
              'plain.exe':pe(bytes.fromhex('31c0 c3'))}
    for name,data in inputs.items():
        (out/name).write_bytes(data)

    def edit(dest,exe='edit.exe',direct=False,quiet=True):
        flags = [*OPTS,'-output-dir',dest,*GRANTS,*(['-stdio'] if quiet else []),'-argv',exe]
        return ('compact-windows' if direct else 'ryz run')+' -scale '+' '.join(map(quote,flags))

    def search(args):
        flags = [*OPTS,'-map-file',CWD+'/'+EDIT,'saved/text','-stdio','-argv','rg.exe',*args]
        return 'ryz run -scale '+' '.join(map(quote,flags))

    setup = ['. /rc/lib/ryz-env','ryz env windows']
    hashes = 'sha1sum -2 256 /amd64/bin/compact-windows rg.exe '+' '.join(inputs)
    results = hashes+' direct/* saved/* edit.out edit.err'
    save = setup+[hashes,edit('direct',direct=True,quiet=False)+' && echo DIRECT_OK',
                  edit('saved')+' >edit.out >[2]edit.err && echo SAVED_OK',
                  edit('discard','abort.exe'),'echo ABORT $status',
                  edit('saved',quiet=False)+' || echo EXISTING_KEPT',
                  'if(! test -e discard && ! test -e private) echo CLEAN_OK',
                  results,'echo sync >>/srv/hjfs.cmd; sleep 5','echo SAVE_DONE']
    read = setup+[results,search(SEARCH)+' >hits >[2]diag && echo SEARCH_OK',
                  search(COUNT)+' >total >[2]errors && echo COUNT_OK',
                  'sha1sum -2 256 hits diag total errors saved/* source',
                  'cat hits; cat total','ryz open ./plain.exe && echo RECOVER_OK',
                  'if(! test -e private && ! test -e discard) echo REBOOT_CLEAN',
                  'echo W26_DONE']
    for name,lines in [('save.rc',save),('read.rc',read)]:
        (out/name).write_text('\n'.join(lines)+'\n',encoding='utf-8')
    names = ' '.join(['rg.exe','save.rc','read.rc',*inputs])
    a = session(image,['ip/ipconfig -d ether /net/ether0; webfs',
                       'cd /usr/glenda; mkdir w26; cd w26',
                       f'for(i in {names}) hget {url}/$i >$i',
                       'rc save.rc'],out,'save',750,{3:'SAVE_DONE'})
    # New VM process on the same disk. No second download or network setup.
    b = session(image,['cd /usr/glenda/w26; rc read.rc'],out,'reopen',750,{0:'W26_DONE'})

    def check_digest(log,name,sha,n=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern,log))!=n:
            raise ValueError(name+' digest')

    for log in (a,b):
        check_digest(log,'/amd64/bin/compact-windows',runtime.decode(),2 if log is a else 1)
        check_digest(log,'rg.exe',RG[1],2 if log is a else 1)
        for name,data in inputs.items():
            check_digest(log,name,digest(data),2 if log is a or name=='source' else 1)
        for prefix in ('direct','saved'):
            for leaf,data in [('text',EXPECTED),('proof',PATCH)]:
                check_digest(log,prefix+'/'+leaf,digest(data),2 if log is b and prefix=='saved' else 1)
            paths = re.findall(rb'(?m)^[0-9a-f]{64}\s+'+prefix.encode()+rb'/(\S+)$',log)
            if set(paths)!={b'text',b'proof'}:
                raise ValueError(paths)
        for name in ('edit.out','edit.err'):
            check_digest(log,name,digest(b''))
    for name,data in [('hits',HITS),('diag',b''),('total',b'2\n'),('errors',b'')]:
        check_digest(b,name,digest(data))
    for log,markers in [(a,'DIRECT_OK SAVED_OK EXISTING_KEPT CLEAN_OK'),
                        (b,'SEARCH_OK COUNT_OK RECOVER_OK REBOOT_CLEAN')]:
        for marker in markers.split():
            if log.splitlines().count(marker.encode())!=1:
                raise ValueError(marker)
    if (not re.search(rb'(?m)^ABORT .*guest exit 23$',a) or b'hjfs: sync' not in a or
            a.count(b'maps=2 views=4 unmapped=4 peak=3 ')!=2 or
            not re.search(rb'(?m)^CW_OUTPUT created=2 .* published=0$',a) or
            not re.search(rb'(?m)^CW_OUTPUT created=2 .* published=2$',a)):
        raise ValueError('unexpected exit, sync or publication counters')
    if os.environ.get('CW_W26_REFERENCE'):
        ref = json.loads(Path(os.environ['CW_W26_REFERENCE']).read_text())
        check_digest(b,'saved/text',ref['text'],2)
        check_digest(b,'saved/proof',ref['proof'],2)
        check_digest(b,'hits',ref['cases']['search']['out'])
        check_digest(b,'total',ref['cases']['count']['out'])
    print('TOS1-W26 passed pc64 mapped output, direct and terminal runs, exit 23 discard,',
          'collision, sync, fresh boot, mapped and buffered Windows rg and recovery.')


if __name__=='__main__':
    main(check)
