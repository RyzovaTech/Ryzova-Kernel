# SPDX-License-Identifier: GPL-3.0-only
"""Run Windows 7za on a rebuilt pc64, reboot and verify extraction and failure isolation."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, pe, session
from windows_w21_tos1_guest import quote
from compact_windows_w32_7za import (APP, ARCHIVES, CASES, DAMAGED, EXE, FILES, PACKAGE,
                                    digest, foreign_zip, options, unpack)


def check(image, out, url, runtime):
    ref = json.loads(Path(os.environ['CW_W32_REFERENCE']).read_text())
    inputs = dict(FILES.values())
    if (ref['source'] != os.environ.get('GITHUB_SHA') or ref['package'] != PACKAGE or
            ref['executable'] != EXE or ref['archives'] != ARCHIVES or set(ref['cases']) != set(CASES)
            or ref['files'] != {name: digest(data) for name, data in inputs.items()}):
        raise ValueError('unexpected revision, archive, case or input')
    inputs['other'] = foreign_zip()
    if digest(inputs['other']) != ref['foreign']:
        raise ValueError('foreign ZIP fixture')
    inputs['bad'] = bytes.fromhex(ref['damaged'])
    if digest(inputs['bad']) != DAMAGED:
        raise ValueError('corrupt ZIP fixture')
    inputs['plain.exe'] = pe(bytes.fromhex('31c0 c3'))
    unpack(Path(os.environ['CW_W32_ARCHIVE']), out)
    for name, data in inputs.items():
        (out/name).write_bytes(data)

    def run(label, direct=False):
        cmd = 'compact-windows' if direct else 'ryz run'
        return cmd+' -scale '+' '.join(map(quote, options(label, direct)))

    def commands(labels):
        lines = []
        for label in labels:
            line = run(label)+f' >{label}.out >[2]{label}.err'
            lines.append(line+('' if label == 'damaged' else f' && echo OK_{label}'))
            if label == 'damaged':
                lines.append('echo EXIT_damaged $status')
            lines.append(f'sha1sum -2 256 {label}.out {label}.err')
        return lines

    names = ' '.join([APP, *inputs])
    init = ['. /rc/lib/ryz-env', 'ryz env windows', 'sha1sum -2 256 /amd64/bin/compact-windows '+names]
    archives = 'sha1sum -2 256 book.7z book.zip'
    before = [k for k, (action, _) in CASES.items() if action == 'a']
    after = [k for k in CASES if k not in before]
    save = init+[run('make7', True)+' && echo DIRECT_OK']+commands(before)+[
        archives+' probe', 'if(! test -e private) echo CLEAN',
        'echo sync >>/srv/hjfs.cmd; sleep 5', 'echo W32_SAVE']
    read = init+[archives]+commands(after)+[
        archives, 'sha1sum -2 256 out7z/text out7z/binary outzip/text outzip/binary otherout/text otherout/binary',
        'if(! test -e private && ! test -e reject) echo CLEAN',
        'ryz open ./plain.exe && echo RECOVER_OK', 'echo W32_DONE']
    for name, lines in [('save.rc', save), ('read.rc', read)]:
        (out/name).write_text('\n'.join(lines)+'\n', encoding='utf-8')
    a = session(image, ['ip/ipconfig -d ether /net/ether0; webfs',
                        'cd /usr/glenda; mkdir w32; cd w32',
                        f'for(i in {names} save.rc read.rc) hget {url}/$i >$i',
                        'rc save.rc'], out, 'save', 1200, {3: 'W32_SAVE'})
    b = session(image, ['cd /usr/glenda/w32; rc read.rc'], out, 'reopen', 1200, {0: 'W32_DONE'})

    def confirm(log, name, sha, count=1):
        pattern = rb'(?m)^([0-9a-f]{64})\s+'+re.escape(name.encode())+rb'$'
        if re.findall(pattern, log) != [sha.encode()]*count:
            raise ValueError(name+' digest')

    for log, labels, marker, count in [(a, before, b'DIRECT_OK', 1), (b, after, b'RECOVER_OK', 2)]:
        if any(log.splitlines().count(m) != 1 for m in (marker, b'CLEAN')):
            raise ValueError(marker)
        confirm(log, '/amd64/bin/compact-windows', runtime.decode())
        confirm(log, APP, EXE)
        for name, data in inputs.items():
            confirm(log, name, digest(data))
        for kind, sha in ARCHIVES.items():
            confirm(log, 'book.'+kind, sha, count)
        for label in labels:
            case = ref['cases'][label]
            confirm(log, label+'.out', case['out'])
            confirm(log, label+'.err', case['err'])
            failed = label == 'damaged'
            status = 'EXIT_damaged .*guest exit 2' if failed else 'OK_'+label
            if case['exit'] != (2 if failed else 0) or not re.search(fr'(?m)^{status}$'.encode(), log):
                raise ValueError(label+' exit')
    confirm(a, 'probe', ARCHIVES['7z'])
    if (b'CW_SCALE status=ok ' not in a or b'hjfs: sync' not in a or b'Everything is Ok\n' not in a
            or not re.search(rb'CW_CRT callbacks=[1-9]\d* vm_peak=[1-9]\d* vm_live=0 ', a)):
        raise ValueError('direct compression, guest CRT, virtual memory or sync')
    for folder in ('out7z', 'outzip', 'otherout'):
        for name, sha in ref['files'].items():
            confirm(b, folder+'/'+name, sha)
    if ref['cases']['stream']['out'] != ref['files']['binary']:
        raise ValueError('binary stdout')
    print('TOS1-W32 passed Windows 7za, 7z and ZIP creation, reboot, integrity tests, extraction,',
          'binary stdout, damaged archive rejection and terminal recovery.')


if __name__ == '__main__':
    main(check)
