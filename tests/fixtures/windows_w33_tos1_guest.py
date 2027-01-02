# SPDX-License-Identifier: GPL-3.0-only
"""Create a large 7z, update with guest compression threads and reopen after reboot."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session
from windows_w21_tos1_guest import quote
from compact_windows_w33_7za import (APP, BAD, BASE, CASES, EXE, FULL_CASES, HASH, INPUTS, MIXED,
                                    check_workers, digest, options, receipt, unpack)


def check(image, out, url, runtime):
    ref = json.loads(Path(os.environ['CW_W33_REFERENCE']).read_text())
    if (ref != receipt(ref['cases']) or
            set(ref['cases']) not in (set(CASES), set(CASES) | set(FULL_CASES))):
        raise ValueError('wrong W33 reference')
    unpack(Path(os.environ['CW_W33_ARCHIVE']), out)
    for alias, data in INPUTS.values():
        (out/alias).write_bytes(data)
    bad = Path(os.environ.get('CW_W33_BAD', 'damaged.7z')).read_bytes()
    if digest(bad) != BAD:
        raise ValueError('wrong damaged fixture')
    (out/'bad').write_bytes(bad)

    def invoke(label):
        line = 'ryz run -scale '+' '.join(map(quote, options(label)))
        line += f' >{label}.out >[2]{label}.err'
        result = [line+' && echo OK_'+label]
        if label == 'broken':
            result = [line, 'echo EXIT_broken $status']
        if label == 'update':
            result += ['echo MT_BEGIN', 'cat update.err', 'echo MT_END', 'sha1sum -2 256 update.out']
        else:
            result.append(f'sha1sum -2 256 {label}.out {label}.err')
        return result

    init = ['. /rc/lib/ryz-env', 'ryz env windows',
            'sha1sum -2 256 /amd64/bin/compact-windows 7za.exe big data bad']
    hashes = 'sha1sum -2 256 '+BASE+' '+MIXED
    save = init+invoke('base')+invoke('update')+[hashes, 'if(! test -e private) echo CLEAN',
            'echo sync >>/srv/hjfs.cmd; sleep 5', 'echo W33_SAVE']
    read = init+[hashes]+invoke('test')+invoke('extract')+invoke('broken')+[
        hashes, 'sha1sum -2 256 restored/big restored/data',
        'if(! test -e private && ! test -e reject) echo CLEAN', 'echo W33_DONE']
    for name, lines in [('save.rc', save), ('read.rc', read)]:
        (out/name).write_text('\n'.join(lines)+'\n', encoding='utf-8')
    a = session(image, ['ip/ipconfig -d ether /net/ether0; webfs',
                        'cd /usr/glenda; mkdir w33; cd w33',
                        f'for(i in 7za.exe big data bad save.rc read.rc) hget {url}/$i >$i',
                        'rc save.rc'], out, 'save', 2400, {3: 'W33_SAVE'})
    b = session(image, ['cd /usr/glenda/w33; rc read.rc'], out, 'reopen', 1800, {0: 'W33_DONE'})
    verify(a, b, ref, runtime.decode())


def verify(a, b, ref, runtime):
    def confirm(log, name, sha, count=1):
        pattern = rb'(?m)^([0-9a-f]{64})\s+'+re.escape(name.encode())+rb'$'
        if re.findall(pattern, log) != [sha.encode()]*count:
            raise ValueError(name+' digest')

    for log, count in ((a, 1), (b, 2)):
        if log.splitlines().count(b'CLEAN') != 1:
            raise ValueError('scratch or partial output')
        for name, sha in {APP: EXE, '/amd64/bin/compact-windows': runtime, 'bad': BAD,
                          **ref['inputs']}.items():
            confirm(log, name, sha)
        for name, sha in HASH.items():
            confirm(log, name, sha, count)
    # The two extra --full operations are measured on Windows and the
    # hosted runtime only. All five reboot cases are mandatory here.
    for label in CASES:
        case = ref['cases'][label]
        log = a if label in ('base', 'update') else b
        confirm(log, label+'.out', case['out'])
        if label != 'update':
            confirm(log, label+'.err', case['err'])
        elif case['err'] != digest(b''):
            raise ValueError('unexpected Windows update error')
        code = 2 if label == 'broken' else 0
        status = 'EXIT_broken .*guest exit 2' if code else 'OK_'+label
        if case['exit'] != code or not re.search(fr'(?m)^{status}$'.encode(), log):
            raise ValueError(label+' exit')
    for name, sha in ref['inputs'].items():
        confirm(b, 'restored/'+name, sha)
    mt = re.findall(rb'(?ms)^MT_BEGIN\n(.*?)^MT_END$', a)
    if b'hjfs: sync' not in a or len(mt) != 1:
        raise ValueError('sync or diagnostics')
    print('TOS1-W33 passed large archive update, worker waits, reboot, extraction and rollback.',
          check_workers(mt[0]))


if __name__ == '__main__':
    main(check)
