# SPDX-License-Identifier: GPL-3.0-only
"""Build pc64, commit SQLite pages, reboot, restore and compare with Windows sqldiff."""
from dataclasses import replace
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, pe, session
from windows_w21_tos1_guest import quote
from compact_windows_w31_sqlite import CASES, DATABASES, TOOLS, digest, options, receipt, unpack


def check(image, out, url, runtime):
    ref = json.loads(Path(os.environ['CW_W31_REFERENCE']).read_text())
    if ref != receipt():
        raise ValueError('wrong revision, Windows tools, cases or results')
    unpack(Path(os.environ['CW_W31_ARCHIVE']), out)
    plain = pe(bytes.fromhex('31c0 c3'))
    (out/'plain.exe').write_bytes(plain)
    (out/'commands.sql').write_bytes(CASES['csv'].stdin)
    names = ' '.join([*TOOLS, 'plain.exe', 'commands.sql'])
    hashes = 'sha1sum -2 256 /amd64/bin/compact-windows '+names
    init = ['. /rc/lib/ryz-env', 'ryz env windows', hashes]

    def run(case, direct=False):
        command = 'compact-windows' if direct else 'ryz run'
        return command+' -scale '+' '.join(map(quote, options(case, direct)))

    def commands(labels):
        lines = []
        for label in labels:
            case = CASES[label]
            redirect = ' <commands.sql' if case.stdin else ''
            line = run(case)+redirect+f' >{label}.out >[2]{label}.err'
            lines.append(line+('' if case.code else f' && echo OK_{label}'))
            if case.code:
                lines.append(f'echo EXIT_{label} $status')
            lines.append(f'sha1sum -2 256 {label}.out {label}.err')
        return lines

    before = ['memory', 'create', 'failure']
    after = ['query', 'csv', 'copy', 'identical', 'restore', 'changed']
    save = init+[run(replace(CASES['create'], dest='probe'), True)+' && echo DIRECT_OK']
    save += commands(before)+[
        'sha1sum -2 256 probe/db.sqlite ledger/db.sqlite',
        'if(! test -e private && ! test -e reject && ! test -e ledger/journal) echo CLEAN',
        'echo sync >>/srv/hjfs.cmd; sleep 5', 'echo W31_SAVE']
    read = init+['sha1sum -2 256 ledger/db.sqlite']+commands(after)+[
        'sha1sum -2 256 ledger/db.sqlite backup/db.sqlite edited/db.sqlite',
        'if(! test -e private && ! test -e reject && ! test -e backup/journal && ! test -e edited/journal) echo CLEAN',
        'ryz open ./plain.exe && echo RECOVER_OK', 'echo W31_DONE']
    for name, lines in [('save.rc', save), ('read.rc', read)]:
        (out/name).write_text('\n'.join(lines)+'\n', encoding='utf-8')
    a = session(image, ['ip/ipconfig -d ether /net/ether0; webfs',
                        'cd /usr/glenda; mkdir w31; cd w31',
                        f'for(i in {names} save.rc read.rc) hget {url}/$i >$i',
                        'rc save.rc'], out, 'save', 1100, {3: 'W31_SAVE'})
    b = session(image, ['cd /usr/glenda/w31; rc read.rc'], out, 'reopen', 1200, {0: 'W31_DONE'})

    def confirm(log, name, sha, count=1):
        pattern = rb'(?m)^'+sha.encode()+rb'\s+'+re.escape(name.encode())+rb'$'
        if len(re.findall(pattern, log)) != count:
            raise ValueError(name+' digest')

    for log, labels, marker in [(a, before, b'DIRECT_OK'), (b, after, b'RECOVER_OK')]:
        if any(log.splitlines().count(m) != 1 for m in (marker, b'CLEAN')):
            raise ValueError(marker)
        confirm(log, '/amd64/bin/compact-windows', runtime.decode())
        confirm(log, 'plain.exe', digest(plain))
        confirm(log, 'commands.sql', ref['cases']['csv']['stdin'])
        for name, sha in TOOLS.items():
            confirm(log, name, sha)
        for label in labels:
            case = ref['cases'][label]
            confirm(log, label+'.out', case['out'])
            confirm(log, label+'.err', case['err'])
            status = f"EXIT_{label} .*guest exit {case['exit']}" if case['exit'] else 'OK_'+label
            if not re.search(fr'(?m)^{status}$'.encode(), log):
                raise ValueError(label+' exit')
    if (b'CW_RANGES locks=17 unlocks=17 reads=19 writes=14\n' not in a or
            b'CW_SCALE status=ok ' not in a or b'hjfs: sync' not in a or
            b'delete\n3|500\nok\n' not in a):
        raise ValueError('guest SQL, journal I/O, locks or sync')
    confirm(a, 'probe/db.sqlite', DATABASES['ledger'])
    confirm(a, 'ledger/db.sqlite', DATABASES['ledger'])
    for name, sha in DATABASES.items():
        confirm(b, name+'/db.sqlite', sha, 2 if name == 'ledger' else 1)
    print('TOS1-W31 passed SQLite transactions, constraint failure, reboot, indexed JSON query,',
          'backup, restore, sqldiff comparisons and terminal recovery.')


if __name__ == '__main__':
    main(check)
