# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild pc64, reboot and run the unmodified Windows rg.exe via ryz run."""
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from compact_windows_w20_rg import CASES, RG, STDERR, VERSION, digest, verify


def check(image, out, url, runtime):
    with Path(os.environ['CW_RG_EXE']).open('rb') as src:
        verify(src, RG)
        src.seek(0)
        (out/'rg.exe').write_bytes(src.read())
    (out/'plain.exe').write_bytes(pe(bytes.fromhex('31c0 c3')))
    opts = '-scale -cli -b 16777216 -swap private'
    script = ['. /rc/lib/ryz-env', 'ryz env windows', 'sha1sum -2 256 rg.exe',
              f'compact-windows {opts} -argv rg.exe --version && echo RG_DIRECT',
              f'ryz run {opts} -stdin -argv rg.exe -n -F abc - <literal.in && echo RG_TERMINAL']
    files = ['rg.exe', 'plain.exe', 'run.rc', 'overlong']
    (out/'overlong').write_bytes(CASES['limit'][1]+b'!')
    for name, (args, data, _, code) in CASES.items():
        files.append(name+'.in')
        (out/(name+'.in')).write_bytes(data)
        quoted = ' '.join("'" + a.replace("'", "''") + "'" for a in args)
        line = (f'ryz run {opts} -stdin -stdio -argv rg.exe {quoted} '
                f'<{name}.in >{name}.out >[2]{name}.err')
        if code == 0:
            script.append(line + ' && echo OK_'+name)
        else:
            script.extend([line, f'echo EXIT_{name} $status'])
    script.extend(['sha1sum -2 256 *.in *.out *.err',
                   f'ryz run {opts} -stdin -argv rg.exe -n -F abc - <overlong >overflow || echo RG_LIMIT',
                   'sha1sum -2 256 overflow',
                   'ryz run -scale -cli -b 10 -swap private -argv rg.exe --version || echo RG_BUDGET',
                   f'ryz run {opts} -argv rg.exe -F abc - <literal.in || echo RG_DENY',
                   'ryz run -scale -argv rg.exe || echo RG_LEGACY',
                   'if(! test -e private) echo RG_CLEAN',
                   'ryz open ./plain.exe && echo RG_RECOVER', 'sha1sum -2 256 rg.exe', 'echo RG_DONE'])
    (out/'run.rc').write_text('\n'.join(script)+'\n', encoding='utf-8')
    names = ' '.join(files)
    log = session(image, [
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir rg; cd rg',
        f'for(i in {names}) hget {url}/$i >$i',
        'rc run.rc'], out, 'rg', 1500, {3:'RG_DONE'})
    if not re.search(rb'(?m)^'+runtime+rb'\s+/amd64/bin/compact-windows$', log):
        raise ValueError('runtime changed after reboot')
    if len(re.findall(rb'(?m)^'+RG[1].encode()+rb'\s+rg\.exe$', log)) != 2:
        raise ValueError('guest image digest changed')
    for marker in (VERSION+b'\n', b'RG_DIRECT\n', b'1:abc\n3:abc\nRG_TERMINAL\n',
                   b'RG_CLEAN\nRG_RECOVER\n'):
        if marker not in log:
            raise ValueError(marker)
    if not re.search(rb'CW_CLI callbacks=1 heap_peak=[1-9]\d* stdin=12 stdout=12 stderr=0\n'
                     rb'CW_SCALE status=ok steps=\d+ code=0 imports=129 bound=0 peak=64 faults=\d+ '
                     rb'sparse=\d+ spills=[1-9]\d* restored=[1-9]\d* .*?\n1:abc\n3:abc\nRG_TERMINAL\n', log):
        raise ValueError('missing paging or I/O receipt')
    for name, (_, data, expected, code) in CASES.items():
        marker = (f'EXIT_{name} .*guest exit {code}'.encode() if code else b'OK_'+name.encode())
        if not re.search(rb'(?m)^'+marker+rb'$', log):
            raise ValueError(name+' exit')
        for suffix, buf in [('in',data), ('out',expected), ('err',STDERR.get(name,b''))]:
            target = re.escape((name+'.'+suffix).encode())
            if not re.search(rb'(?m)^'+digest(buf).encode()+rb'\s+'+target+rb'$', log):
                raise ValueError(name+'.'+suffix+' digest')
    if not re.search(rb'(?m)^'+digest(b'').encode()+rb'\s+overflow$', log):
        raise ValueError('partial output on overlong input')
    if not re.search(rb'stdin=65536 .*?\nCW_SCALE status=bounds steps=\d+ .*\nRG_LIMIT\n', log):
        raise ValueError('overlong input')
    for label, status, steps in [('BUDGET','instruction-budget','10'), ('DENY','api-policy','[1-9][0-9]*'),
                                 ('LEGACY','unsupported-image','0')]:
        if not re.search(fr'CW_SCALE status={status} steps={steps} .*\nRG_{label}\n'.encode(),log):
            raise ValueError(label)
    print('TOS1-W20 passed pc64 direct, terminal,', len(CASES),
          'stream comparisons, four refusals, cleanup and recovery.')


if __name__ == '__main__':
    main(check)
