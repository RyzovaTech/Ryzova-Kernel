# SPDX-License-Identifier: GPL-3.0-only
"""Build, install, reboot and run the W14 pair in a Ryzova terminal."""
import hashlib
import os
from pathlib import Path
import re
import shutil

from windows_w1_tos1_guest import main, session, pe
from compact_windows_w13_vscode import IMAGE, verify
from compact_windows_w14_dll import GRANTS, NAME, OUTPUT, certificate, client, compiled_library, library, patch


def check(image, out, url, runtime):
    files = {'cc.dll': compiled_library(), 'client.exe': client(), NAME: library(), 'stale.exe': client(stale=True),
             'framed.exe': certificate(client()), 'control.exe': pe(bytes.fromhex('31c0 c3')),
             'bad.dll': patch(library(), 0x428, 'I', 0x2060),
             'large.dll': patch(library(), 0x98+56, 'I', 1 << 20)}
    for name, data in files.items():
        (out/name).write_bytes(data)
    names = list(files)
    cases = {
        'NODLL': (f'{GRANTS} -argv client.exe', 'Windows PE admission: unsupported-image'),
        'MASK': (f'-a 7 -g 2:0x60 -dll {NAME} -argv client.exe', 'Windows PE admission: api-policy'),
        'FORWARD': (f'{GRANTS} -dll bad.dll -argv client.exe', 'Windows DLL admission: unsafe-mapping'),
        'MEM': (f'--memory 2 {GRANTS} -dll large.dll -argv client.exe', 'guest memory admission'),
        'STALE': (f'{GRANTS} -dll {NAME} -argv stale.exe', 'guest stopped: memory-fault'),
        'DEFAULT': (f'{GRANTS} -dll {NAME} -argv framed.exe', 'Windows PE admission: unsupported-image'),
    }
    digests = {n: hashlib.sha256(data).hexdigest() for n, data in files.items()}
    if os.environ.get('CW_CODE_EXE'):
        with Path(os.environ['CW_CODE_EXE']).open('rb') as source:
            verify(source, IMAGE)
            with (out/'Code.exe').open('xb') as target:
                shutil.copyfileobj(source, target)
        names.append('Code.exe')
        digests['Code.exe'] = IMAGE[1]
        cases['VSCODE'] = ('-cert-table -argv Code.exe',
                           'Windows PE input: PE headers, sections and certificate exceed 4 MiB')
    sha = 'sha1sum -2 256 '+' '.join(names)
    args = f'--memory 2 {GRANTS} -dll {NAME}'
    script = ['. /rc/lib/ryz-env', 'ryz env windows', sha,
              f'compact-windows {args} -argv client.exe && echo W14_DIRECT']
    for key, (command, _) in cases.items():
        script.append(f'ryz run -stdio {command} || echo W14_{key}')
    script += [f'ryz run -stdio {args} -argv client.exe && echo W14_RUN',
               f'ryz run -stdio {args} -cert-table -argv framed.exe && echo W14_TABLE',
               f'ryz run -stdio --memory 2 {GRANTS} -dll cc.dll -argv client.exe && echo W14_CC',
               'ryz open ./control.exe && echo W14_RECOVERED', sha, 'echo W14_DONE']
    (out/'dll.rc').write_text('\n'.join(script)+'\n', encoding='ascii')
    log = session(image, [
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w14; cd w14',
        f"for(i in {' '.join(names)} dll.rc) hget {url}/$i >$i",
        'rc dll.rc',
    ], out, 'dll', 1500, {3: 'W14_DONE'})
    if not re.search(rb'(?m)^'+runtime+rb'\s+/amd64/bin/compact-windows$', log):
        raise ValueError('runtime changed on reboot')
    for name, digest in digests.items():
        if len(re.findall(rb'(?m)^'+digest.encode()+rb'\s+'+re.escape(name.encode())+rb'$', log)) != 2:
            raise ValueError('input digest mismatch for '+name)
    if (b'CW_NATIVE status=0 executed=1 exited=1 code=0 ' not in log or
            b'CW_OUT '+OUTPUT.hex().encode()+b'\nCW_ERR \n' not in log):
        raise ValueError('direct launch failed')
    for api in ('GetProcAddress', 'FreeLibrary', 'GetModuleHandleA'):
        if f'CW_CALL {api} 2\n'.encode() not in log:
            raise ValueError(api)
    expected = [b'W14_DIRECT']
    for key, (_, error) in cases.items():
        expected.extend([error.encode(), b'W14_'+key.encode()])
    expected += [OUTPUT.rstrip(), b'W14_RUN', OUTPUT.rstrip(), b'W14_TABLE', OUTPUT.rstrip(), b'W14_CC', b'W14_RECOVERED']
    lines = log.splitlines()
    first = lines.index(b'W14_DIRECT')
    if lines[first:first+len(expected)] != expected:
        raise ValueError('unexpected terminal results')
    print(f'W14 passed direct launch, three terminal DLL launches, {len(cases)} refusals and recovery.')


if __name__ == '__main__':
    main(check)
