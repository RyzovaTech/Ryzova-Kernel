# SPDX-License-Identifier: GPL-3.0-only
"""Build, install and reboot pc64, then test startup imports in a terminal."""
import hashlib
import re

from windows_w1_tos1_guest import main, session, pe
from compact_windows_w14_dll import NAME, certificate, patch
from compact_windows_w15_link import GRANTS, OUTPUT, SECOND, compiled, files


def check(image, out, url, runtime):
    inputs = files()
    inputs['gcc.exe'], inputs['gcc.dll'] = compiled()
    inputs['framed.exe'] = certificate(inputs['client.exe'])
    inputs['control.exe'] = pe(bytes.fromhex('31c0 c3'))
    inputs['clash.dll'] = patch(inputs[SECOND], 0xb0, 'Q', 0x100000000)
    inputs['large.dll'] = patch(inputs[SECOND], 0x98+56, 'I', 1 << 20)
    for name, data in inputs.items():
        (out/name).write_bytes(data)
    names = ' '.join(inputs)
    sha = 'sha1sum -2 256 '+names
    args = f'--memory 2 {GRANTS} -link {NAME} -link {SECOND}'
    strict = '-link requires strict -argv without -dll, -batch or -G'
    rejected = 'Windows PE admission: unsupported-image'
    cases = {
        'DEFAULT': (f'{GRANTS} -argv client.exe', rejected),
        'MISSING': (f'{GRANTS} -link {NAME} -argv client.exe', rejected),
        'MASK': (f'-a 7 -link {NAME} -link {SECOND} -argv client.exe', 'Windows PE admission: api-policy'),
        'OVERLAP': (f'{GRANTS} -link {NAME} -link clash.dll -argv client.exe', 'Windows PE admission: unsafe-mapping'),
        'MEM': (f'--memory 2 {GRANTS} -link {NAME} -link large.dll -argv client.exe', 'guest memory admission'),
        'MIX': (f'{args} -dll {NAME} -argv client.exe', strict),
        'TRACE': (f'{args} -P trace -argv client.exe', strict),
        'LIMIT': (('-link a '*5)+'-argv client.exe', 'expected up to four -link sources'),
        'CERT': (f'{args} -argv framed.exe', rejected),
    }
    script = ['. /rc/lib/ryz-env', 'ryz env windows', sha,
              'compact-windows -a 0 -link gcc.dll -argv gcc.exe && echo W15_GCC',
              f'compact-windows {args} -argv client.exe && echo W15_DIRECT']
    for key, (command, _) in cases.items():
        script.append(f'ryz run -stdio {command} || echo W15_{key}')
    script += [f'ryz run -stdio {args} -argv client.exe && echo W15_RUN',
               f'ryz run -stdio {args} -cert-table -argv framed.exe && echo W15_TABLE',
               'ryz open ./control.exe && echo W15_RECOVERED', sha, 'echo W15_DONE']
    (out/'link.rc').write_text('\n'.join(script)+'\n', encoding='ascii')
    log = session(image, [
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir w15; cd w15',
        f"for(i in {names} link.rc) hget {url}/$i >$i",
        'rc link.rc',
    ], out, 'link', 1500, {3: 'W15_DONE'})
    if not re.search(rb'(?m)^'+runtime+rb'\s+/amd64/bin/compact-windows$', log):
        raise ValueError('runtime changed on reboot')
    for name, data in inputs.items():
        digest = hashlib.sha256(data).hexdigest().encode()
        if len(re.findall(rb'(?m)^'+digest+rb'\s+'+re.escape(name.encode())+rb'$', log)) != 2:
            raise ValueError('input digest mismatch for '+name)
    gcc, direct = log.split(b'W15_GCC\n')
    if (b'CW_NATIVE status=0 executed=1 exited=1 code=102 ' not in gcc or
            b'CW_LINK modules=1 bytes=12288\n' not in gcc):
        raise ValueError('compiled EXE and DLL failed')
    if (b'CW_NATIVE status=0 executed=1 exited=1 code=0 ' not in direct or
            b'CW_OUT '+OUTPUT.hex().encode()+b'\nCW_ERR \n' not in direct or
            b'CW_LINK modules=2 bytes=24576\n' not in direct):
        raise ValueError('direct launch failed')
    expected = [b'W15_DIRECT']
    for key, (_, error) in cases.items():
        expected.extend([error.encode(), b'W15_'+key.encode()])
    expected += [OUTPUT.rstrip(), b'W15_RUN', OUTPUT.rstrip(), b'W15_TABLE', b'W15_RECOVERED']
    lines = direct.splitlines()
    first = lines.index(b'W15_DIRECT')
    if lines[first:first+len(expected)] != expected:
        raise ValueError('unexpected terminal results')
    print(f'W15 passed two direct launches, two terminal launches, {len(cases)} refusals and recovery.')


if __name__ == '__main__':
    main(check)
