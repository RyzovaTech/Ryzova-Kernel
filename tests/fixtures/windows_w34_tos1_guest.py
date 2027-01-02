# SPDX-License-Identifier: GPL-3.0-only
"""Build and boot pc64, then check stock Node against the hosted receipt."""
import json
import os
from pathlib import Path
import re

from windows_w1_tos1_guest import main, session, pe
from compact_windows_w34_node import (CASES, OPTIONS, RELEASES, VERSION, digest, stage,
                                      JS_OPTIONS, JS_FLAGS, SCRIPT)


def check(image, out, url, runtime):
    ref = json.loads(Path(os.environ['CW_W34_REFERENCE']).read_bytes())
    sha = RELEASES[VERSION][1]
    if (ref['platform'] != 'hosted' or ref['version'] != VERSION or ref['sha256'] != sha or
            ref['source'] != os.environ.get('GITHUB_SHA') or set(ref['cases']) != set(CASES)):
        raise ValueError('wrong W34 reference')
    stage(Path(os.environ['CW_W34_EXE']), out/'node.exe')
    (out/'plain.exe').write_bytes(pe(bytes.fromhex('31c0 c3')))
    (out/'app.js').write_bytes(SCRIPT)
    js = 'ryz run -scale '+' '.join(JS_OPTIONS+['-argv', 'node.exe']+JS_FLAGS)
    opts = '-scale '+' '.join(OPTIONS)
    script = ['. /rc/lib/ryz-env', 'ryz env windows', 'sha1sum -2 256 node.exe',
              f'ryz run {opts} -argv node.exe --version && echo NODE_DIRECT']
    for label, (args, code) in CASES.items():
        line = (f'ryz run {opts} -stdio -argv node.exe ' + " ".join("'"+arg+"'" for arg in args) +
                f' >{label}.out >[2]{label}.err')
        script.extend([line, f'echo EXIT_{label} $status'] if code else [line+' && echo OK_'+label])
    script.extend(['sha1sum -2 256 *.out *.err',
                   js+" -p '6*7' >math.out && echo NODE_MATH",
                   'cat math.out', 'sha1sum -2 256 math.out app.js',
                   'ryz run -scale -cli -b 10 -swap private -argv node.exe --version >overflow || echo NODE_LIMIT',
                   'sha1sum -2 256 overflow',
                   'if(! test -e private) echo NODE_CLEAN',
                   'ryz open ./plain.exe && echo NODE_RECOVER', 'sha1sum -2 256 node.exe', 'echo NODE_DONE'])
    (out/'run.rc').write_text('\n'.join(script)+'\n', encoding='ascii')
    log = session(image, [
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir node; cd node',
        f'for(i in node.exe app.js plain.exe run.rc) hget {url}/$i >$i',
        'rc run.rc'], out, 'node', 5400, {3: 'NODE_DONE'})
    if not re.search(rb'(?m)^'+runtime+rb'\s+/amd64/bin/compact-windows$', log):
        raise ValueError('runtime changed on reboot')
    if len(re.findall(rb'(?m)^'+sha.encode()+rb'\s+node\.exe$', log)) != 2:
        raise ValueError('wrong executable before or after execution')
    if not re.search(rb'CW_CLI callbacks=2 heap_peak=[1-9]\d* stdin=0 stdout=10 stderr=0\n'
                     rb'CW_SCALE status=ok steps=\d+ code=0 imports=421 bound=0 peak=64 faults=\d+ '
                     rb'sparse=\d+ spills=[1-9]\d* restored=[1-9]\d* .*?\n' +
                     re.escape(f'v{VERSION}\nNODE_DIRECT\n'.encode()), log):
        raise ValueError('missing TLS, paging or version receipt')
    if not re.search(rb'CW_THREADS started=5 returned=5 joins=5 live=0\n'
                     rb'CW_MT workers=5 steps=[1-9]\d* .*?min_steps=[1-9]\d* .*?\n'
                     rb'CW_FILES .*?\nCW_CRT .*?\nCW_CLI callbacks=2 heap_peak=\d+ stdin=0 stdout=3 stderr=0\n'
                     rb'CW_SCALE status=ok steps=\d+ code=0 imports=421 .*?\nNODE_MATH\n42\n', log):
        raise ValueError('incomplete JavaScript execution or worker shutdown')
    for name, data in [('math.out', b'42\n'), ('app.js', SCRIPT)]:
        if not re.search(rb'(?m)^'+digest(data).encode()+rb'\s+'+re.escape(name.encode())+rb'$', log):
            raise ValueError(name+' digest')
    for label, (_, code) in CASES.items():
        case = ref['cases'][label]
        marker = f'EXIT_{label} .*guest exit {code}' if code else 'OK_'+label
        if case['exit'] != code or not re.search(fr'(?m)^{marker}$'.encode(), log):
            raise ValueError(label+' exit')
        for suffix, key in [('out', 'stdout'), ('err', 'stderr')]:
            target = re.escape((label+'.'+suffix).encode())
            if not re.search(rb'(?m)^'+case[key].encode()+rb'\s+'+target+rb'$', log):
                raise ValueError(label+' '+key)
    if not re.search(rb'CW_SCALE status=instruction-budget steps=10 .*\nNODE_LIMIT\n' +
                     digest(b'').encode()+rb'\s+overflow\nNODE_CLEAN\nNODE_RECOVER\n', log):
        raise ValueError('budget, cleanup or recovery')
    print('TOS1-W34 passed pc64 Windows node.exe', VERSION, len(CASES),
          'CLI comparisons, V8 arithmetic, five joined workers, budget refusal, cleanup and recovery.')


if __name__ == '__main__':
    main(check)
