# SPDX-License-Identifier: GPL-3.0-only
"""Build the portable C include for the isolated pc64 source archive, and replay W14-W19."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'ryzova-foundations/compact-win-scale'
DEST = ROOT/'ryzova/compat/windows/scale_foundations.h'


def module(n, suffix):
    path, = (SOURCE/f'w{n}').glob('ryz_*.'+suffix)
    return path.read_text(encoding='utf-8')


def part(text, start, stop=None):
    pos = text.index(start)
    return text[pos:text.index(stop, pos) if stop else None].strip()+'\n'


def portable():
    # The native archive contains only Compact Windows, not the web server or
    # host tests. Select source sections by unique boundaries, never line number.
    output = ['''/* SPDX-License-Identifier: GPL-3.0-only */
/* Generated from ryzova-foundations/compact-win-scale for the isolated pc64 build.
 * Regenerate with python3 scripts/compact_windows_foundations.py --generate.
 * Platform declarations and guest bindings are supplied by scale.c. */''']
    # W6, W7 and the terminal developer loop ship only the Windows
    # directory. Inline the exact K10 dependency of W14 here too. The
    # generated-source equality check detects drift in either Core header.
    headers = ROOT/'sys/src/cmd/ryzwork'
    reader = (headers/'k10read.h').read_text(encoding='utf-8')
    imports = (headers/'k10pe.h').read_text(encoding='utf-8')
    dependency = '#include "k10read.h"'
    if imports.count(dependency) != 1:
        raise ValueError('review K10 PE dependency layout')
    output.extend(['/* Shared K10 PE reader */', imports.replace(dependency, reader.rstrip()).strip()])
    for n in range(14, 19):
        h, c = module(n,'h'), module(n,'c')
        h = h.split('#ifdef __cplusplus\nextern "C" {\n#endif\n')[1].split('#ifdef __cplusplus')[0]
        h = re.sub(r'^_Static_assert.*$', '', h, flags=re.M)
        c = c[c.rindex('#include'):].split('\n', 1)[1]
        if n == 16:
            # Keep the real layouts and TLS implementation. Neither host
            # executable mappings nor POSIX shim addresses enter this build.
            h = part(h, '#define RYZ_W16_TLS_SLOTS', 'ryz_w16_env_t *ryz_w16_create')
            c = part(c, 'typedef struct loaded_mod', '/* Sample registered') + part(
                c, 'uint32_t ryz_w16_tls_alloc', 'static int verify_rx_only_mapping')
        if n == 17:
            # Private anonymous pipes. No pthread, mmap or inherited handles.
            h = part(h, '#define RYZ_W17_MAX_HANDLES', 'typedef struct ryz_w17_event')
            h += 'int ryz_w17_close_handle(ryz_w17_table_t *, uint32_t);\n'
            c = (part(c, 'static ryz_w17_handle_t *lookup', 'int ryz_w17_create_shm') +
                 part(c, 'int ryz_w17_close_handle(', '    if (s->kind == RYZ_W17_HKIND_SHM') +
                 part(c[c.index('int ryz_w17_close_handle('):], '    memset(s, 0,', 'int ryz_w17_create_event'))
        output.extend([f'/* W{n} */',h.strip(),c.strip()])
    return '\n\n'.join(output)+'\n'


def replay():
    # Older tests use constant /tmp names. Isolate them without changing the checkout.
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        # Mirror W14's relative includes without modifying the shared Core sources.
        headers = Path('sys/src/cmd/ryzwork')
        (out/headers).mkdir(parents=True)
        for header in ('k10pe.h', 'k10read.h'):
            shutil.copyfile(ROOT/headers/header, out/headers/header)
        src = out/'ryzova-foundations/compact-win-scale'
        shutil.copytree(SOURCE, src)
        for n, count in enumerate([9, 6, 6, 4, 5], 14):
            folder = src/f'w{n}'
            test, = folder.glob('test*.c')
            test.write_text(test.read_text().replace('/tmp/ryz_', './ryz_'))
            exe = out/f'test{n}'
            subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O1','-g','-no-pie','-pthread',
                            '-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-sanitize-recover=all',
                            *sorted(folder.glob('*.c')),'-o',exe], check=True)
            result = subprocess.check_output([exe], cwd=out, timeout=60, text=True)
            report = json.loads(result)
            if (report['status'],report['tests_passed'],report['tests_total']) != ('PASS',count,count):
                raise ValueError(report)
            (out/f'results_w{n}.json').write_text(result)
            print(f'W{n} passed {count}/{count}', flush=True)
        print(subprocess.check_output(['python3',src/'w19/w19_qualification_gate.py', '--evidence', out], cwd=out, text=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate',action='store_true')
    parser.add_argument('--replay',action='store_true')
    args = parser.parse_args()
    code = portable()
    if args.generate:
        DEST.write_text(code)
    elif code != DEST.read_text():
        raise SystemExit('Stale pc64 sources. Review the foundations and regenerate.')
    if args.replay:
        replay()
