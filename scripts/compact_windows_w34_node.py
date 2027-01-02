# SPDX-License-Identifier: GPL-3.0-only
"""Exercise unmodified Windows x64 Node on Windows or the paged Ryzova CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

# win-x64/node.exe in each release's SHASUMS256.txt. Never invoke an unpinned PE.
RELEASES = {
    '22.14.0': (83344536, '33b1bc1a8aca11fd5a4f2699e51019c63c0af30cf437701d07af69be7706771b'),
    '12.22.12': (30274696, 'b014e4ec5ca810b2fb54cdbf6ab8d6acc488285c98469606efb8b412472bec2a'),
}
VERSION = '22.14.0'
URL = f'https://nodejs.org/dist/v{VERSION}/win-x64/node.exe'
OPTIONS = '-cli -mt -a 0x8fffffff -A 7 -b 16777216 -swap private'.split()
JS_OPTIONS = ('-cli -mt -a 0x8fffffff -A 7 -large -disk-stdio -b 268435456 '
              '-swap private -input-file app.js app.js').split()
JS_FLAGS = ['--jitless', '--no-expose-wasm']
SCRIPT = b'console.log(6*7)\n'
CASES = {
    'version': (['--version'], 0),
    'short': (['-v'], 0),
    'quiet': (['--no-warnings', '--version'], 0),
    'heap': (['--max-old-space-size=64', '--version'], 0),
    'complete': (['--completion-bash'], 0),
    'unknown': (['--ryzova-invalid-option'], 9),
    'missing': (['--eval'], 9),
    'conflict': (['--check', '--eval', '42'], 9),
    'flags': (['--v8-options'], 0),
}


MODULES = {
    'work.js': b"""'use strict';
const fs = require('fs');
const sum = require('./sum.js');
const input = JSON.parse(fs.readFileSync('data.json', 'utf8'));
const name = process.argv[2];
const text = Buffer.from(input.label, 'utf8').toString('utf8');
Promise.resolve(input.values.map(n => n * n))
  .then(values => console.log(JSON.stringify({name, text, answer: sum(values)})));
""",
    'sum.js': b'module.exports = values => values.reduce((a, b) => a + b, 0);\n',
    'data.json': '{"label":"සිංහල","values":[2,3,5,2]}\n'.encode(),
}

# Use UTF-8 and compute the expected bytes independently of Node.
JS = {
    'modules': (['work.js', 'Ryzova'], 0,
                '{"name":"Ryzova","text":"සිංහල","answer":42}\n'.encode(), b''),
    'events': (['-e', "const order=[];process.nextTick(()=>order.push('nextTick'));"
                "Promise.resolve().then(()=>order.push('promise'));"
                "setImmediate(()=>console.log(order.join(',')))"], 0, b'nextTick,promise\n', b''),
    'denied': (['-e', "try { console.log(require('fs').readFileSync('private.txt','utf8')) } "
                "catch (e) { console.log(e.code) }"], 0, b'ENOENT\n', b''),
    'math': (['-p', '6*7'], 0, b'42\n', b''),
    'array': (['-p', "JSON.stringify({platform:process.platform,arch:process.arch,"
               "total:[1,2,3,4].map(x=>x*x).reduce((a,b)=>a+b),"
               "text:Buffer.from('සිංහල').toString('hex')})"], 0,
              b'{"platform":"win32","arch":"x64","total":30,"text":"' +
              'සිංහල'.encode().hex().encode()+b'"}\n', b''),
    'read': (['-p', "require('fs').readFileSync('app.js','utf8').trim()"], 0, SCRIPT, b''),
    'exit': (['-e', "console.error('code',17);process.exitCode=17"], 17, b'', b'code 17\n'),
    'script': (['app.js'], 0, b'42\n', b''),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(source, target, version=VERSION):
    size, sha = RELEASES[version]
    with source.open('rb') as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise ValueError('unexpected node.exe size')
        data = stream.read(size+1)
    if len(data) != size or digest(data) != sha:
        raise ValueError('unexpected node.exe digest')
    with target.open('xb') as out:
        out.write(data)


def record(name, code, out, err, version):
    if code != CASES[name][1] or bool(err) != bool(code) or bool(out) == bool(code):
        raise ValueError((name, code, out[:100], err[:300]))
    case = dict(exit=code, stdout=digest(out), stderr=digest(err), size=len(out))
    if code:
        reason = {'unknown': b'bad option', 'missing': b'requires an argument',
                  'conflict': b'not both'}[name]
        if reason not in err:
            raise ValueError(err)
    elif name == 'flags':
        # CPU features and default values can vary by machine. Compare the
        # complete ordered flag names with Windows, plus all bytes on pc64.
        flags = re.findall(rb'^  (--[\w-]+) \(', out, re.M)
        if len(flags) < 400 or b'--jitless' not in flags or b'--expose-gc' not in flags:
            raise ValueError('incomplete V8 help')
        case.update(flags=len(flags), names=digest(b'\n'.join(flags)))
    elif name == 'complete':
        if not out.startswith(b'_node_complete()') or b'--version' not in out or len(out) < 2000:
            raise ValueError('incomplete shell options')
    elif out != f'v{version}\r\n'.encode():
        raise ValueError(out)
    return case


def compare(hosted, native):
    for key in ('source', 'version', 'sha256'):
        if hosted[key] != native[key]:
            raise ValueError(key+' mismatch')
    if native['platform'] != 'windows-x64' or set(native['cases']) != set(CASES):
        raise ValueError('incomplete Windows control')
    expected = set(JS) if hosted['version'] == VERSION else set()
    if set(hosted['javascript']) != expected or hosted['javascript'] != native['javascript']:
        raise ValueError('JavaScript comparison mismatch')
    for name in CASES:
        left, right = hosted['cases'][name], native['cases'][name]
        keys = ('exit', 'stderr', 'names', 'flags') if name == 'flags' else left.keys()
        if any(left[k] != right[k] for k in keys):
            raise ValueError((name, left, right))


def run(exe, version, native, work):
    node = work/'node.exe'
    stage(exe, node, version)
    env = None
    if native:
        if os.name != 'nt' or platform.machine().lower() != 'amd64':
            raise ValueError('Windows x64 control required')
        env = {k: v for k, v in os.environ.items() if k.upper() in
               ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PATH', 'COMSPEC')}
        command = []
    else:
        from compact_windows_w20_rg import build
        build(work/'scale')
        command = [work/'scale', *OPTIONS, '-stdio', '-argv']
    cases = {}
    for label, (args, _) in CASES.items():
        p = subprocess.run([*command, 'node.exe', *args], executable=str(node) if native else None,
                           cwd=work, env=env, input=b'', capture_output=True, timeout=180)
        cases[label] = record(label, p.returncode, p.stdout, p.stderr, version)
        if (work/'private').exists():
            raise ValueError('leaked paging file')
    javascript = {}
    if version == VERSION:
        sources = {'app.js': SCRIPT, **MODULES}
        for filename, content in sources.items():
            (work/filename).write_bytes(content)
        if not native:
            # This file exists beside the PE but the launcher never grants it.
            (work/'private.txt').write_bytes(b'host-only sentinel')
        for label, (args, code, out, err) in JS.items():
            options = list(JS_OPTIONS)
            if label == 'modules':
                for name in MODULES:
                    options.extend(['-input-file', name, name])
            command = [] if native else [work/'scale', *options, '-stdio', '-argv']
            p = subprocess.run([*command, 'node.exe', *JS_FLAGS, *args],
                               executable=str(node) if native else None, cwd=work, env=env,
                               input=b'', capture_output=True, timeout=600)
            if (p.returncode, p.stdout, p.stderr) != (code, out, err):
                raise ValueError((label, p.returncode, p.stdout[:200], p.stderr[:400]))
            if (work/'private').exists() or any((work/f).read_bytes() != b for f, b in sources.items()):
                raise ValueError('scratch leak or changed input')
            javascript[label] = dict(exit=code, stdout=digest(p.stdout), stderr=digest(p.stderr))
    if digest(node.read_bytes()) != RELEASES[version][1]:
        raise ValueError('modified executable')
    return dict(source=os.environ.get('GITHUB_SHA'), version=version, sha256=RELEASES[version][1],
                platform='windows-x64' if native else 'hosted', cases=cases, javascript=javascript)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--version', choices=RELEASES, default=VERSION)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--windows', action='store_true')
    mode.add_argument('--reference', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        result = run(args.exe, args.version, args.windows, Path(folder).resolve())
        if args.reference:
            compare(result, json.loads(args.reference.read_bytes()))
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
