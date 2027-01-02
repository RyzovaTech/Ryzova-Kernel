# SPDX-License-Identifier: GPL-3.0-only
"""Create, update, test and extract an archive with stock Windows x64 7za."""
import argparse
import json
import os
from pathlib import Path
import platform
import sys
import shutil
import subprocess
import tempfile

from compact_windows_w32_7za import APP, EXE, PACKAGE, digest, extractor, unpack

BIG = 'sample.bin'
EXTRA = 'සිංහල text.bin'
BASE = 'archive.7z'
MIXED = 'mixed.7z'
INPUTS = {BIG: ('big', bytes(range(256))*32768), EXTRA: ('data', bytes(range(256))*8192)}
HASH = {BASE: '17da5866c140b2ae936ef44431048f77b0ff8a4d99821db3ab0c74b790a905ba',
        MIXED: '7a8c95c81f041889b3964c898c4e4cbafeec54cc97797c9dfb37ce9bc73e2813'}
BAD = '2062daa174358a32036597ad797cbb46918c9174d526381a14483c4bbbebcc4b'
COMMON = ['-mmt=2', '-bd', '-y', '-sccUTF-8']
CASES = {
    'base': ['a', '-t7z', '-mx=0', '-mtm=off', *COMMON, BASE, BIG],
    'update': ['u', '-t7z', '-mx=5', '-md=64k', '-mtm=off', *COMMON,
               '-u-', '-up1q1r2x1y2z1w2!'+MIXED, BASE, EXTRA],
    'test': ['t', *COMMON, MIXED],
    'extract': ['x', *COMMON, MIXED],
    'broken': ['x', *COMMON, MIXED],
}


def options(label):
    args = ['-cli', '-large', '-mt', '-b', '268435456', '-swap', 'private', '-workdir', 'work']
    if label == 'base':
        args += ['-map-file', 'work/'+BIG, 'big', '-output-file', 'work/'+BASE, BASE]
    elif label == 'update':
        args += ['-map-file', 'work/'+BASE, BASE, '-map-file', 'work/'+EXTRA, 'data',
                 '-output-file', 'work/'+MIXED, MIXED]
    else:
        args += ['-map-file', 'work/'+MIXED, 'bad' if label == 'broken' else MIXED]
        if label != 'test':
            args += ['-output-dir', 'reject' if label == 'broken' else 'restored']
            for name, (alias, _) in INPUTS.items():
                args += ['-output-file', 'work/'+name, alias]
    # Leave runtime telemetry on for the multi-worker operation only.
    if label != 'update':
        args += ['-stdio']
    return args+['-argv', APP]+CASES[label]


def corrupt(archive):
    if digest(archive) != HASH[MIXED]:
        raise ValueError('unexpected archive')
    # Corrupt the LZMA2 stream after the first, independently stored block.
    bad = bytearray(archive)
    bad[32+len(INPUTS[BIG][1])+614-9] ^= 4
    if digest(bad) != BAD:
        raise ValueError('wrong corruption offset')
    return bytes(bad)


def check_workers(log):
    fields = {}
    for line in log.decode('ascii').splitlines():
        parts = line.split()
        if not parts or parts[0] not in ('CW_MT', 'CW_THREADS', 'CW_MAP', 'CW_FILES', 'CW_CRT',
                                         'CW_CLI', 'CW_SCALE', 'CW_OUTPUT') or parts[0] in fields:
            raise ValueError('unexpected worker diagnostics', line[:120])
        fields[parts[0]] = dict(item.split('=', 1) for item in parts[1:])
    if fields['CW_THREADS'] != dict(started='2', returned='2', joins='2', live='0'):
        raise ValueError('worker lifecycle', fields)
    mt = {k: int(v) for k, v in fields['CW_MT'].items()}
    if (mt['workers'] != 2 or mt['min_steps'] < 1000 or mt['switches'] < 4 or
            mt['waits'] == 0 or mt['waits'] != mt['wakes'] or not mt['events'] or
            not mt['semaphores'] or mt['open'] or fields['CW_CRT']['vm_live'] != '0' or
            fields['CW_SCALE']['status'] != 'ok' or fields['CW_OUTPUT']['published'] != '1'):
        raise ValueError('worker progress, cleanup or publication', fields)
    return mt


def verify(path):
    if digest(path.read_bytes()) != HASH[path.name]:
        raise ValueError('archive mismatch', path.name, digest(path.read_bytes()))
    for name, (_, data) in INPUTS.items():
        if path.name == BASE and name == EXTRA:
            continue
        p = subprocess.run([extractor(), 'e', '-so', path, name], capture_output=True,
                           check=True, timeout=120)
        if p.stdout != data:
            raise ValueError('independent decode', name)


def receipt(records):
    return dict(source=os.environ.get('GITHUB_SHA'), package=PACKAGE, executable=EXE,
                inputs={alias: digest(data) for alias, data in INPUTS.values()},
                archives=HASH, damaged=BAD, cases=records)


def compare(root, native):
    if native:
        import ctypes
        if os.name != 'nt' or platform.machine().lower() != 'amd64':
            raise ValueError('native Windows x64 required')
    else:
        from compact_windows_w20_rg import build
        build(root/'scale')
    for name, (alias, data) in INPUTS.items():
        path = root/(name if native else alias)
        path.write_bytes(data)
        if native:
            if not ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80):
                raise ctypes.WinError()
            os.utime(path, (0, 0))
    records = {}
    for label, args in CASES.items():
        cwd = root
        if native and label in ('extract', 'broken'):
            cwd = root/label
            cwd.mkdir()
            shutil.copyfile(root/('bad' if label == 'broken' else MIXED), cwd/MIXED)
        cmd = [root/APP, *args] if native else [root/'scale', *options(label)]
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, input=b'', timeout=900)
        err = p.stderr
        if label == 'update' and not native and p.returncode == 0:
            print('Guest scheduling', check_workers(err), file=sys.stderr)
            err = b''
        if label == 'broken':
            if p.returncode != 2 or b'Data Error' not in err:
                raise ValueError(label, p.returncode, err[:512])
        elif p.returncode or err or b'Everything is Ok' not in p.stdout:
            raise ValueError(label, p.returncode, err[:512], p.stdout[-250:])
        if label == 'base':
            verify(root/BASE)
        if label == 'update':
            verify(root/MIXED)
            (root/'bad').write_bytes(corrupt((root/MIXED).read_bytes()))
        if label == 'extract':
            target = cwd if native else root/'restored'
            names = {MIXED} if native else set()
            for name, (alias, data) in INPUTS.items():
                member = name if native else alias
                names.add(member)
                if (target/member).read_bytes() != data:
                    raise ValueError('wrong extracted bytes', member)
            if {p.name for p in target.iterdir()} != names:
                raise ValueError('unexpected extracted file')
        if not native and ((root/'private').exists() or (root/'reject').exists()):
            raise ValueError('scratch or partial publication', label)
        records[label] = dict(exit=p.returncode, out=digest(p.stdout), err=digest(err))
    for name, sha in {APP: EXE, **HASH, 'bad': BAD}.items():
        if digest((root/name).read_bytes()) != sha:
            raise ValueError('file changed', name)
    for name, (alias, data) in INPUTS.items():
        if (root/(name if native else alias)).read_bytes() != data:
            raise ValueError('input changed', name)
    return receipt(records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--windows', action='store_true')
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--damaged', type=Path, help='save negative input for pc64')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        unpack(args.archive, root)
        result = compare(root, args.windows)
        if args.reference and result != json.loads(args.reference.read_text()):
            raise ValueError('Windows reference mismatch')
        if args.damaged:
            with args.damaged.open('xb') as f:
                f.write((root/'bad').read_bytes())
        print(json.dumps(result, indent=2, sort_keys=True))
