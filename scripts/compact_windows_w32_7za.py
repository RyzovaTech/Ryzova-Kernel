# SPDX-License-Identifier: GPL-3.0-only
"""Compare the stock Windows x64 7za CLI on native Windows and the paged runtime."""
import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

URL = 'https://www.7-zip.org/a/7z2501-extra.7z'
PACKAGE = 'cd3cf38085c2cc6839cf72716dafb3175ae425f4fd34faafc6c0b64d618d307f'
APP = '7za.exe'
EXE = '574bb90d17732f3cc4145fd4ba12d8f29b9d63400881c0e6fe3110c88b0485de'
ARCHIVES = {
    '7z': '168efb086f01a3891ebc45c25f8cba88f9f15a2fd9c04d7485f22256bf2853e2',
    'zip': 'a531c58a3abcea17840d82d0cae17b2de80f6512af3e6a5c0334473b50818088',
}
DAMAGED = 'f1955969fcdc09c843f3d03e4e20938d1f1dda6707c81dae5a80449b824eb754'
FOREIGN = '35f2bb55104dbca06ad925a257cfaf9853ff3360eca5ac9d4fb7b3805a88a0cc'
TEXT = 'සිංහල notes.txt'
FILES = {TEXT: ('text', 'Ryzova සිංහල Windows\n'.encode()*256),
         'data.bin': ('binary', bytes(range(256))*16)}
COMMON = ['-mmt=off', '-bd', '-y', '-sccUTF-8']
PACK = {'7z': ['-t7z', '-mx=1', '-md=64k', '-mtm=off'],
        'zip': ['-tzip', '-mx=1', '-mtc=off', '-mtm=off']}
CASES = {'make7': ('a', '7z'), 'makezip': ('a', 'zip'),
         'test7': ('t', '7z'), 'testzip': ('t', 'zip'),
         'unpack7': ('x', '7z'), 'unpackzip': ('x', 'zip'),
         'stream': ('x', '7z'), 'foreign': ('x', 'zip'), 'damaged': ('x', 'zip')}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def foreign_zip():
    # Stored entries make the cross-producer fixture independent of zlib.
    buf = BytesIO()
    with ZipFile(buf, 'w') as z:
        for name, (alias, content) in FILES.items():
            info = ZipInfo(name)
            info.create_system = 3
            info.external_attr = (0o600 if alias == 'text' else 0o100644) << 16
            z.writestr(info, content)
    if digest(buf.getvalue()) != FOREIGN:
        raise ValueError('foreign ZIP fixture')
    return buf.getvalue()


def source_file(label, kind):
    return {'damaged': 'bad', 'foreign': 'other'}.get(label, 'book.'+kind)


def result_dir(label, kind):
    return {'damaged': 'reject', 'foreign': 'otherout'}.get(label, 'out'+kind)


def extractor():
    path = os.environ.get('CW_W32_EXTRACTOR') or shutil.which('7zz') or shutil.which('7z')
    return path or r'C:\Program Files\7-Zip\7z.exe'


def unpack(package, root):
    if digest(package.read_bytes()) != PACKAGE:
        raise ValueError('wrong 7-Zip Extra package')
    result = subprocess.run([extractor(), 'e', '-so', package.resolve(), 'x64/7za.exe'],
                            capture_output=True, check=True, timeout=30)
    if len(result.stdout) != 1334784 or digest(result.stdout) != EXE:
        raise ValueError('wrong x64 7za.exe')
    with (root/APP).open('xb') as f:
        f.write(result.stdout)


def arguments(label):
    action, kind = CASES[label]
    args = [action]
    if label == 'stream':
        args += ['-so']
    if action == 'a':
        args += PACK[kind]
    args += COMMON+['book.'+kind]
    if action == 'a':
        args += list(FILES)
    if label == 'stream':
        args += ['data.bin']
    return args


def options(label, direct=False):
    action, kind = CASES[label]
    opts = ['-cli', '-b', '16777216', '-swap', 'private', '-workdir', 'work']
    if action == 'a':
        for name, (alias, _) in FILES.items():
            opts += ['-input-file', 'work/'+name, alias]
        opts += ['-output-file', 'work/book.'+kind, 'probe' if direct else 'book.'+kind]
    else:
        opts += ['-input-file', 'work/book.'+kind, source_file(label, kind)]
        if action == 'x' and label != 'stream':
            opts += ['-output-dir', result_dir(label, kind)]
            for name, (alias, _) in FILES.items():
                opts += ['-output-file', 'work/'+name, alias]
    return opts+([] if direct else ['-stdio'])+['-argv', APP]+arguments(label)


def corrupt(data):
    # Flip one bit near the end of the second compressed stream. The first
    # member has already been decoded when the application reports failure.
    if digest(data) != ARCHIVES['zip']:
        raise ValueError('unexpected ZIP image')
    with ZipFile(BytesIO(data)) as z:
        if z.namelist() != ['data.bin', TEXT] or z.testzip() is not None:
            raise ValueError('ZIP members or CRC')
        for name, (_, content) in FILES.items():
            info = z.getinfo(name)
            if info.compress_type != ZIP_DEFLATED or z.read(name) != content:
                raise ValueError('ZIP method or contents')
        info = z.getinfo(TEXT)
        offset = info.header_offset+30+len(TEXT.encode())+len(info.extra)
    changed = bytearray(data)
    changed[offset+info.compress_size-4] ^= 4
    if digest(changed) != DAMAGED:
        raise ValueError('bad negative fixture')
    return bytes(changed)


def verify_archive(path, kind):
    data = path.read_bytes()
    if digest(data) != ARCHIVES[kind] or len(data) >= sum(len(b) for _, b in FILES.values()):
        raise ValueError(kind, len(data), digest(data))
    # A separate decoder must recover both members without writing paths.
    for name, (_, content) in FILES.items():
        p = subprocess.run([extractor(), 'e', '-so', path, name],
                           capture_output=True, check=True, timeout=30)
        if p.stdout != content:
            raise ValueError('independent decoder', name)
    return data


def verify_case(label, p):
    code = 2 if label == 'damaged' else 0
    if p.returncode != code or (p.stderr and not code):
        raise ValueError(label, p.returncode, p.stderr[:512], p.stdout[-200:])
    if label == 'stream':
        if p.stdout != FILES['data.bin'][1]:
            raise ValueError('binary stdout')
    elif code:
        if b'Data Error' not in p.stderr or TEXT.encode() not in p.stderr:
            raise ValueError('missing damaged member error', p.stderr[:512])
    elif b'Everything is Ok' not in p.stdout:
        raise ValueError(label, 'missing success diagnostic')
    return dict(exit=code, out=digest(p.stdout), err=digest(p.stderr))


def compare(root, native):
    (root/'other').write_bytes(foreign_zip())
    if native:
        if os.name != 'nt' or platform.machine().lower() != 'amd64':
            raise ValueError('Windows x64 reference required')
        import ctypes
    else:
        from compact_windows_w20_rg import build
        build(root/'scale')
        for alias, data in FILES.values():
            (root/alias).write_bytes(data)
    records = {}
    for label, (action, kind) in CASES.items():
        filename = 'book.'+kind
        work = root
        if native:
            work = root/label
            work.mkdir()
            if action == 'a':
                for name, (_, data) in FILES.items():
                    path = work/name
                    path.write_bytes(data)
                    # Match the guest snapshot's synthetic FILE_ATTRIBUTE_NORMAL.
                    if not ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80):
                        raise ctypes.WinError()
                    os.utime(path, (0, 0))
            else:
                shutil.copyfile(root/source_file(label, kind), work/filename)
            cmd = [root/APP, *arguments(label)]
        else:
            cmd = [root/'scale', *options(label)]
        p = subprocess.run(cmd, cwd=work, capture_output=True, input=b'', timeout=120)
        records[label] = verify_case(label, p)
        if action == 'a':
            if native:
                shutil.copyfile(work/filename, root/filename)
            data = verify_archive(root/filename, kind)
            if kind == 'zip':
                (root/'bad').write_bytes(corrupt(data))
        elif action == 'x' and label not in ('stream', 'damaged'):
            target = work if native else root/result_dir(label, kind)
            expected = {filename} if native else set()
            for name, (alias, content) in FILES.items():
                member = name if native else alias
                expected.add(member)
                if (target/member).read_bytes() != content:
                    raise ValueError(label, name)
            if {p.name for p in target.iterdir()} != expected:
                raise ValueError('unexpected extraction output')
        if not native and ((root/'private').exists() or (root/'reject').exists()):
            raise ValueError(label, 'scratch or partial extraction leaked')
    if not native:
        for alias, data in FILES.values():
            if (root/alias).read_bytes() != data:
                raise ValueError(alias)
    for name, sha in {APP: EXE, 'bad': DAMAGED, 'other': FOREIGN,
                      **{'book.'+k: v for k,v in ARCHIVES.items()}}.items():
        if digest((root/name).read_bytes()) != sha:
            raise ValueError(name+' changed')
    return dict(source=os.environ.get('GITHUB_SHA'), executable=EXE, package=PACKAGE,
                files={alias: digest(data) for alias, data in FILES.values()},
                archives=ARCHIVES, foreign=FOREIGN, cases=records, damaged=(root/'bad').read_bytes().hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--windows', action='store_true')
    parser.add_argument('--reference', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        unpack(args.archive, work)
        result = compare(work, args.windows)
        if args.reference and result != json.loads(args.reference.read_text()):
            raise ValueError('different revision, files, outputs or exits')
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
