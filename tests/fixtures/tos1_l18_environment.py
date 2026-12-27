# SPDX-License-Identifier: GPL-3.0-only
"""Verify a private site against the manifest supplied by the read-only kit."""
import hashlib
import json
import os
from pathlib import Path


def manifest(home):
    return json.loads((home/'environment.json').read_text())


def verify(home, site):
    expected = manifest(home)['files']
    # Visit only directories implied by a verified wheel plan. Reject
    # unexpected packages and import shadows before adding site to sys.path.
    tree = {}
    for name in expected:
        here = site
        for part in name.split('/'):
            tree.setdefault(here, set()).add(part)
            here = here/part
    for directory, children in tree.items():
        if directory.is_symlink() or set(os.listdir(directory)) != children:
            raise ValueError('environment contents changed')
    for name, digest in expected.items():
        path = site/name
        if path.is_symlink() or not path.is_file():
            raise ValueError('invalid package file')
        with path.open('rb') as stream:
            data = stream.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('package digest mismatch')
    return len(expected)


if __name__ == '__main__':
    from ledger import load
    import sys
    lib, site, wheels = map(Path, sys.argv[1:])
    home = Path(__file__).parent
    spec = manifest(home)
    if site.exists():
        action = 'reused'
    else:
        lock = wheels/'lock.txt'
        if hashlib.sha256(lock.read_bytes()).hexdigest() != spec['lock']:
            raise ValueError('environment lock mismatch')
        load(lib, 'zlib')
        from install import install
        selected = install(lock, site, spec['roots'])
        if selected != spec['selected']:
            raise ValueError('unexpected wheel plan')
        action = 'installed'
    count = verify(home, site)
    print(action, *spec['selected'])
    print('verified', count, 'package files')
