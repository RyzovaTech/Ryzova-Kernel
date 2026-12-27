# SPDX-License-Identifier: GPL-3.0-only
"""Keep the native ryzwork bundle sources and its mkfile in sync."""
import re
from pathlib import Path


def work_sources(root):
    source = Path('ryzova/compat/macos')
    mkfile = (root/'sys/src/cmd/ryzwork/mkfile').read_text()
    headers = {word for line in mkfile.splitlines() if line.startswith('HFILES=')
               for word in line.split('=', 1)[1].split()
               if re.fullmatch(r'(?:universal|bundle(?:_[a-z0-9]+)*)\.h', word)}
    names = ['bundle.c', 'bundle_native.c', *sorted(headers)]
    for name in names:
        body = (root/source/name).read_text()
        for include in re.findall(r'^\s*#\s*include\s*"([^"]+)"', body, re.MULTILINE):
            if include not in headers:
                raise ValueError(f'ryzwork mkfile missing {include} required by {name}')
    return [str(source/name) for name in names]
