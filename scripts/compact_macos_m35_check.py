# SPDX-License-Identifier: GPL-3.0-only
"""Exercise a real TextEdit bundle and independently encode its two file generations."""
import hashlib

from compact_macos_m34_check import bank
from compact_macos_m35_textedit import DEFAULT, PLIST, catalog, program

W, H = 544, 368
# Applications, launch, type, select all, bold, heading, cut, paste, undo, redo, save.
KEYS = b'\t\t\t\rGalle\x01\x02\x14\x18\x16\x1a\x19\x13'
EMPTY = br'{\rtf1\ansi\uc1\fs32 }'
SAVED = br'{\rtf1\ansi\uc1\fs32 {\b\fs48 Galle}}'
RASTER = '97a24a2ba1f9463f2595976424be4a738823e8044456ea9289c98b11ec22e026'


def expected():
    return bank(3, SAVED, DEFAULT) + bank(2, EMPTY, DEFAULT)


def capture(commands, required, store, reboot=False):
    label = 'REBOOT' if reboot else 'SAVE'
    keys = '/dev/null' if reboot else store+'/keys35'
    path = '/tmp/'+label.lower()+'35.ppm'
    marker = 'TOS1_M35_'+label+'_OK'
    commands.append(f'w35=(/amd64/bin/ryzgui capture $m -G --demand 8 --shell {W} {H} {store}/cat35 {store}/state35)')
    required[len(commands)] = marker
    commands.extend([f'if($w35 <{keys} >{path}) echo {marker}', 'sha1sum -2 256 '+path,
                     f'sha1sum -2 256 {store}/papers.rfs', f'sha1sum -2 256 {store}/state35'])


def prepare(commands, required, output, url, store):
    contents = store+'/TextEdit.app/Contents'
    commands.append('mkdir -p '+contents+'/MacOS')
    checks = {}
    for name, path, data in [('editor35', contents+'/MacOS/TextEdit', program(W,H)),
                             ('info35', contents+'/Info.plist', PLIST),
                             ('cat35', store+'/cat35', catalog(store)),
                             ('keys35', store+'/keys35', KEYS)]:
        (output/name).write_bytes(data)
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        checks[path] = hashlib.sha256(data).hexdigest()
    capture(commands, required, store)
    checks[store+'/papers.rfs'] = hashlib.sha256(expected()).hexdigest()
    return checks


def receipt(raw, digest_line, reboot=False):
    label = 'REBOOT' if reboot else 'SAVE'
    frames = 1 if reboot else len(KEYS)+1
    lines = raw.splitlines()
    for marker in (f'TOS1_M35_{label}_OK', f'W10_CAPTURE frames={frames} size={W}x{H}'):
        if lines.count(marker.encode()) != 1:
            raise ValueError('missing or repeated M35 marker '+marker)
    if digest_line(raw, '/tmp/'+label.lower()+'35.ppm') != RASTER:
        raise ValueError('M35 TextEdit frame differs')
    return dict(frames=frames, width=W, height=H, sha256=RASTER)
