# SPDX-License-Identifier: GPL-3.0-only
"""Persist both image formats, open the JPEG and verify it on a cold boot."""
import hashlib

from compact_macos_m36_preview import coast, PLIST, catalog, program

W, H = 528, 352
# Open, zoom, rotate, fit, restore orientation, export PNG and JPEG, reopen the JPEG.
KEYS = b'\r+r0lpj\x06jpg\r'
RASTER = '1790e3aaef45e3870aed5f8bef5d947a6b0ebf0d9f0886e042e2be294821566c'
VOLUME = '4fb1fc175526bf560d02ecd7a91865d22924cecca243e0eb6675e7986e2d45f3'


def capture(commands, required, store, reboot=False):
    label = 'REBOOT' if reboot else 'SAVE'
    keys = '/dev/null' if reboot else store+'/keys36'
    path = '/tmp/'+label.lower()+'36.ppm'
    marker = 'TOS1_M36_'+label+'_OK'
    commands.append(f'w36=(/amd64/bin/ryzgui capture $m -G --demand 8 --shell {W} {H} {store}/cat36 {store}/state36)')
    required[len(commands)] = marker
    commands.extend([f'if($w36 <{keys} >{path}) echo {marker}', 'sha1sum -2 256 '+path,
                     f'sha1sum -2 256 {store}/images.rfs', f'sha1sum -2 256 {store}/state36'])


def prepare(commands, required, output, url, store):
    contents = store+'/Preview.app/Contents'
    commands.append('mkdir -p '+contents+'/MacOS')
    checks = {}
    for name, path, data in [('preview36', contents+'/MacOS/Preview', program(W,H)),
                             ('info36', contents+'/Info.plist', PLIST),
                             ('cat36', store+'/cat36', catalog(store)),
                             ('coast36', store+'/coast.png', coast()),
                             ('keys36', store+'/keys36', KEYS)]:
        (output/name).write_bytes(data)
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        checks[path] = hashlib.sha256(data).hexdigest()
    capture(commands, required, store)
    checks[store+'/images.rfs'] = VOLUME
    return checks


def receipt(raw, digest_line, reboot=False):
    label = 'REBOOT' if reboot else 'SAVE'
    frames = 1 if reboot else len(KEYS)+1
    lines = raw.splitlines()
    for marker in (f'TOS1_M36_{label}_OK', f'W10_CAPTURE frames={frames} size={W}x{H}'):
        if lines.count(marker.encode()) != 1:
            raise ValueError('missing or repeated M36 marker '+marker)
    if digest_line(raw, '/tmp/'+label.lower()+'36.ppm') != RASTER:
        raise ValueError('M36 Preview frame differs')
    return dict(frames=frames, width=W, height=H, sha256=RASTER)
