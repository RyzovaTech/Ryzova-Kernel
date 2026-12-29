# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild pc64, reboot and exercise W14-W19 through the production terminal."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import tarfile

from windows_w1_tos1_guest import main, session, pe
from compact_windows_scale import PIPE, OUTPUT, client, compiled
from compact_windows_scale_display import display_client, reference
from compact_windows_w13_vscode import IMAGE, verify


def check(image, out, url, runtime):
    inputs = {'gcc.exe':compiled(), 'control.exe':client(), 'paged.exe':client(True,True), 'plain.exe':pe(b'\x31\xc0\xc3'),
              'drawing.exe':display_client(), 'occupied':b'keep this file\n'}
    for name,data in inputs.items():
        (out/name).write_bytes(data)
    digests={name:hashlib.sha256(data).hexdigest() for name,data in inputs.items()}
    # The bootstrap's libdraw was built against older draw.h types. Build
    # the matching archive inside this disposable overlay before ryzgui.
    src=Path(__file__).resolve().parents[2]/'sys/src'
    ui=src/'cmd/ryzgui'
    with tarfile.open(out/'ui.tgz','w:gz',format=tarfile.USTAR_FORMAT) as archive:
        # The shared renderer also builds the M31 receiver. Keep all local
        # headers together. The W1 source overlay supplies /sys/include.
        for f in sorted(ui.glob('*.[ch]'))+[ui/'mkfile']:
            archive.add(f,arcname=f.name)
        for f in sorted((src/'libdraw').glob('*.c'))+[src/'libdraw/mkfile']:
            archive.add(f,arcname='libdraw/'+f.name)
    digests['ui.tgz']=hashlib.sha256((out/'ui.tgz').read_bytes()).hexdigest()
    extra=[]
    if os.environ.get('CW_CODE_EXE'):
        with Path(os.environ['CW_CODE_EXE']).open('rb') as source:
            verify(source,IMAGE)
            with (out/'Code.exe').open('xb') as target:
                shutil.copyfileobj(source,target)
        digests['Code.exe']=IMAGE[1]
        extra=['ryz run -scale -inspect -argv Code.exe && echo SCALE_CODE_SCAN',
               'ryz run -scale -argv Code.exe || echo SCALE_CODE_DENIED']
    names=' '.join(digests)
    sha='sha1sum -2 256 '+names
    grants=' '.join(PIPE)
    opts=f'-scale {grants} -surface'
    script=['. /rc/lib/ryz-env','ryz env windows',sha,*extra,
            'mkdir ui','cd ui','tar xzf ../ui.tgz','cd libdraw',
            'mk install >/tmp/drawlog >[2=1] && echo SCALE_DRAW_BUILD','tail -n 3 /tmp/drawlog',
            'cd ..','mk install && echo SCALE_UI_BUILD','cd ..',
            'ryz run -scale -surface -a 0 -argv drawing.exe || echo SCALE_NO_GUI',
            'ryzgui capture /amd64/bin/compact-windows -G -scale -surface -a 0 -argv drawing.exe '
            '</dev/null >frame.ppm && echo SCALE_GUI',
            'sha1sum -2 256 frame.ppm',
            'compact-windows -scale -a 0 -argv gcc.exe || echo SCALE_GCC_EXIT',
            'ryz run -scale -inspect -argv paged.exe && echo SCALE_SCAN',
            f'compact-windows {opts} -swap private.swap -argv paged.exe && echo SCALE_DIRECT',
            f'ryz run -scale {grants} -argv paged.exe || echo SCALE_NO_SURFACE',
            f'ryz run {opts} -argv paged.exe || echo SCALE_NO_SWAP',
            f'ryz run {opts} -swap occupied -argv paged.exe || echo SCALE_NO_CLOBBER',
            f'ryz run {opts} -b 10 -argv paged.exe || echo SCALE_STOP',
            f'ryz run -scale {grants} -stdio -argv control.exe && echo SCALE_CONTROL',
            f'ryz run {opts} -stdio -swap private.swap -argv paged.exe && echo SCALE_TERMINAL',
            'if(! test -e private.swap) echo SCALE_CLEAN',
            'ryz open ./plain.exe && echo SCALE_RECOVERY',sha,'echo SCALE_DONE']
    (out/'scale.rc').write_text('\n'.join(script)+'\n',encoding='ascii')
    log=session(image,[
        'ip/ipconfig -d ether /net/ether0; webfs; sha1sum -2 256 /amd64/bin/compact-windows',
        'cd /usr/glenda; mkdir scale; cd scale',
        f'for(i in {names} scale.rc) hget {url}/$i >$i',
        'rc scale.rc',
    ],out,'scale',1800,{3:'SCALE_DONE'})
    if not re.search(rb'(?m)^'+runtime+rb'\s+/amd64/bin/compact-windows$',log):
        raise ValueError('wrong runtime after reboot')
    for name,digest in digests.items():
        if len(re.findall(rb'(?m)^'+digest.encode()+rb'\s+'+re.escape(name.encode())+rb'$',log))!=2:
            raise ValueError('input changed '+name)
    expected=hashlib.sha256(reference()).hexdigest().encode()
    if not (b'SCALE_DRAW_BUILD\n' in log and b'SCALE_UI_BUILD\n' in log and b'W10_CAPTURE frames=1 size=480x288\nSCALE_GUI\n' in log and
            re.search(rb'(?m)^'+expected+rb'\s+frame\.ppm$',log) and
            re.search(rb'CW_SCALE status=unsupported-image steps=0 .*\nSCALE_NO_GUI\n',log)):
        raise ValueError('GUI grant, capture or frame hash')
    print('ryzgui 480x288 SHA256',expected.decode())
    if extra and not (b'normal=537 delay=735 executed=0\nSCALE_CODE_SCAN\n' in log and
                      re.search(rb'CW_SCALE status=unsupported-image steps=0 .*\nSCALE_CODE_DENIED\n',log)):
        raise ValueError('Code.exe scan or refusal')
    if not re.search(rb'CW_SCALE status=ok steps=\d+ code=42 imports=0 bound=0 peak=3 .*\nSCALE_GCC_EXIT\n',log):
        raise ValueError('compiled high offset client')
    if not re.search(rb'CW_SCALE_SCAN status=0 bytes=5246976 image=268763136 .* normal=16 delay=1 executed=0\nSCALE_SCAN\n',log):
        raise ValueError('paged scan')
    if not re.search(rb'CW_SCALE status=ok steps=\d+ code=0 imports=17 bound=1 peak=64 faults=\d+ sparse=[1-9]\d* '
                     rb'spills=[1-9]\d* restored=[1-9]\d* pipe=13 messages=1 pixels=1\n'+OUTPUT+rb'SCALE_DIRECT\n',log):
        raise ValueError('direct execution')
    for marker,status,steps in [('SURFACE','api-policy','0'),('SWAP','memory-fault','[1-9][0-9]*'),
                                ('CLOBBER','api-policy','0')]:
        if not re.search(fr'CW_SCALE status={status} steps={steps} .*\nSCALE_NO_{marker}\n'.encode(),log):
            raise ValueError(marker)
    if not re.search(rb'CW_SCALE status=instruction-budget steps=10 .*\nSCALE_STOP\n'+OUTPUT+
                     rb'SCALE_CONTROL\n'+OUTPUT+rb'SCALE_TERMINAL\nSCALE_CLEAN\nSCALE_RECOVERY\n',log):
        raise ValueError('terminal output or recovery')
    print('Compact Windows scale passed inspection, two terminal launches, direct execution, five refusals, cleanup and recovery.')


if __name__=='__main__':
    main(check)
