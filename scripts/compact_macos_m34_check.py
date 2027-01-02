# SPDX-License-Identifier: GPL-3.0-only
"""Run a real NSDocument client across independent shell launches."""
from pathlib import Path
import hashlib
import struct
import sys

W,H=512,352
TITLE='Notes/Coast.txt'
TEXT='ගාල්ල / Galle\nTide at sunset'
CAT=b'app\tlk.tide\tTide\ttxt\t-\t/tmp/tide34\nvolume\tNotes\tShelf\t/tmp/book34\n'
KEYS=b'\t\t\t\r'
BANK=16+32*4240+4


def writer(Desk):
    a=Desk(16384).app().call('ryz_ws_open',W,H,0).check(1)
    a.msg('NSFileManager','defaultManager').stow(10).msg('NSDocument','new').stow(11)
    a.string(12,TITLE).string(13,'draft').string(14,TEXT)
    a.msg(10,'fileExistsAtPath:',12)
    a.code.extend(b'\x48\x85\xc0\x0f\x85\0\0\0\0')
    start=len(a.code)
    a.msg(11,'ryz_replaceText:',13).check(1).msg(11,'isDocumentEdited').check(1)
    a.msg(11,'writeToFile:ofType:',12,(0,)).check(1)
    a.msg(11,'ryz_replaceText:',14).check(1).msg(11,'ryz_undo').check(1)
    a.msg(11,'isDocumentEdited').check(0).msg(11,'ryz_redo').check(1)
    a.msg(11,'ryz_save').check(1).msg(11,'isDocumentEdited').check(0)
    struct.pack_into('<i',a.code,start-4,len(a.code)-start)
    a.msg(11,'readFromFile:ofType:',12,(0,)).check(1)
    a.msg(11,'ryz_revision').check(3).msg(11,'ryz_text').stow(15).msg(15,'isEqual:',14).check(1)
    a.msg(10,'contentsAtPath:',12).stow(16).msg(16,'length').check(len(TEXT.encode()))
    a.window(1,2,(64,96,384,176)).nscolor(2,'green')
    return a.fp(0).call('ryz_ws_step').check(0).msg(1,'close').drop(11,12,13,14).end().image()


def bank(version,body,title=TITLE):
    b=bytearray(BANK)
    struct.pack_into('<4sII',b,0,b'RFS1',version,int(body is not None))
    if body is not None:
        struct.pack_into('<III',b,16,version,0,len(body))
        b[32:32+len(title.encode())]=title.encode()
        b[160:160+len(body)]=body
    value=2166136261
    for c in b[:-4]:
        value=((value^c)*16777619)&0xffffffff
    struct.pack_into('<I',b,BANK-4,value)
    return bytes(b)


def expected():
    return bank(3,TEXT.encode())+bank(2,b'draft')


RASTER='28fef6ccfe5bcc9ed8728618a229ca521f03da9d44a9c622575f9bdf55cf1a2a'


def guest_checks(commands,markers,output,url,store='/tmp'):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
    try:
        from test_tos1_m30_appkit import Desk
    finally:
        sys.path.pop(0)
    checks={}
    for name,data in [('tide34',writer(Desk)),('cat34',CAT.replace(b'/tmp/',store.encode()+b'/')),('keys34',KEYS)]:
        (output/name).write_bytes(data)
        path=store+'/'+name
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        checks[path]=hashlib.sha256(data).hexdigest()
    commands.append(f'w34=(/amd64/bin/ryzgui capture $m -G --demand 4 --shell 512 352 {store}/cat34 {store}/state34)')
    for step,keys in [('SAVE',store+'/keys34'),('REOPEN','/dev/null')]:
        path='/tmp/'+step.lower()+'34.ppm'
        marker='TOS1_M34_'+step+'_OK'
        markers[len(commands)]=marker
        commands.append(f'if($w34 <{keys} >{path}) echo {marker}')
        commands.append('sha1sum -2 256 '+path)
        checks[path]=RASTER
    commands.append('sha1sum -2 256 '+store+'/book34')
    checks[store+'/book34']=hashlib.sha256(expected()).hexdigest()
    return checks


def guest_receipt(log,checks,digest_line):
    lines=log.splitlines()
    for marker in (b'TOS1_M34_SAVE_OK',b'TOS1_M34_REOPEN_OK',
                   b'W10_CAPTURE frames=5 size=512x352',b'W10_CAPTURE frames=1 size=512x352'):
        if lines.count(marker)!=1:
            raise ValueError('invalid M34 receipt')
    for path,value in checks.items():
        if digest_line(log,path)!=value:
            raise ValueError('M34 digest mismatch for '+path)
    return dict(sha256=checks,frames=[5,1],width=W,height=H,volume_generation=3,volume_bytes=BANK*2)
