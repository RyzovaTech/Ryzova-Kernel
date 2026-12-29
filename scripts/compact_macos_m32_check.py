# SPDX-License-Identifier: GPL-3.0-only
"""Two separate Mach-O interpreters exchange messages and pasteboard data."""
import hashlib
from pathlib import Path
import struct
import sys

from compact_macos_m31_check import KEYS as POINTER, frame

KEYS = POINTER + b"v"

OPTIONS = ['--demand', '2', '--workspace', '192', '128']
TEXT = 'Ella · ගමන'
BINARY = b'\x00\xff\x00\x01'


def receive(a,sender,topic,seq,data):
    # First query the size, then check both the metadata and the payload.
    addr = a.put(bytes(12+len(data)))
    expected = struct.pack('<III',sender,topic,seq)+data
    a.call('ryz_ws_receive',0,0,0).check(len(data))
    a.call('ryz_ws_receive',addr,addr+12,len(data)).check(len(data))
    a.call('memcmp',addr,a.put(expected),len(expected)).check(0)
    a.call('ryz_ws_receive',0,0,0).check(0)


def scene(Desk,app):
    a = Desk(8192).app().call('ryz_ws_open',192,128,0x112233).check(1)
    a.call('ryz_ws_app_id').check(app).call('ryz_ws_apps').check(3)
    a.msg('NSWorkspace','sharedWorkspace').stow(11).msg(11,'runningApplications').stow(12)
    a.msg(12,'count').check(2)
    a.msg('NSRunningApplication','currentApplication').stow(13).msg(13,'processIdentifier').check(1000+app)
    a.call('getpid').check(1000+app)
    a.msg(11,'frontmostApplication').stow(14).msg(14,'processIdentifier').check(1002)
    a.msg('NSPasteboard','generalPasteboard').stow(21).constant(22,'NSPasteboardTypeString')
    a.string(23,TEXT).string(24,'public.data')
    a.call('CFDataCreate',0,a.put(BINARY),len(BINARY)).stow(25)
    service=a.put(b'org.ryzova.notes\0')
    if app==1:
        a.window(1,2,(8,8,88,60)).nscolor(2,'red')
        a.call('ryz_ws_publish',service).check(1)
        a.msg(21,'clearContents').check(1)
        a.msg(21,'setString:forType:',23,22).check(1)
        a.msg(21,'setData:forType:',25,24).check(1)
        a.call('ryz_ws_send',2,42,a.put(BINARY),len(BINARY)).check(1)
    else:
        a.window(1,2,(60,20,80,80)).nscolor(2,'blue')
        a.call('ryz_ws_lookup',service).check(1).call('ryz_ws_publish',service).check(0)
        a.msg(21,'changeCount').check(3)
        a.msg(21,'stringForType:',22).stow(26).msg(26,'isEqual:',23).check(1)
        a.msg(21,'dataForType:',24).stow(27).msg(27,'isEqual:',25).check(1)
        receive(a,1,42,1,BINARY)
        a.call('ryz_ws_send',1,43,a.put(b'OK'),2).check(1)
    a.fp(0).call('ryz_ws_step').check(1)
    a.msg(13,'isActive').check(int(app==1))
    if app==1:
        receive(a,2,43,2,b'OK')
    a.fp(.1).call('ryz_ws_step').check(1)
    a.fp(.2).call('ryz_ws_step').check(1)
    a.fp(.3).call('ryz_ws_step').check(0)
    return a.drop(23,24,25).msg(1,'close').end()


def guest_checks(commands,markers,output,url):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
    try:
        from test_tos1_m30_appkit import Desk
    finally:
        sys.path.pop(0)
    hashes={}
    for name,data in [('send32',scene(Desk,1).image()),('recv32',scene(Desk,2).image()),('ws32.keys',KEYS)]:
        (output/name).write_bytes(data)
        commands.append(f'hget {url}/{name} >/tmp/{name} && sha1sum -2 256 /tmp/{name}')
        hashes['/tmp/'+name]=hashlib.sha256(data).hexdigest()
    commands.append('w32=(/amd64/bin/ryzgui capture $m -G '+' '.join(OPTIONS)+')')
    markers[len(commands)]='TOS1_M32_CAPTURE_OK'
    commands.append('if($w32 /tmp/send32 /tmp/recv32 </tmp/ws32.keys >/tmp/ws32.ppm) echo TOS1_M32_CAPTURE_OK')
    commands.append('sha1sum -2 256 /tmp/ws32.ppm')
    hashes['/tmp/ws32.ppm']=hashlib.sha256(frame(True)).hexdigest()
    return hashes


def guest_receipt(log,hashes,digest_line):
    lines=log.splitlines()
    for marker in (b'TOS1_M32_CAPTURE_OK',b'W10_CAPTURE frames=4 size=192x128'):
        if lines.count(marker)!=1:
            raise ValueError('missing or duplicate M32 display receipt')
    for path,value in hashes.items():
        if digest_line(log,path)!=value:
            raise ValueError('M32 workspace digest mismatch for '+path)
    return dict(sha256=hashes,clients=2,frames=4,width=192,height=128,
                messages=2,formats=['public.utf8-plain-text','public.data'])
