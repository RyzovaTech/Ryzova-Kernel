# SPDX-License-Identifier: GPL-3.0-only
"""Boot a desktop, open a real bundle by file association and restore it."""
import hashlib
from pathlib import Path
import struct
import sys

W,H=480,320
BODY='ගාල්ල · Galle'.encode()+b'\x00\xfe'
NAME='Island.txt'
BUNDLE='/tmp/Reader33.app'
EXE=BUNDLE+'/Contents/MacOS/Reader'
PLIST=BUNDLE+'/Contents/Info.plist'
INFO=b'<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Reader</string></dict></plist>'
CATALOG=('app\tlk.ryz.reader\tReader\ttxt,md\tread\t'+BUNDLE+'\nfile\tIsland.txt\t/tmp/island33\n').encode()
KEYS=b'\x10\r'
# Frozen shell raster with the bundled Grid face. The hosted test also
# checks the result of every client assertion via the red content area.
RASTER='92e3d46feadde7cbb771017f51f77c05de3ebcdcfcae0ff590684e5dcf227337'


def reader(Desk):
    a=Desk(8192).app().call('ryz_ws_open',W,H,0).check(1)
    name=NAME.encode()+b'\0'
    for operation,payload in [('ryz_ls_next',name),('ryz_ls_read',BODY)]:
        n=len(payload)
        buf=a.put(bytes(n))
        a.call(operation,0,0).check(n).call(operation,buf,n-1).check(n)
        a.call(operation,buf,n).check(n).call('memcmp',buf,a.put(payload),n).check(0)
    a.call('ryz_ls_next',0,0).check(0)
    a.call('ryz_ls_resolve',a.put(b'Island.TXT\0')).check(1)
    a.call('ryz_ls_resolve',a.put(b'read:local\0')).check(1)
    a.call('ryz_ls_open',a.put(b'../Island.txt\0')).check(0)
    a.msg('NSRunningApplication','currentApplication').stow(7)
    for sel,expected in [('localizedName','Reader'),('bundleIdentifier','lk.ryz.reader')]:
        a.string(8,expected).msg(7,sel).stow(9).msg(9,'isEqual:',8).check(1).drop(8)
    a.window(1,2,(60,106,360,150)).nscolor(2,'red')
    return a.fp(0).call('ryz_ws_step').check(0).msg(1,'close').end().image()


def checksum(data):
    v=2166136261
    for b in data:
        v=((v^b)*16777619)&0xffffffff
    return v


def checkpoint(catalog=CATALOG):
    signature=checksum(catalog+NAME.encode()+b'\0')
    def slot(version):
        record=bytearray(192)
        live=int(version==3)
        struct.pack_into('<4sII6B',record,0,b'RDS1',version,signature,live,0,1-live,0,0,1)
        struct.pack_into('<3I',record,20,1,20,40)
        record[32]=1
        record[36]=record[40]=live
        struct.pack_into('<I',record,188,checksum(record[:188]))
        return record
    return bytes(slot(3)+slot(2))


def guest_checks(commands,markers,output,url):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
    try:
        from test_tos1_m30_appkit import Desk
    finally:
        sys.path.pop(0)
    commands.append('mkdir -p '+BUNDLE+'/Contents/MacOS')
    hashes={}
    for name,path,data in [('reader33',EXE,reader(Desk)),('info33',PLIST,INFO),
            ('island33','/tmp/island33',BODY),('apps33','/tmp/apps33',CATALOG),
            ('keys33','/tmp/keys33',KEYS)]:
        (output/name).write_bytes(data)
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
        hashes[path]=hashlib.sha256(data).hexdigest()
    commands.append('w33=(/amd64/bin/ryzgui capture $m -G --demand 2 --shell 480 320 /tmp/apps33 /tmp/state33)')
    for stage,keys in [('OPEN','/tmp/keys33'),('RESTORE','/dev/null')]:
        path='/tmp/'+stage.lower()+'33.ppm'
        marker='TOS1_M33_'+stage+'_OK'
        markers[len(commands)]=marker
        commands.append(f'if($w33 <{keys} >{path}) echo {marker}')
        commands.append('sha1sum -2 256 '+path)
        hashes[path]=RASTER
    commands.append('sha1sum -2 256 /tmp/state33')
    hashes['/tmp/state33']=hashlib.sha256(checkpoint()).hexdigest()
    return hashes


def guest_receipt(log,hashes,digest_line):
    lines=log.splitlines()
    for marker in (b'TOS1_M33_OPEN_OK',b'TOS1_M33_RESTORE_OK',
                   b'W10_CAPTURE frames=3 size=480x320',b'W10_CAPTURE frames=1 size=480x320'):
        if lines.count(marker)!=1:
            raise ValueError('missing or duplicate M33 receipt')
    for path,value in hashes.items():
        if digest_line(log,path)!=value:
            raise ValueError('M33 digest mismatch for '+path)
    return dict(sha256=hashes,frames=[3,1],width=W,height=H,checkpoint_generation=3)
