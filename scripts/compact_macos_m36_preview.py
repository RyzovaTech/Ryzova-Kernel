# SPDX-License-Identifier: GPL-3.0-only
"""Build a small x86-64 Mach-O Preview.app for the compact M33 shell."""
import argparse
from pathlib import Path
import struct
import sys
import zlib

from compact_macos_m33_check import INFO

PLIST = INFO.replace(b'Reader', b'Preview')
DEFAULT = 'Exports/Galle'


def catalog(root='.', font=None):
    lines = [f'app\tlk.ryz.preview\tPreview\tpng,jpg,jpeg\t-\t{root}/Preview.app',
             f'picture\tGalle Light.png\t{root}/coast.png',
             f'volume\tExports\tPictures\t{root}/images.rfs']
    if font:
        lines.append(f'font\t{font}')
    return ('\n'.join(lines)+'\n').encode()


def program(width=960, height=540, face=None):
    # The same assembler used by the AppKit and desktop probes. No host
    # event loop or document services are linked into the generated app.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
    try:
        from test_tos1_m30_appkit import Desk, ca, dy
    finally:
        sys.path.pop(0)
    entry = dy.ENTRY
    try:
        dy.ENTRY = 2048
        return assemble(Desk, ca.UTF8, width, height, face)
    finally:
        dy.ENTRY = entry


def assemble(Desk, utf8, width, height, face):
    large = width >= 800
    w, h = (792, height-158) if large else (width-32, height-152)
    a = Desk(32768).app().call('CACurrentMediaTime').call('ryz_ws_open', width, height, 0).check(1)
    if face:
        a.call('CGDataProviderCreateWithData',0,a.put(face),len(face),0).stow(98)
        a.call('CGFontCreateWithDataProvider',None).stow(80).drop(98)

    def font(slot, size):
        if face:
            a.fp(size).arg(7,80).arg(6,(0,)).arg(2,(0,)).call('CTFontCreateWithGraphicsFont').stow(97)
            a.arg(7,slot).arg(6,97).call('ryz_ui_set_font').drop(97)

    def color(slot, rgb, prop='Background'):
        a.fp(*(v/255 for v in bytes.fromhex(rgb)),1).msg('NSColor','colorWithSRGBRed:green:blue:alpha:').stow(99)
        a.msg(slot,'set'+prop+'Color:',99)

    def skip(op=b'\x0f\x84'):
        a.code.extend(b'\x48\x85\xc0'+op+bytes(4))
        return len(a.code)

    def resume(pos):
        struct.pack_into('<i',a.code,pos-4,len(a.code)-pos)

    def label(slot, text, frame):
        a.string(95,text).msg('NSTextField','labelWithString:',95).stow(slot).drop(95)
        a.frame(slot,*frame).msg(2,'addSubview:',slot)
        font(slot,13)

    def button(slot, title, x, y, span, action=None, accent=False):
        a.view(slot,2,(x,y,span,28),'NSButton')
        a.string(95,title).msg(slot,'setTitle:',95).drop(95)
        if action:
            a.sel(action).stow(96).msg(slot,'setTarget:',3).msg(slot,'setAction:',96)
        else:
            a.msg(slot,'setButtonType:',(3,))
        if accent:
            color(slot,'00786C')
            a.nscolor(slot,'white','Text').msg(slot,'setBordered:',(0,))
        font(slot,14)

    a.window(1,2,((width-w)//2,74 if large else 76,w,h),1)
    a.msg(1,'setReleasedWhenClosed:',(0,))
    a.string(95,'Preview').msg(1,'setTitle:',95).drop(95)
    font(1,14)
    color(2,'F3F6F7')
    a.view(3,2,(12,47,w-24,h-94),'NSImageView')
    a.msg(3,'setImageScaling:',(3,)).msg(3,'layer').stow(92).fp(7).msg(92,'setCornerRadius:')
    color(3,'182D3B')
    label(5,'Open a picture in Finder',(16,h-38,w-(441 if large else 328),28))
    color(5,'23455B','Text')
    x=w-(420 if large else 306)
    for i,(name,action,span) in enumerate([
            ('-', 'zoomOut:', 36), ('+', 'zoomIn:', 36), ('Fit','zoomToFit:', 52),
            ('100%', 'actualSize:', 68), ('Left','rotateLeft:', 85), ('Right','rotateRight:', 85)]):
        if not large:
            span=[28,28,40,60,52,58][i]
        button(10+i,name,x,h-38,span,action)
        x+=span+(9 if large else 5)
    a.view(4,2,(12,9,242 if large else 154,28),'NSTextField')
    font(4,13)
    a.string(6,DEFAULT).msg(4,'setStringValue:',6)
    label(7,'',(268 if large else 174,9,300 if large else 156,28))
    color(7,'00786C','Text')
    button(20,'Export PNG' if large else 'PNG',w-(238 if large else 142),9,109 if large else 60,None,True)
    button(21,'JPEG 55%' if large else 'JPEG',w-(122 if large else 77),9,110 if large else 65,None,True)
    a.msg('NSFileManager','defaultManager').stow(8)
    for i,text in enumerate(['.png','.jpg','PNG saved','JPEG saved','Cannot open','Too large','Check name']):
        a.string(30+i,text)
    name=a.put(bytes(256))
    start=len(a.code)
    a.call('objc_autoreleasePoolPush').stow(117)
    a.call('ryz_ls_next',name,256)
    nofile=skip()
    a.call('ryz_ls_copy_image_provider').stow(40)
    empty=skip()
    a.call('CGImageSourceCreateWithDataProvider',None,0).stow(41).drop(40)
    a.rip(b'\x48\x8b\x05',a.base+8*41)
    bad=skip()
    a.arg(7,41).arg(6,(0,)).arg(2,(0,)).call('CGImageSourceCreateImageAtIndex').stow(42).drop(41)
    a.new(43,'NSImage').fp(0,0).msg(43,'initWithCGImage:size:',42).drop(42)
    a.msg(3,'setImage:',43).drop(43)
    a.call('CFStringCreateWithCString',0,name,utf8).stow(44)
    a.msg(5,'setStringValue:',44).drop(44)
    a.msg(3,'ryz_copyPixelSize').stow(45).msg(7,'setStringValue:',45).drop(45)
    a.msg(1,'makeFirstResponder:',3)
    ready=skip(b'\xe9')
    resume(empty)
    resume(bad)
    a.msg(3,'setImage:',(0,)).msg(5,'setStringValue:',34).msg(7,'setStringValue:',34)
    resume(ready)
    resume(nofile)

    a.msg(3,'ryz_quarterTurns').rip(b'\x48\x3b\x05',a.base+8*47)
    a.code.extend(b'\x0f\x84'+bytes(4))
    same_orientation=len(a.code)
    a.stow(47).msg(3,'image')
    missing=skip()
    a.msg(3,'ryz_copyPixelSize').stow(45).msg(7,'setStringValue:',45).drop(45)
    resume(missing)
    resume(same_orientation)

    # Toolbar and keyboard export use the same view transform and file manager.
    a.msg(3,'ryz_takeExportFormat').stow(46)
    for i in range(2):
        a.msg(20+i,'state')
        clicked=skip(b'\x0f\x85')
        a.rip(b'\x48\x8b\x05',a.base+8*46)
        a.code.extend(b'\x48\x83\xf8'+bytes([i+1])+b'\x0f\x85'+bytes(4))
        normal=len(a.code)
        resume(clicked)
        a.msg(20+i,'setState:',(0,)).msg(3,'image')
        no_image=skip()
        if i:
            a.msg(3,'ryz_copyJPEGDataWithQuality:',(55,))
        else:
            a.msg(3,'ryz_copyPNGData')
        a.stow(50)
        over=skip()
        a.msg(4,'stringValue').stow(51).msg(51,'stringByAppendingString:',30+i).stow(52)
        a.sel('createFileAtPath:contents:attributes:')
        a.code.extend(b'\x48\x89\xc6\x45\x31\xc0')
        a.arg(7,8).arg(2,52).arg(1,50).call('objc_msgSend')
        refused=skip()
        a.msg(7,'setStringValue:',32+i)
        saved=skip(b'\xe9')
        resume(refused)
        a.msg(7,'setStringValue:',36)
        resume(saved)
        a.drop(50)
        finished=skip(b'\xe9')
        resume(over)
        a.msg(7,'setStringValue:',35)
        resume(finished)
        a.msg(1,'makeFirstResponder:',3)
        resume(no_image)
        resume(normal)
    a.arg(7,117).call('objc_autoreleasePoolPop')
    a.fp(0).call('ryz_ws_step')
    a.code.extend(b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',start-len(a.code)-9))
    if face:
        a.drop(80)
    a.drop(3,4,6,20,21,*range(10,16),*range(30,37))
    return a.msg(1,'close').drop(1).end().image()


def chunk(tag, data):
    return struct.pack('>I',len(data))+tag+data+struct.pack('>I',zlib.crc32(tag+data))


def coast():
    """Original flat-colour test card. Stored DEFLATE blocks exercise large grants."""
    w,h=200,76
    sky=['514B91','755899','A96297','D77591','F28B87','FFA482','FFBB7D','FFD28A']
    sea=['C36D86','A56585','775F88','535D83','384F75','234264']
    rows=[[sky[y//6] if y<48 else sea[(y-48)*6//28]]*w for y in range(h)]

    def line(y,a,b,color):
        if 0<=y<h and max(a,0)<min(w,b):
            rows[y][max(a,0):min(w,b)]=[color]*(min(w,b)-max(a,0))

    def box(x,y,a,b,color):
        for t in range(y,b):
            line(t,x,a,color)

    def stroke(x,y,u,v,color):
        n=max(abs(x-u),abs(y-v),1)
        for i in range(n+1):
            a=x+(u-x)*i//n
            line(y+(v-y)*i//n,a,a+1,color)

    ink='142942'
    for y in range(20,48):
        r=int((14**2-(y-34)**2)**0.5)
        line(y,77-r,78+r,'FFF2B2')
    for x,y,n in [(12,13,39),(106,8,31),(91,22,25),(157,16,51),(45,32,26),(77,41,30),(3,24,31)]:
        line(y,x,x+n,'FFC592')
        line(y-1,x+4,x+n-6,'FCA391')
        line(y-2,x+7,x+n//2,'EE9292')
    for i in range(17):
        y=48+i
        line(y,75-(i*7%12),81+(i*5%10),'FFCE87' if i%3 else 'F49C7E')
    for i in range(49):
        x=(i*67)%196
        line(49+i*13%25,x,x+4+i%13,'F99B89' if i%3==1 else 'EF8384')
    for x,y in [(42,18),(48,15),(112,30),(122,27),(117,34)]:
        for s in [-1,1]:
            stroke(x,y,x+3*s,y-2,ink)
    for x in range(w):
        for y in range(48-min(14,max(0,(52-x)//4,(x-118)//7))+(x//5)%3,49):
            line(y,x,x+1,'7E5375')
    # Ramparts, lantern and tapered white tower.
    for y in range(52,76):
        line(y,146-2*(y-52)+(y*3)%6,200,'202F4C')
        line(y,157-(y-52)+y%3,200,ink)
    box(137,46,198,55,'353651')
    box(133,48,198,50,'A05561')
    for y in range(19,51):
        r=4+(y-19)//10
        line(y,153-r,154+r,'FFF0C4')
        line(y,155,154+r,'DB8881')
        if y in (28,29,38,39,46,47):
            line(y,151,153,ink)
    box(146,18,161,20,ink)
    box(149,12,158,18,ink)
    box(150,13,157,17,'FFDF80')
    box(153,13,154,17,ink)
    for i in range(5):
        line(8+i,152-i,155+i,ink)
    box(153,5,154,10,ink)
    for x,y in [(179,22),(189,30),(19,32),(4,20)]:
        for d in range(3):
            stroke(x+d,y,x+d-6,62,ink)
        for dx,dy in [(-14,-3),(-12,5),(-8,-8),(6,-7),(13,-2),(10,6)]:
            for i in range(4):
                stroke(x,y,x+dx*2//3,y+dy//2-3+i,ink)
                stroke(x+dx*2//3,y+dy//2-3+i,x+dx,y+dy,ink)
    for y in range(52,76):
        line(y,0,24+(y-52)*2+(y*5%7),ink)
    # A small sailing boat.
    for y in range(9):
        line(46+y,101-y,102,'FFF1D0')
    box(102,44,103,56,ink)
    line(55,91,111,ink)
    line(56,94,109,ink)
    raw=b''.join(b'\0'+bytes.fromhex(''.join(row)) for row in rows)
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+
            chunk(b'IDAT',zlib.compress(raw,0))+chunk(b'IEND',b''))


def install(folder, font=None, small=False):
    size = (528,352) if small else (960,540)
    font = font.resolve() if font else None
    binary = program(*size, font.read_bytes() if font else None)
    folder.mkdir(parents=True,exist_ok=False)
    app = folder/'Preview.app/Contents'
    (app/'MacOS').mkdir(parents=True)
    (app/'MacOS/Preview').write_bytes(binary)
    (app/'Info.plist').write_bytes(PLIST)
    (folder/'coast.png').write_bytes(coast())
    (folder/'apps.tsv').write_bytes(catalog(font=font))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path,help='new session directory')
    parser.add_argument('--font',type=Path,help='optional trusted local TrueType face')
    parser.add_argument('--small',action='store_true',help='use the 528 by 352 test display')
    opt = parser.parse_args()
    install(opt.folder,opt.font,opt.small)
    print('Start the shell from',opt.folder)
    print('Use --demand 8 --shell', '528 352' if opt.small else '960 540','apps.tsv desktop.state')
