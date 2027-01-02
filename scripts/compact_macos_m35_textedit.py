# SPDX-License-Identifier: GPL-3.0-only
"""Build a small x86-64 Mach-O TextEdit.app for the compact M33 shell."""
import argparse
from pathlib import Path
import struct
import sys

from compact_macos_m33_check import INFO

PLIST = INFO.replace(b'Reader', b'TextEdit')
DEFAULT = 'Notes/Notebook.rtf'


def catalog(root='.', font=None):
    lines = [f'app\tlk.ryz.textedit\tTextEdit\trtf\t-\t{root}/TextEdit.app',
             f'volume\tNotes\tArchive\t{root}/papers.rfs']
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
    w, h = (720, height-186) if large else (width-32, height-152)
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
            color(slot,'126C61')
            a.nscolor(slot,'white','Text').msg(slot,'setBordered:',(0,))
        font(slot,14)

    a.window(1,2,((width-w)//2, 82 if large else 76, w,h),1)
    a.msg(1,'setReleasedWhenClosed:',(0,))
    a.string(95,'TextEdit').msg(1,'setTitle:',95).drop(95)
    font(1,14)
    color(2,'F0F4F6')
    a.view(3,2,(12,47,w-24,h-94),'NSTextView')
    a.msg(3,'layer').stow(92).fp(6).msg(92,'setCornerRadius:')
    font(3,16)
    x = 14
    items = [('Heading','ryz_heading:'),('B','toggleBoldface:'),('I','toggleItalics:'),
             ('U','underline:'),('S','strikethrough:'),('Undo','undo:'),('Redo','redo:'),
             ('Cut','cut:'),('Copy','copy:'),('Paste','paste:')]
    for j,(name,action) in enumerate(items):
        if not large and j in (4,7):
            continue
        span = (80 if j==0 else 34 if j<=4 else 56) if large else (68 if j==0 else 26 if j<=4 else 48)
        button(10+j,name,x,h-38,span,action)
        x += span+(14 if large and j in (4,6) else 5 if large else 3)
    button(20,'Save',w-(94 if large else 68),h-38,80 if large else 54,'saveDocument:',True)
    label(5,'Saved',(w-(205 if large else 168),9,190 if large else 154,28))
    a.msg(5,'setAlignment:',(2,))
    color(5,'126C61','Text')
    a.view(4,2,(14,9,315 if large else 196,28),'NSTextField')
    font(4,13)
    button(21,'Save As',338 if large else 216,9,86 if large else 82)
    a.string(6,DEFAULT).string(7,'Saved').string(8,'Unsaved').string(9,'Check file / edits')
    a.msg(1,'makeFirstResponder:',3).check(1)
    name = a.put(bytes(256))

    def incoming(initial=False):
        a.call('ryz_ls_next',name,256)
        nofile = skip()
        a.call('CFStringCreateWithCString',0,name,utf8).stow(90)
        a.msg(3,'ryz_openRTFAtPath:',90)
        refused = skip()
        a.msg(4,'setStringValue:',90).msg(1,'makeFirstResponder:',3)
        resume(refused)
        a.drop(90)
        if initial:
            done = skip(b'\xe9')
            resume(nofile)
            a.msg(4,'setStringValue:',6).msg(3,'ryz_openOrCreateRTF:',6)
            resume(done)
        else:
            resume(nofile)

    incoming(True)
    start = len(a.code)
    a.msg(21,'state')
    normal = skip()
    a.msg(21,'setState:',(0,)).msg(4,'stringValue').stow(91)
    a.msg(3,'ryz_saveRTFAs:',91).msg(1,'makeFirstResponder:',3)
    resume(normal)
    a.msg(3,'ryz_fileError')
    no_error = skip()
    a.msg(5,'setStringValue:',9)
    finish_error = skip(b'\xe9')
    resume(no_error)
    a.msg(3,'isDocumentEdited')
    clean = skip()
    a.msg(5,'setStringValue:',8)
    finish_dirty = skip(b'\xe9')
    resume(clean)
    a.msg(5,'setStringValue:',7)
    resume(finish_dirty)
    resume(finish_error)
    a.fp(0).call('ryz_ws_step')
    end = skip()
    incoming()
    a.code.extend(b'\xe9'+struct.pack('<i',start-len(a.code)-5))
    resume(end)
    if face:
        a.drop(80)
    a.drop(3,4,6,7,8,9,20,21)
    a.drop(*(10+i for i in range(len(items)) if large or i not in (4,7)))
    return a.msg(1,'close').drop(1).end().image()


def install(folder, font=None, small=False):
    size = (512,352) if small else (960,540)
    font = font.resolve() if font else None
    binary = program(*size, font.read_bytes() if font else None)
    folder.mkdir(parents=True,exist_ok=False)
    app = folder/'TextEdit.app/Contents'
    (app/'MacOS').mkdir(parents=True)
    (app/'MacOS/TextEdit').write_bytes(binary)
    (app/'Info.plist').write_bytes(PLIST)
    (folder/'apps.tsv').write_bytes(catalog(font=font))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path,help='new session directory')
    parser.add_argument('--font',type=Path,help='optional trusted local TrueType face')
    parser.add_argument('--small',action='store_true',help='use the 512 by 352 test display')
    opt = parser.parse_args()
    install(opt.folder,opt.font,opt.small)
    print('Start the shell from',opt.folder)
    print('Use --demand 8 --shell', '512 352' if opt.small else '960 540','apps.tsv desktop.state')
