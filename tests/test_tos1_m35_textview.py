# SPDX-License-Identifier: GPL-3.0-only
"""Exercise NSTextView through bound Mach-O selectors and WS31 events."""
import hashlib
import subprocess
import unittest

import test_tos1_m33_shell as shell
import test_tos1_m34_documents as docs
import compact_macos_m35_check as ref
import compact_macos_m35_textedit as editor

HEADER = b'{\\rtf1\\ansi\\uc1\\fs32 '


def view():
    return shell.client().new(3,'NSTextView')


def data(a, slot, raw):
    return a.call('CFDataCreate',0,a.put(raw),len(raw)).stow(slot)


def expect(a, text, selector='string', slot=3):
    a.msg(slot,selector).stow(72).string(73,text).msg(72,'isEqual:',73).check(1).drop(73)


class TextView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shell.Shell.setUpClass.__func__(cls)

    setUp=docs.Documents.setUp
    cmd=shell.Shell.cmd
    drive=shell.Shell.drive
    read=docs.Documents.read
    app=docs.Documents.app

    def test_utf16_pair_and_scalar_boundaries(self):
        a=view().string(4,'A🌊ගාල්ල').msg(3,'setString:',4).check(1)
        a.msg(3,'setSelectedRange:',(1,),(2,)).check(1)
        for start,n in [(1,1),(2,0),(0,999),(2**64-1,3),(1,2**64-1)]:
            a.msg(3,'setSelectedRange:',(start,),(n,)).check(0)
        a.msg(3,'selectedRange').check(1)
        a.code.extend(b'\x48\x89\xd0')
        a.check(2)
        expect(a,'🌊','ryz_selectedString')
        a.string(5,' · ').msg(3,'insertText:',5).check(1)
        expect(a,'A · ගාල්ල')
        self.app(a.drop(3,4,5))

    def test_nested_styles_and_escaped_rtf(self):
        raw=br'{\rtf1\ansi\uc1 A{\b B{\i C}\ul D}E\par \{x\}\\\tab \u-10180?\u-8438?}'
        a=data(view(),4,raw).msg(3,'ryz_setRTF:',4).check(1)
        expect(a,'ABCDE\n{x}\\\t🌊')
        for i,bits in enumerate([0,1,3,5,0]):
            a.msg(3,'ryz_styleAtIndex:',(i,)).check(bits)
        a.msg(3,'ryz_RTF').stow(6).new(7,'NSTextView').msg(7,'ryz_setRTF:',6).check(1)
        a.msg(7,'ryz_RTF').stow(8).msg(8,'isEqual:',6).check(1)
        self.app(a.drop(3,4,7))

    def test_reject_damaged_stream_without_changing_selection_or_undo(self):
        bad=[b'',b'plain',br'{\rtf2 text}',br'{\rtf1 a',br'{\rtf1 b}extra',
             br'{\rtf1 \object x}',br'{\rtf1 \bin5 abcde}',br'{\rtf1 \u-10240?}',
             br'{\rtf1 \u-8193?}',br'{\rtf1 \u65536?}',br'{\rtf1 \u0?}',
             br'{\rtf1 \uc2\u65??}',br'{\rtf1 \b123456 x}',br'{\rtf1 \uc1\u22}',
             br'{\rtf1 '+b'{'*17+b'}'*18,br'{\rtf1 a'+b'\x00}',br'{\rtf1 \fonttbl }']
        a=view().string(4,'keep').msg(3,'setString:',4).msg(3,'selectAll:',(0,))
        for raw in bad:
            data(a,5,raw).msg(3,'ryz_setRTF:',5).check(0).drop(5)
        expect(a,'keep','ryz_selectedString')
        a.msg(3,'undo:',(0,)).check(1)
        expect(a,'')
        self.app(a.drop(3,4))

    def test_range_roundtrip_and_style_reset(self):
        a=view().string(4,'First second').msg(3,'setString:',4)
        a.msg(3,'setSelectedRange:',(0,),(5,)).msg(3,'ryz_toggleStyle:',(31,)).check(1)
        a.msg(3,'RTFFromRange:',(0,),(5,)).stow(5)
        a.rip(b'\x4c\x8b\x05',a.base+8*5).msg(3,'replaceCharactersInRange:withRTF:',(6,),(6,)).check(1)
        expect(a,'First First')
        a.msg(3,'ryz_styleAtIndex:',(7,)).check(31)
        a.rip(b'\x4c\x8b\x05',a.base+8*4).msg(3,'replaceCharactersInRange:withString:',(0,),(5,)).check(1)
        a.msg(3,'ryz_styleAtIndex:',(1,)).check(0)
        a.msg(3,'RTFFromRange:',(2**64-1,),(0,)).check(0)
        self.app(a.drop(3,4))

    def test_undo_redo_format_and_branch(self):
        a=view().string(4,'text').msg(3,'setString:',4).msg(3,'selectAll:',(0,))
        for name in ['toggleBoldface:','underline:','toggleItalics:','strikethrough:','ryz_heading:']:
            a.msg(3,name,(0,)).check(1)
        for action,bits in [('undo:',15),('undo:',7),('redo:',15),('underline:',11)]:
            a.msg(3,action,(0,)).check(1).msg(3,'ryz_styleAtIndex:',(0,)).check(bits)
        a.msg(3,'redo:',(0,)).check(0)
        self.app(a.drop(3,4))

    def test_rich_copy_plain_fallback_and_invalidation(self):
        a=view().string(4,'Leaf').constant(5,'NSPasteboardTypeRTF').string(6,'public.utf8-plain-text')
        a.msg(3,'setString:',4).msg(3,'selectAll:',(0,)).msg(3,'toggleBoldface:',(0,))
        a.msg(3,'cut:',(0,)).check(1)
        expect(a,'')
        a.msg('NSPasteboard','generalPasteboard').stow(7).msg(7,'changeCount').check(1)
        a.msg(7,'stringForType:',6).stow(8).msg(8,'isEqual:',4).check(1)
        a.msg(3,'paste:',(0,)).check(1).msg(3,'ryz_styleAtIndex:',(0,)).check(1)
        a.msg(7,'dataForType:',5).stow(9).msg(3,'ryz_RTF').stow(10).msg(9,'isEqual:',10).check(1)
        a.msg(7,'setString:forType:',4,6).check(1).msg(7,'dataForType:',5).check(0)
        a.msg(7,'clearContents').check(3).msg(3,'paste:',(0,)).check(0)
        expect(a,'Leaf')
        self.app(a.drop(3,4,6))

    def test_reject_broken_clip_without_losing_previous(self):
        a=view().msg('NSPasteboard','generalPasteboard').stow(4).string(5,'public.rtf')
        data(a,6,br'{\rtf1 \b Hello}').msg(4,'setData:forType:',6,5).check(1)
        data(a,7,b'invalid').msg(4,'setData:forType:',7,5).check(0)
        a.msg(4,'changeCount').check(1).msg(3,'pasteAsPlainText:',(0,)).check(1)
        a.msg(3,'ryz_styleAtIndex:',(0,)).check(0).msg(3,'paste:',(0,)).check(1)
        a.msg(3,'ryz_styleAtIndex:',(5,)).check(1)
        expect(a,'HelloHello')
        self.app(a.drop(3,5,6,7))

    def test_clip_between_workers(self):
        a=view().string(4,'Sea 🌊').msg(3,'setString:',4).msg(3,'selectAll:',(0,))
        a.msg(3,'toggleItalics:',(0,)).msg(3,'copy:',(0,)).check(1)
        a.call('ryz_ls_launch',a.put(b'Paper\0')).check(2).drop(4)
        b=view().msg(3,'paste:',(0,)).check(1).msg(3,'ryz_styleAtIndex:',(4,)).check(2)
        expect(b,'Sea 🌊')
        for app,path in [(a,'first'),(b,'second')]:
            app.drop(3).fp(0).call('ryz_ws_step').check(0)
            (self.root/path).write_bytes(app.end().image())
        self.cat.write_text(self.catalog+self.second+docs.VOLUME)
        _,stats=self.drive(keys=docs.LAUNCH)
        self.assertEqual((stats['launches'],stats['exits'],stats['failures']),(2,2,0))

    def test_noneditable_copy_and_no_mutation(self):
        a=view().string(4,'Stay').msg(3,'setString:',4).msg(3,'selectAll:',(0,))
        a.msg(3,'setEditable:',(0,)).msg(3,'copy:',(0,)).check(1)
        for op in ['cut:','paste:','undo:','delete:','underline:']:
            a.msg(3,op,(0,)).check(0)
        expect(a,'Stay')
        self.app(a.drop(3,4))

    def test_bounds_and_atomic_save_refusal(self):
        a=view().string(4,'Notes/A.rtf').msg(3,'ryz_openOrCreateRTF:',4).check(1)
        a.string(5,'ග'*900).msg(3,'setString:',5).check(1)
        a.msg(3,'ryz_RTF').check(0).msg(3,'saveDocument:',(0,)).check(0)
        a.msg(3,'isDocumentEdited').check(1).msg(3,'ryz_fileError').check(1)
        a.string(6,'x'*1025).msg(3,'setString:',6).check(0)
        a.msg(3,'string').stow(7).msg(7,'isEqual:',5).check(1)
        self.app(a.drop(3,4,5,6))
        self.assertEqual(self.read()[1]['Notes/A.rtf'][2],HEADER+b'}')

    def test_conflicting_save_preserves_edits_for_save_as(self):
        a=view().new(4,'NSTextView').string(5,'Notes/A.rtf').string(6,'Shelf/B.rtf')
        a.msg(3,'ryz_openOrCreateRTF:',5).check(1).msg(4,'ryz_openRTFAtPath:',5).check(1)
        for i,s in [(3,'North'),(4,'South')]:
            a.string(7,s).msg(i,'setString:',7).drop(7)
            a.msg(i,'saveDocument:',(0,)).check(int(i==3))
        a.msg(4,'ryz_openRTFAtPath:',5).check(0).msg(4,'isDocumentEdited').check(1)
        a.msg(4,'ryz_saveRTFAs:',6).check(1).msg(4,'isDocumentEdited').check(0)
        self.app(a.drop(3,4,5,6))
        self.assertEqual(self.read()[1],{'Notes/A.rtf':(3,0,HEADER+b'North}'),
                                        'Shelf/B.rtf':(4,0,HEADER+b'South}')})

    def test_history_eviction_and_baseline(self):
        a=view().string(4,'X')
        for _ in range(15):
            a.msg(3,'insertText:',4).check(1)
        for _ in range(11):
            a.msg(3,'undo:',(0,)).check(1)
        a.msg(3,'undo:',(0,)).check(0).msg(3,'isDocumentEdited').check(1)
        expect(a,'XXXX')
        self.app(a.drop(3,4))

    def test_bad_open_keeps_document_binding(self):
        a=view().string(4,'Notes/A.rtf').string(5,'Notes/invalid.rtf')
        a.msg(3,'ryz_openOrCreateRTF:',4).check(1)
        a.msg('NSFileManager','defaultManager').stow(6)
        data(a,7,br'{\rtf1 \object x}')
        docs.third(a,6,'createFileAtPath:contents:attributes:',5,7).check(1)
        a.msg(3,'ryz_openOrCreateRTF:',5).check(0).string(8,'OK')
        a.msg(3,'insertText:',8).msg(3,'saveDocument:',(0,)).check(1)
        self.app(a.drop(3,4,5,7,8))
        self.assertEqual(self.read()[1]['Notes/A.rtf'][2],HEADER+b'OK}')
        self.assertEqual(self.read()[1]['Notes/invalid.rtf'][2],br'{\rtf1 \object x}')

    def test_undo_back_to_saved_baseline(self):
        a=view().string(4,'Notes/A.rtf').string(5,'Title')
        a.msg(3,'setString:',5).msg(3,'ryz_saveRTFAs:',4).check(1)
        a.msg(3,'selectAll:',(0,)).msg(3,'toggleBoldface:',(0,))
        a.msg(3,'isDocumentEdited').check(1).msg(3,'saveDocument:',(0,)).check(1)
        a.msg(3,'undo:',(0,)).msg(3,'isDocumentEdited').check(1)
        a.msg(3,'redo:',(0,)).msg(3,'isDocumentEdited').check(0)
        self.app(a.drop(3,4,5))

    def test_native_bundle_save_and_reopen(self):
        folder=self.root/'editor'
        editor.install(folder,small=True)
        binary=folder/'TextEdit.app/Contents/MacOS/TextEdit'
        binary.write_bytes(editor.program(ref.W,ref.H))
        for i,events in enumerate((ref.KEYS,b'')):
            p=subprocess.run([self.display,'--capture','--demand','8','--shell',
                              str(ref.W),str(ref.H),'apps.tsv','desktop.state'],
                             input=events,capture_output=True,cwd=folder,timeout=40,check=True)
            self.assertIn(b'failures=0',p.stderr)
            self.assertIn(b'commits=%d'%(0 if i else 2),p.stderr)
            self.assertIn(b'delivered=%d'%i,p.stderr)
            self.assertEqual(hashlib.sha256(p.stdout).hexdigest(),ref.RASTER)
            self.assertEqual((folder/'papers.rfs').read_bytes(),ref.expected())

    def desktop(self):
        (self.root/'first').write_bytes(editor.program(480,320))

    def test_drag_format_toolbar_and_copy(self):
        self.desktop()
        launch=docs.keys('\t\t\t\rSunset')
        drag=[(2<<24)|(141<<12)|x for x in (40,69)]+[(5<<24)|(141<<12)|69]
        raw,s=self.drive(*launch,*drag,*shell.click(115,100),*shell.click(321,100),
                         *docs.keys('\uf703\x16\x13'))
        self.assertEqual(s['failures'],0)
        self.assertNotEqual(raw[(len(launch))*shell.SIZE:][:shell.SIZE],raw[-shell.SIZE:])
        self.assertEqual(self.read()[1][editor.DEFAULT][2],HEADER+br'{\b SunSun}set}')

    def test_multiline_keyboard_and_scroll(self):
        self.desktop()
        _,s=self.drive(*docs.keys('\t\t\t\rA\rB\rC\rD\uf700!\uf702\uf728\x13'))
        self.assertEqual(s['failures'],0)
        self.assertEqual(self.read()[1][editor.DEFAULT][2],HEADER+br'A\par B\par C\par D}')

    def test_quit_guard_then_save(self):
        self.desktop()
        _,s=self.drive(keys=docs.LAUNCH+b'Note\x17!\x13')
        self.assertEqual(s['failures'],0)
        self.assertEqual(self.read()[1][editor.DEFAULT][2],HEADER+b'Note!}')

    def test_second_quit_discards(self):
        self.desktop()
        _,s=self.drive(keys=docs.LAUNCH+b'Note\x17\x17')
        self.assertEqual((s['exits'],s['failures']),(1,0))
        self.assertEqual(self.read()[1][editor.DEFAULT][2],ref.EMPTY)
        self.assertEqual(self.drive(keys=b'')[1]['launches'],0)

    def test_save_as_tracks_new_document(self):
        self.desktop()
        path='Notes/Copy.rtf'
        _,s=self.drive(*docs.keys('\t\t\t\rSea'),*shell.click(80,221),
                       *docs.keys('\b'*len(editor.DEFAULT)+path),*shell.click(260,221))
        self.assertEqual(s['failures'],0)
        self.assertEqual(self.read()[1][path][2],HEADER+b'Sea}')
        self.assertEqual(self.drive(keys=b'!\x13')[1]['delivered'],1)
        self.assertEqual(self.read()[1][path][2],HEADER+b'Sea!}')
        self.assertEqual(self.read()[1][editor.DEFAULT][2],ref.EMPTY)
