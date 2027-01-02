# SPDX-License-Identifier: GPL-3.0-only
"""File operations and document editing through Finder and Mach-O clients."""
from pathlib import Path
import hashlib
import os
import struct
import subprocess
import unittest

import test_tos1_m33_shell as shell
import compact_macos_m34_check as ref

VOLUME='volume\tNotes\tShelf\tbook\n'
LAUNCH=b'\t\t\t\r'


def keys(text):
    return [shell.KEY+ord(c) for c in text]


def third(a,target,sel,x,y):
    # objc_msgSend uses r8 for the third parameter, a null NSError** or attributes.
    a.sel(sel)
    a.code.extend(b'\x48\x89\xc6\x45\x31\xc0')
    return a.arg(7,target).arg(2,x).arg(1,y).call('objc_msgSend')


def entries(raw):
    assert len(raw) in (ref.BANK,2*ref.BANK)
    versions={}
    for j in range(0,len(raw),ref.BANK):
        bank=raw[j:j+ref.BANK]
        assert bank[:4]==b'RFS1'
        gen,count=struct.unpack_from('<II',bank,4)
        checksum=2166136261
        for b in bank[:-4]:
            checksum=((checksum^b)*16777619)&0xffffffff
        assert struct.unpack_from('<I',bank,len(bank)-4)[0]==checksum
        assert gen>0 and count<=32 and (gen-1)%2==j//ref.BANK
        files={}
        for i in range(count):
            at=16+i*4240
            rev,trash,n=struct.unpack_from('<III',bank,at)
            path=bank[at+16:at+144].split(b'\0',1)[0].decode()
            assert path not in files and 0<rev<=gen and n<=4095
            files[path]=(rev,trash,bank[at+144:at+144+n])
        versions[gen]=files
    return max(versions),versions[max(versions)]


class Documents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shell.Shell.setUpClass.__func__(cls)

    def setUp(self):
        shell.Shell.setUp(self)
        self.cat.write_text(self.catalog+VOLUME)
        self.book=self.root/'book'

    cmd=shell.Shell.cmd
    drive=shell.Shell.drive

    def read(self):
        return entries(self.book.read_bytes())

    def app(self,a):
        program=a.fp(0).call('ryz_ws_step').check(0).end().image()
        (self.root/'first').write_bytes(program)
        _,s=self.drive(keys=LAUNCH,state='-')
        self.assertEqual((s['launches'],s['exits'],s['failures']),(1,1,0))

    def test_native_round_trip(self):
        self.cat.write_bytes(ref.CAT.replace(b'/tmp/',b'./'))
        (self.root/'tide34').write_bytes(ref.writer(shell.Desk))
        for i,events in enumerate([ref.KEYS,b'']):
            p=subprocess.run([self.display,'--capture','--demand','4','--shell','512','352','catalog','desktop'],
                             input=events,capture_output=True,cwd=self.root,timeout=15,check=True)
            self.assertIn(b'failures=0',p.stderr)
            self.assertIn(b'restored=%d'%i,p.stderr)
            self.assertIn(b'commits=%d'%(0 if i else 2),p.stderr)
            self.assertEqual(hashlib.sha256(p.stdout).hexdigest(),ref.RASTER)
            self.assertEqual(p.stdout.count(b'\0\xff\0'),384*176)
            self.assertEqual((self.root/'book34').read_bytes(),ref.expected())

    def test_finder_edit_undo_redo_and_restore(self):
        self.drive(*keys('\x14Sea.txt\rBlue\nwater!\x1a\x19\x13\x1b'))
        self.assertEqual(self.read(),(3,{'Notes/Sea.txt':(3,0,b'Blue\nwater!')}))
        _,s=self.drive(*keys('\x05\x08.\x13\x1b'))
        self.assertEqual(s['restored'],1)
        self.assertEqual(self.read()[1]['Notes/Sea.txt'],(4,0,b'Blue\nwater.'))

    def test_utf8_scalar_cursor_forward_delete(self):
        self.drive(*keys('\x14මතක.txt\rA🌊යාB\x02\x02\uf728\x02\x08\x13'))
        self.assertEqual(self.read()[1]['Notes/මතක.txt'][2],'AයB'.encode())

    def test_discard_and_revert_keep_last_save(self):
        self.drive(*keys('\x14A.txt\rkeep\x13bad\x12!\x1b\x1b?\x1b\x18'))
        self.assertEqual(self.read(),(3,{'Notes/A.txt':(3,0,b'keep')}))

    def test_name_prompt_cancel_and_save_as(self):
        self.drive(*keys('\x14A.txt\rX\x13Y\x0fNo\x1b\x0fB.txt\t\r\x1b'))
        self.assertEqual(self.read(),(4,{'Notes/A.txt':(3,0,b'X'),'Shelf/B.txt':(4,0,b'XY')}))

    def test_rename_move_copy_trash_restore(self):
        self.drive(*keys('\x14A.txt\rblue\x13\x1b\x12\x01B.txt\r\x02\x03\x01C.txt\t\r\x18'))
        self.assertEqual(self.read(),(7,{'Shelf/B.txt':(5,0,b'blue'),'Notes/C.txt':(7,1,b'blue')}))
        self.drive(*keys('\t\t\x18'))
        self.assertEqual(self.read()[1]['Notes/C.txt'],(8,0,b'blue'))

    def test_click_file_menu_and_save(self):
        # 480x320 Finder at (20,40), title File and the first menu action.
        self.drive(*shell.click(103,60),*shell.click(82,111),*keys('Tab.txt\rtext'),
                   *shell.click(343,212),*shell.click(415,212))
        self.assertEqual(self.read()[1]['Notes/Tab.txt'],(3,0,b'text'))

    def test_readonly_grant_requires_copy(self):
        self.cat.write_text(self.catalog+self.file+VOLUME)
        self.drive(*keys('\x05\x18\x03\x01Mine.txt\r\x05!\x13'))
        self.assertEqual((self.root/'body').read_bytes(),b'draft')
        self.assertEqual(self.read()[1]['Notes/Mine.txt'],(3,0,b'draft!'))

    def test_invalid_names_and_duplicates(self):
        self.drive(*keys('\x14A.txt\r\x1b'))
        before=self.book.read_bytes()
        for name in ['.hidden','a.TXT','../outside','a/b','a\\b','x:y','']:
            self.drive(*keys('\x14'+name+'\r\x1b'))
            self.assertEqual(self.book.read_bytes(),before)

    def test_filemanager_data_copy_move_and_trash(self):
        a=shell.client().msg('NSFileManager','defaultManager').stow(10)
        a.string(11,'Notes/A.txt').string(12,'Notes/B.txt').string(13,'Shelf/C.txt')
        a.string(14,'Notes').string(15,'B.txt')
        binary=b'\x00\xffraw\x00'
        a.call('CFDataCreate',0,a.put(binary),len(binary)).stow(16)
        third(a,10,'createFileAtPath:contents:attributes:',11,16).check(1)
        third(a,10,'createFileAtPath:contents:attributes:',11,16).check(0)
        third(a,10,'copyItemAtPath:toPath:error:',11,12).check(1)
        a.msg(10,'contentsOfDirectoryAtPath:error:',14,(0,)).stow(17)
        a.msg(17,'count').check(2).msg(17,'objectAtIndex:',(1,)).stow(18).msg(18,'isEqual:',15).check(1)
        third(a,10,'moveItemAtPath:toPath:error:',12,13).check(1)
        a.msg(10,'fileExistsAtPath:',12).check(0).msg(10,'ryz_trashItemAtPath:',13).check(1)
        a.msg(10,'fileExistsAtPath:',13).check(0).msg(10,'contentsAtPath:',13).check(0)
        a.msg(10,'ryz_restoreItemAtPath:',13).check(1).msg(10,'contentsAtPath:',13).stow(19)
        a.msg(19,'isEqual:',16).check(1).drop(11,12,13,14,15,16)
        self.app(a)
        self.assertEqual(self.read(),(6,{'Notes/A.txt':(2,0,binary),'Shelf/C.txt':(6,0,binary)}))

    def test_document_revision_conflict(self):
        a=shell.client().new(10,'NSDocument').msg('NSDocument','new').stow(11)
        a.string(12,'Notes/A.txt').string(13,'one').string(14,'two').string(15,'old')
        a.msg(10,'ryz_replaceText:',13).check(1).msg(10,'writeToFile:ofType:',12,(0,)).check(1)
        a.msg(11,'readFromFile:ofType:',12,(0,)).check(1)
        a.msg(10,'ryz_replaceText:',14).check(1).msg(10,'ryz_save').check(1)
        a.msg(11,'ryz_replaceText:',15).check(1).msg(11,'ryz_save').check(0)
        a.msg(11,'isDocumentEdited').check(1).msg(11,'ryz_reload').check(1)
        a.msg(11,'ryz_text').stow(16).msg(16,'isEqual:',14).check(1)
        self.app(a.drop(10,11,12,13,14,15))
        self.assertEqual(self.read(),(3,{'Notes/A.txt':(3,0,b'two')}))

    def test_document_binary_and_empty_file(self):
        a=shell.client().msg('NSDocument','new').stow(10)
        a.string(11,'Notes/Blob.bin')
        a.msg(10,'writeToFile:ofType:',11,(0,)).check(1)
        a.call('CFDataCreate',0,a.put(b'\0\xff'),2).stow(12)
        third(a,10,'readFromData:ofType:error:',12,(0,)).check(1)
        a.msg(10,'ryz_text').check(0).msg(10,'saveDocument:',(0,))
        a.msg(10,'ryz_reload').check(1).msg(10,'dataOfType:error:',(0,),(0,)).stow(13)
        self.app(a.msg(13,'isEqual:',12).check(1).drop(10,11,12))
        self.assertEqual(self.read(),(3,{'Notes/Blob.bin':(3,0,b'\0\xff')}))

    def test_no_volume_and_unknown_paths(self):
        self.cat.write_text(self.catalog+self.file)
        a=shell.client().msg('NSFileManager','defaultManager').stow(10)
        a.string(11,'Notes/A').string(12,'Draft.txt')
        third(a,10,'createFileAtPath:contents:attributes:',11,(0,)).check(0)
        self.app(a.msg(10,'contentsAtPath:',12).check(0).drop(11,12))
        self.assertFalse(self.book.exists())

    def test_large_binary_boundary(self):
        a=shell.client().msg('NSFileManager','defaultManager').stow(10)
        body=bytes(range(256))*15+bytes(255)
        a.string(11,'Notes/Large.bin').call('CFDataCreate',0,a.put(body),len(body)).stow(12)
        third(a,10,'createFileAtPath:contents:attributes:',11,12).check(1)
        a.msg(10,'contentsAtPath:',11).stow(13).msg(13,'isEqual:',12).check(1)
        self.app(a.drop(11,12))
        self.assertEqual(self.read()[1]['Notes/Large.bin'][2],body)

    def test_truncated_new_bank_and_resume(self):
        self.drive(*keys('\x14A.txt\rhello\x13!\x13'))
        self.assertEqual(self.read()[0],4)
        self.book.write_bytes(self.book.read_bytes()[:-1])
        self.drive(*keys('\x05?\x13'))
        self.assertEqual(self.read(),(4,{'Notes/A.txt':(4,0,b'hello?')}))

    def test_invalid_newest_checksum(self):
        self.drive(*keys('\x14A.txt\rhello\x13'))
        buf=bytearray(self.book.read_bytes())
        buf[160]^=1
        self.book.write_bytes(buf)
        self.drive(*keys('\x05Yes\x13'))
        self.assertEqual(self.read()[1]['Notes/A.txt'],(3,0,b'Yes'))

    def test_invalid_volume_and_joint_use(self):
        for text in [self.catalog+VOLUME*2,self.catalog+VOLUME.replace('Shelf','Notes'),
                     self.catalog+VOLUME.replace('Shelf','Trash'),self.catalog+VOLUME.replace('book','desktop')]:
            self.cat.write_text(text)
            self.drive(keys=b'',want=65)
        self.cat.write_text(self.catalog+VOLUME)
        for data in (b'foreign',bytes(2*ref.BANK+1)):
            self.book.write_bytes(data)
            self.drive(keys=b'',want=65)
            self.assertEqual(self.book.read_bytes(),data)

    def test_link_refusal(self):
        self.book.symlink_to('body')
        self.drive(keys=b'',want=65)
        self.book.unlink()
        os.link(self.root/'body',self.book)
        self.drive(keys=b'',want=65)
        self.assertEqual((self.root/'body').read_bytes(),b'draft')

    def test_exclusive_writer_and_visible_commit(self):
        with subprocess.Popen(self.cmd(),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,cwd=self.root) as proc:
            try:
                self.assertEqual(len(proc.stdout.read(shell.SIZE)),shell.SIZE)
                self.drive(keys=b'',want=65,state='-')
                for event in keys('\x14A\rX\x13'):
                    proc.stdin.write(struct.pack('<I',event))
                    proc.stdin.flush()
                    self.assertEqual(len(proc.stdout.read(shell.SIZE)),shell.SIZE)
                self.assertEqual(self.read(),(3,{'Notes/A':(3,0,b'X')}))
                proc.kill()
                proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:proc.kill()
        self.drive(keys=b'')
        self.assertEqual(self.read()[1]['Notes/A'][2],b'X')

    def test_two_workers_cannot_overwrite_each_other(self):
        first=shell.client().msg('NSDocument','new').stow(10)
        first.string(11,'Notes/Tide.txt').string(12,'north')
        first.msg(10,'writeToFile:ofType:',11,(0,)).check(1)
        first.call('ryz_ls_launch',first.put(b'Paper\0')).check(2)
        other=shell.client().msg('NSDocument','new').stow(10)
        other.string(11,'Notes/Tide.txt').string(12,'south')
        other.msg(10,'readFromFile:ofType:',11,(0,)).check(1)
        for slot,app in enumerate((first,other)):
            app.fp(0).call('ryz_ws_step').check(1)
            app.msg(10,'ryz_replaceText:',12).check(1).msg(10,'ryz_save').check(1-slot)
            app.msg(10,'isDocumentEdited').check(slot)
            app.drop(10,11,12).fp(0).call('ryz_ws_step').check(0)
            (self.root/('second' if slot else 'first')).write_bytes(app.end().image())
        self.cat.write_text(self.catalog+self.second+VOLUME)
        _,stats=self.drive(*keys('\t\t\t\r'),shell.IDLE)
        self.assertEqual((stats['launches'],stats['exits'],stats['failures']),(2,2,0))
        self.assertEqual(self.read()[1],{'Notes/Tide.txt':(3,0,b'north')})

    def test_launchservices_reopens_moved_document(self):
        self.drive(*keys('\x14Tide.txt\rmoon\x13\x1b\x02'))
        a=shell.client()
        shell.take(a,'Shelf/Tide.txt',b'moon')
        (self.root/'first').write_bytes(a.fp(0).call('ryz_ws_step').check(0).end().image())
        for events in [b'\r',b'']:
            _,stats=self.drive(keys=events)
            self.assertEqual((stats['launches'],stats['reads'],stats['failures']),(1,1,0))

    def test_editor_vertical_and_mouse_position(self):
        self.drive(*keys('\x14D\rWind\nSky\uf700!\uf701.'),
                   *shell.click(55,104),*keys('>\x13'))
        self.assertEqual(self.read()[1]['Notes/D'][2],b'>Win!d\nSky.')

    def test_filemanager_denies_ungranted_paths(self):
        a=shell.client().msg('NSFileManager','defaultManager').stow(10)
        for i,path in enumerate(('Notes/../body','Shelf/.file','/tmp/log','Notes/x/y','Notes/ab:c','Book/abc'),11):
            a.string(i,path)
            third(a,10,'createFileAtPath:contents:attributes:',i,(0,)).check(0)
            a.msg(10,'fileExistsAtPath:',i).check(0).drop(i)
        self.app(a)
        self.assertEqual(self.read(),(1,{}))
