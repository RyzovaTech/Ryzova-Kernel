# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the mapped result grant via x64 loads, stores and Win32 calls."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import test_compact_windows_w24_outputs as w
from compact_windows_w26_views import EXPECTED, GRANTS, INPUT, OPTS, PATCH, fixture

NAMES = w.NAMES+('MapViewOfFile','FlushViewOfFile','UnmapViewOfFile',
                 'CreateFileMappingA','DeleteFileW','MoveFileExW','MoveFileW','CopyFileW')
GROUP = ['-output-dir','group']
FLAGS = GROUP+['-mapped-output','a','data']
SECOND = ['-output-file','b','other']


def invoke(c,name):
    return c.invoke(NAMES.index(name))


def stack(c,offset,value):
    return c.emit('48b8').emit(struct.pack('<Q',value)).emit('48894424').emit(bytes([offset]))


def section(c=None,size=8,protect=4,named=0,ansi=False):
    if c is None:
        c = w.opened()
    c.emit('4889f9 31d2 41b8').emit(w.dword(protect)).emit('41b9').emit(w.dword(size>>32))
    stack(c,32,size & 0xffffffff)
    stack(c,40,named)
    return invoke(c,'CreateFileMappingA' if ansi else 'CreateFileMappingW').emit('4889c6')


def view(c=None,offset=0,length=0,access=2):
    if c is None:
        c = section()
    c.emit('4889f1 ba').emit(w.dword(access)).emit('41b8').emit(w.dword(offset>>32))
    c.emit('41b9').emit(w.dword(offset & 0xffffffff))
    return invoke(stack(c,32,length),'MapViewOfFile').emit('4889c3')


def close(c,reg='4889f1'):
    return invoke(c.emit(reg),'CloseHandle')


def unmap(c):
    return invoke(c.emit('4889d9'),'UnmapViewOfFile')


def flush(c,delta=0,n=0):
    c.emit('488d8b').emit(w.dword(delta)).emit('48ba').emit(struct.pack('<Q',n))
    return invoke(c,'FlushViewOfFile')


def program(c,error=False):
    data = bytearray(0x400)
    data[:4] = b'a\0\0\0'
    data[16:20] = b'b\0\0\0'
    data[32:36] = b'c\0\0\0'
    data[64:68] = b'ABCD'
    if error:
        invoke(c,'GetLastError')
    else:
        c.emit('31c0')
    return w.client(c,NAMES,data)


class MappedOutputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.runner = Path(tmp.name).resolve()/'scale'
        w.build(cls.runner)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.dest = self.work/'group'
        self.source = self.work/'source'
        self.source.write_bytes(INPUT)

    def check(self,c,flags=FLAGS,code=0,error=0,status='ok',want=None):
        exe = self.work/'app.exe'
        blob = c if isinstance(c,bytes) else program(c,error)
        exe.write_bytes(blob)
        before = self.source.read_bytes()
        cmd = [self.runner,'-cli','-swap','private',*flags,'-argv',exe]
        p = subprocess.run(cmd,cwd=self.work,capture_output=True,input=b'',timeout=20)
        rc = (error if error<256 else 1) if error else code
        self.assertEqual((p.returncode,p.stdout),(rc,b''),p.stderr)
        self.assertIn(('status='+status+' ').encode(),p.stderr)
        if error:
            self.assertIn(f' code={error} '.encode(),p.stderr)
        self.assertEqual(self.source.read_bytes(),before)
        self.assertEqual(exe.read_bytes(),blob)
        self.assertFalse((self.work/'private').exists())
        self.assertFalse(list(self.work.glob('.cw25-*')))
        if want is None:
            self.assertFalse(self.dest.exists())
        else:
            self.assertEqual({p.name:p.read_bytes() for p in self.dest.iterdir()},want)
        return p.stderr

    def test_windows_editor(self):
        log = self.check(fixture(),OPTS[5:]+GROUP+GRANTS,want={'text':EXPECTED,'proof':PATCH})
        self.assertIn(b'maps=2 views=4 unmapped=4 peak=3 ',log)
        self.assertIn(b'bytes=131120 charged=131136 size=131088 published=2',log)

    def test_flush_cannot_commit_before_exit(self):
        log = self.check(fixture(True),OPTS[5:]+GROUP+GRANTS,code=23)
        self.assertIn(b'published=0',log)

    def test_group_and_explicit_rights_required(self):
        for flags in (FLAGS[2:],FLAGS+['-a','0xffffffd'],FLAGS+['-mapped-output','A','other'],
                      FLAGS+['-mapped-output','c','DATA'],FLAGS+['-mapped-output','x','../out']):
            log = self.check(section(),flags,code=10,status='api-policy')
            self.assertIn(b'steps=0 ',log)
        for kind in ('-output-file','-stdout-file','-stderr-file'):
            c = w.opened(mode=1 if kind=='-output-file' else 3)
            self.check(section(c),GROUP+[kind,'a','data'],error=5)

    def test_no_input_upgrade_even_with_output_grant(self):
        for kind in ('-input-file','-map-file'):
            self.source.write_bytes(b'original')
            flags = GROUP+[kind,'a','source','-mapped-output','b','other']
            self.check(section(w.opened(mode=3,access=0x80000000)),flags,error=5)

    def test_read_write_section_needs_both_rights(self):
        self.check(section(w.opened(access=0x40000000)),error=5)
        c = w.opened(w.write(w.opened()),mode=3,access=0x80000000)
        self.check(section(c,size=4),error=5)

    def test_only_unnamed_nonexecutable_sections(self):
        self.check(section(named=1),error=50)
        for protect in [0,8,0x20,0x40,0x1000004]:
            self.check(section(protect=protect),error=5)
        for access in [0,1,3,0x20,0x22,0xf001f]:
            self.check(view(access=access),error=5)

    def test_empty_and_readonly_sections(self):
        self.check(section(size=0),error=1006)
        self.check(section(protect=2),error=5)
        self.check(view(section(w.write(w.opened()),0,2)),error=5)
        self.check(view(access=4).emit('c60321'),code=6,status='memory-fault')

    def test_ansi_create_combined_access_and_implicit_teardown(self):
        c = view(section(ansi=True),access=6).emit('c643075a')
        log = self.check(c,want={'data':bytes(7)+b'Z'})
        self.assertIn(b'writes=1 bytes=1 charged=9 size=8 published=1',log)

    def test_mapping_preserves_prefix_and_zero_fills_extension(self):
        c = view(section(w.write(w.opened()),12)).emit('c6430b21')
        self.check(c,want={'data':b'ABCD'+bytes(7)+b'!'})

    def test_section_length_does_not_follow_later_growth(self):
        c = section(size=4).emit('4889f5')   # preserve first section in RBP
        section(c,size=8).emit('4889ee')     # restore it to RSI
        self.check(view(c,length=5),error=87)

    def test_offset_alignment_bounds_and_guard(self):
        self.check(view(offset=1),error=1132)
        self.check(view(offset=65536),error=87)
        self.check(view(length=2**64-1),error=87)
        self.check(view(length=4).emit('c7430141424344'),code=6,status='memory-fault')
        self.check(view().emit('c6430821'),code=6,status='memory-fault')

    def test_retired_address_and_readonly_slot_reuse(self):
        self.check(unmap(view()).emit('c60321'),code=6,status='memory-fault')
        self.check(view(unmap(view()),access=4).emit('c60321'),code=6,status='memory-fault')
        self.check(unmap(unmap(view())),error=487)

    def test_flush_range_and_permission(self):
        for offset,n in [(8,0),(7,2),(1,2**64-1)]:
            self.check(flush(view(),offset,n),error=487)
        self.check(flush(unmap(view())),error=487)
        self.check(flush(view()),FLAGS+['-a','0xfffbfff'],code=10,status='api-policy')
        self.check(flush(flush(view().emit('c643075a'),7,1),2),want={'data':bytes(7)+b'Z'})

    def test_readonly_section_reflects_disk_handle_writes(self):
        c = view(section(w.write(w.opened()),0,2),access=4)
        w.write(w.seek(c,1),n=1)
        c.emit('0fb64301 83e841')  # read back 'A' from the mapped byte
        self.check(w.handle(c.emit('89c1'),'GetLastError') if False else
                   program(invoke(c.emit('89c1'),'ExitProcess')),want={'data':b'AACD'})

    def test_mapped_destination_is_pinned_against_replacement(self):
        for op in ('CopyFileW','MoveFileExW'):
            c = close(close(view()),'4889f9')
            # Only a view pins a. Copy the input to b and try to replace a.
            invoke(c.lea('rcx',w.PATH+32).lea('rdx',w.PATH+16).emit('4531c0'),'CopyFileW')
            c.lea('rcx',w.PATH+16).lea('rdx',w.PATH).emit('41b8').emit(w.dword(int(op=='MoveFileExW')))
            self.check(invoke(c,op),FLAGS+SECOND+['-map-file','c','source'],error=32)

    def test_mapped_store_into_readonly_input_faults(self):
        c = section(w.opened(mode=3,access=0x80000000),size=0,protect=2)
        flags = GROUP+['-map-file','a','source','-mapped-output','b','other']
        self.check(view(c,access=4).emit('c60321'),flags,code=6,status='memory-fault')

    def test_section_pins_resize_and_recreate(self):
        self.check(w.handle(section(),'SetEndOfFile'),error=1224)
        for mode in (2,5):
            self.check(w.opened(close(view()),mode=mode),error=1224)

    def test_view_outlives_handles_and_pins_mutations(self):
        for name in ('DeleteFileW','MoveFileW','CopyFileW'):
            c = close(close(view()),'4889f9')
            c.lea('rcx',w.PATH).lea('rdx',w.PATH+16).emit('4531c0')
            self.check(invoke(c,name),FLAGS+SECOND,error=32)

    def test_duplicate_pins_after_original_close(self):
        c = section().emit('48c7c1ffffffff 4889f2 49c7c0ffffffff').lea('r9',w.COUNT)
        stack(c,32,0)
        stack(c,40,0)
        invoke(stack(c,48,2),'DuplicateHandle')
        self.check(w.handle(close(c),'SetEndOfFile'),error=1224)

    def test_release_allows_truncate_and_rename(self):
        c = unmap(close(view().emit('c60321')))
        w.handle(w.seek(c,1),'SetEndOfFile')
        close(c,'4889f9').lea('rcx',w.PATH).lea('rdx',w.PATH+16)
        self.check(invoke(c,'MoveFileW'),FLAGS+SECOND,want={'other':b'!'})

    def test_same_file_write_overlaps_multiple_chunks(self):
        # Shift 96 KiB by one byte using a mapped source on the very same file.
        c = invoke(w.prologue().lea('rcx',w.PATH+16).lea('rdx',w.PATH).emit('4531c0'),'CopyFileW')
        view(section(w.opened(c,mode=3),0))
        w.seek(c,1).emit('4889f9 4889da 41b800800100').lea('r9',w.COUNT)
        invoke(stack(c,32,0),'WriteFile')
        self.check(c,FLAGS+['-map-file','b','source'],
                   want={'data':INPUT[:1]+INPUT[:98304]+INPUT[98305:]})

    def test_readfile_into_overlapping_view(self):
        c = invoke(w.prologue().lea('rcx',w.PATH+16).lea('rdx',w.PATH).emit('4531c0'),'CopyFileW')
        view(section(w.opened(c,mode=3),0))
        c.emit('4889f9 488d5301 41b800000100').lea('r9',w.COUNT)
        invoke(stack(c,32,0),'ReadFile')
        log = self.check(c,FLAGS+['-map-file','b','source'],
                         want={'data':INPUT[:1]+INPUT[:65536]+INPUT[65537:]})
        self.assertIn(b'charged=196608 ',log)

    def test_per_file_limit_discards_staged_results(self):
        for size in (w.LIMIT+1,2**32+1,2**64-1):
            self.check(section(size=size),code=3,status='bounds')

    def test_extension_and_stores_share_quota(self):
        c = w.opened()
        for _ in range(3):
            close(section(c,w.LIMIT))
            w.handle(c,'SetEndOfFile')
        c = view(section(c,w.LIMIT)).emit('c60321')
        log = self.check(c,code=3,status='bounds')
        self.assertIn(b'charged=4194304 ',log)

    def test_interruption_rolls_back_live_view(self):
        self.check(view().emit('c60321 ebfe'),FLAGS+['-b','100'],code=8,status='instruction-budget')


if __name__=='__main__':
    unittest.main()
