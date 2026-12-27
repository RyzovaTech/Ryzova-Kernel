# SPDX-License-Identifier: GPL-3.0-only
"""Offline PE32+ tests of result grants, per-file lifetime and group publication."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import test_compact_windows_w24_outputs as w
from compact_windows_w25_results import CLIENT, ERR, INPUT, OPTS, OUT, fixture, trace

GROUP = ['-output-dir','batch']
STREAMS = ['-stdout-file','o','out','-stderr-file','e','err']
SOURCE = ['-map-file','src','source']
NAMES = w.NAMES+('CopyFileW','MoveFileW','MoveFileExW','DeleteFileW')
PATHS = ('a','b','c','d','e','f','g','h','src','missing','../a','o','B','*')


def grants(*names):
    return [arg for name in names for arg in ('-output-file',name,name+'.bin')]


def ptr(name):
    return 0x2800+32*PATHS.index(name)


def change(c,op,src,dst=None,flag=0):
    c.lea('rcx',ptr(src))
    if dst:
        c.lea('rdx',ptr(dst)).emit('41b8').emit(struct.pack('<I',flag))
    return c.invoke(NAMES.index(op))


def copy(c,dst,src='src',exclusive=False):
    return change(c,'CopyFileW',src,dst,exclusive)


def program(c,expected=0):
    data = bytearray(0x400)
    data[:2] = b'a\0'
    data[64:68] = b'ABCD'
    for name in PATHS:
        start = ptr(name)-w.PATH
        raw = name.encode('utf-16le')
        data[start:start+len(raw)] = raw
    if expected:
        # Return the actual error so the test can distinguish refusal reasons.
        w.call(c,'GetLastError')
    else:
        c.emit('31c0')
    return w.client(c,NAMES,data)


def stream(c,index,n):
    w.call(c.emit('b9').emit(struct.pack('<i',-11-index)),'GetStdHandle')
    return w.write(c.emit('4889c7'),n)


class Results(unittest.TestCase):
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
        self.dest = self.work/'batch'
        self.src = self.work/'source'
        self.src.write_bytes(INPUT)
        self.exe = self.work/'app.exe'

    def args(self,flags):
        return [self.runner,'-cli','-swap','private',*flags,'-argv',self.exe]

    def check(self,c,flags=None,code=0,error=0,stdout=b''):
        before = self.src.read_bytes()
        self.exe.write_bytes(c if isinstance(c,bytes) else program(c,error))
        if flags is None:
            flags = GROUP+SOURCE+grants('a','b','c')
        p = subprocess.run(self.args(flags),cwd=self.work,input=b'',capture_output=True,timeout=20)
        self.assertEqual((p.returncode,p.stdout),(error or code,stdout),p.stderr)
        if error:
            self.assertIn(b'status=ok ',p.stderr)
            self.assertIn(f' code={error} '.encode(),p.stderr)
            self.assertFalse(self.dest.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertFalse((self.work/'private').exists())
        for pat in ('.cw24-*','.cw25-*'):
            self.assertFalse(list(self.work.glob(pat)))
        return p.stderr

    def contents(self,files):
        self.assertEqual({p.name:p.read_bytes() for p in self.dest.iterdir()},files)
        for path in [self.dest,*self.dest.iterdir()]:
            self.assertEqual(path.stat().st_mode&0o077,0)

    def test_unicode_replace_delete_and_both_disk_streams(self):
        log = self.check(fixture(),OPTS[5:]+GROUP+CLIENT)
        self.assertIn(b'CW_OUTPUT created=4 ',log)
        self.assertIn(b'published=4',log)
        self.contents({'final':INPUT,'backup':INPUT,'out':OUT,'err':ERR})

    def test_invalid_destinations_and_missing_grants(self):
        for name in ('','.','..','a/b','x\\y','.x','private','x'*64,'x y','x\n'):
            log = self.check(w.prologue(),['-output-dir',name]+STREAMS,code=10)
            self.assertIn(b'steps=0 ',log)
        for flags in [GROUP,GROUP+SOURCE,GROUP+GROUP+STREAMS,STREAMS,
                      GROUP+grants('a')+['-output-file','b','A.BIN'],
                      GROUP+STREAMS+['-stderr-file','another','another'],
                      STREAMS+GROUP+['-stdout-file','another','another'],
                      GROUP+STREAMS+grants('o/child'),GROUP+grants('a','B','b'),
                      GROUP+STREAMS+['-a','0xffffffd'],GROUP+grants(*'abcdefghi')]:
            self.assertIn(b'steps=0 ',self.check(w.prologue(),flags,code=10))
        self.assertEqual(sorted(p.name for p in self.work.iterdir()),['app.exe','source'])

    def test_all_eight_grants_are_independent(self):
        c = w.prologue()
        for name in 'abcdefgh':
            copy(c,name)
        self.check(c,SOURCE+grants(*'abcdefgh')+GROUP)
        self.contents({name+'.bin':INPUT for name in 'abcdefgh'})

    def test_stderr_alone_preserves_stdout(self):
        c = stream(stream(w.prologue(),1,2),0,4)
        self.check(c,['-stderr-file','e','diagnostics'],stdout=b'ABCD')
        self.assertEqual((self.work/'diagnostics').read_bytes(),b'AB')

    def test_streams_have_independent_positions_in_reverse_grant_order(self):
        c = stream(stream(stream(w.prologue(),0,3),1,2),0,1)
        self.check(c,STREAMS[3:]+GROUP+STREAMS[:3])
        self.contents({'out':b'ABCA','err':b'AB'})

    def test_snapshot_copy_and_case_folded_rename(self):
        self.src.write_bytes(b'one\0two')
        c = copy(w.prologue(),'a')
        change(c,'MoveFileW','a','B')
        self.check(c,GROUP+grants('a','b')+['-input-file','src','source'])
        self.contents({'b.bin':b'one\0two'})

    def test_deleting_last_result_produces_no_directory(self):
        self.check(change(copy(w.prologue(),'a'),'DeleteFileW','a'))
        self.assertFalse(self.dest.exists())

    def test_recreated_leaf_cannot_expose_old_bytes(self):
        c = change(copy(w.prologue(),'a'),'DeleteFileW','a')
        self.check(w.write(w.seek(w.opened(c),9)))
        self.contents({'a.bin':bytes(9)+b'ABCD'})

    def test_rename_replacement_swaps_only_content(self):
        c = w.handle(w.write(w.opened()),'CloseHandle')
        copy(c,'b')
        change(c,'MoveFileExW','a','b',1)
        self.check(w.write(w.seek(w.opened(c),3),1))
        self.contents({'a.bin':bytes(3)+b'A','b.bin':b'ABCD'})

    def test_missing_inputs_immutable_grants_and_directories(self):
        for op,src,dst,err in [('MoveFileW','src','a',5),('DeleteFileW','src',None,5),
                               ('CopyFileW','src','src',5),('CopyFileW','src','missing',5),
                               ('DeleteFileW','a',None,2),('MoveFileW','a','b',2),
                               ('CopyFileW','missing','b',2),('CopyFileW','src','../a',123)]:
            with self.subTest(op=op,src=src,dst=dst):
                self.check(change(w.prologue(),op,src,dst),error=err)
        self.check(change(copy(w.prologue(),'a'),'MoveFileExW','a','src',1),error=5)

    def test_collision_flags_are_checked_before_replacement(self):
        for op,flag,error in [('CopyFileW',1,80),('MoveFileW',0,183),
                              ('MoveFileExW',0,183),('MoveFileExW',2,87)]:
            c = copy(copy(w.prologue(),'a'),'b')
            self.check(change(c,op,'a','b',flag),error=error)
        self.check(change(copy(w.prologue(),'a'),'MoveFileExW','a','a',1),error=5)

    def test_open_or_redirected_leaf_cannot_be_replaced(self):
        for op in ('DeleteFileW','MoveFileW','CopyFileW'):
            self.check(change(w.opened(),op,'a','b'),error=32)
        self.check(copy(w.opened(),'a'),error=32)
        self.check(change(w.prologue(),'DeleteFileW','o'),GROUP+STREAMS,error=5)
        self.check(copy(w.prologue(),'e'),GROUP+SOURCE+STREAMS,error=5)

    def test_duplicate_keeps_leaf_busy_after_original_close(self):
        c = w.opened().emit('48c7c1ffffffff 4889fa 4989c8').lea('r9',w.BUF)
        c.emit('48c744242000000000 48c744242800000000 48c744243002000000')
        w.call(c,'DuplicateHandle')
        w.handle(c,'CloseHandle')
        self.check(change(c,'DeleteFileW','a'),error=32)

    def test_move_then_failed_replace_preserves_both_files(self):
        c = w.handle(w.write(w.opened()),'CloseHandle')
        change(c,'MoveFileW','a','c')
        copy(c,'b')
        change(c,'MoveFileW','b','c')
        self.check(c)
        self.contents({'c.bin':b'ABCD','b.bin':INPUT})

    def test_empty_copy_and_no_directory_mutations(self):
        self.src.write_bytes(b'')
        self.check(copy(w.prologue(),'b'))
        self.contents({'b.bin':b''})
        self.dest.joinpath('b.bin').unlink()
        self.dest.rmdir()
        self.check(change(w.prologue(),'DeleteFileW','a'),
                   GROUP+['-output-file','a/child','leaf'],error=5)

    def test_mapping_denied_on_second_output(self):
        c = copy(w.prologue(),'b')
        # Open the second leaf for reading and ask for a read-only section.
        c.lea('rcx',ptr('b')).emit('ba00000080 41b803000000 4531c9')
        c.emit('48c744242003000000 48c744242800000000 48c744243000000000')
        w.call(c,'CreateFileW').emit('4889c1 31d2 41b802000000 4531c9')
        self.check(w.call(c,'CreateFileMappingW'),error=5)

    def test_shared_budget_is_not_refunded_by_delete_or_overwrite(self):
        self.src.write_bytes(b'x'*w.LIMIT)
        c = w.prologue()
        for name in 'abca':
            copy(c,name)
        change(c,'DeleteFileW','b')
        log = self.check(copy(c,'b'),code=3)
        self.assertIn(b'charged=4194304 ',log)
        self.assertIn(b'published=0',log)
        self.assertFalse(self.dest.exists())

    def test_copy_above_cap_discards_already_written_streams(self):
        self.src.write_bytes(bytes(w.LIMIT+1))
        c = copy(stream(stream(w.prologue(),0,3),1,4),'a')
        log = self.check(c,GROUP+SOURCE+STREAMS+grants('a'),code=3)
        self.assertIn(b'status=bounds ',log)
        self.assertFalse(self.dest.exists())

    def test_fault_or_nonzero_exit_publishes_nothing(self):
        for op,code in [('ebfe',8),('b92a000000',42)]:
            c = copy(copy(w.prologue(),'a'),'b').emit(op)
            if code==42:
                w.call(c,'ExitProcess')
            self.check(c,GROUP+SOURCE+grants('a','b')+['-b','90'],code=code)
            self.assertFalse(self.dest.exists())

    def test_existing_empty_directory_file_and_link_survive(self):
        for kind in ('directory','file','link'):
            if kind=='directory':
                self.dest.mkdir(mode=0o700)
            elif kind=='file':
                self.dest.write_bytes(b'keep')
            else:
                self.dest.symlink_to(self.src)
            log = self.check(copy(w.prologue(),'a'),code=10)
            self.assertIn(b'published=0',log)
            if kind=='directory':
                self.contents({})
                self.dest.rmdir()
            else:
                if kind=='file':
                    self.assertEqual(self.dest.read_bytes(),b'keep')
                else:
                    self.assertTrue(self.dest.is_symlink())
                self.dest.unlink()

    def test_two_writers_publish_one_complete_group(self):
        jobs = []
        for n in (1,4):
            self.exe = self.work/f'client{n}.exe'
            self.exe.write_bytes(program(stream(stream(w.prologue(),0,n),1,5-n)))
            jobs.append(subprocess.Popen(self.args(GROUP+STREAMS),cwd=self.work,
                                         stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        logs = [p.communicate(timeout=15) for p in jobs]
        codes = [p.returncode for p in jobs]
        self.assertEqual(sorted(codes),[0,10],logs)
        n = (1,4)[codes.index(0)]
        self.contents({'out':b'ABCD'[:n],'err':b'ABCD'[:5-n]})
        self.assertFalse(list(self.work.glob('.cw25-*')))

    def test_trace_checks_everything_but_host_identity(self):
        data = (b'read CWD from environment: C:\\tmp\nfound hostname for hyperlink configuration: pc\n'
                b'number of paths given to search: 1\nusing 1 thread(s)\n')
        self.assertEqual(trace(data),trace(data.replace(b'tmp',b'work')))
        self.assertNotEqual(trace(data),trace(data+b'anything else\n'))
        for b in (b'',data*2,data.split(b'using')[0]):
            with self.assertRaises(ValueError):
                trace(b)


if __name__=='__main__':
    unittest.main()
