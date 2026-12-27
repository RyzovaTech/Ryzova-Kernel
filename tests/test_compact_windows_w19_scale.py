# SPDX-License-Identifier: GPL-3.0-only
"""W14-W19 source drift, admission, real paged execution, IPC and framebuffer checks."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from compact_windows_foundations import DEST, portable
from compact_windows_scale import OUTPUT, PIPE, client, compiled
from compact_windows_scale_display import display_client, reference
from compact_windows_w2 import pe, PREFERRED
from compact_windows_w15_link import IAT, ILT, Program, image, patch

CONTROL=client()
FULL=client(True)
GRANTS=PIPE+['-surface','-swap','private.swap']


def many_imports(count):
    """Single unbound address table with a call through its final slot."""
    data=bytearray(0x200+8*(count+1))
    struct.pack_into('<5I',data,0,0,0,0,0x2100,IAT)
    struct.pack_into('<16s',data,0x100,b'KERNEL32.dll')
    struct.pack_into('<20s',data,0x120,b'\0\0GetStdHandle')
    for i in range(count):
        struct.pack_into('<Q',data,0x200+8*i,0x2120)
    code=Program().emit('4883ec28 b9f5ffffff').invoke(count-1).emit('4883c428 2d01000100 c3')
    exe=patch(pe(code.bytes,data),0x98+120,'II',0x2000,40)
    exe=patch(exe,0x98+56,'I',0x2000+((len(data)+4095)&~4095))
    return patch(exe,0x98+208,'II',IAT,8*(count+1))


class Scale(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name)
        cls.runtime=cls.root/'runtime'
        w=ROOT/'ryzova/compat/windows'
        sources=[w/(f+'.c') for f in ('scale','api','cpu','loader','crt','files','sync_objects')]
        gui=ROOT/'sys/src/cmd/ryzgui'
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror','-O1',
                        '-fsanitize=undefined','-fno-sanitize-recover=all','-DCW_SCALE_NO_MAIN',
                        '-I',w,'-I',gui,*sources,gui/'surface.c',
                        ROOT/'tests/fixtures/windows_w19_scale_display.c','-o',cls.runtime],check=True)

    def invoke(self,blob=FULL,options=GRANTS,code=0,stdout=OUTPUT):
        src=self.root/'app.exe'
        src.write_bytes(blob)
        r=subprocess.run([self.runtime,*options,'-argv',src],cwd=self.root,capture_output=True,timeout=15)
        self.assertEqual(r.returncode,code,r.stderr)
        self.assertEqual(src.read_bytes(),blob)
        self.assertFalse((self.root/'private.swap').exists())
        if stdout is not None:
            self.assertEqual(r.stdout,stdout)
        return r

    def refuse(self,blob=FULL,opts=GRANTS,status='api-policy',code=10):
        result=self.invoke(blob,opts,code,b'')
        self.assertIn(f'status={status} steps=0 '.encode(),result.stderr)

    def test_portable_source_matches_foundations(self):
        self.assertEqual(DEST.read_text(),portable())
        self.assertNotIn('mprotect(',portable())

    def test_windows_control_and_stdio(self):
        self.assertNotIn(OUTPUT,CONTROL)
        self.assertIn(b'pipe=13 ',self.invoke(CONTROL,PIPE).stderr)
        self.assertEqual(self.invoke(CONTROL,PIPE+['-stdio']).stderr,b'')

    def test_gnu_linked_executable_reads_past_five_mib(self):
        blob=compiled()
        self.assertGreater(len(blob),5<<20)
        self.assertIn(b'code=42 imports=0 bound=0 peak=3 ',self.invoke(blob,['-a','0'],42,b'').stderr)
        data=struct.unpack_from('<I',blob,0x188+40+20)[0]
        changed=patch(blob,data+(5<<20),'B',33)
        self.assertIn(b'code=52 ',self.invoke(changed,['-a','0'],52,b'').stderr)

    def test_sparse_and_dense_restore_and_delay_cache(self):
        for blob in [FULL,client(True,True)]:
            result=self.invoke(blob)
            self.assertRegex(result.stderr,rb'imports=17 bound=1 peak=64 faults=\d+ sparse=[1-9]\d* '
                             rb'spills=[1-9]\d* restored=[1-9]\d* pipe=13 messages=1 pixels=1')
        self.assertEqual(self.invoke(FULL,GRANTS+['-stdio']).stderr,b'')

    def test_gui_requires_grant_and_ryzgui_renders_every_pixel(self):
        exe=display_client()
        self.refuse(exe,['-surface','-a','0'],'unsupported-image',2)
        self.refuse(exe,['-G','-a','0'])
        r=self.invoke(exe,['-G','-surface','-a','0'],stdout=reference())
        self.assertIn(b'pixels=15360',r.stderr)

    def test_inspect_only(self):
        scan=self.invoke(FULL,['-inspect'],stdout=None)
        self.assertRegex(scan.stdout,rb'bytes=4096 image=268763136 .* normal=16 delay=1 executed=0')
        self.assertEqual(scan.stderr,b'')
        self.refuse(opts=['-inspect','-swap','private.swap'])

    def test_immutable_grants_and_input(self):
        self.refuse(opts=PIPE)
        self.refuse(CONTROL,PIPE[:-1])
        self.refuse(CONTROL,['-pipe','-a','0','-A','7'])
        self.refuse(CONTROL,['-pipe','-a','0x80000c07','-A','0'])
        self.refuse(opts=GRANTS+['-G'])
        self.refuse(opts=['-swap','app.exe',*PIPE,'-surface'])
        self.invoke()

    def test_sparse_restore_without_dense_backing_is_fatal(self):
        r=self.invoke(FULL,PIPE+['-surface'],6,b'')
        self.assertRegex(r.stderr,rb'memory-fault steps=[1-9]\d+')
        self.invoke()

    def test_instruction_quota_and_nonexecuted_memory(self):
        self.assertIn(b'instruction-budget steps=10 ',self.invoke(FULL,GRANTS+['-b','10'],8,b'').stderr)
        self.refuse(opts=GRANTS+['-b','262145'],status='instruction-budget',code=8)
        target=b'\x48\xb8'+struct.pack('<Q',PREFERRED+0x2000)+b'\xff\xe0'
        self.assertIn(b'memory-fault',self.invoke(pe(target,b'\xc3'),[],6,b'').stderr)

    def test_import_limit_and_late_call(self):
        for n in (256,537,1024):
            self.assertIn(f'imports={n} '.encode(),self.invoke(many_imports(n),[],0,b'').stderr)
        self.refuse(many_imports(1025),[],status='bounds',code=3)

    def test_iat_teb_and_peb_protection(self):
        for at in (PREFERRED+IAT,PREFERRED+0x2860,0x7fff00000030,0x7fff00001010):
            code=b'\x48\xb9'+struct.pack('<Q',at)+bytes.fromhex('31c0 8901 c3')
            result=self.invoke(patch(FULL,0x200,f'{len(code)}s',code),GRANTS,6,b'')
            self.assertIn(b'memory-fault',result.stderr)

    def test_bad_delay_records_fail_before_entry(self):
        raw=struct.unpack_from('<I',FULL,0x188+40+20)[0]
        self.refuse(patch(FULL,raw+0x882,'12s',b'TlsGetvalue'))
        self.refuse(patch(FULL,raw+0x80c,'I',IAT+8*8),status='unsafe-mapping',code=4)
        self.refuse(patch(FULL,raw+0x800,'I',0),status='unsupported-image',code=2)
        self.refuse(patch(FULL,raw+0x870,'Q',1<<63|1),status='unsupported-image',code=2)

    def test_delay_lookup_and_address_tables_cannot_alias_normal_tables(self):
        raw=struct.unpack_from('<I',FULL,0x188+40+20)[0]
        self.refuse(patch(FULL,raw+0x80c,'I',ILT+8*8),status='unsafe-mapping',code=4)
        self.refuse(patch(FULL,raw+0x810,'I',IAT+8*8),status='unsafe-mapping',code=4)

    def test_device_context_cannot_be_reused_after_release(self):
        calls=(('USER32.dll',('GetDC','ReleaseDC')),('GDI32.dll',('GetPixel',)))
        prog=Program().emit('4883ec28 31c9').invoke(0)
        prog.emit('4889c3 31c9 4889da').invoke(1)
        prog.emit('4889d9 31d2 4531c0').invoke(3).emit('4883c428 c3')
        r=self.invoke(image(prog.bytes,calls),['-surface','-a','0'],10,b'')
        self.assertRegex(r.stderr,rb'api-policy steps=[1-9]')

    def test_non_console_and_unusable_layout(self):
        for blob in (patch(FULL,0x98+68,'H',2),patch(FULL,0x188+36,'I',0xe0000020),
                     patch(FULL,0x98+112+14*8,'II',0x2000,24),FULL[:-1]):
            self.refuse(blob,status='unsupported-image',code=2)
        self.refuse(patch(FULL,0x98+112+8*2,'II',0x2000,16),status='unsupported-image',code=2)
        self.invoke()

    def test_invalid_pipe_and_ungranted_lazy_target(self):
        code=Program().emit('4883ec38 31c9 31d2 4531c0 4531c9 48c744242000000000')
        code.invoke(0).emit('4883c438 c3')
        blob=image(code.bytes,(('kernel32.dll',('ReadFile',)),))
        self.assertIn(b'api-policy',self.invoke(blob,PIPE,10,b'').stderr)
        forged=bytes.fromhex('48b8')+struct.pack('<Q',0xffffffffff004000)+bytes.fromhex('ffe0')
        self.assertIn(b'abi-violation',self.invoke(pe(forged),[],9,b'').stderr)


if __name__=='__main__':
    unittest.main()
