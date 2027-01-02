# SPDX-License-Identifier: GPL-3.0-only
"""K1/K2 policy, preview and exact interpreter argv. Real execution runs in U1."""
from pathlib import Path
import plistlib
import struct
import sys
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from core_bundle import work_sources
import test_tos1_m14_dyld as dy
from work_v1 import universal

BIN = '/amd64/bin/'
LOADER = 'ld-musl-x86_64.so.1'


class BundleInputTests(unittest.TestCase):
    def test_k16_native_archive_includes_transitive_headers(self):
        files = work_sources(ROOT)
        self.assertTrue(all((ROOT/f).is_file() for f in files))
        for name in ('bundle_graph.h', 'bundle_unicode.h', 'bundle_utf8.h', 'universal.h'):
            self.assertIn('ryzova/compat/macos/'+name, files)

    def test_k16_missing_dependent_header_fails_before_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root/'sys/src/cmd/ryzwork'
            work.mkdir(parents=True)
            mkfile = (ROOT/work.relative_to(root)/'mkfile').read_text()
            (root/'ryzova').symlink_to(ROOT/'ryzova', target_is_directory=True)
            for name in ('bundle_unicode.h', 'bundle_graph.h'):
                (work/'mkfile').write_text(mkfile.replace(name, ''))
                with self.assertRaisesRegex(ValueError, name):
                    work_sources(root)


class LaunchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.d = Path(tmp.name)
        cls.work = cls.d/'ryzwork'
        cls.probe = cls.d/'vector'
        cls.memory = cls.d/'memory'
        for src, out in [('sys/src/cmd/ryzwork/ryzwork.c', cls.work),
                         ('tests/fixtures/core_launch.c', cls.probe),
                         ('tests/fixtures/core_memory.c', cls.memory)]:
            subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                            '-no-pie', ROOT/src, '-o', out], check=True)
        # Deliberately misleading names. These are routing fixtures, not runnable PE or Mach-O.
        cls.elf = 'linux file.exe'
        cls.pe = 'windows $ data'
        cls.mac = 'mac;echo'
        subprocess.run(['cc', '-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                        ROOT/'tests/fixtures/compact_saved_ids.S', '-o', cls.d/cls.elf], check=True)
        (cls.d/'--gui').write_bytes((cls.d/cls.elf).read_bytes())
        pe = bytearray(512)
        pe[:2] = b'MZ'
        struct.pack_into('<I', pe, 60, 128)
        struct.pack_into('<4sHH12xHHH', pe, 128, b'PE\0\0', 0x8664, 1, 240, 2, 0x20b)
        struct.pack_into('<I', pe, 128+24+56, 8192)
        (cls.d/cls.pe).write_bytes(pe)
        for name, cpu in [(cls.mac, 0x01000007), ('arm', 0x0100000c)]:
            (cls.d/name).write_bytes(struct.pack('<8I', 0xfeedfacf, cpu, 0, 2, 1, 8, 0, 0)+bytes(8))
        (cls.d/'data dir').mkdir()
        (cls.d/'data dir/input').write_bytes(b'{}')
        (cls.d/'short').write_bytes(b'MZ')
        (cls.d/'lib dir').mkdir()
        subprocess.run(['cc', '-shared', '-nostdlib', '-fPIC', '-x', 'c', '-',
                        '-o', cls.d/'lib dir'/LOADER], input=b'int shared;', check=True)
        subprocess.run(['cc', '-nostdlib', '-pie', '-Wl,--dynamic-linker,/lib/'+LOADER,
                        '-x', 'c', '-', '-o', cls.d/'dynamic'], input=b'void _start(void){}', check=True)

    def invoke(self, *args, ok=True):
        p = subprocess.run(args, cwd=self.d, capture_output=True, timeout=5)
        self.assertEqual(p.returncode, 0 if ok else 1, (args, p.stderr))
        if not ok:
            self.assertEqual(p.stdout, b'')
            self.assertTrue(p.stderr)
        return p

    def vector(self, *args, target='auto'):
        data = self.invoke(self.probe, target, *args).stdout
        self.assertTrue(data.endswith(b'\0'))
        return data[:-1].decode().split('\0')

    def test_k18_profiles_both_cpus_and_literal_arguments(self):
        levels = ['posix','vfs','ipc','dispatch','foundation','graphics','text','animation','appkit','desktop']
        tail = ['--', '--child', '--dylib', '--graphics', '', 'මල 🚀']
        for arm in (False, True):
            name = 'data dir/--hidden'
            (self.d/name).write_bytes(dy.image(dy.words(0xd65f03c0) if arm else b'\xc3', arm=arm))
            for i, level in enumerate(levels):
                opts = ['--read-file','image','data dir/input','--mac-profile',level,
                        '--swap','2','--memory','2','--demand','1']
                v = self.vector(*opts, name, *tail, target='macintosh')
                self.assertEqual(v, [BIN+'compact-macos-m8','--demand','1','--swap','2',
                    *['--'+x for x in levels[:i+1]],'--read-only','image','data dir/input',
                    './'+name,'--','--hidden',*tail])
                plan = self.invoke(self.work,'plan','auto',*opts,name,*tail).stdout.decode()
                cpu = 'arm64' if arm else 'amd64'
                self.assertEqual(plan, f'core=1 target=macos format=Mach-O64 cpu={cpu} '
                    'mode=demand-mac display=off read=file libs=0 env=0 paged_mib=1 '
                    f'memory_mib=2 scope=pages swap_mib=2 mac_profile={level} args=6 check=entry\n')

    def test_k18_profile_is_explicit_and_thin_only(self):
        opts = ['--mac-profile','graphics','--demand','1']
        raw = dy.image(b'\xc3')
        (self.d/'thin').write_bytes(raw)
        (self.d/'universal18').write_bytes(universal([raw,dy.image(dy.words(0xd65f03c0),arm=True)]))
        bundle = self.d/'Demo18.app/Contents'
        (bundle/'MacOS').mkdir(parents=True)
        (bundle/'Info.plist').write_bytes(plistlib.dumps({'CFBundleExecutable':'thin'}))
        (bundle/'MacOS/thin').write_bytes(raw)
        for image in (self.pe, self.elf, self.mac, 'universal18', 'Demo18.app'):
            self.invoke(self.work,'plan','auto',*opts,image,ok=False)
        for extra in (['--stdin'],['--stream'],['--gui'],['--read-dir','.'],['--libs','.'],
                      ['--env','K','v'],['--dll','x.dll'],['--mac-profile','posix'],
                      ['--read-file','good','.'],['--read-file','x','missing'],
                      ['--read-file','../x','data dir/input']):
            self.invoke(self.probe,'auto',*opts,*extra,'thin',ok=False)
        for bad in (['--mac-profile','posix'],['--paged','1','--mac-profile','graphics'],
                    ['--demand','1','--mac-profile','--graphics'],['--mac-profile','unknown'],
                    ['--memory','1','--demand','2','--mac-profile','posix']):
            self.invoke(self.probe,'auto',*bad,'thin',ok=False)
        self.invoke(self.probe,'windows',*opts,'thin',ok=False)
        self.invoke(self.probe,'auto','--demand','1','thin','arg',ok=False)
        self.assertEqual(self.vector(*opts,'thin')[-3:], ['./thin','--','thin'])

    def test_k18_profile_argument_limits_include_nuls_and_basename(self):
        (self.d/'tiny').write_bytes(dy.image(b'\xc3'))
        opts = ['--mac-profile','posix','--demand','1','tiny']
        self.assertEqual(self.vector(*opts,*(['']*31))[-32:], ['tiny']+['']*31)
        self.invoke(self.probe,'auto',*opts,*(['']*32),ok=False)
        arg = 'x'*(12288-6)
        self.assertEqual(self.vector(*opts,arg)[-1],arg)
        self.invoke(self.probe,'auto',*opts,arg+'x',ok=False)

    def test_k18_malformed_command_and_entry_envelopes(self):
        raw = dy.image(b'\xc3')
        entry = raw.index(struct.pack('<II',0x80000028,24))
        text = raw.index(b'__TEXT')-8
        for at, value in [(8,4),(16,513),(20,65544),(24,0),(28,1),(36,0),(36,73),
                          (text+60,7),(text+64,1000),(entry,0),(entry+8,32),
                          (entry+8,4096),(entry+16,1),(raw.index(b'/usr/lib/dyld'),0)]:
            data = bytearray(raw)
            struct.pack_into('<I',data,at,value)
            (self.d/'broken18').write_bytes(data)
            with self.subTest(at=at,value=value):
                self.invoke(self.work,'plan','auto','--mac-profile','posix','--demand','1',
                            'broken18',ok=False)
        arm = bytearray(dy.image(dy.words(0xd65f03c0),arm=True))
        main = arm.index(struct.pack('<II',0x80000028,24))
        struct.pack_into('<Q',arm,main+8,dy.ENTRY+1)
        (self.d/'unaligned18').write_bytes(arm)
        self.invoke(self.work,'plan','auto','--mac-profile','posix','--demand','1',
                    'unaligned18',ok=False)

    def test_k19_private_source_and_literal_tail(self):
        tail = ['-output-dir','where','-cow-file','--dll','','මල 🚀','a"b','end\\']
        opt = ['--win-cow','data.bin','data dir/input']
        self.assertEqual(self.vector(*opt,self.pe,*tail),
                         [BIN+'compact-windows','-scale','-cli','-b','16777216',
                          '-workdir','.','-cow-file','data.bin','data dir/input',
                          '-stdio','-argv','./'+self.pe,*tail])
        out = self.invoke(self.work,'plan','auto',*opt,self.pe,*tail).stdout
        self.assertIn(b'mode=win-cow display=off read=file ',out)
        self.assertIn(b'args=8 check=header',out)
        for secret in (self.pe, 'data.bin', 'data dir/input', 'where'):
            self.assertNotIn(secret.encode(),out)

    def test_k19_reject_mixed_grants_and_bad_aliases(self):
        opt = ['--win-cow','data','data dir/input']
        for other in [opt, ['--env','A','B'], ['--stdin'], ['--stream'], ['--memory','2'],
                      ['--paged','1'],['--demand','1'], ['--mac-profile','text'],
                      ['--read-file','f','data dir/input'], ['--read-dir','.'], ['--gui']]:
            self.invoke(self.probe,'auto',*other,*opt,self.pe,ok=False)
        for name in ('..','dir/x','x.','D:x','COn.txt','nul','lpt1.txt','PRN','AUX','com9','a'*64):
            self.invoke(self.probe,'auto','--win-cow',name,'data dir/input',self.pe,ok=False)
        for image in (self.elf,self.mac,'arm'):
            self.invoke(self.probe,'auto',*opt,image,ok=False)

    def test_k19_sparse_file_and_quoted_command_limits(self):
        src = self.d/'sparse19'
        (self.d/'link19').symlink_to('sparse19')
        (self.d/'x').write_bytes((self.d/self.pe).read_bytes())
        opt = ['--win-cow','data','sparse19','x']
        with src.open('wb') as f:
            f.truncate(8<<30)
            self.vector(*opt,*(['']*127))
            self.invoke(self.probe,'auto',*opt,*(['']*128),ok=False)
            # "x", space, two quotes and a NUL use seven units.
            for boundary in ('a'*1017, 'a'*1015+'\\', 'a'*1015+'"', 'a'*1015+'🚀'):
                self.vector(*opt,boundary)
                self.invoke(self.probe,'auto',*opt,'a'+boundary,ok=False)
            for bad in ('link19','data dir','missing'):
                self.invoke(self.probe,'auto','--win-cow','data',bad,'x',ok=False)
            f.truncate((8<<30)+1)
            self.invoke(self.probe,'auto',*opt,ok=False)

    def test_k20_private_unicode_environment_and_literal_arguments(self):
        entries = [('නම','මල🚀'), ('Mode','-output-dir'), ('Empty',''), ('a b','x=y')]
        opts = [s for key,val in entries for s in ('--win-env',key,val)]
        tail = ['--win-env','IGNORED','file','-env','new','v']
        for grant in ([], ['--win-cow','data','data dir/input']):
            args = [*grant,*opts,self.pe,*tail]
            base = [BIN+'compact-windows','-scale','-cli','-b','16777216']
            for key,val in entries:
                base.extend(['-env',key,val])
            if grant:
                base.extend(['-workdir','.','-cow-file',*grant[1:]])
            self.assertEqual(self.vector(*args),base+['-stdio','-argv','./'+self.pe,*tail])
            out = self.invoke(self.work,'plan','auto',*args).stdout
            self.assertIn(b'env=4 paged_mib=0 args=6 check=header',out)
            self.assertIn(b'mode=win-cow display=off read=file' if grant else
                          b'mode=win-env display=off read=none',out)
            for secret in ('නම','මල🚀','Mode','-output-dir','data dir/input','x=y','IGNORED'):
                self.assertNotIn(secret.encode(),out)

    def test_k20_settings_count_utf16_and_fold_ascii_only(self):
        key, value = '漢'*61+'🚀', 'ඉ'*253+'🚀'
        entries = [(key,value),('Ä','a'),('ä','b')]+[(str(i),'') for i in range(13)]
        opts = [x for k,v in entries for x in ('--win-env',k,v)]
        self.assertEqual(self.vector(*opts,self.pe).count('-env'),16)
        self.invoke(self.probe,'auto',*opts,'--win-env','last','x',self.pe,ok=False)
        for name,val in [('', 'x'),('a=b','x'),(key+'a',''),('K',value+'a'),
                         (bytes([255]),''),('K',bytes([237,160,128])),('වර්ණa','y')]:
            self.invoke(self.probe,'auto','--win-env','වර්ණA','x',
                        '--win-env',name,val,self.pe,ok=False)

    def test_k20_no_implicit_access_or_profile_mixing(self):
        opt = ['--win-env','X','-cow-file']
        for other in (['--read-file','x','data dir/input'],['--read-dir','.'],['--stdin'],
                      ['--stream'],['--env','Y','Z'],['--demand','1'],['--dll','dll'],
                      ['--gui'],['--memory','2'],['--paged','1'],['--mac-profile','animation']):
            self.invoke(self.probe,'auto',*opt,*other,self.pe,ok=False)
        for target in (self.elf,self.mac,'arm'):
            self.invoke(self.probe,'auto',*opt,target,ok=False)
        for args in (['--win-env'],['--win-env','key'],[*opt,self.pe,'X'*1024]):
            self.invoke(self.probe,'auto',*args,ok=False)

    def test_k21_child_snapshot_and_settings_are_separate_from_argv(self):
        child = ['--win-child','tile.EXE',self.pe]
        data = ['--win-child-input','screen','data dir/input']
        tail = ['-child','other.exe','temp','--win-child-input','secret','.', '']
        for grant in ([],data):
            args = [*grant,*child,'--win-env','Label','මල',self.pe,*tail]
            vector = [BIN+'compact-windows','-scale','-cli','-b','16777216',
                      '-env','Label','මල','-child',*child[1:]]
            if grant:
                vector += ['-child-input',*data[1:]]
            self.assertEqual(self.vector(*args),vector+['-stdio','-argv','./'+self.pe,*tail])
            out = self.invoke(self.work,'plan','auto',*args).stdout.decode()
            read = 'child' if grant else 'none'
            self.assertIn(f'mode=win-child display=off read={read} libs=0 env=1 ',out)
            for private in ('tile','screen','data dir',self.pe,'Label','මල','other','secret'):
                self.assertNotIn(private,out)
        plain = self.vector(self.pe,*tail)
        self.assertEqual(plain[-len(tail):],tail)
        self.assertNotIn('-child',plain[:-len(tail)])

    def test_k21_child_policy_before_admission(self):
        child = ['--win-child','tile.exe',self.pe]
        data = ['--win-child-input','data','data dir/input']
        for name in ('','.exe','tile','bad.com','../bad.exe','C:app.exe','Nul.EXE','com1.exe',
                     'x'*60+'.exe','tool.exe.', 'a/b.exe'):
            self.invoke(self.probe,'auto','--win-child',name,self.pe,self.pe,ok=False)
        for f in (self.elf,self.mac,'arm','missing','short','data dir'):
            self.invoke(self.probe,'auto',*child[:2],f,self.pe,ok=False)
            self.invoke(self.probe,'auto',*child,f,ok=False)
        for extra in (child, [*data,*data], ['--win-child-input','TILE.EXE',data[2]],
                      ['--win-child-input','../a',data[2]],['--win-child-input','a','data dir'],
                      ['--win-cow',*data[1:]],['--read-file',*data[1:]],['--read-dir','.'],
                      ['--env','x','y'],['--stdin'],['--stream'],['--gui'],['--demand','1'],
                      ['--dll','other.dll'],['--memory','16'],['--mac-profile','desktop']):
            self.invoke(self.probe,'auto',*child,*extra,self.pe,ok=False)
        for args in (['--win-child'],child[:2],[*data,self.pe],[*child,*data[:2]],
                     [*data,'--win-env','X','y',self.pe]):
            self.invoke(self.probe,'auto',*args,ok=False)
        (self.d/'child-link').symlink_to(self.pe)
        self.invoke(self.probe,'auto',*child[:2],'child-link',self.pe,ok=False)
        opts = [*child,*data[:2],'snapshot',self.pe]
        with (self.d/'snapshot').open('wb') as f:
            f.truncate(65536)
            self.vector(*opts)
            f.truncate(65537)
            self.invoke(self.probe,'auto',*opts,ok=False)

    def test_routing_and_argument_boundary(self):
        tail = ['--gui', '--env', 'two words', '', 'a"b', 'end\\', '$(false)', '\n']
        self.assertEqual(self.vector(self.elf, *tail),
                         [BIN+'compact-linux', '--drive', '-r', '-b', '16777216', './'+self.elf, *tail])
        self.assertEqual(self.vector('--', '--gui')[-1], './--gui')
        self.assertEqual(self.vector(self.mac, *tail, target='macintosh'),
                         [BIN+'compact-macos-m8', '--run', './'+self.mac, '--', './'+self.mac, *tail])
        self.assertEqual(self.vector(self.pe)[-2:], ['-argv', './'+self.pe])
        self.assertEqual(self.vector(self.d/self.elf)[-1], str(self.d/self.elf))

    def test_preview_redacts_data_and_does_not_run(self):
        args = ['--env', 'HUSH', 'private-value', '--read-dir', 'data dir', self.pe, 'private-arg']
        p = self.invoke(self.work, 'plan', 'auto', *args)
        self.assertEqual(p.stdout, b'core=1 target=windows format=PE32+ cpu=amd64 mode=buffer '
                         b'display=off read=dir libs=0 env=1 paged_mib=0 args=1 check=header\n')
        self.assertEqual(p.stderr, b'')
        p = self.invoke(self.work, 'launch', 'auto', *args, ok=False)
        self.assertIn(b'requires the Ryzova guest', p.stderr)

    def test_linux_libraries_and_read_only_directory(self):
        a, b = ['--libs', 'lib dir'], ['--read-dir', 'data dir']
        expected = [BIN+'compact-linux', '--drive', '-r', '-b', '16777216',
                    '-M', 'r:/home/share=data dir', '-x', '/lib/'+LOADER+'=lib dir/'+LOADER, './dynamic']
        for opts in (a+b, b+a):
            self.assertEqual(self.vector(*opts, 'dynamic'), expected)
            self.assertIn(b'read=dir libs=1', self.invoke(self.work, 'plan', 'auto', *opts, 'dynamic').stdout)

    def test_windows_grant_order_and_masks(self):
        a, b = ['--env', 'WORK', '--gui'], ['--read-dir', 'data dir']
        for opts in (a+b, b+a):
            self.assertEqual(self.vector(*opts, self.pe, ''), [
                BIN+'compact-windows', '-stdio', '-r', 'data dir', '-R', '9', '-env', 'WORK', '--gui',
                '-P', 'trace', '-b', '16777216', '-a', '0x9fff887f', '-A', '0xfffffffe',
                '-g', '2:0xffffffff', '-g', '3:0x01ffffff', '-argv', './'+self.pe, ''])
        self.assertNotIn('-r', self.vector(*a, self.pe))
        self.assertIn('0x09880008', self.vector(*b, self.pe))

    def test_display_with_read_grant(self):
        for image, exe in [(self.elf, 'linux'), (self.pe, 'windows'), (self.mac, 'macos-m8')]:
            opts = ['--read-file', 'f.json', 'data dir/input'] if image == self.mac else ['--read-dir', 'data dir']
            for flag, mode in [('--gui', 'auto'), ('--tty', 'tty'), ('--capture', 'capture')]:
                v = self.vector(flag, *opts, image)
                self.assertEqual(v[:4], [BIN+'ryzgui', mode, BIN+'compact-'+exe, '-G'])
                self.assertEqual(v, self.vector(*opts, flag, image))
                self.assertEqual(v.count('-G'), 1)
                if image == self.mac:
                    self.assertEqual(v[4:8], ['--run', '--read-only', 'f.json', 'data dir/input'])
                else:
                    self.assertIn('-M' if image == self.elf else '-R', v)

    def test_k22_foreground_desktop_modes_and_literal_arguments(self):
        profile = ['--demand','1','--mac-profile','desktop','--memory','2','--swap','1']
        chain = ['--'+level for level in
                 'posix vfs ipc dispatch foundation graphics text animation appkit desktop'.split()]
        tail = ['-G','--capture','--read-only','private','--','මල 🚀','']
        for arm in (False,True):
            name = 'data dir/--desk'
            (self.d/name).write_bytes(dy.image(dy.words(0xd65f03c0) if arm else b'\xc3',arm=arm))
            for flag,mode in [('--gui','auto'),('--tty','tty'),('--capture','capture')]:
                args = [*profile,flag,name,*tail]
                expect = [BIN+'ryzgui',mode,BIN+'compact-macos-m8','-G','--demand','1',
                          '--swap','1',*chain,'./'+name,'--','--desk',*tail]
                self.assertEqual(self.vector(*args),expect)
                self.assertEqual(self.vector(flag,*profile,name,*tail,target='macintosh'),expect)
                plan = self.invoke(self.work,'plan','auto',*args).stdout.decode()
                self.assertIn('mode=demand-mac display='+mode+' read=none',plan)
                self.assertIn('memory_mib=2 scope=pages swap_mib=1 mac_profile=desktop args=7 check=entry',plan)
                for secret in ('private','data dir','--desk','මල'):
                    self.assertNotIn(secret,plan)

    def test_k22_display_needs_desktop_without_file_or_input_grants(self):
        (self.d/'desktop22').write_bytes(dy.image(b'\xc3'))
        profile = ['--demand','1','--mac-profile','desktop']
        for mode in ('--gui','--tty','--capture'):
            for level in ('posix','foundation','graphics','animation','appkit'):
                self.invoke(self.probe,'auto',mode,*profile[:-1],level,'desktop22',ok=False)
            for opts in (['--read-file','input','data dir/input'],['--stdin'],['--stream'],
                         ['--read-dir','data dir'],['--gui'],['--env','X','v'],['--memory','1','--memory','2']):
                self.invoke(self.probe,'auto',mode,*profile,*opts,'desktop22',ok=False)
            for image in (self.elf,self.pe,self.mac,'arm'):
                self.invoke(self.work,'plan','auto',mode,*profile,image,ok=False)
            self.invoke(self.probe,'auto',mode,'--mac-profile','desktop','desktop22',ok=False)
        self.assertNotIn('-G',self.vector(*profile,'desktop22'))

    def test_k23_workspace_vectors_budgets_and_privacy(self):
        x86, arm = 'data dir/desk ; $one', '--desk-මල'
        (self.d/x86).write_bytes(dy.image(b'\xc3'))
        (self.d/arm).write_bytes(dy.image(dy.words(0xd65f03c0),arm=True))
        absolute = str(self.d/arm)
        for names,cpu in [([x86,x86],'amd64'),([arm,absolute],'arm64'),
                          ([x86,arm,x86],'mixed'),([arm,x86,absolute,x86],'mixed')]:
            budget = str(64*len(names))
            profile = ['--mac-workspace','1024','800','--demand','64','--memory',budget,'--']
            paths = [s if s.startswith('/') else './'+s for s in names]
            for flag,mode in [('--gui','auto'),('--tty','tty'),('--capture','capture')]:
                expect = [BIN+'ryzgui',mode,BIN+'compact-macos-m8','-G','--demand','64',
                          '--workspace','1024','800',*paths]
                self.assertEqual(self.vector(flag,*profile,*names),expect)
                self.assertEqual(self.vector(flag,*profile,*names,target='macintosh'),expect)
                out = self.invoke(self.work,'plan','auto',flag,*profile,*names).stdout.decode()
                self.assertEqual(out, f'core=1 target=macos format=Mach-O64 cpu={cpu} '
                    f'mode=mac-workspace display={mode} read=none libs=0 env=0 paged_mib=64 '
                    f'clients={len(names)} size=1024x800 total_pages_mib={budget} memory_mib={budget} '
                    'scope=workspace-pages mac_profile=desktop args=0 check=entry\n')
            self.invoke(self.probe,'auto','--gui',*profile[:6],str(int(budget)-1),'--',*names,ok=False)
        plain = ['--demand','1','--mac-profile','desktop',x86,'--mac-workspace','1','1',arm]
        self.assertEqual(self.vector(*plain)[-4:],plain[-4:])

    def test_k23_workspace_admission_and_grants(self):
        (self.d/'client23').write_bytes(dy.image(b'\xc3'))
        apps = ['client23']*2
        profile = ['--mac-workspace','1','1']
        opts = ['--gui','--demand','1',*profile]
        self.assertEqual(self.vector(*opts,*apps)[-2:],['./client23']*2)
        for extra in (profile,['--mac-profile','desktop'],['--read-file','in','data dir/input'],
                      ['--swap','1'],['--env','X','v'],['--stdin'],['--stream'],['--capture'],
                      ['--dll','dll'],['--libs','.'],['--win-env','X','v'],['--read-dir','.'],
                      ['--win-child','tile.exe',self.pe],['--win-cow','x','data dir/input']):
            for args in ([*extra,*opts],[*opts,*extra]):
                self.invoke(self.probe,'auto',*args,*apps,ok=False)
        for bad in (opts[1:],['--gui',*profile],['--gui','--paged','1',*profile],
                    ['--gui','--demand','65',*profile],['--mac-workspace'],['--mac-workspace','1']):
            self.invoke(self.probe,'auto',*bad,*apps,ok=False)
        for w,h in [('0','1'),('1025','1'),('1','801'),('1','-1'),('1',''),('1x','8'),('1','00001')]:
            self.invoke(self.probe,'auto',*opts[:4],w,h,*apps,ok=False)
        for n in (0,1,5):
            self.invoke(self.probe,'auto',*opts,*(['client23']*n),ok=False)
        for target in ('windows','linux','unknown'):
            self.invoke(self.probe,target,*opts,*apps,ok=False)

    def test_k23_workspace_checks_every_entry_before_execution(self):
        raw = dy.image(b'\xc3')
        (self.d/'ok23').write_bytes(raw)
        (self.d/'fat23').write_bytes(universal([raw,dy.image(dy.words(0xd65f03c0),arm=True)]))
        (self.d/'broken23').write_bytes(raw.replace(b'/usr/lib/dyld',b'/usr/lib/badd'))
        bundle = self.d/'Desk23.app/Contents'
        (bundle/'MacOS').mkdir(parents=True)
        (bundle/'Info.plist').write_bytes(plistlib.dumps({'CFBundleExecutable':'app'}))
        (bundle/'MacOS/app').write_bytes(raw)
        opts = ['--capture','--demand','2','--mac-workspace','192','128']
        for bad in ('missing','',self.elf,self.pe,self.mac,'fat23','Desk23.app','broken23','x'*1024):
            for index in range(4):
                apps = ['ok23']*4
                apps[index] = bad
                reason = self.invoke(self.work,'plan','auto',*opts,*apps,ok=False).stderr
                self.assertEqual(reason,self.invoke(self.work,'launch','auto',*opts,*apps,ok=False).stderr)
                self.assertNotIn(b'ok23',reason)

    def test_k24_shell_exact_vector_and_private_preview(self):
        catalog = '--apps $; මල'
        state = 'data dir/desk $; මල'
        (self.d/'x24').write_bytes(dy.image(b'\xc3'))
        (self.d/'a24').write_bytes(dy.image(dy.words(0xd65f03c0), arm=True))
        apps = ['app\tlk.a\tEditor\ttxt,md\ted\tx24', 'app\tlk.b\tSecond\t-\t-\ta24',
                'app\tlk.c\tThird\ttxt\t-\ta24', 'app\tlk.d\tLast\t-\t-\tx24']
        doc = 'file\tSecret.txt\tdata dir/input'
        for count in range(1,5):
            (self.d/catalog).write_text('\r\n'.join([doc, *apps[:count]]))
            cap = str(64*count)
            opts = ['--demand','64','--mac-shell','1024','800','--memory',cap,'--',catalog]
            for flag,mode in [('--gui','auto'),('--tty','tty'),('--capture','capture')]:
                v = [BIN+'ryzgui',mode,BIN+'compact-macos-m8','-G','--demand','64',
                     '--shell','1024','800','./'+catalog]
                self.assertEqual(self.vector(flag,*opts,state), [*v,'./'+state])
                self.assertEqual(self.vector(flag,*opts,'-',target='macintosh'), [*v,'-'])
                plan = self.invoke(self.work,'plan','macos',flag,*opts,state).stdout.decode()
                cpu = 'amd64' if count == 1 else 'mixed'
                self.assertEqual(plan, f'core=1 target=macos format=catalog cpu={cpu} '
                    f'mode=mac-shell display={mode} read=catalog libs=0 env=0 paged_mib=64 '
                    f'apps={count} documents=1 size=1024x800 total_pages_mib={cap} memory_mib={cap} '
                    'scope=shell-pages state=persistent args=0 check=entry\n')
            self.invoke(self.probe,'auto','--gui',*opts[:6],str(int(cap)-1),'--',catalog,state,ok=False)
        self.assertFalse((self.d/state).exists())

    def test_k24_shell_only_accepts_foreground_catalog_grants(self):
        (self.d/'thin24').write_bytes(dy.image(b'\xc3'))
        (self.d/'good24').write_text('app\tlk.good\tOne\ttxt\t-\tthin24\n')
        profile = ['--mac-shell','480','320']
        opts = ['--gui','--demand','1',*profile]
        paths = ['good24','-']
        self.assertEqual(self.vector(*opts,*paths)[-2:], ['./good24','-'])
        for extra in (profile,['--mac-profile','desktop'],['--mac-workspace','480','320'],
                      ['--read-file','in','data dir/input'],['--read-dir','.'],['--swap','1'],
                      ['--env','X','v'],['--stdin'],['--stream'],['--capture'],['--libs','.'],
                      ['--dll','dll'],['--win-env','X','v'],['--win-child','tile.exe',self.pe],
                      ['--win-child-input','in','data dir/input'],['--win-cow','x','data dir/input']):
            for args in ([*extra,*opts],[*opts,*extra]):
                self.invoke(self.probe,'auto',*args,*paths,ok=False)
        for bad in (opts[1:],['--gui',*profile],['--gui','--paged','1',*profile],
                    ['--gui','--demand','65',*profile],['--mac-shell'],['--mac-shell','480']):
            self.invoke(self.probe,'auto',*bad,*paths,ok=False)
        for w,h in [('479','320'),('480','319'),('1025','800'),('480','801'),('480','+320'),('0','1')]:
            self.invoke(self.probe,'auto',*opts[:4],w,h,*paths,ok=False)
        for bad in ([],['good24'],[*paths,'extra'],['good24',''],['good24','data dir'],
                    ['good24','x'*1024],['good24','./good24'],['data dir','-']):
            self.invoke(self.probe,'auto',*opts,*bad,ok=False)
        for target in ('linux','windows','unknown'):
            self.invoke(self.probe,target,*opts,*paths,ok=False)

    def test_k24_catalog_parser_checks_all_rows_and_limits(self):
        raw = dy.image(b'\xc3')
        (self.d/'desk24').write_bytes(raw)
        (self.d/'broken24').write_bytes(raw.replace(b'/usr/lib/dyld',b'/usr/lib/badd'))
        (self.d/'fat24').write_bytes(universal([raw,dy.image(dy.words(0xd65f03c0),arm=True)]))
        cat = self.d/'private24'
        row = 'app\tlk.one\tOne\ttxt,md\tread\tdesk24\n'
        doc = 'file\tKey.txt\tdata dir/input\n'
        opts = ['auto','--tty','--demand','1','--mac-shell','480','320',str(cat),'save24']
        for bad in ('',doc,'\x00',row+'\x00',row+' ',row+'file\tfoo\t',row+'file\t\tfoo\n',
                    row+row, row+doc+doc.replace('Key','KEY'),row+'file\tA/B\tdata dir/input',
                    row+'file\tPrivate\tmissing', row+'file\tX\tdata dir', row+doc+'\r\r',
                    row+'volume\tA\tB\tstore',row+'folder\tDir\t.',row+'font\tcustom.ttf',
                    row+'app\tONE\tOther\t-\t-\tdesk24',row.replace('txt,md','txt,,md'),
                    row.replace('txt,md','txt,'),row.replace('One','.'),row.replace('One','x'*32),
                    row.replace('desk24','desk24\tfield'),row.replace('desk24','-name'),
                    row.replace('lk.one','bad id'),row.replace('One','hi\nworld'),
                    row.ljust(32769,'\n'),row+''.join(f'file\td{i}\tdata dir/input\n' for i in range(33)),
                    ''.join(f'app\tlk.{i}\tApp{i}\t-\t-\tdesk24\n' for i in range(5)),
                    *(row+'app\tlk.two\tTwo\t-\t-\t'+x for x in
                      ('broken24','fat24','missing',self.pe,self.elf,'a'*512))):
            cat.write_bytes(bad.encode())
            err = self.invoke(self.work,'plan',*opts,ok=False).stderr
            self.assertEqual(err,self.invoke(self.work,'launch',*opts,ok=False).stderr)
            self.assertNotIn(b'private24',err)
        cat.write_text((row+''.join(f'file\td{i}\tdata dir/input\n' for i in range(32))).ljust(32768,'\n'))
        self.assertIn(b'documents=32',self.invoke(self.work,'plan',*opts).stdout)
        self.assertFalse((self.d/'save24').exists())

    def test_k24_snapshots_and_checkpoint_are_separate(self):
        (self.d/'image24').write_bytes(dy.image(b'\xc3'))
        cat = self.d/'catalog24'
        cat.write_text('app\tl.a\tOne\t-\t-\timage24\nfile\tNote\tsnapshot24\n')
        opts = ['auto','--capture','--demand','2','--mac-shell','480','320',cat.name]
        snapshot = self.d/'snapshot24'
        snapshot.write_bytes(b'')
        self.invoke(self.probe,*opts,'./snapshot24',ok=False)
        snapshot.write_bytes(b'a'*4095)
        self.invoke(self.probe,*opts,'-')
        snapshot.write_bytes(b'a'*4096)
        self.invoke(self.probe,*opts,'-',ok=False)
        snapshot.write_bytes(b'a')
        state = self.d/'record24'
        for size in (1,191,385):
            state.write_bytes(b'x'*size)
            self.invoke(self.probe,*opts,state,ok=False)
            self.assertEqual(state.read_bytes(),b'x'*size)
        state.write_bytes(b'')
        self.invoke(self.probe,*opts,state)
        alias = self.d/'alias24'
        alias.symlink_to(state)
        self.invoke(self.probe,*opts,alias,ok=False)
        alias.unlink()
        alias.hardlink_to(state)
        self.invoke(self.probe,*opts,state,ok=False)
        self.assertEqual(state.read_bytes(),b'')

    def test_memory_accounting_and_virtual_ranges(self):
        self.invoke(self.memory)

    def test_memory_is_scoped_and_preserves_arguments(self):
        for image, limit, scope in [(self.pe, '5', 'image-stack-heap'), (self.mac, '9', 'arena'),
                                     ('arm', '9', 'arena'), (self.elf, '16', 'arenas')]:
            opts = ['--memory', limit]
            plan = self.invoke(self.work, 'plan', 'auto', *opts, image, 'private').stdout
            self.assertIn(f' memory_mib={limit} scope={scope} '.encode(), plan)
            self.assertNotIn(b'private', plan)
            self.assertEqual(self.vector(image, *opts), self.vector(image)+opts)
            self.invoke(self.probe, 'auto', '--memory', str(int(limit)-1), image, ok=False)
            if image != self.elf:
                base = self.vector('--stream', image)
                self.assertEqual(self.vector(*opts, '--stream', image), base[:1]+opts+base[1:])
                if image != 'arm':
                    base = self.vector('--capture', image)
                    self.assertEqual(self.vector('--capture', *opts, image), base[:4]+opts+base[4:])
        for n in ('16', '32', '144', '4112'):
            expected = self.vector('--libs', 'lib dir', 'dynamic')
            expected[5:5] = ['-B', str(min(int(n), 144) << 20)]
            self.assertEqual(self.vector('--memory', n, '--libs', 'lib dir', 'dynamic'), expected)

    def test_frame_budget_and_memory_cap(self):
        for n, frames in [('1', '1'), ('16', '16'), ('4112', '16')]:
            self.assertEqual(self.vector('--stdin', '--memory', n, self.elf),
                             self.vector('--stdin', '--paged', frames, self.elf))
        for opts in (['--memory', '1', '--paged', '2'], ['--paged', '2', '--memory', '1']):
            self.invoke(self.probe, 'auto', *opts, self.elf, ok=False)
        plan = self.invoke(self.work, 'plan', 'auto', '--memory', '4112', '--paged', '4096', self.elf)
        self.assertIn(b'paged_mib=4096 memory_mib=4112 scope=frames', plan.stdout)

    def test_reject_invalid_caps_and_wrapping_pe_size(self):
        for n in ('', '0', '4113', '00001', '0x10', '-1', '+1', ' 1', '1M', '9'*4096):
            self.invoke(self.probe, 'auto', '--memory', n, self.elf, ok=False)
        self.invoke(self.probe, 'auto', '--memory', '32', '--memory', '16', self.elf, ok=False)
        self.invoke(self.probe, 'auto', '--memory', ok=False)
        data = bytearray((self.d/self.pe).read_bytes())
        for n in (0, 64 << 20, 0xffffffff):
            struct.pack_into('<I', data, 128+24+56, n)
            (self.d/'bad-pe').write_bytes(data)
            self.invoke(self.probe, 'auto', '--memory', '4112', 'bad-pe', ok=False)
        self.assertEqual(self.vector('--memory', '5', self.pe)[-1], './'+self.pe)

    def test_standalone_paging(self):
        for n in ('1', '4112'):
            self.assertEqual(self.vector('--paged', n, self.elf, 'x'),
                             [BIN+'compact-linux', '--paged', n, './'+self.elf, 'x'])

    def test_opt_in_stdin_is_a_launcher_option_only_before_the_image(self):
        self.assertEqual(self.vector('--stdin', self.elf, 'cat'),
                         [BIN+'compact-linux', '--paged-stdin', '16', './'+self.elf, 'cat'])
        self.assertEqual(self.vector('--paged', '1', '--stdin', self.elf)[1:3],
                         ['--paged-stdin', '1'])
        self.assertEqual(self.vector('--stdin', self.mac, '-c', 'add'),
                         [BIN+'compact-macos-m8', '--stdin', './'+self.mac, '--',
                          './'+self.mac, '-c', 'add'])
        self.assertEqual(self.vector('--stdin', self.pe, '-b'), [
            BIN+'compact-windows', '-stdio', '-stdin', '-P', 'trace', '-b', '16777216',
            '-a', '0x9fff881b', '-A', '0xfffffffe', '-g', '2:0xffffffff',
            '-g', '3:0x011fffff', '-argv', './'+self.pe, '-b'])
        for image in (self.elf, self.pe, self.mac):
            self.assertEqual(self.vector(image, '--stdin'), self.vector(image)+['--stdin'])
            with tempfile.TemporaryFile() as source:
                source.write(b'secret')
                source.seek(0)
                plan = subprocess.check_output([self.work, 'plan', 'auto', '--stdin', image],
                                               cwd=self.d, stdin=source, timeout=5)
                self.assertEqual(source.tell(), 0)
            self.assertIn(b' stdin=65536 ', plan)
            self.assertNotIn(image.encode(), plan)

    def test_live_windows_route_keeps_the_jq_masks_and_privacy(self):
        expected = self.vector('--stdin', self.pe, '-b', '--unbuffered')
        i = expected.index('-stdin')
        expected[i:i+1] = ['-stream', '1048576']
        self.assertEqual(self.vector('--stream', self.pe, '-b', '--unbuffered'), expected)
        plan = self.invoke(self.work, 'plan', 'auto', '--stream', self.pe, 'private').stdout
        self.assertIn(b' stream=1048576 ', plan)
        self.assertNotIn(b'private', plan)
        self.assertNotIn(b'stdin=', plan)
        for flags in (['--stdin'], ['--stream'], ['--capture'], ['--read-dir', 'data dir']):
            self.invoke(self.probe, 'auto', '--stream', *flags, self.pe, ok=False)

    def test_large_pe_routes_by_extent_without_reading_gaps(self):
        path = self.d/'sparse'
        data = bytearray((self.d/self.pe).read_bytes())
        struct.pack_into('<I', data, 128+24+60, 512)
        for offset, size, mode in [(512, 512, 'prefix'), (1 << 30, 512, 'sections'),
                                   (1 << 30, 513, None), (512, 4 << 20, None), (80, 1, None)]:
            struct.pack_into('<II', data, 128+24+240+16, size, offset)
            with path.open('wb') as f:
                f.write(data)
                f.truncate((1 << 30)+512)
            plan = self.invoke(self.work, 'plan', 'auto', path, ok=bool(mode))
            if mode:
                self.assertIn(('mode='+mode+' ').encode(), plan.stdout)
                self.assertIn('--memory', self.vector('--memory', '5', path))
                v = self.vector('--stdin', path, '-sections')
                self.assertEqual('-sections' in v[:v.index('-argv')], mode == 'sections')
                self.assertEqual(v[-1], '-sections')

    def test_bundle_selects_real_executable_before_planning(self):
        name = 'Filter kit.app'
        contents = self.d/name/'Contents'
        folder = contents/'MacOS'
        folder.mkdir(parents=True)
        plist = contents/'Info.plist'
        app = folder/'සිංහල 42'
        app.write_bytes((self.d/self.mac).read_bytes())
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            plist.write_bytes(plistlib.dumps({'CFBundleExecutable': app.name}, fmt=fmt))
            self.assertIn(b'target=macos format=Mach-O64 cpu=amd64 mode=bundle ',
                          self.invoke(self.work, 'plan', 'auto', name).stdout)
            self.assertEqual(self.vector('--stdin', name, 'add'),
                             [BIN+'compact-macos-m8', '--stdin', './'+name, '--', './'+name, 'add'])
            self.assertEqual(self.vector('--stream', name, 'add'),
                             [BIN+'compact-macos-m8', '--stream', './'+name, '--', './'+name, 'add'])
            self.assertIn(b' stream=1048576 ', self.invoke(self.work, 'plan', 'auto', '--stream', name).stdout)
            self.invoke(self.probe, 'linux', name, ok=False)
        for wrong in (self.pe, self.elf, 'short'):
            app.write_bytes((self.d/wrong).read_bytes())
            self.invoke(self.work, 'route', name, ok=False)
        app.unlink()
        app.symlink_to(self.d/self.mac)
        self.invoke(self.probe, 'auto', name, ok=False)
        plist.write_bytes(plistlib.dumps({'CFBundleExecutable': '../mac'}))
        self.invoke(self.work, 'inspect', name, ok=False)

    def test_utf16_environment_limit_and_strict_utf8(self):
        value = 'ස'*253+'🧭'
        vector = self.vector('--env', 'COLOR', value, self.pe)
        self.assertEqual(vector[vector.index('-env')+2], value)
        for bad in (value+'!', b'\xc0\x80', b'\xed\xa0\x80', b'\xf0\x9f'):
            self.invoke(self.probe, 'auto', '--env', 'COLOR', bad, self.pe, ok=False)

    def test_denials_match_preview_and_recover(self):
        bad = [
            ['--stream', self.elf], ['--stream', '--env', 'K', 'v', self.pe], ['--stream', '--stream', self.mac],
            ['--stdin', '--stream', self.mac], ['--stream', '--stdin', self.mac],
            ['--stream', '--read-file', 'in', 'data dir/input', self.mac], ['--stream', '--tty', self.mac],
            ['--stdin', '--stdin', self.pe], ['--stdin', '--env', 'K', 'v', self.pe],
            ['--gui', '--stdin', self.mac], ['--stdin', 'dynamic'],
            ['--stdin', '--read-dir', 'data dir', self.elf],
            ['--stdin', '--read-file', 'in', 'data dir/input', self.mac],
            ['--stdin', '--libs', 'lib dir', 'dynamic'], ['--stdin', '--paged', '1', self.pe],
            [], ['--'], ['--env', 'A'], ['--read-file', 'alias'], ['--libs'], ['--read-dir'],
            ['--unknown', self.elf], ['short'], ['missing'], ['data dir'],
            ['--gui', '--tty', self.elf], ['--env', 'KEY', 'val', '--gui', self.pe],
            ['--env', 'BAD=KEY', 'val', self.pe], ['--env', 'K', 'v'*256, self.pe],
            ['--env', 'K', 'v', '--env', 'K', 'v', self.pe], ['--env', 'K', 'v', self.elf],
            ['--read-dir', 'data dir', '--read-dir', 'data dir', self.elf],
            ['--read-dir', self.pe, self.elf], ['--read-dir', 'data dir', self.mac],
            ['--read-file', '../x', 'data dir/input', self.mac], ['--read-file', 'x', self.mac, self.pe],
            ['--libs', 'data dir', 'dynamic'], ['--libs', 'lib dir', '--tty', 'dynamic'],
            ['--capture', 'arm'], ['--paged', '1', '--read-dir', 'data dir', self.elf],
            ['--paged', '1', 'dynamic'], ['--paged', '1', self.pe],
            *[['--paged', n, self.elf] for n in ('0', '-1', '4113', '99x', '')],
        ]
        for opts in bad:
            with self.subTest(opts=opts):
                err = self.invoke(self.probe, 'auto', *opts, ok=False).stderr
                for op in ('plan', 'launch'):
                    self.assertEqual(self.invoke(self.work, op, 'auto', *opts, ok=False).stderr, err)
        self.assertEqual(self.vector(self.elf)[0], BIN+'compact-linux')

    def test_target_pinning(self):
        for target, image, reason in [('linux', self.pe, b'expected Linux ELF'),
                                      ('windows', self.elf, b'expected Windows PE'),
                                      ('macintosh', self.elf, b'expected 64-bit little-endian Mach-O'),
                                      ('ext-sum', self.mac, b'unknown Compact target')]:
            self.assertIn(reason, self.invoke(self.probe, target, image, ok=False).stderr)


if __name__ == '__main__':
    unittest.main()
