# SPDX-License-Identifier: GPL-3.0-only
"""Move the entry code of the static saved-IDs fixture without padding RAM."""
import hashlib
import plistlib
import struct
import subprocess
import sys
from pathlib import Path
from work_pages import build as build_paged
from phase9_process import FLAGS as LINUX_FLAGS
from core_demand import fat_header, guest_images, swap_images
from core_large import mach_image
from core_link import (images as link_images, gnu_images, gnu_pair, rebase_images,
                       linked_forwarder, forward_images)
from core_engine import images as engine_images
from work_gui import INITIAL
from compact_windows_w2 import pe
from phase9_shell import DIGEST as BUSYBOX_SHA

TERMINAL_FIXTURES = (3, 5, 6, 7, 8)


def integration_checks(files, url, out):
    """Exercise the shared launcher with the same binaries as the native gates."""
    busybox = (out / 'busybox').read_bytes()
    if hashlib.sha256(busybox).hexdigest() != BUSYBOX_SHA:
        raise ValueError('K1.3 BusyBox digest mismatch')
    (files / 'k13-busybox').write_bytes(busybox)
    (files / 'k13-info').write_bytes(plistlib.dumps(
        {'CFBundleExecutable': 'සිංහල 42'}, fmt=plistlib.FMT_BINARY))
    (files / 'k13-excess').write_bytes(b'x'*65537)
    plain = pe(bytes.fromhex('31c0 c3'))
    header = bytearray(plain[:512])
    struct.pack_into('<I', header, 0x188+20, 8 << 20)
    (files / 'k13-header').write_bytes(header)
    (files / 'k13-code').write_bytes(plain[512:])
    (files / 'k13-plain').write_bytes(plain)
    for level in TERMINAL_FIXTURES:
        fixture = f'tos1_t{level}_guest.rc'
        (files / fixture).write_bytes((Path('tests') / fixture).read_bytes())
    guest_images(files)
    # Extend the final page in the guest to test the large-slice route.
    (files / 'k13-fat').write_bytes(fat_header(8 << 20).ljust(4096, b'\0')
                                    + (files / 'k3-mach').read_bytes())
    swap_images(files)
    link_images(files)
    (files / 'k10-mach').write_bytes(mach_image())
    gnu_images(files)
    gnu_pair(files)
    rebase_images(files)
    linked_forwarder(files)
    forward_images(files)
    subprocess.run([sys.executable, '-B', 'tests/fixtures/tos1_k16.py', files/'k16.tgz'], check=True)
    for stage in ('k16', 'k17', 'k18', 'k19', 'k20', 'k21', 'k22', 'k23', 'k24'):
        (files/f'{stage}.rc').write_bytes(Path(f'tests/tos1_{stage}_guest.rc').read_bytes())
    fixed = bytearray((files / 'shift.dll').read_bytes())
    struct.pack_into('<II', fixed, 0x98+152, 0, 0)
    (files / 'k14-fixed').write_bytes(fixed)
    engine_images(files)
    subprocess.run(['cc', '-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                    'tests/fixtures/core_process.S', '-o', files / 'k4-io'], check=True)
    (files / 'k4.rc').write_bytes(Path('tests/tos1_k4_guest.rc').read_bytes())
    for level in (5, 6, 7, 11):
        (files / f'k{level}.rc').write_bytes(Path(f'tests/tos1_k{level}_guest.rc').read_bytes())
    for name, fixture in [('fork7', 'l7_fork'), ('memory8', 'l8_memory'),
                          ('ipc9', 'l9_ipc'), ('vm10', 'l10_vm'), ('sync11', 'l11_sync')]:
        subprocess.run(['cc', *LINUX_FLAGS, '-s', 'tests/fixtures/compact_process_start.S',
                        f'tests/fixtures/tos1_{fixture}.c', '-o', files / name],
                       check=True)
    musl = ['artifacts/musl-fixtures/install/bin/musl-gcc', '-O2', '-static', '-no-pie',
            '-Wl,--build-id=none', '-s']
    subprocess.run([*musl, 'tests/fixtures/tos1_l9_channel.c', '-o', files / 'channel9'],
                   check=True)
    for name, fixture in [('threads10', 'l10_threads'), ('team11', 'l11_team')]:
        subprocess.run([*musl, '-pthread', f'tests/fixtures/tos1_{fixture}.c',
                        '-o', files / name], check=True)
    return integration_script(url)


def integration_script(url):
    commands = [f'hget {url}/tos1_t{n}_guest.rc >/tmp/t{n}.rc && . /tmp/t{n}.rc || exit t{n}'
                for n in TERMINAL_FIXTURES]
    return ['cp /env/home /tmp/k13-home-before || exit home'] + commands + [
        'cmp /env/home /tmp/k13-home-before && echo K13_HOME_OK || exit homechanged',
        '@{',
        'rfork e || exit environment',
        'mkdir /tmp/k13 && cd /tmp/k13 || exit setup',
        f'hget {url}/k13-plain >prefix && hget {url}/k13-header >sparse && hget {url}/k13-code >code || exit pe',
        'dd -if code -of prefix -bs 512 -seek 16384 -trunc 0 || exit overlay',
        'dd -if code -of sparse -bs 512 -seek 16384 -trunc 0 || exit section',
        "ryz plan prefix >plan && grep 'mode=prefix' plan && ryz open prefix || exit prefix",
        "ryz plan sparse >plan && grep 'mode=sections' plan && ryz open sparse || exit sections",
        'echo K11_PE_OK',
        'mkdir -p Filter.app/Contents/MacOS || exit layout',
        f'hget {url}/k13-info >Filter.app/Contents/Info.plist || exit metadata',
        'if(ryz plan Filter.app) exit missing',
        "cp /tmp/u1-macos 'Filter.app/Contents/MacOS/සිංහල 42' || exit bundle",
        "ryz plan --stdin Filter.app >plan && grep 'mode=bundle' plan && grep 'stdin=65536' plan || exit plan",
        'if(ryz app drive windows Filter.app) exit target',
        f'hget {url}/k13-busybox >busybox && sha1sum -2 256 busybox | grep {BUSYBOX_SHA} || exit busybox',
        f'hget {url}/k13-excess >excess || exit get',
        'for(app in busybox /tmp/u1-windows Filter.app){',
        '    if(ryz open --stdin $app <excess >denied >[2]error) exit overflow',
        '    grep -s exceeds error && ! test -s denied || exit partial',
        '}',
        'echo K13_DENIED_OK',
        """echo '{"items":[2,3,5]}' >input && echo 10 >expected || exit fixture""",
        'ryz open --stdin busybox cat <input | ryz open --stdin /tmp/u1-windows -b -c .items | ryz open --stdin Filter.app -c add >sum || exit pipe',
        'cmp expected sum && echo K12_PIPE_OK || exit result',
        'ryz open --stream /tmp/u1-windows -b --unbuffered -c .items <input | ryz open --stream Filter.app --unbuffered -c add >live || exit stream',
        'cmp expected live && echo K13_STREAM_OK || exit streamresult',
        "ryz plan --memory 2 --stdin busybox >plan && grep 'memory_mib=2 scope=frames' plan || exit memoryplan",
        'if(ryz open --memory 15 /tmp/built-linux denied) exit linuxcap',
        'if(ryz open --memory 4 sparse) exit pecap',
        'if(ryz open --memory 8 Filter.app --version) exit maccap',
        'if(ryz plan --memory 1 --paged 2 busybox) exit framecap',
        'if(/amd64/bin/compact-windows --memory 4 -P trace -argv prefix >[2]error) exit pebudget',
        "grep -s 'guest memory admission' error || exit pereason",
        'if(/amd64/bin/compact-macos-m8 --memory 8 --run Filter.app -- jq >[2]error) exit macbudget',
        "grep -s 'guest memory admission' error || exit macreason",
        'ryz open --memory 16 /tmp/built-linux 10 >result && cmp expected result || exit linuxbudget',
        'ryz open --memory 2 --stdin busybox cat <input | ryz open --memory 16 --stdin /tmp/u1-windows -b -c .items | ryz open --memory 9 --stdin Filter.app -c add >sum || exit memorypipe',
        'cmp expected sum && echo K2_MEMORY_OK || exit memoryresult',
        'echo recovered >expected && ryz open /tmp/built-linux recovered >result && cmp expected result || exit recovery',
        'echo K13_RETURN_OK',
        'for(app in k3-elf k3-pe k3-mach){',
        f'    hget {url}/$app >$app || exit k3get',
        '    if(ryz plan --memory 1 --demand 2 $app) exit k3cap',
        "    ryz plan --memory 1 --demand 1 $app >plan && grep 'mode=demand' plan || exit k3plan",
        '    ryz open --memory 1 --demand 1 $app >result >[2]receipt || exit k3run',
        "    grep 'charged_peak=256 ' receipt && grep -s 'restored=[1-9]' receipt && grep -s 'remaining=0' receipt || exit k3usage",
        '    if(~ $app k3-elf) grep -s WORK_TAGS_OK result || exit k3tags',
        '}',
        'ryz open /tmp/built-linux recovered >result && cmp expected result && echo K3_DEMAND_OK || exit k3recovery',
        f'for(app in client.exe bridge.dll leaf.dll linked.exe answer.dll) hget {url}/$app >$app || exit k9get',
        'if(ryz plan --demand 1 --dll bridge.dll client.exe >[2]error) exit k9grant',
        "grep -s 'unsupported private PE dependency graph' error || exit k9reason",
        'ryz open --demand 1 --dll answer.dll linked.exe >[2]receipt || exit k9gnu',
        "grep 'K9_LINK libs=1 imports=1 ' receipt && grep -s 'remaining=0 steps=7 code=0' receipt || exit k9result",
        'ryz plan --memory 1 --demand 1 --dll bridge.dll --dll leaf.dll client.exe >plan || exit k9plan',
        "grep 'mode=demand-linked' plan && grep -s 'libs=2' plan || exit k9mode",
        'ryz open --memory 1 --demand 1 --dll leaf.dll --dll bridge.dll client.exe >[2]receipt || exit k9run',
        "grep 'K9_LINK libs=2 imports=538 ' receipt && grep -s 'iat_fills=[4-9]' receipt || exit k9link",
        "grep 'charged_peak=256 ' receipt && grep -s 'remaining=0' receipt && echo K9_LINK_OK || exit k9usage",
        f'hget {url}/mixed.exe >mixed.exe || exit k13pe',
        "ryz inspect --large mixed.exe >plan && grep 'imports=537 delay=735 ' plan || exit k13count",
        'if(ryz plan --demand 1 --dll bridge.dll mixed.exe) exit k13grant',
        'ryz plan --demand 1 --dll leaf.dll --dll bridge.dll mixed.exe >plan || exit k13plan',
        "grep 'mode=demand-delay' plan || exit k13mode",
        'ryz open --memory 1 --demand 1 --dll bridge.dll --dll leaf.dll mixed.exe >[2]receipt || exit k13run',
        "grep 'K13_DELAY ordinary=538 delayed=735 patch_fills=6' receipt && grep -s 'remaining=0 .*code=0' receipt && echo K13_DELAY_OK || exit k13calls",
        'mkdir -p Large.app/Contents/MacOS || exit k13layout',
        'cp Filter.app/Contents/Info.plist Large.app/Contents/Info.plist || exit k13plist',
        f'hget {url}/k13-fat >fat || exit k13mac',
        'if(ryz plan --demand 1 fat) exit k13short',
        'dd -if k3-mach -of fat -bs 4096 -seek 2048 -trunc 0 || exit k13pad',
        "mv fat 'Large.app/Contents/MacOS/සිංහල 42' || exit k13app",
        'ryz plan --memory 1 --demand 1 Large.app >plan || exit k13route',
        "grep 'mode=demand-bundle-universal' plan || exit k13slice",
        'ryz open --memory 1 --demand 1 Large.app >[2]receipt || exit k13open',
        "grep 'charged_peak=256 ' receipt && grep -s 'restored=[1-9]' receipt && grep -s 'remaining=0 .*code=0' receipt && echo K13_BUNDLE_OK || exit k13pages",
        f'for(app in pair.exe alpha.dll beta.dll rebase.exe base.dll) hget {url}/$app >$app || exit k14get',
        'ryz plan --demand 1 --dll beta.dll --dll alpha.dll pair.exe >plan || exit k14plan',
        "grep 'mode=demand-rebased ' plan || exit k14mode",
        'ryz open --demand 1 --dll alpha.dll --dll beta.dll pair.exe >[2]receipt || exit k14pair',
        "grep 'K14_RELOC rebased=1 fixups=1 patches=1' receipt && grep -s 'remaining=0 steps=14 code=0' receipt && echo K14_GNU_OK || exit k14result",
        f'hget {url}/k14-fixed >shift.dll || exit k14fixed',
        'if(ryz plan --demand 1 --dll shift.dll --dll base.dll rebase.exe >[2]error) exit k14collision',
        "grep -s 'unsupported private PE dependency graph' error || exit k14reason",
        f'hget {url}/shift.dll >shift.dll || exit k14replace',
        'ryz open --memory 1 --demand 1 --dll shift.dll --dll base.dll rebase.exe >[2]receipt || exit k14run',
        "grep 'K14_RELOC rebased=1 fixups=1024 patches=2048' receipt && grep -s 'charged_peak=256 ' receipt && grep -s 'remaining=0 .*code=0' receipt && echo K14_REFAULT_OK || exit k14fault",
        f'for(app in fwd.exe relay.dll calc.dll chain.exe front.dll via.dll mid.dll worker.dll) hget {url}/$app >$app || exit k15get',
        'if(ryz plan --demand 1 --dll relay.dll fwd.exe >[2]error) exit k15grant',
        "grep -s 'unsupported private PE dependency graph' error || exit k15reason",
        'ryz plan --demand 1 --dll calc.dll --dll relay.dll fwd.exe >plan || exit k15plan',
        "grep 'forwarders=on ' plan || exit k15mode",
        'ryz open --demand 1 --dll relay.dll --dll calc.dll fwd.exe >[2]receipt || exit k15run',
        "grep 'K15_FORWARD exports=1 forwarded=1 max_hops=1' receipt && grep -s 'remaining=0 steps=7 code=0' receipt && echo K15_GNU_OK || exit k15call",
        'ryz open --memory 1 --demand 1 --dll worker.dll --dll via.dll --dll front.dll --dll mid.dll chain.exe >[2]receipt || exit k15chain',
        "grep 'K15_FORWARD exports=539 forwarded=1272 max_hops=3' receipt && grep -s 'rebased=1 fixups=1024 patches=2048' receipt || exit k15target",
        "grep 'charged_peak=256 ' receipt && grep -s 'remaining=0 .*code=0' receipt && echo K15_CHAIN_OK || exit k15pressure",
        f'hget {url}/k16.tgz >k16.tgz && hget {url}/k16.rc >k16.rc || exit k16get',
        'mkdir k16 && @{cd k16 && tar xzf ../k16.tgz && . ../k16.rc} || exit k16',
        f'hget {url}/k17.rc >k17.rc && @{{cd k16 && . ../k17.rc}} || exit k17',
        f'hget {url}/k18.rc >k18.rc && @{{cd k16 && . ../k18.rc}} || exit k18',
        f'hget {url}/k19.rc >k19.rc && @{{cd k16 && . ../k19.rc}} || exit k19',
        f'hget {url}/k20.rc >k20.rc && @{{cd k16 && . ../k20.rc}} || exit k20',
        f'hget {url}/k21.rc >k21.rc && @{{cd k16 && . ../k21.rc}} || exit k21',
        f'hget {url}/k22.rc >k22.rc && @{{cd k16 && . ../k22.rc}} || exit k22',
        f'hget {url}/k23.rc >k23.rc && @{{cd k16 && . ../k23.rc}} || exit k23',
        f'hget {url}/k24.rc >k24.rc && @{{cd k16 && . ../k24.rc}} || exit k24',
        'ryz inspect --large client.exe >plan || exit k10pe',
        "grep 'imports=537 delay=0 ' plan && grep -s 'execution=off' plan || exit k10imports",
        f'hget {url}/k10-mach >k10-mach || exit k10get',
        'ryz inspect --large k10-mach >plan || exit k10mac',
        "grep 'cpu=arm64 image_bytes=335544320 dylibs=50 strong=40 weak=6 reexport=4 ' plan || exit k10libs",
        "grep -s 'execution=off signature=unverified' plan || exit k10receipt",
        'if(ryz open --demand 1 k10-mach >[2]error) exit k10admit',
        "grep -s 'standalone thin AMD64 image' error && echo K10_INSPECT_OK || exit k10refusal",
        f'hget {url}/k4-io >k4-io && hget {url}/k4.rc >k4.rc && . ./k4.rc || exit k4',
        'for(app in k5-elf k5-win k5-mac k5-pe k5-mach k5-fault){',
        f'    hget {url}/$app >$app || exit k5get',
        '}',
        'for(app in k5-elf k5-win k5-mac){',
        '    ryz open $app || exit k5run',
        '}',
        'echo K5_LOADERS_OK',
        'for(app in k5-elf k5-pe k5-mach){',
        '    id=`{ryz proc start --memory 1 --demand 1 $app}',
        '    ~ $#id 1 && ryz proc wait $id && ryz proc err $id >receipt || exit k5job',
        "    if(~ $app k5-elf) grep -s 'steps=28681$' receipt || exit k5elf",
        "    if(! ~ $app k5-elf) grep -s 'steps=28679 code=0' receipt || exit k5foreign",
        "    grep -s 'remaining=0' receipt && ryz proc forget $id || exit k5clean",
        '}',
        'echo K5_PAGING_OK',
        'for(app in k12-elf k12-pe k12-mach){',
        f'    hget {url}/$app >$app || exit k12get',
        '    ryz open --demand 1 $app >result >[2]receipt || exit k12run',
        "    if(~ $app k12-elf) grep -s 'steps=1551$' receipt || exit k12elf",
        "    if(! ~ $app k12-elf) grep -s 'steps=1549 code=0' receipt || exit k12foreign",
        "    grep -s 'remaining=0' receipt || exit k12clean",
        '}',
        'echo K12_LOOP_OK',
        'if(ryz open k5-fault >result >[2]receipt) exit k5fault',
        "grep -s 'unsupported-opcode' receipt && ryz open k5-win && echo K5_RETURN_OK || exit k5recovery",
        'for(app in fork7 memory8 ipc9 channel9 vm10 threads10 sync11 team11 k5.rc k6.rc k7.rc k11.rc k11-elf k11-pe k11-mach){',
        f'    hget {url}/$app >$app || exit k5fixture',
        '}',
        '. ./k5.rc || exit k5team',
        '. ./k6.rc || exit k6team',
        '. ./k7.rc || exit k7team',
        '. ./k11.rc || exit k11team',
        '} || exit integration',
    ]


def split_elf(data, offset):
    header = bytearray(data[:4096])
    if header[:6] != b'\x7fELF\x02\x01' or offset < 4096 or offset % 4096:
        raise ValueError('expected aligned ELF64 fixture')
    entry, table = struct.unpack_from('<QQ', header, 24)
    count = struct.unpack_from('<H', header, 56)[0]
    text = None
    for index in range(count):
        at = table + 56 * index
        kind, flags, pos, addr, _, size, _, alignment = struct.unpack_from('<II6Q', header, at)
        if kind != 1:
            continue
        if not flags & 1:
            if pos + size > len(header):
                raise ValueError('unexpected data outside first page')
            continue
        if (text is not None or not addr <= entry < addr + size or pos < 4096
                or pos + size > len(data) or (alignment and (offset-pos) % alignment)):
            raise ValueError('unexpected entry segment')
        text = data[pos:pos+size]
        struct.pack_into('<Q', header, at + 8, offset)
    if not text:
        raise ValueError('missing executable segment')
    # Strip the now-stale section table. The program headers drive execution.
    header[40:48] = bytes(8)
    header[58:64] = bytes(6)
    return header, text


def universal(slices, wide=False):
    data = bytearray(4096)
    struct.pack_into('>II', data, 0, 0xcafebabe + int(wide), len(slices))
    for i, thin in enumerate(slices):
        cpu, subtype = struct.unpack_from('<II', thin, 4)
        pos = (len(data)+4095) & ~4095
        data.extend(bytes(pos-len(data)))
        if wide:
            struct.pack_into('>IIQQII', data, 8+i*32, cpu, subtype, pos, len(thin), 12, 0)
        else:
            struct.pack_into('>IIIII', data, 8+i*20, cpu, subtype, pos, len(thin), 12)
        data.extend(thin)
    return data


def guest_checks(files, url, saved):
    header, text = split_elf(saved, 8 << 20)
    (files / 'work-header').write_bytes(header)
    (files / 'work-code').write_bytes(text)
    cache = Path('artifacts/musl-fixtures')
    for name in ('musl-libc.so', 'libflex.so', 'dynamic-needed'):
        (files / name).write_bytes((cache / name).read_bytes())
    build_paged(files / 'work-pages', 4096, 1 << 30)
    (files / 'work-fat').write_bytes(universal([(files / 'macos').read_bytes()], True))
    return [
        '@{',
        'rfork e || exit environment',
        'home=/tmp/work-home',
        "mkdir $home && mkdir '/tmp/work project' && cd '/tmp/work project' || exit setup",
        'cp /tmp/built-linux ./app || exit copy',
        'ryz env trans macos windows && ryz work save studio || exit save',
        'if(ryz work save studio) exit duplicate',
        'if(ryz work save ../outside) exit traversal',
        'ryz work list >/tmp/work-list && grep studio /tmp/work-list || exit list',
        'cd /tmp && ryz env linux || exit switch',
        'cp /env/ryzenv /tmp/k1-target && cp /env/ryzworkflow /tmp/k1-workflow || exit copyenv',
        "ryz work run studio ./app 'project value' >/tmp/work-job || exit scoped",
        'cmp /env/ryzenv /tmp/k1-target && cmp /env/ryzworkflow /tmp/k1-workflow || exit leaked',
        "echo 'project value' >/tmp/expected-job && cmp /tmp/expected-job /tmp/work-job || exit args",
        '~ $ryzenv linux && ~ $ryzworkflow linux && ! test -f ./app || exit changed',
        'ryz work use studio && ~ $ryzworkflow macos && ~ $ryzenv windows && test -f ./app || exit restore',
        'echo WORK_SPACE_OK',
        '} || exit workspace',
        f'hget {url}/work-fat >/tmp/work-fat || exit fatget',
        "ryz inspect /tmp/work-fat >/tmp/work-info && grep 'mode=universal' /tmp/work-info || exit fatinspect",
        "ryz open /tmp/work-fat --version >/tmp/work-version || exit fatrun",
        "grep 'jq-' /tmp/work-version && echo WORK_FAT_OK || exit fatversion",
        "if(ryz open --env 'BAD=KEY' x /tmp/built-windows) exit badenv",
        "ryz open --env WORK_COLOR 'work blue' /tmp/u1-windows -b -n -r env.WORK_COLOR >/tmp/work-env || exit winenv",
        "echo 'work blue' >/tmp/work-expected && cmp /tmp/work-expected /tmp/work-env && echo WORK_ENV_OK || exit winvalue",
        'mkdir /tmp/work-lib || exit librarydir',
        f'hget {url}/dynamic-needed >/tmp/work-needed || exit getelf',
        f'hget {url}/musl-libc.so >/tmp/work-lib/ld-musl-x86_64.so.1 || exit getloader',
        'if(ryz open --libs /tmp/work-lib /tmp/work-needed) exit missinglib',
        f'hget {url}/libflex.so >/tmp/work-lib/libflex.so || exit getlib',
        'ryz deps /tmp/work-needed >/tmp/work-deps && grep libflex.so /tmp/work-deps || exit elfdeps',
        'ryz deps /tmp/u1-windows >/tmp/work-deps && grep KERNEL32.dll /tmp/work-deps || exit pedeps',
        'ryz deps /tmp/u1-macos >/tmp/work-deps && grep libSystem /tmp/work-deps || exit macdeps',
        'ryz open --libs /tmp/work-lib /tmp/work-needed >/tmp/work-value || exit musl',
        "grep 'FLEX_NEEDED_OK 29' /tmp/work-value && echo WORK_LINK_OK || exit needed",
        f'hget {url}/work-pages >/tmp/work-pages || exit pageget',
        'ryz open --paged 1 /tmp/work-pages >/tmp/work-tags || exit pagerun',
        "grep WORK_TAGS_OK /tmp/work-tags && echo WORK_PAGES_OK || exit pagecheck",
        "ryz work probe >/tmp/work-proof && grep 'foreign-native=disabled' /tmp/work-proof || exit isolation",
        f'hget {url}/work-header >/tmp/work-elf && hget {url}/work-code >/tmp/work-code || exit workget',
        'if(ryz open /tmp/work-elf) exit truncated',
        'dd -if /tmp/work-code -of /tmp/work-elf -bs 4096 -seek 2048 -trunc 0 || exit sparse',
        "ryz inspect /tmp/work-elf >/tmp/work-header && grep 'mode=segments' /tmp/work-header || exit workinspect",
        'ryz open /tmp/work-elf && echo WORK_SEGMENTS_OK || exit workrun',
        # K1 tests run after the three interpreters, W10 images and real libraries exist.
        "ryz plan --env WORK_COLOR 'private value' --read-dir /tmp/work-lib /tmp/u1-windows secret >/tmp/k1-plan || exit preview",
        "grep 'core=1 target=windows' /tmp/k1-plan && grep 'read=dir libs=0 env=1' /tmp/k1-plan || exit policy",
        "if(grep 'private|secret|WORK_COLOR|/tmp' /tmp/k1-plan) exit disclosure",
        'if(ryz open --paged 1 --read-dir /tmp/work-lib /tmp/work-pages >/tmp/k1-denied) exit badgrant',
        'if(test -s /tmp/k1-denied) exit output',
        'if(ryz plan --gui --tty /tmp/built-linux) exit conflict',
        'ryz open --read-dir /tmp/work-lib --libs /tmp/work-lib /tmp/work-needed >/tmp/k1-out || exit multilinux',
        'cmp /tmp/k1-out /tmp/work-value && echo K1_LINUX_OK || exit combinedlibs',
        "ryz open --read-dir /tmp/work-lib --env WORK_COLOR 'work blue' /tmp/u1-windows -b -n -r env.WORK_COLOR >/tmp/k1-out || exit multiwin",
        'cmp /tmp/k1-out /tmp/work-expected && echo K1_WINDOWS_OK || exit combinedenv',
        'ryz open --capture --read-file keys /tmp/w10.keys /tmp/w10-macos </dev/null >/tmp/k1.ppm || exit multimac',
        f'sha1sum -2 256 /tmp/k1.ppm | grep {INITIAL} && echo K1_MACOS_OK || exit combineddisplay',
        "ryz open /tmp/built-linux resumed >/tmp/k1-out && grep resumed /tmp/k1-out && echo K1_RETURN_OK || exit return",
    ]
