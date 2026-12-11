# SPDX-License-Identifier: GPL-3.0-only
"""Private two-disk recovery and integrated developer qualification on AMD64."""
import hashlib
import http.server
import json

from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading

from compact_windows_w6_native import session


def sha(data):
    return hashlib.sha256(data).hexdigest()


def guest(image, out, label, stages, **kwargs):
    commands = []
    markers = {}
    for name, command in stages:
        marker = label.upper().replace('-', '_') + '_' + name
        markers[len(commands)] = marker
        commands.append(f'{command} && echo {marker}')
    session(image, commands, out, label, 360, required=markers, **kwargs)


SOURCE = b"""#include <stdio.h>
int main(int argc,char **argv){
if(argc>1){puts("ALIVE");fflush(stdout);for(;;){}}
puts("RESTORED");return 0;}
"""
BROKEN = SOURCE.replace(b'RESTORED', b'BROKEN')


def scenario(url, cycle):
    return [
        ('LOGIN', ". /rc/lib/ryz-env; cd $home && ryz start"),
        ('CLONE', f'ryz git clone -b front $home/s12-origin s12-{cycle} && cd s12-{cycle} && cmp main.c ../s12-origin/main.c'),
        ('DEP', 'sha1sum -2 256 message | grep -s '+sha(b'declared dependency\n')),
        ('SELECT', 'ryz env trans macos linux && ~ `{ryz workflow} macos && ~ `{ryz target} linux'),
        ('COMPILER', f"fn s12cc {{ hget -r 'Content-Length: '^`{{wc -c <$2}} -P {url}/build <$2 >$3 }}; ryzcrosscc=s12cc; ryz build && ryz test"),
        ('EDIT', "sed 's/RESTORED/BROKEN/' main.c >edit && mv edit main.c && ryz build && ! ryz test"),
        ('FIX', "sed 's/BROKEN/RESTORED/' main.c >edit && mv edit main.c && ryz build && ryz test"),
        ('PACKAGE', 'mkdir pack && cp build/linux/app pack/app && cp message pack/message'),
        ('MANIFEST', "cd pack && sha1sum -2 256 app message | awk '{print $1, $2}' >manifest && tar cf ../local.tar app message manifest && cd .."),
        ('INSTALL', "mkdir unpack && @{cd unpack && tar xf ../local.tar} && pin=`{sha1sum -2 256 pack/manifest | awk '{print $1}'} && ryz pkg install unpack $pin"),
        ('CONTROL', 'ryz control start && ryz recovery start'),
        ('LAUNCH', 'fn rpc { ryz control request v1 $* }; rpc launch 1 $pin dir && echo $pin >$home/s12-pin'),
        ('WAIT', "fn finished { for(i in 1 2 3 4 5 6 7 8 9 10){if(rpc status $1 | grep -s $2) exit ''; sleep .2}; exit timeout }; @{finished 1 exited} && rpc output 1 | grep -s '^RESTORED$'"),
        ('DIAGNOSE', 'rpc launch 2 $pin file && @{finished 2 launch-failed} && rpc status 2 | grep -s check-package-grant-and-runtime'),
        ('ACTIVE', 'rpc launch 3 $pin none 77616974 && for(i in 1 2 3 4 5){if(! {rpc output 3 | grep -s ALIVE}) sleep .2}; rpc output 3 | grep -s ALIVE'),
        ('CANCEL', 'rpc cancel 3 && @{finished 3 cancelled}'),
        ('RECOVER_APP', 'ryz recovery request v1 recover-app 4 $pin && @{finished 4 exited} && rpc output 4 | grep -s RESTORED'),
        ('DENY', "auth/none /bin/rc -c 'if(! ~ `{cat /dev/user} none) exit principal; if(@{true </srv/ryz-recovery-glenda}) exit exposed; echo restricted' | grep -s restricted"),
        ('TERM_LOSS', "controlpid=`{rpc ping 1 | awk '{print $3}'}; test -e /proc/$controlpid && echo kill >/proc/$controlpid/note && sleep 1 && ! rpc ping 1"),
        ('SUPERVISE', '/bin/ryzctl rescue-request v1 recover-terminal 1 && rpc ping 1 && ! test -e /proc/$controlpid'),
        ('RESUME', 'ryz recovery request v1 recover-app 1 $pin && '
                   '@{finished 1 exited} && echo resume-exited && '
                   'rpc output 1 | grep -s RESTORED || '
                   '@{echo resume-failed; rpc status 1; rpc output 1; exit failed}'),
        ('RC', 'ryz stop && ~ `{pwd} $home && echo sync >>/srv/hjfs.cmd && sleep 2'),
    ]


def main(image, rescue):
    out = Path('artifacts/phase3').resolve()
    kernel = (out / '9pc64.sha256').read_text().split()[0]
    terminal = sha(Path('rc/lib/ryz-env').read_bytes())
    manifest = f'{kernel} system\n{terminal} terminal\n'.encode()
    pin = sha(manifest)
    identity = secrets.token_hex(16)
    userdata = secrets.token_hex(24)
    userhash = sha((userdata + '\n').encode())
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        target = root / 'target.qcow2'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
                        '-b', str(image.resolve()), str(target)], check=True)
        info = json.loads(subprocess.check_output(['qemu-img','info','--output=json',str(rescue)]))
        if 'backing-filename' in info:
            raise ValueError('recovery medium has an external backing dependency')
        key = root / 'signing.key'
        cert = root / 'signer.der'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-sha256',
                        '-subj','/CN=S11-offline-CI','-days','1','-keyout',key,
                        '-outform','DER','-out',cert],check=True,capture_output=True)
        signature = subprocess.check_output(['openssl','dgst','-sha256','-sign',key],
                                            input=f'ryzova-system-snapshot-v1\n{pin}\n'.encode())
        assets = {'/cert': cert.read_bytes(), '/manifest': manifest, '/signature': signature, '/source': SOURCE}
        builds = []
        class Fixture(http.server.BaseHTTPRequestHandler):
            def reply(self, data):
                self.send_response(200)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path not in assets:
                    self.send_error(404)
                    return
                self.reply(assets[self.path])

            def do_POST(self):
                if self.path != '/build' or self.headers.get('Content-Length') not in {str(len(SOURCE)), str(len(BROKEN))}:
                    self.send_error(400)
                    return
                code = self.rfile.read(int(self.headers['Content-Length']))
                if code not in (SOURCE, BROKEN):
                    self.send_error(422)
                    return
                with tempfile.TemporaryDirectory(dir=temp) as cwd:
                    unit = Path(cwd) / 'main.c'
                    binary = Path(cwd) / 'app'
                    unit.write_bytes(code)
                    subprocess.run([sys.executable,'-m','ziglang','cc','-target','x86_64-linux-musl','-Os',
                                    str(unit),'-o',str(binary)],check=True,timeout=120)
                    data = binary.read_bytes()
                    builds.append({'source_sha256':sha(code),'elf_sha256':sha(data)})
                    self.reply(data)

        with http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture) as server:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            url=f'http://10.0.2.2:{server.server_port}'
            net=('NET','ip/ipconfig -d ether /net/ether0; webfs; test -e /net/tcp/clone')
            try:
                guest(rescue,out,'s11-provision',[
                    net, ('POLICY','mkdir -p /adm/ryz/recovery /adm/ryz/vault /tmp/s11 && chmod 700 /adm/ryz/recovery /adm/ryz/vault'),
                    ('TRUST',f'hget {url}/cert >/adm/ryz/vault/signer.der && sha1sum -2 256 /adm/ryz/vault/signer.der | grep -s {sha(cert.read_bytes())}'),
                    ('SOURCE','cd /tmp/s11 && cp /sys/src/9/pc64/9pc64 system && cp /rc/lib/ryz-env terminal'),
                    ('SIGNED',f'hget {url}/manifest >manifest && hget {url}/signature >manifest.sig && p={pin}'),
                    ('AUTHORIZE',f'/bin/ryzpkg vault-accept . $p && echo $p >/adm/ryz/recovery/authorized && echo {identity} >/adm/ryz/recovery/target-id'),
                    ('SYNC','echo sync >>/srv/hjfs.cmd && sleep 2'),
                ])
                guest(target,out,'s12-first',[
                    net, ('PAIR',f'9fs 9fat && echo {identity} >/n/9fat/ryztgt && mkdir -p /adm/ryz && echo {identity} >/adm/ryz/target-id'),
                    ('USER',f'echo {userdata} >$home/s12-user-data && sha1sum -2 256 $home/s12-user-data | grep -s {userhash}'),
                    ('Q8_USER_SEED','mkdir -p $home/q8-user/nested && echo q8-note >$home/q8-user/nested/note && echo -n >$home/q8-user/empty'),
                    ('Q8_BEFORE','cd $home && sha1sum -2 256 s12-user-data q8-user/nested/note q8-user/empty >q8-before && cat q8-before'),
                    ('ORIGIN','. /rc/lib/ryz-env; cd $home && ryz git init -b front s12-origin && cd s12-origin'),
                    ('SEED',f"hget {url}/source >main.c && echo declared dependency >message && echo 'ryz run | grep -s RESTORED' >test.rc"),
                    ('COMMIT','ryz git add main.c message test.rc && ryz git commit -m initial main.c message test.rc'),
                    *scenario(url, 'first'),
                    ('FAULT','echo INVALID >/rc/lib/ryz-env && echo INVALID >/n/9fat/9pc64 && cmp /n/9fat/9pc64 /rc/lib/ryz-env && echo sync >>/srv/hjfs.cmd && sleep 2'),
                ])
                guest(rescue,out,'s11-interrupt',[
                    ('INDEPENDENT','test -f /adm/ryz/recovery/authorized && test -f /dev/sd01/fs && ! test -e $home/s12-user-data'),
                    ('PIN','p=`{cat /adm/ryz/recovery/authorized}; test -s /adm/ryz/recovery/target-id'),
                    ('DENIED','! /rc/bin/ryzrestore apply 0000000000000000000000000000000000000000000000000000000000000000'),
                    ('PRINCIPAL',"auth/none /bin/rc -c 'if(! ~ `{cat /dev/user} none) exit principal; if(/rc/bin/ryzrestore apply PIN) exit exposed; echo denied' | grep -s denied".replace("PIN", pin)),
                    ('DAMAGE', 'echo damaged >/tmp/q8-damaged && test -f /adm/ryz/vault/$p/terminal'),
                    ('BAD_SOURCE', '@{rfork n; bind /tmp/q8-damaged /adm/ryz/vault/$p/terminal && ! /bin/ryzpkg vault-check $p && ! /rc/bin/ryzrestore apply $p}'),
                    ('SOURCE_OK', '/bin/ryzpkg vault-check $p'),
                    ('PREPARE','/rc/bin/ryzrestore prepare $p'),
                ],resource=target,hardcut=True)
                # Instrument a disposable copy only. Stop between the two component writes.
                guest(rescue,out,'s11-q8-cut',[
                    ('PIN','p=`{cat /adm/ryz/recovery/authorized}; /bin/ryzpkg vault-check $p'),
                    ('HOOK_PREFIX', "q8prefix='s@cp [$]fat/ryznew [$]fat/9pc64@echo sync >>/srv/ryz-target.cmd || exit sync; '"),
                    ('HOOK_SCRIPT', "sed $q8prefix^'sleep 2; echo ready >/adm/ryz/recovery/q8-cut; sleep 120; exit cut; cp $fat/ryznew $fat/9pc64@' /rc/bin/ryzrestore >/tmp/q8-restore"),
                    ('HOOK', 'grep -s q8-cut /tmp/q8-restore'),
                    ('START', 'test ! -e /adm/ryz/recovery/q8-cut && /bin/rc /tmp/q8-restore resume $p & worker=$apid; test -e /proc/$worker'),
                    ('BETWEEN', 'for(i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15){if(! test -s /adm/ryz/recovery/q8-cut) sleep 1}; test -s /adm/ryz/recovery/q8-cut && test -e /proc/$worker'),
                ],resource=target,hardcut=True)
                guest(rescue,out,'s11-restore',[
                    ('PIN','p=`{cat /adm/ryz/recovery/authorized}; /bin/ryzpkg vault-check $p'),
                    ('CHECKPOINT_PREFIX', "q8prefix='s@^# The signed source.*@cmp $dir/terminal $root/rc/lib/ryz-env || exit terminalstate; '"),
                    ('CHECKPOINT_SCRIPT', "sed $q8prefix^'echo INVALID >/tmp/q8-old; cmp /tmp/q8-old $fat/9pc64 || exit kernelstate; echo Q8_DURABLE; exit@' /rc/bin/ryzrestore >/tmp/q8-inspect"),
                    ('CHECKPOINT', 'grep -s Q8_DURABLE /tmp/q8-inspect'),
                    ('DURABLE', "/bin/rc /tmp/q8-inspect resume $p >/tmp/q8-result; q8status=$status; echo inspect $q8status; cat /tmp/q8-result; ~ $\"q8status '' && grep -s '^Q8_DURABLE$' /tmp/q8-result && sleep 2"),
                    ('APPLY','/rc/bin/ryzrestore resume $p && sleep 2'),
                ],resource=target)
                guest(target,out,'s12-reboot',[
                    net, ('KERNEL',f'9fs 9fat && sha1sum -2 256 /n/9fat/9pc64 | grep -s {kernel}'),
                    ('TERMINAL',f'sha1sum -2 256 /rc/lib/ryz-env | grep -s {terminal}'),
                    ('USER',f'sha1sum -2 256 $home/s12-user-data | grep -s {userhash}'),
                    ('Q8_AFTER','cd $home && sha1sum -2 256 s12-user-data q8-user/nested/note q8-user/empty >q8-after && cmp q8-before q8-after && cat q8-after'),
                    *scenario(url,'reboot'),
                ])
            finally:
                server.shutdown()
        if [b['source_sha256'] for b in builds] != [sha(SOURCE),sha(BROKEN),sha(SOURCE)]*2:
            raise ValueError('unexpected guest build sequence')
        (out/'s12-qualification.json').write_text(json.dumps({
            'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
            'kernel_sha256':kernel,'terminal_sha256':terminal,'snapshot_manifest_sha256':pin,
            'user_data_sha256':userhash,'recovery_backing_file':None,'guest_requested_builds':builds,
            'scope':'private AMD64 QEMU; boot kernel and terminal dispatcher'
        },indent=2)+'\n')


if __name__ == '__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
