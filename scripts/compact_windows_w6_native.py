# SPDX-License-Identifier: GPL-3.0-only
"""Native 6c/mk and source-built-kernel QEMU evidence for bounded Windows profiles."""
import argparse
import functools
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
from compact_windows_w2 import ROOT,pe
from compact_windows_w3 import STDOUT as API_OUT,STDERR as API_ERR
from compact_windows_w4 import PAYLOAD
from compact_windows_w5 import WORKLOADS
PIN='3c1b57c4b609525e76cb0abac48bc657f71187fd3506674dba4e49b42141729c'

def digest(path):
    result=hashlib.sha256()
    with Path(path).open('rb') as file:
        for chunk in iter(lambda:file.read(1024*1024),b''):result.update(chunk)
    return result.hexdigest()

def bootstrap_provenance(image,archive):
    if digest(archive)!=PIN:raise ValueError('bootstrap archive SHA mismatch')
    chain=json.loads(subprocess.check_output(['qemu-img','info','--backing-chain','--output=json',str(image)],text=True))
    if len(chain)!=2 or any(x.get('format')!='qcow2' for x in chain):raise ValueError('unexpected bootstrap disk chain')
    base=Path(chain[0]['full-backing-filename']).resolve()
    if base!=Path(chain[1]['filename']).resolve():raise ValueError('bootstrap backing mismatch')
    result=hashlib.sha256()
    with gzip.open(archive,'rb') as file:
        for chunk in iter(lambda:file.read(1024*1024),b''):result.update(chunk)
    if digest(base)!=result.hexdigest():raise ValueError('bootstrap disk is not the verified gzip payload')
    return result.hexdigest()
def standalone(data,text):return re.search(rb'(?:^|\r?\n)'+re.escape(text.encode())+rb'(?:\r?\n|$)',data) is not None

def references(fixtures,commit):
    fixtures=Path(fixtures);expected={}
    for key,source in [('w5','windows_w5_reference.c'),('w4','windows_w4_reference.c'),('w3','windows_w3_reference.c')]:
        receipt=json.loads((fixtures/(key+'.json')).read_text(encoding='utf-8-sig'))
        if receipt.get('schema')!=f'compact-windows-{key}-reference/v1' or receipt.get('source_commit')!=commit or receipt.get('native_reference_passed') is not True or receipt.get('source_sha256')!=digest(ROOT/'tests/fixtures'/source) or receipt.get('architecture')!='X64' or not str(receipt.get('platform','')).startswith('Microsoft Windows '):raise ValueError('Windows reference provenance')
        if key=='w5':
            if set(receipt['workloads'])!=set(WORKLOADS):raise ValueError('workload set')
            for name,spec in WORKLOADS.items():
                r=receipt['workloads'][name];code=spec.get('native_status',spec.get('exit_code'))
                if r['exit_code']!=code or r['stdout']!=spec.get('stdout','') or r['stderr']!='':raise ValueError('Windows workload result')
                expected[name]=r['executable_sha256']
        else:
            name='file' if key=='w4' else 'api';expected[name]=receipt['executable_sha256']
            if receipt['exit_code']!=(0x23456789 if key=='w4' else 0x12345678):raise ValueError('Windows API exit')
            if receipt.get('stdout')!=('FLEX_WINDOWS_W4_OK\n' if key=='w4' else API_OUT.decode()) or receipt.get('stderr')!=('' if key=='w4' else API_ERR.decode()):raise ValueError('Windows API output')
            if key=='w4' and receipt.get('file_sha256')!=hashlib.sha256(PAYLOAD).hexdigest():raise ValueError('Windows file bytes')
    limits=json.loads((fixtures/'limits.json').read_text(encoding='utf-8-sig'))
    if limits.get('source_commit')!=commit or limits.get('source_sha256')!=digest(ROOT/'tests/fixtures/windows_w6_limits.c') or limits.get('compiled_only') is not True or set(limits.get('images',{}))!={'heap-limit','io-limit','handle-limit','ramfs-io'}:raise ValueError('resource fixture provenance')
    expected.update(limits['images'])
    for name,sha in expected.items():
        if digest(fixtures/(name+'.exe'))!=sha:raise ValueError('PE artifact hash')
    return expected

def case_specs():
    cases={}
    for name,spec in WORKLOADS.items():cases[name]={'image':name,'status':spec.get('status',0),'code':spec.get('exit_code'),'out':spec.get('stdout','').encode().hex(),'err':''}
    cases.update(file={'image':'file','status':0,'code':103,'out':'','err':'','args':'-r /tmp/cw-local'},
                 api={'image':'api','status':0,'code':0x12345678,'out':API_OUT.hex(),'err':API_ERR.hex()},
                 loop={'image':'loop','status':8,'steps':1024,'out':'','err':'','args':'-b 1024'},
                 stack={'image':'stack','status':6,'out':'','err':''},
                 imagecap={'image':'imagecap','status':4,'admission':True},filecap={'image':'filecap','status':1,'admission':True},
                 readonly={'image':'file','status':0,'code':101,'out':'','err':'','args':'-r /tmp/cw-ro -R 9'},
                 unsynced={'image':'file','status':0,'code':103,'out':'','err':'','args':'-r /tmp/cw-unsynced'},
                 policy={'image':'buffers','status':10,'admission':True,'args':'-a 32767'})
    for name in ('heap-limit','io-limit','handle-limit','ramfs-io'):
        cases[name]={'image':name,'status':0,'code':37,'out':'','err':''}
    cases['handle-limit']['args']='-r /tmp/cw-local'
    cases['ramfs-io']['args']='-r /tmp/cw-ram'
    cases['durable']={'image':'file','status':0,'code':0x23456789,'out':b'FLEX_WINDOWS_W4_OK\n'.hex(),'err':'','args':'-r /tmp/cw-durable -s /tmp/cw-durable/.ryzova-sync-v1'}
    return cases

def fault_specs():
    return {name:{'image':'file','status':0,'code':103,'out':'','err':''} for name in ('flush-fault','flush-sticky')}

def required_calls(name):
    if name in WORKLOADS and 'exit_code' in WORKLOADS[name]:return {api:1 for api in (*WORKLOADS[name]['apis'],'GetStdHandle','WriteFile','ExitProcess')}
    if name=='durable':return {'CreateFileW':3,'WriteFile':3,'FlushFileBuffers':2,'GetFileSizeEx':2,'SetFilePointerEx':5,'ReadFile':3,'CloseHandle':3,'GetLastError':2,'ExitProcess':1}
    if name=='api':return {api:1 for api in ('GetStdHandle','WriteFile','ExitProcess','GetLastError','SetLastError','GetCommandLineW','GetEnvironmentVariableW','VirtualAlloc','VirtualFree')}
    if name in ('file','unsynced','flush-fault','flush-sticky'):return {'CreateFileW':1,'WriteFile':1,'FlushFileBuffers':1,'ExitProcess':1}
    if name=='readonly':return {'CreateFileW':1,'ExitProcess':1}
    if name=='heap-limit':return {'malloc':2,'_errno':1,'ExitProcess':1}
    if name=='io-limit':return {'malloc':1,'GetStdHandle':1,'WriteFile':1,'GetLastError':1,'ExitProcess':1}
    if name=='handle-limit':return {'CreateFileW':31,'GetLastError':1,'ExitProcess':1}
    if name=='ramfs-io':return {'CreateFileW':3,'WriteFile':1,'ReadFile':3,'CloseHandle':3,'GetFileSizeEx':1,'SetFilePointerEx':3,'GetLastError':2,'ExitProcess':1}
    return {}

def parse_cases(log,specs):
    text=log.decode('utf-8','replace');results={}
    for name,spec in specs.items():
        section=re.search(r'(?:^|\r?\n)CW_CASE_'+re.escape(name)+r'_BEGIN\r?\n(.*?)\r?\nCW_CASE_'+re.escape(name)+r'_END(?:\r?\n|$)',text,re.S)
        if not section:raise ValueError('missing native case '+name)
        found=re.findall(r'(?m)^CW_NATIVE ([^\r\n]+)',section.group(1))
        if len(found)!=1:raise ValueError('missing/duplicate native receipt '+name)
        record=dict(re.findall(r'(\w+)=([^ ]+)',found[0]));record={k:int(v) if v.isdecimal() else v for k,v in record.items()}
        if record.get('status')!=spec['status']:raise ValueError(f'native status {name}: {record}')
        if spec.get('admission'):
            if record.get('executed')!=0 or record.get('admission')!=1:raise ValueError('false admission gate')
        else:
            if record.get('executed')!=1 or record.get('exited')!=(1 if spec['status']==0 else 0) or record.get('open')!=0 or not 0<record.get('guest',0)<=64*1024*1024:raise ValueError('native resource/exit receipt')
            for field in ('code','steps'):
                if spec.get(field) is not None and record.get(field)!=spec[field]:raise ValueError(f'native {field} {name}: {record}')
            for field,prefix in [('out','CW_OUT'),('err','CW_ERR')]:
                values=re.findall(r'(?m)^'+prefix+r' ([0-9a-f]*)\r?$',section.group(1))
                if values!=[spec[field]]:raise ValueError(f'native output {name}/{field}')
            if name in ('flush-fault','flush-sticky') and (record.get('error')!=1117 or record.get('flushes')!=0):raise ValueError('storage failure acknowledged as durable')
            if name=='durable' and record.get('flushes')!=2:raise ValueError('unacknowledged native flush')
            if name=='heap-limit' and record.get('heap')!=1048576:raise ValueError('heap cap not exercised')
            if name=='handle-limit' and record.get('peak_handles')!=30:raise ValueError('handle cap not exercised')
            if name in ('file','unsynced') and record.get('error')!=50:raise ValueError('unsupported sync was hidden')
            if name=='readonly' and record.get('error')!=5:raise ValueError('read-only rights failure')
            calls=re.findall(r'(?m)^CW_CALL (\w+) ([0-9]+)\r?$',section.group(1))
            if len({k for k,v in calls})!=len(calls):raise ValueError('duplicate API receipt')
            record['calls']={k:int(v) for k,v in calls}
            if any(record['calls'].get(api,0)<count for api,count in required_calls(name).items()):raise ValueError('native API coverage '+name)
        results[name]=record
    return results

def verify_dedicated_resource_reboot(log,runtime_sha,durable_sha):
    """Verify fresh native runtime plus the ACK-protected resource volume."""
    if not isinstance(log,bytes):
        raise ValueError('reboot evidence is not bytes')
    needed=('CW_REBOOT_IDENTITY_OK','CW_REBOOT_RESOURCE_MOUNTED','CW_REBOOT_DONE')
    if not all(standalone(log,marker) for marker in needed):
        raise ValueError('missing independent reboot confirmation')
    if b'Ryzova Kernel 0.1.0-dev' not in log:
        raise ValueError('reboot kernel identity mismatch')
    for value in (runtime_sha,durable_sha):
        if not isinstance(value,str) or len(value)!=64 or any(
            digit not in '0123456789abcdef' for digit in value):
            raise ValueError('invalid recorded SHA256 digest')
    records=[line.split() for line in log.decode('utf-8','replace').splitlines()]
    if [runtime_sha,'/amd64/bin/compact-windows'] not in records:
        raise ValueError('source-built runtime hash mismatch after reboot')
    if [durable_sha,'/tmp/cw-durable/payload.bin'] not in records:
        raise ValueError('ACK-backed resource file lost after SIGKILL')
    return True

def verify_fault_fixture(log,sha):
    """Require exact Windows reference PE after boot-disk SIGKILL recovery."""
    if not isinstance(log,bytes) or not isinstance(sha,str) or len(sha)!=64 or any(
        character not in '0123456789abcdef' for character in sha):
        raise ValueError('untrusted fault-test PE provenance')
    parts=[line.split() for line in log.decode('utf-8','replace').splitlines()]
    if [sha,'/tmp/cw-file.exe'] not in parts:
        raise ValueError('fault-test PE missing or checksum mismatch after reboot')
    return True

def summarize_warm(samples, labels, profiles):
    import statistics
    rows = [json.loads(line) for line in samples.read_text().splitlines()]
    if [(r['stage'], r['profile']) for r in rows] != list(labels.items()) or not all(r['passed'] for r in rows):
        raise ValueError('invalid Q9 trial receipts')
    misses = []
    for profile in ('control', *profiles):
        trials = [r for r in rows if r['profile'] == profile]
        times = sorted(r['elapsed_ns'] for r in trials)
        if len(times) != 30 or times[0] <= 0:
            raise ValueError('incomplete warm trials')
        peak_cpu = max(r['cpu_seconds'] for r in trials)
        print(json.dumps(dict(profile=profile, count=len(times), median_ns=statistics.median(times),
                              p95_ns=times[28], range_ns=times[-1]-times[0], max_cpu_s=peak_cpu)))
        if profile != 'control' and (times[28] > 5_000_000_000 or peak_cpu > 8):
            misses.append(dict(profile=profile, latency=times[28] > 5_000_000_000, cpu=peak_cpu > 8))
    if misses:
        raise ValueError('Q9 budget exceeded ' + json.dumps(misses))


def q9_host_snapshot(pid):
    """Linux QEMU process counters at first prompt, excluding guest probes."""
    root = Path('/proc') / str(pid)
    fields = (root / 'stat').read_text().rsplit(')', 1)[1].split()
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    io = dict(line.split(':', 1) for line in (root / 'io').read_text().splitlines())
    result = dict(user_ticks=int(fields[11]), system_ticks=int(fields[12]),
                  ticks_per_second=os.sysconf('SC_CLK_TCK'),
                  read_bytes=int(io['read_bytes']), write_bytes=int(io['write_bytes']))
    for key in ('VmRSS', 'VmHWM'):
        value, unit = status[key].split()
        if unit != 'kB':
            raise ValueError('unexpected Linux memory unit')
        result[key + '_bytes'] = int(value) * 1024
    return result


class WarmMonitor:
    def __init__(self, pid, image, destination):
        self.pid = pid
        self.image = Path(image)
        self.destination = destination
        self.stop = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.sample, daemon=True)
        self.thread.start()

    def sample(self):
        try:
            deadline = time.monotonic_ns()
            with self.destination.open('x') as stream:
                while True:
                    start = time.monotonic_ns()
                    row = q9_host_snapshot(self.pid)
                    stat = self.image.stat()
                    row.update(time_ns=start, allocated_bytes=stat.st_blocks * 512,
                               logical_bytes=stat.st_size, probe_ns=time.monotonic_ns()-start)
                    print(json.dumps(row), file=stream, flush=True)
                    deadline += 100_000_000
                    if self.stop.wait(max(0, (deadline-time.monotonic_ns())/1e9)):
                        break
        except Exception as exc:
            self.error = exc

    def finish(self):
        self.stop.set()
        self.thread.join()
        if self.error:
            raise self.error
        rows = [json.loads(line) for line in self.destination.read_text().splitlines()]
        peak = max(r['VmHWM_bytes'] for r in rows)
        growth = max(r['allocated_bytes'] for r in rows) - rows[0]['allocated_bytes']
        print(json.dumps(dict(samples=len(rows), peak_rss_bytes=peak, allocated_growth=growth,
                              max_probe_ns=max(r['probe_ns'] for r in rows))), flush=True)
        if peak > 3072 * 1024**2 or growth > 512 * 1024**2:
            raise ValueError('Q9 host resource budget exceeded')


def session(image,commands,out,label,timeout,required=None,resource=None,hardcut=False,fault_config=None,boot_controller='scsi',net_model='virtio-net-pci',keyboard=None,key_stages=None,boot_sample=None,trial_labels=None):
    raw=bytearray();socketdir=tempfile.TemporaryDirectory(prefix='cw6-');ser=Path(socketdir.name)/'serial'
    cmd=['qemu-system-x86_64','-machine','pc,accel=tcg','-cpu','qemu64','-m','2048','-smp','2','-device','virtio-scsi-pci,id=scsi',
         '-drive',f'if=none,id=vd0,file={image},format=qcow2','-device','scsi-hd,drive=vd0,scsi-id=0','-device',f'{net_model},netdev=n0','-netdev','user,id=n0',
         '-vga','std','-display','none','-chardev',f'socket,id=uart,path={ser},server=on,wait=off','-serial','chardev:uart','-monitor','none','-no-reboot','-no-shutdown']
    boot_reply = b'\r'
    if boot_controller == 'block':
        first = cmd.index('virtio-scsi-pci,id=scsi') - 1
        cmd[first:first+6] = ['-drive', f'if=none,id=vd0,file={image},format=qcow2',
                              '-device', 'virtio-blk-pci,drive=vd0']
        boot_reply = b'local!/dev/sdF0/fs\r'
    elif boot_controller != 'scsi':
        raise ValueError('unknown boot storage controller')
    if keyboard is not None:
        monitor = Path(socketdir.name) / 'monitor'
        cmd[cmd.index('-monitor') + 1] = f'unix:{monitor},server=on,wait=off'
        if keyboard == 'usb':
            cmd[cmd.index('-machine') + 1] += ',i8042=off'
            cmd.extend(['-device', 'qemu-xhci,id=h3usb', '-device', 'usb-kbd,bus=h3usb.0'])
        elif keyboard != 'ps2':
            raise ValueError('unknown keyboard')
    if resource is not None:
        if fault_config is None:cmd+=['-drive',f'if=none,id=cwres,file={resource},format=qcow2,cache=writeback']
        else:
            block={'driver':'qcow2','node-name':'cwres','file':{'driver':'blkdebug','config':str(fault_config.resolve()),'image':{'driver':'file','filename':str(resource.resolve())}}}
            cmd+=['-blockdev',json.dumps(block)]
        cmd+=['-device','scsi-hd,drive=cwres,scsi-id=1,write-cache=on']
    client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);bootargs=login=False;stage=0;sent=False;completed=False
    with (out/(label+'-host.log')).open('wb') as host:
        host.write((json.dumps(cmd)+'\n').encode());host.flush()
        if boot_sample is not None:
            boot_sample["launch_ns"] = time.monotonic_ns()
        monitor_q9 = None
        proc=subprocess.Popen(cmd,stdout=host,stderr=subprocess.STDOUT)
        try:
            for _ in range(300):
                try:client.connect(str(ser));break
                except (FileNotFoundError,ConnectionRefusedError):
                    if proc.poll() is not None:raise RuntimeError('QEMU startup failed')
                    time.sleep(.1)
            else:raise RuntimeError('QEMU serial unavailable')
            client.setblocking(False);start=time.monotonic()
            while time.monotonic()-start<timeout:
                ready,_,_=select.select([client],[],[],.2)
                if ready:
                    data=client.recv(65536)
                    if data:raw.extend(data)
                tail=bytes(raw[-40000:])
                if b'bootargs is ' in tail and not bootargs:client.sendall(boot_reply);bootargs=True
                if bootargs and (b'user[glenda]:' in tail or b'user:' in tail) and not login:client.sendall(b'glenda\r');login=True
                if login and not sent and (stage > 0 or b'term%' in tail):
                    if stage == 0 and boot_sample is not None:
                        boot_sample["prompt_ns"] = time.monotonic_ns()
                        boot_sample["host_at_prompt"] = q9_host_snapshot(proc.pid)
                    trial = trial_labels.get(stage) if trial_labels else None
                    if trial and stage == min(trial_labels):
                        # Allow slow failures to finish recording all profiles.
                        # summarize_warm still enforces the independent 5 s p95.
                        timeout += 10 * len(trial_labels) + 20
                        monitor_q9 = WarmMonitor(proc.pid, image, out / (label + '-host.jsonl'))
                    if trial:
                        baseline = q9_host_snapshot(proc.pid)
                        started_ns = time.monotonic_ns()
                    line=(commands[stage]+f'; echo CW6_STAGE_{stage}\r').encode()
                    # The emulated UART/guest console can lose burst input.
                    for offset in range(0,len(line),8):
                        client.sendall(line[offset:offset+8]);time.sleep(.01)
                    if key_stages and stage in key_stages:
                        deadline = time.monotonic() + 10
                        while not standalone(bytes(raw[-8192:]), 'H3_INPUT_READY'):
                            if time.monotonic() >= deadline:
                                raise TimeoutError('guest editor command was not accepted')
                            if select.select([client], [], [], .2)[0]:
                                raw.extend(client.recv(4096))
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as keys:
                            keys.settimeout(5)
                            keys.connect(str(monitor))
                            def prompt():
                                reply = bytearray()
                                while not reply.endswith(b'(qemu) '):
                                    chunk = keys.recv(4096)
                                    if not chunk:
                                        raise IOError('QEMU monitor disconnected')
                                    reply.extend(chunk)
                            prompt()
                            for key in key_stages[stage]:
                                keys.sendall(f'sendkey {key} 40\n'.encode())
                                prompt()
                                time.sleep(.08)
                    sent=True;print(label,'stage',stage,flush=True)
                if sent and standalone(tail,f'CW6_STAGE_{stage}'):
                    if trial:
                        elapsed = time.monotonic_ns() - started_ns
                        end = q9_host_snapshot(proc.pid)
                        ticks = sum(end[k] - baseline[k] for k in ('user_ticks', 'system_ticks'))
                        row = dict(profile=trial, stage=stage, started_ns=started_ns, elapsed_ns=elapsed,
                                   cpu_seconds=ticks / end['ticks_per_second'],
                                   before=baseline, after=end,
                                   passed=standalone(tail, required[stage]))
                        with (out / (label + '-samples.jsonl')).open('a') as stream:
                            print(json.dumps(row), file=stream)
                        print(json.dumps(row), flush=True)
                        trial = None
                    if required and stage in required and not standalone(tail,required[stage]):raise RuntimeError(label+' failed: '+required[stage]+' '+bytes(raw[-10000:]).decode('utf-8','replace'))
                    if stage==len(commands)-1:completed=True;break
                    # Require the shell prompt after the standalone marker.
                    marker=re.search(rb'(?:^|\r?\n)CW6_STAGE_'+str(stage).encode()+rb'\r?\n',tail)
                    if marker and re.search(rb'(?:^|\n)(?:term%|ryz\[[a-z]+(?:->[a-z]+)?\]>) ',tail[marker.end():]):stage+=1;sent=False
                if proc.poll() is not None:break
        finally:
            if monitor_q9:
                monitor_q9.stop.set()
                monitor_q9.thread.join()
            if hardcut:proc.kill()
            else:proc.terminate()
            (out/(label+'-serial.log')).write_bytes(raw)
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            client.close();socketdir.cleanup()
    if monitor_q9 and completed:
        monitor_q9.finish()
    if not completed:raise RuntimeError(f'{label} QEMU stage incomplete: {stage}; tail: '+bytes(raw[-6000:]).decode('utf-8','replace'))
    return bytes(raw)

def extract_kernel(image,out,expected):
    with tempfile.TemporaryDirectory(prefix='cw6-fat-') as directory:
        raw=Path(directory)/'disk.raw';kernel=Path(directory)/'kernel'
        subprocess.run(['qemu-img','convert','-O','raw','-S','4k',str(image),str(raw)],check=True)
        with raw.open('rb') as file:
            for offset in range(0,128*1024*1024,512):
                file.seek(offset);b=file.read(512)
                if len(b)!=512:break
                if b[:1] not in (b'\xeb',b'\xe9') or b[510:]!=b'\x55\xaa' or not (b[54:62].startswith(b'FAT') or b[82:90].startswith(b'FAT')):continue
                result=subprocess.run(['mcopy','-o','-i',f'{raw}@@{offset}','::9pc64',str(kernel)],capture_output=True)
                if result.returncode==0 and digest(kernel)==expected:return True
    raise ValueError('independent FAT kernel hash mismatch')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('image',type=Path);parser.add_argument('--bootstrap-gzip',type=Path,required=True);parser.add_argument('--fixtures',type=Path,required=True)
    args=parser.parse_args();out=ROOT/'artifacts/compact-windows/w6-native';out.mkdir(parents=True,exist_ok=True)
    base_sha=bootstrap_provenance(args.image,args.bootstrap_gzip)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip();hashes=references(args.fixtures,commit)
    for name,sha in hashes.items():(out/(name+'.exe')).write_bytes((args.fixtures/(name+'.exe')).read_bytes())
    synthetic={'loop':pe(b'\xeb\xfe'),'stack':pe(bytes.fromhex('4881ec00000200 48890424'))}
    large=bytearray(pe(b'\xc3'));import struct;struct.pack_into('<I',large,0x98+56,64*1024*1024);synthetic['imagecap']=bytes(large)
    synthetic['filecap']=pe(b'\xc3')+bytes(4*1024*1024)
    for name,data in synthetic.items():(out/(name+'.exe')).write_bytes(data);hashes[name]=digest(out/(name+'.exe'))
    archive=out/'source.tgz';sourcefiles=subprocess.check_output(['git','ls-files','sys/src/9','sys/include','amd64/include','ryzova/compat/windows'],cwd=ROOT,text=True).splitlines()
    # Use the exact tracked upstream hjfs sources in an isolated Windows-owned
    # build directory, then replace only the opt-in barrier overlay files.
    serverfiles=subprocess.check_output(['git','ls-files','sys/src/cmd/hjfs'],cwd=ROOT,text=True).splitlines()
    members={name.replace('sys/src/cmd/hjfs','sys/src/cmd/compact-windows/hjfs',1):name for name in serverfiles}
    members.update({name.replace('ryzova/compat/windows','sys/src/cmd/compact-windows',1):name for name in sourcefiles})
    with tarfile.open(archive,'w:gz',format=tarfile.USTAR_FORMAT) as tar:
        for arc,name in sorted(members.items()):tar.add(ROOT/name,arcname=arc,recursive=False)
    resource=out/'resource.qcow2'
    subprocess.run(['qemu-img','create','-f','qcow2',str(resource),'64M'],check=True)
    archive_sha=digest(archive)
    handler=functools.partial(http.server.SimpleHTTPRequestHandler,directory=str(out));server=http.server.ThreadingHTTPServer(('127.0.0.1',8000),handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    build_commands=["ip/ipconfig -d ether /net/ether0; webfs",'hget http://10.0.2.2:8000/source.tgz > /tmp/cw-source.tgz; sha1sum -2 256 /tmp/cw-source.tgz',
      'cd /; mkdir -p /sys/src/cmd/compact-windows; tar xzf /tmp/cw-source.tgz',
      'cd /sys/src/cmd/compact-windows; mk install > /tmp/cw-build.log >[2=1] && @{cd hjfs; mk install >> /tmp/cw-build.log >[2=1]} && echo CW_NATIVE_BUILD_OK; cat /tmp/cw-build.log',
      'cd /sys/src/9/pc64; mk > /tmp/cw-kernel.log >[2=1] && echo CW_KERNEL_BUILD_OK; tail -n 30 /tmp/cw-kernel.log',
      '9fs 9fat; cd /sys/src/9/pc64; cp 9pc64 /n/9fat/9pc64 && cmp 9pc64 /n/9fat/9pc64 && echo CW_KERNEL_COPY_OK; sha1sum -2 256 9pc64; sha1sum -2 256 /n/9fat/9pc64',
      'sha1sum -2 256 /amd64/bin/compact-windows /amd64/bin/cw-hjfs; echo sync >> /srv/hjfs.cmd; sleep 3']
    buildlog=session(args.image,build_commands,out,'build',850,{3:'CW_NATIVE_BUILD_OK',4:'CW_KERNEL_BUILD_OK',5:'CW_KERNEL_COPY_OK'},resource=resource)
    for marker in ('CW_NATIVE_BUILD_OK','CW_KERNEL_BUILD_OK','CW_KERNEL_COPY_OK'):
        if not standalone(buildlog,marker):raise ValueError('native build failed: '+marker)
    if not re.search(rb'(?m)^'+archive_sha.encode()+rb'\s+/tmp/cw-source.tgz\r?$',buildlog):raise ValueError('guest source archive mismatch')
    kerneldigests=re.findall(rb'(?m)^([0-9a-f]{64})\s+(?:9pc64|/n/9fat/9pc64)\r?$',buildlog)
    if len(kerneldigests)!=2 or kerneldigests[0]!=kerneldigests[1]:raise ValueError('guest built/installed kernel hashes')
    kernel_sha=kerneldigests[0].decode();extract_kernel(args.image,out,kernel_sha)
    runtime_sha=re.findall(rb'(?m)^([0-9a-f]{64})\s+/amd64/bin/compact-windows\r?$',buildlog)
    if len(runtime_sha)!=1:raise ValueError('native runtime binary hash')
    server_sha=re.findall(rb'(?m)^([0-9a-f]{64})\s+/amd64/bin/cw-hjfs\r?$',buildlog)
    if len(server_sha)!=1:raise ValueError('native resource server hash')
    cases=case_specs();commands=["cat '#Z/version'; cat '#Z/foundation'; cat '#Z/abi'; echo CW_IDENTITY_END",'ip/ipconfig -d ether /net/ether0; webfs',
      'mkdir -p /tmp/cw-local /tmp/cw-ro /tmp/cw-unsynced /tmp/cw-ram /tmp/cw-durable; ramfs -m /tmp/cw-ram',
      'sha1sum -2 256 /amd64/bin/compact-windows /amd64/bin/cw-hjfs',
      "cw-hjfs -F -s -f /dev/sd01/data > /tmp/cwfs-denied.log >[2=1]; grep 'local service only' /tmp/cwfs-denied.log > /dev/null && echo CW_BARRIER_LOCAL_ONLY_OK",
      "cw-hjfs -F -S -r -n cwfs -f /dev/sd01/data > /tmp/cwfs.log >[2]/dev/cons; echo CW6_DAEMON_RETURNED; mount -nc /srv/cwfs /tmp/cw-durable; echo CW6_MOUNT_RETURNED; test -e /tmp/cw-durable/.ryzova-sync-v1 && echo CW_BARRIER_SERVICE_OK; echo CW6_CONTROL_PROBED; cat /tmp/cwfs.log"]
    for name in hashes:commands.append(f'hget http://10.0.2.2:8000/{name}.exe > /tmp/cw-{name}.exe; sha1sum -2 256 /tmp/cw-{name}.exe')
    for name,spec in cases.items():
        if name=='durable':continue
        commands.append(f"echo CW_CASE_{name}_BEGIN; /amd64/bin/compact-windows {spec.get('args','')} /tmp/cw-{spec['image']}.exe; echo CW_CASE_{name}_END")
    commands+=['sha1sum -2 256 /tmp/cw-local/payload.bin /tmp/cw-ram/ram.bin',
      'test ! -e /tmp/cw-ro/payload.bin && test ! -e /tmp/cw-local/ram.bin && test ! -e /tmp/cw-ram/payload.bin && echo CW_NAMESPACE_ISOLATION_OK',
      'echo sync >> /srv/hjfs.cmd; sleep 3; echo CW_RUNTIME_DONE',
      'echo CW_CASE_durable_BEGIN; /amd64/bin/compact-windows -r /tmp/cw-durable -s /tmp/cw-durable/.ryzova-sync-v1 /tmp/cw-file.exe; echo CW_CASE_durable_END']
    log=session(args.image,commands,out,'fresh',120,required={4:'CW_BARRIER_LOCAL_ONLY_OK',5:'CW_BARRIER_SERVICE_OK'},resource=resource,hardcut=True)
    if b'Ryzova Kernel 0.1.0-dev' not in log or b'9front-derived' not in log or not standalone(log,'CW_NAMESPACE_ISOLATION_OK'):raise ValueError('fresh kernel identity/namespace isolation')
    if not standalone(log,'CW_BARRIER_SERVICE_OK') or not standalone(log,'CW_BARRIER_LOCAL_ONLY_OK') or server_sha[0] not in log:raise ValueError('resource service provenance/capability')
    if runtime_sha[0] not in log:raise ValueError('fresh runtime binary mismatch')
    for name,sha in hashes.items():
        if not re.search(rb'(?m)^'+sha.encode()+rb'\s+/tmp/cw-'+name.encode()+rb'.exe\r?$',log):raise ValueError('guest PE hash '+name)
    records=parse_cases(log,cases)
    file_sha=hashlib.sha256(b'FLEX_WINDOWS_W4_FILE_OK\n').hexdigest();ram_sha=hashlib.sha256(bytes.fromhex('78563412')).hexdigest()
    for path,sha in [('/tmp/cw-local/payload.bin',file_sha),('/tmp/cw-ram/ram.bin',ram_sha)]:
        if not re.search(rb'(?m)^'+sha.encode()+rb'\s+'+path.encode()+rb'\r?$',log):raise ValueError('persistent/9P file mismatch')
    durable_sha=hashlib.sha256(PAYLOAD).hexdigest()
    # Only /dev/sd01/data has an acknowledged storage barrier.
    # The separate boot hjfs filesystem is not hard-kill-durable.
    reboot_commands=[
      "cat '#Z/version'; sha1sum -2 256 /amd64/bin/compact-windows; echo CW_REBOOT_IDENTITY_OK",
      "mkdir -p /tmp/cw-durable; cw-hjfs -F -S -n cwfs-reboot -f /dev/sd01/data > /tmp/cwfs-reboot.log >[2]/dev/cons; mount -nc /srv/cwfs-reboot /tmp/cw-durable && echo CW_REBOOT_RESOURCE_MOUNTED",
      "sha1sum -2 256 /tmp/cw-durable/payload.bin; echo CW_REBOOT_DONE"]
    reboot=session(args.image,reboot_commands,out,'reboot',100,
                   required={0:'CW_REBOOT_IDENTITY_OK',1:'CW_REBOOT_RESOURCE_MOUNTED'},
                   resource=resource)
    verify_dedicated_resource_reboot(reboot,runtime_sha[0].decode(),durable_sha)
    # One real virtual-storage EIO, then a healthy backend: the server must
    # reject both the failed barrier and the subsequent uncertain-state retry.
    fault_resource=out/'resource-fault.qcow2'
    subprocess.run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',str(resource.resolve()),str(fault_resource)],check=True)
    fault_config=out/'flush-fault.conf'
    fault_config.write_text('[set-state]\nevent = "pwritev"\nstate = "1"\nnew_state = "2"\n[inject-error]\nevent = "flush_to_os"\nstate = "2"\niotype = "flush"\nerrno = "5"\nonce = "on"\nimmediately = "on"\n')
    # The boot hjfs is NOT protected by the cw-hjfs persistence barrier.
    # Always re-download the exact frozen MSVC W4 fixture on this separate
    # QEMU boot and verify it by SHA before recognizing any fault receipts.
    fault_commands=[
      "cat '#Z/version'; sha1sum -2 256 /amd64/bin/cw-hjfs",
      "ip/ipconfig -d ether /net/ether0; webfs",
      "hget http://10.0.2.2:8000/file.exe > /tmp/cw-file.exe; sha1sum -2 256 /tmp/cw-file.exe",
      "mkdir -p /tmp/cw-durable; cw-hjfs -F -S -n cwfs-fault -f /dev/sd01/data > /tmp/cwfs-fault.log >[2]/dev/cons; mount -nc /srv/cwfs-fault /tmp/cw-durable && echo CW_FAULT_MOUNTED",
      "rm /tmp/cw-durable/payload.bin; test ! -e /tmp/cw-durable/payload.bin && echo CW_FAULT_CLEAN_OK"]
    for name in fault_specs():
        fault_commands.append(f'echo CW_CASE_{name}_BEGIN; /amd64/bin/compact-windows -r /tmp/cw-durable -s /tmp/cw-durable/.ryzova-sync-v1 /tmp/cw-file.exe; echo CW_CASE_{name}_END; rm /tmp/cw-durable/payload.bin')
    fault_log=session(args.image,fault_commands,out,'fault',150,
                     required={3:'CW_FAULT_MOUNTED',4:'CW_FAULT_CLEAN_OK'},
                     resource=fault_resource,hardcut=True,fault_config=fault_config)
    if b'Ryzova Kernel 0.1.0-dev' not in fault_log or server_sha[0] not in fault_log:
        raise ValueError('fault-test source identity')
    verify_fault_fixture(fault_log,hashes['file'])
    records.update(parse_cases(fault_log,fault_specs()))
    report={'schema':'compact-windows-w6-native/v1','source_commit':commit,'source_archive_sha256':archive_sha,'kernel_sha256':kernel_sha,'runtime_sha256':runtime_sha[0].decode(),
      'bootstrap_image_gzip_sha256':PIN,'bootstrap_image_sha256':base_sha,'cases':records,'fixture_sha256':hashes,'native_amd64_qemu_qualified':True,'native_9p_namespace_verified':True,
      'file_sha256':file_sha,'reboot_persistence_verified':True,'boot_root_sigkill_persistence_qualified':False,'dedicated_resource_sigkill_persistence_qualified':True,'native_file_flush_qualified':True,'barrier_local_only_verified':True,'durable_file_sha256':durable_sha,'resource_server_sha256':server_sha[0].decode(),'qemu_sigkill_persistence_verified':True,'storage_flush_failure_and_sticky_error_verified':True,'storage_fault_config_sha256':digest(fault_config),'flush_evidence_scope':'dedicated QEMU virtio-SCSI disk; pinned cw-hjfs ACK after dirty cache drain and SYNCHRONIZE CACHE; no physical power-loss claim','full_w6_complete':False,'physical_hardware_qualified':False,'arm64_windows_qualified':False,'general_windows_compatibility':False}
    (out/'qualification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True);server.shutdown()
if __name__=='__main__':main()
