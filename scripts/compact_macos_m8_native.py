# SPDX-License-Identifier: GPL-3.0-only
"""Verify Compact macOS M8 version and JSON query output after booting the source-built guest."""
import argparse
import functools
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import plistlib
import re
from pathlib import Path
import subprocess
import tarfile
import threading

from compact_macos_m2_native import digest_line
import compact_macos_m14_dyld as dyld
import compact_macos_m15_objc as objc
import compact_macos_m19_check as m19
import compact_macos_m20_check as m20
import compact_macos_m21_check as m21
import compact_macos_m22_check as m22
import compact_macos_m23_check as m23
import compact_macos_m24_check as m24
import compact_macos_m25_check as m25
import compact_macos_m26_check as m26
import compact_macos_m27_check as m27
import compact_macos_m28_check as m28
import compact_macos_m29_check as m29
import compact_macos_m30_check as m30
import compact_macos_m31_check as m31
import compact_macos_m32_check as m32
import compact_macos_m33_check as m33
import compact_macos_m34_check as m34
from compact_c1_jq_contract import INPUT, INPUT_NAME, QUERY
from compact_c2_file_contract import CANARY, CANARY_NAME, CANARY_SHA256, CREATED_NAME, MUTATION_OPERATIONS, PARENT_ESCAPE
from compact_c2_macos_fixture import fixture as mutation_fixture
from compact_c3_remote import RESOURCE, SECONDARY_RESOURCE, mount_commands, payload, recovery_commands, route_fixture, transport_evidence
from compact_macos_m8_jq import (PROBES, verify_probe, M4_EXECUTABLE, STDIN_CASES, STREAM_CASES, TARGETS, bundle_metadata,
                                 expected_cases, expected_stdin, source_head,
                                 verified_image, verified_plist)
from compact_windows_w6_native import bootstrap_provenance, extract_kernel, session, summarize_warm


GUEST_INPUT = f"/tmp/c2m/{INPUT_NAME}"
CANARY_PATH = f"/tmp/{CANARY_NAME}"
DENIALS = {"missing_grant": INPUT_NAME, "parent_escape": PARENT_ESCAPE}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bundle_checks(commands, markers, output, url, binaries, plists):
    """Use the same verified thin images and direct captures after reboot."""
    from work_v1 import universal

    slices = [(output/binaries[arch][0]).read_bytes() for arch in ('arm64', 'x86_64')]
    xml = plistlib.dumps(bundle_metadata('guest', M4_EXECUTABLE)).decode()
    wide = '\ufeff'+xml.replace('encoding="UTF-8"', 'encoding="UTF-16"')
    fixtures = {
        'tos1-info': plistlib.dumps({'CFBundleName': 'Signal & පරීක්ෂණය', 'Options': [True, 42],
                                     'CFBundleExecutable': 'Engine 42'}),
        'tos1-bplist-x86_64': plists['x86_64'],
        'tos1-bplist-arm64': plists['arm64'],
        'tos1-bad': plists['x86_64'][:-8] + bytes(8),  # offset table in the file header
        'tos1-escape': plistlib.dumps({'CFBundleExecutable': '../outside'}, fmt=plistlib.FMT_BINARY),
        'tos1-m4-x86_64': plists['unicode-x86_64'],
        'tos1-m4-arm64': plists['unicode-arm64'],
        'tos1-m4-fat32': wide.encode('utf-16le'),
        'tos1-m4-fat64': wide.encode('utf-16be'),
        'tos1-m4-wrong': ('\ufeff'+xml).encode('utf-16le'),
        'm8-fat32': universal(slices),
        'm8-fat64': universal(slices, True),
    }
    script = '/sys/src/cmd/compact-m8/macos/tos1_m2_check.rc'
    expected = {script: sha256(Path('ryzova/compat/macos/tos1_m2_check.rc'))}
    for name, data in fixtures.items():
        (output/name).write_bytes(data)
        expected['/tmp/'+name] = hashlib.sha256(data).hexdigest()
        commands.append(f'hget {url}/{name} >/tmp/{name} && sha1sum -2 256 /tmp/{name}')
    commands.append(f'sha1sum -2 256 {script}')
    markers[len(commands)] = 'TOS1_M2_COMPLETE'
    commands.append(f'if(rc {script}) echo TOS1_M2_COMPLETE; if not echo TOS1_M2_FAILED $status')
    return expected


def stdin_checks(commands, markers, output, url):
    script = '/sys/src/cmd/compact-m8/macos/tos1_m5_check.rc'
    hashes = {script: sha256(Path('ryzova/compat/macos/tos1_m5_check.rc'))}
    for case in ('many', 'invalid'):
        name = 'm5-'+case
        path = '/tmp/'+name
        (output/name).write_bytes(STDIN_CASES[case][1])
        hashes[path] = sha256(output/name)
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
    commands.append(f'sha1sum -2 256 {script}')
    markers[len(commands)] = 'TOS1_M5_COMPLETE'
    commands.append(f'if(rc {script}) echo TOS1_M5_COMPLETE; if not echo TOS1_M5_FAILED $status')
    return hashes


def stdin_receipt(run, formats, hashes):
    for path, digest in hashes.items():
        if digest_line(run, path) != digest:
            raise ValueError(f'guest stdin fixture differs: {path}')
    for check in [*('OK '+fmt for fmt in formats), 'PIPE_OK', 'DENIAL_OK', 'RECOVERY_OK']:
        marker = 'TOS1_M5_'+check
        if not re.search(rb'(?m)^' + re.escape(marker.encode()) + rb'\r?$', run):
            raise ValueError(f'missing native stdin check: {marker}')
    # Query bytes are compared in rc to the already verified direct captures.
    # Check both streams of every other case against the two macOS references.
    cases = expected_stdin()
    for case, result in cases.items():
        if case == 'query':
            continue
        for stream in ('out', 'err'):
            digest = hashlib.sha256(bytes.fromhex(result['std'+stream+'_hex'])).hexdigest()
            if digest_line(run, f'/tmp/m5-{case}.{stream}') != digest:
                raise ValueError(f'guest stdin result differs: {case}.{stream}')
    return dict(launcher='--stdin', formats=formats, sha256=hashes, cases=cases,
                pipeline=['x86_64', 'arm64'], missing_grant_exit=2, limit_bytes=65536,
                oversized_rejected=True, recovery=True)


def stream_checks(commands, markers, output, url):
    script = '/sys/src/cmd/compact-m8/macos/tos1_m6_check.rc'
    hashes = {script: sha256(Path('ryzova/compat/macos/tos1_m6_check.rc'))}
    for case in ('partial', 'large'):
        name = 'm6-'+case
        path = '/tmp/'+name
        (output/name).write_bytes(STREAM_CASES[case][1])
        hashes[path] = sha256(output/name)
        commands.append(f'hget {url}/{name} >{path} && sha1sum -2 256 {path}')
    commands.append(f'sha1sum -2 256 {script}')
    markers[len(commands)] = 'TOS1_M6_COMPLETE'
    commands.append(f'if(rc {script}) echo TOS1_M6_COMPLETE; if not echo TOS1_M6_FAILED $status')
    return hashes


def stream_receipt(run, hashes):
    for path, digest in hashes.items():
        if digest_line(run, path) != digest:
            raise ValueError(f'guest live fixture differs: {path}')
    cases = expected_stdin(STREAM_CASES)
    for arch in TARGETS:
        for step in ('LIVE', 'RECOVERY'):
            marker = f'TOS1_M6_{step} {arch}'.encode()
            if run.splitlines().count(marker) != 1:
                raise ValueError(f'missing live stream result: {marker}')
        for case, result in cases.items():
            for stream in ('out', 'err'):
                path = f'/tmp/m6-{arch}-{case}.{stream}'
                expected = hashlib.sha256(bytes.fromhex(result['std'+stream+'_hex'])).hexdigest()
                if digest_line(run, path) != expected:
                    raise ValueError(f'guest live stream differs: {path}')
    return dict(launcher='--stream', sha256=hashes, cases=cases,
                reply_before_eof=list(TARGETS), recovery=True)


BATCH_PROBES = ('scheduler_probe', 'multicore_probe', 'smp_probe')
BATCH = b'Worker-A\nWorker-B\nWorker-C\n'


def probe_checks(commands, markers, output, url, key, probes):
    name, tag, label, payload = PROBES[key]
    path = f'/tmp/{tag}-input'
    (output/f'{tag}-input').write_bytes(payload)
    commands.append(f'hget {url}/{tag}-input >{path} && sha1sum -2 256 {path}')
    if key in BATCH_PROBES:
        (output/f'{tag}-batch').write_bytes(BATCH)
        commands.append(f'hget {url}/{tag}-batch >/tmp/{tag}-batch && sha1sum -2 256 /tmp/{tag}-batch')
    for arch in probes:
        image = f'/tmp/{tag}-{arch}'
        commands.append(f'hget {url}/{tag}-{arch} >{image} && sha1sum -2 256 {image}')
        for mode in ('stdin', 'stream'):
            prefix = f'{image}-{mode}'
            marker = f'{label}_OK_{arch}_{mode}'
            markers[len(commands)] = marker
            launch = f'$m --{mode} {image} -- {name} <{path} >{prefix}.out >[2]{prefix}.err'
            commands.append(f'if({launch}) echo {marker}; if not cat {prefix}.err')
            commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
        if key in BATCH_PROBES:
            prefix = f'{image}-batch'
            marker = f'{label}_OK_{arch}_batch'
            markers[len(commands)] = marker
            launch = f'$m --parallel 2 --stdin {image} -- {name} </tmp/{tag}-batch >{prefix}.out >[2]{prefix}.err'
            commands.append(f'if({launch}) echo {marker}; if not cat {prefix}.err')
            commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')


def probe_receipt(run, key, probes):
    _, tag, label, payload = PROBES[key]
    if digest_line(run, f'/tmp/{tag}-input')!=hashlib.sha256(payload).hexdigest():
        raise ValueError(f'native {key} input differs')
    for arch, evidence in probes.items():
        image = f'/tmp/{tag}-{arch}'
        if digest_line(run, image)!=evidence['sha256']:
            raise ValueError(f'{arch}: native {key} differs')
        for mode in ('stdin', 'stream'):
            if run.splitlines().count(f'{label}_OK_{arch}_{mode}'.encode())!=1:
                raise ValueError(f'{arch}: missing {mode} {key} result')
            for stream in ('out', 'err'):
                digest = hashlib.sha256(bytes.fromhex(evidence['std'+stream+'_hex'])).hexdigest()
                if digest_line(run, f'{image}-{mode}.{stream}')!=digest:
                    raise ValueError(f'{arch}: {key} {mode}.{stream} differs')
    result = dict(architectures=probes, modes=['stdin', 'stream'], input_hex=payload.hex())
    if key in BATCH_PROBES:
        digest = hashlib.sha256(BATCH).hexdigest()
        if digest_line(run, f'/tmp/{tag}-batch')!=digest:
            raise ValueError(f'native {key} batch input differs')
        for arch in probes:
            prefix = f'/tmp/{tag}-{arch}-batch'
            if (run.splitlines().count(f'{label}_OK_{arch}_batch'.encode())!=1 or
                    digest_line(run, prefix+'.out')!=digest or
                    digest_line(run, prefix+'.err')!=hashlib.sha256(b'').hexdigest()):
                raise ValueError(f'{arch}: parallel record output or status differs')
        result['batch'] = dict(workers=2, records=3, sha256=digest)
    return result


def qualify_guest_commit(image, output, binaries, url, setup, program, runner_sha, resource):
    mount = '/tmp/sqlite-storage'
    barrier = mount+'/.ryzova-sync-v1'
    server = '/amd64/bin/cw-hjfs'
    commands = [setup, f'mkdir -p {mount}',
                f'{server} -F -S -r -n sqlitefs -f /dev/sd01/data > /tmp/sqlitefs.log >[2=1]',
                f'mount -nc /srv/sqlitefs {mount} && test -e {barrier} && echo SQLITE_STORAGE_READY',
                f'sha1sum -2 256 {program}']
    required = {3: 'SQLITE_STORAGE_READY'}
    expected = {}
    for arch, (binary, binary_sha) in binaries.items():
        guest_binary = f'/tmp/m8-{arch}'
        database = f'{arch}.db'
        path = f'{mount}/{database}'
        commands.extend([
            f'hget {url}/{binary} >{guest_binary}; sha1sum -2 256 {guest_binary}',
            f'hget {url}/{database} >{path}; sha1sum -2 256 {path}',
            f'chmod +l {path}',
        ])
        expected[guest_binary] = binary_sha
        expected[path] = sha256(output/database)
        for name, sql, stdout in (
                ('commit', 'BEGIN;INSERT INTO items VALUES(73);COMMIT;', b''),
                ('rollback', 'BEGIN;INSERT INTO items VALUES(99);SELECT id FROM items WHERE id=99;ROLLBACK;', b'99\n'),
                ('reopen', 'SELECT id FROM items ORDER BY id;PRAGMA integrity_check;', b'42\n73\nok\n')):
            filename = f'{arch}-guest-{name}.rc'
            script = output/filename
            script.write_text(f"{program} --run --database-journal {database} {mount} {barrier} "
                              f"{guest_binary} -- sqlite3 -batch -noheader -init /dev/null {database} '{sql}'\n",
                              encoding='ascii')
            prefix = f'/tmp/{arch}-{name}'
            marker = f'SQLITE_{arch}_{name}_OK'
            commands.append(f'hget {url}/{filename} >/tmp/{filename}; sha1sum -2 256 /tmp/{filename}')
            required[len(commands)] = marker
            commands.append(f'if(rc /tmp/{filename} >{prefix}.out >[2]{prefix}.err) echo {marker}; if not cat {prefix}.err')
            commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
            expected['/tmp/'+filename] = sha256(script)
            expected[prefix+'.out'] = hashlib.sha256(stdout).hexdigest()
            expected[prefix+'.err'] = hashlib.sha256(b'').hexdigest()
        marker = f'SQLITE_{arch}_JOURNAL_REMOVED'
        required[len(commands)] = marker
        commands.append(f'if(! test -e {path}-journal) echo {marker}')
    log = session(image, commands, output, 'disk-commit', 180, required, resource=resource)
    expected[program] = runner_sha
    for path, digest in expected.items():
        if digest_line(log, path) != digest:
            raise ValueError(f'native SQLite commit evidence differs for {path}')
    reboot = [setup, f'mkdir -p {mount}',
              f'{server} -F -S -n sqlitefs -f /dev/sd01/data >/tmp/sqlitefs.log >[2=1]',
              f'mount -nc /srv/sqlitefs {mount} && echo STORAGE_REMOUNTED',
              f'sha1sum -2 256 {program}']
    required = {3: 'STORAGE_REMOUNTED'}
    hashes = {program: runner_sha}
    for arch, (binary, binary_sha) in binaries.items():
        path = f'/tmp/m8-{arch}'
        script = f'{arch}-guest-reopen.rc'
        prefix = f'/tmp/reboot-{arch}'
        reboot.extend([f'hget {url}/{binary} >{path}; sha1sum -2 256 {path}',
                       f'hget {url}/{script} >/tmp/{script}; sha1sum -2 256 /tmp/{script}'])
        marker = f'REBOOT_{arch}_OK'
        required[len(reboot)] = marker
        reboot.append(f'if(rc /tmp/{script} >{prefix}.out >[2]{prefix}.err) echo {marker}; if not cat {prefix}.err')
        reboot.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
        hashes.update({path: binary_sha, '/tmp/'+script: sha256(output/script),
                       prefix+'.out': hashlib.sha256(b'42\n73\nok\n').hexdigest(),
                       prefix+'.err': hashlib.sha256(b'').hexdigest()})
    log = session(image, reboot, output, 'disk-rollback-reboot', 180, required, resource=resource)
    for path, digest in hashes.items():
        if digest_line(log, path) != digest:
            raise ValueError(f'post-rollback reboot mismatch: {path}')
    return dict(architectures=sorted(binaries), committed_row=73, rolled_back_row=99,
                process_reopen_verified=True, rollback_reboot_verified=True)



def native_build_steps(sqlite):
    """Keep each build line short enough for the emulated serial console."""
    steps = [
        ('M8_RUNNER_OK', 'cd /sys/src/cmd/compact-m8/macos && rc m8_build.rc'),
    ]
    if sqlite:
        steps.append(('M8_NATIVE_OK', '@{cd ../windows/hjfs && mk install}'))
    else:
        steps.extend([
            ('M8_LIBDRAW_OK', "@{cd /sys/src/libdraw && mk -a 'LIB=/tmp/ws31.a' install}"),
            ('M8_NATIVE_OK', '@{rfork n && bind /tmp/ws31.a /amd64/lib/libdraw.a && '
                             'cd /sys/src/cmd/ryzgui && mk install && test -x /bin/ryzgui}'),
        ])
    return [(marker, f'{cmd} >/tmp/m8-build.log >[2=1] && echo {marker}; cat /tmp/m8-build.log')
            for marker, cmd in steps]


def source_archive(output, sqlite):
    sources = subprocess.check_output(
        ['git', 'ls-files', '-z', 'sys/src/9', 'sys/include', 'amd64/include',
         'ryzova/compat/macos', 'ryzova/compat/windows',
         *([] if sqlite else ['sys/src/cmd/ryzgui', 'sys/src/libdraw'])], text=True)
    archive = output/'source.tgz'
    extra_sources = {}
    resource = None
    if sqlite:
        resource = output/'sqlite-storage.qcow2'
        subprocess.run(['qemu-img', 'create', '-f', 'qcow2', str(resource), '64M'], check=True)
        upstream = subprocess.check_output(['git', 'ls-files', 'sys/src/cmd/hjfs'], text=True)
        overlay = Path('ryzova/compat/windows/hjfs')
        for name in upstream.splitlines():
            candidate = overlay/Path(name).name
            extra_sources['sys/src/cmd/compact-m8/windows/hjfs/'+Path(name).name] = (
                candidate if candidate.is_file() else Path(name))
    with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as tar:
        for source in sources.rstrip('\0').split('\0'):
            target = source.replace('ryzova/compat/', 'sys/src/cmd/compact-m8/', 1)
            if target not in extra_sources:
                tar.add(source, arcname=target, recursive=False)
        for target, source in extra_sources.items():
            tar.add(source, arcname=target, recursive=False)
    return sha256(archive), resource


def build_guest(image, output, sqlite, setup, url, program, source_sha):
    steps = native_build_steps(sqlite)
    required = {i: marker for i, (marker, _) in enumerate(steps, start=3)}
    required[3+len(steps)] = 'M8_KERNEL_OK'
    required[4+len(steps)] = 'M8_COPY_OK'
    build = session(image, [
        setup,
        f'hget {url}/source.tgz > /tmp/m8-source.tgz; sha1sum -2 256 /tmp/m8-source.tgz',
        'cd /; tar xzf /tmp/m8-source.tgz',
        *(command for _, command in steps),
        'cd /sys/src/9/pc64; mk >/tmp/m8-kernel.log >[2=1] && echo M8_KERNEL_OK; tail -n 25 /tmp/m8-kernel.log',
        '9fs 9fat; cd /sys/src/9/pc64; cp 9pc64 /n/9fat/9pc64 && cmp 9pc64 /n/9fat/9pc64 '
        '&& echo M8_COPY_OK; sha1sum -2 256 9pc64',
        f'sha1sum -2 256 {program}; echo sync >> /srv/hjfs.cmd; sleep 3',
    ], output, 'build', 850, required)
    if digest_line(build, '/tmp/m8-source.tgz') != source_sha:
        raise ValueError('native source archive differs')
    kernel_sha = digest_line(build, '9pc64')
    extract_kernel(image, output, kernel_sha)
    runner_sha = digest_line(build, program)
    return kernel_sha, runner_sha


def verify(image, bootstrap, references, output, sqlite=False):
    base_sha = bootstrap_provenance(image, bootstrap)
    output.mkdir(parents=True, exist_ok=True)
    commit = source_head()
    cases_by_arch = {}
    binaries = {}
    plists = {}
    mutations = {}
    if sqlite:
        from compact_macos_m92_sqlite import IMAGE_SHA256, check_cases, inventory
        for arch, digest in IMAGE_SHA256.items():
            ref = references/f'macos-m92-sqlite-{arch}'
            binary = (ref/'sqlite3').read_bytes()
            receipt = json.loads((ref/'reference.json').read_text())
            if (receipt['source_commit'], receipt['architecture'], receipt['image_sha256'],
                hashlib.sha256(binary).hexdigest()) != (commit, arch, digest, digest):
                raise ValueError(f'{arch}: SQLite native reference evidence mismatch')
            if receipt['layout'] != inventory(arch, binary):
                raise ValueError(f'{arch}: SQLite Mach-O inventory differs')
            check_cases(receipt['cases'])
            name = f'sqlite3-{arch}'
            (output/name).write_bytes(binary)
            db = (ref/'phase4.db').read_bytes()
            if hashlib.sha256(db).hexdigest() != receipt['file_reference']['database_sha256']:
                raise ValueError(f'{arch}: reference database digest differs')
            (output/f'{arch}.db').write_bytes(db)
            cases_by_arch[arch] = dict(receipt['cases'], disk_read=receipt['file_reference']['cases']['reopen'])
            binaries[arch] = name, digest
    else:
        dyld_probes = {}
        objc_probes = {}
        probes = {key: {} for key in PROBES}
        (output/INPUT_NAME).write_bytes(INPUT)
        (output/CANARY_NAME).write_bytes(CANARY)
        for arch, (name, _, digest, _, _) in TARGETS.items():
            ref = references/f'macos-m8-jq-{arch}'
            jq = verified_image(arch, (ref/name).read_bytes())
            (output/name).write_bytes(jq)
            mutation_name = f'c2-mutation-{arch}'
            mutation = mutation_fixture(arch, jq)
            (output/mutation_name).write_bytes(mutation)
            mutations[arch] = mutation_name, hashlib.sha256(mutation).hexdigest()
            receipt = json.loads((ref/'reference.json').read_text())
            dyld_probes[arch] = receipt['dyld_probe']
            objc_probes[arch] = receipt['objc_probe']
            cases = receipt['cases']
            if (receipt['source_commit'], receipt['sha256'], receipt['architecture'], cases) != (
                    commit, digest, arch, expected_cases()):
                raise ValueError(f'{arch}: native reference evidence mismatch')
            if receipt['stdin_cases'] != expected_stdin():
                raise ValueError(f'{arch}: native stdin reference evidence mismatch')
            if receipt['stream_cases'] != expected_stdin(STREAM_CASES):
                raise ValueError(f'{arch}: native live reference evidence mismatch')
            for key, (probe_name, tag, _, _) in PROBES.items():
                probe = (ref/probe_name).read_bytes()
                probes[key][arch] = receipt[key]
                verify_probe(arch, key, probe, probes[key][arch])
                (output/f'{tag}-{arch}').write_bytes(probe)
            plists[arch] = verified_plist(arch, (ref/'Info.plist').read_bytes(), receipt['bundle_plist_sha256'])
            plists['unicode-'+arch] = verified_plist(
                arch, (ref/'Unicode.plist').read_bytes(), receipt['unicode_plist_sha256'], M4_EXECUTABLE)
            cases_by_arch[arch] = cases
            binaries[arch] = name, digest

    source_sha, resource = source_archive(output, sqlite)
    setup = 'ip/ipconfig -d ether /net/ether0; webfs'
    url = 'http://10.0.2.2:8000'
    program = '/amd64/bin/compact-macos-m8'
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(output))
    with ThreadingHTTPServer(('127.0.0.1', 8000), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            kernel_sha, runner_sha = build_guest(image, output, sqlite, setup, url, program, source_sha)
            commands = [f"cat '#Z/version'; sha1sum -2 256 {program}", setup]
            if sqlite:
                # Short serial commands avoid overrunning the emulated console.
                commands.append(f"launch={program}")
            else:
                commands.extend([
                    f'mkdir -p /tmp/c2m; hget {url}/{INPUT_NAME} >{GUEST_INPUT}; cp {GUEST_INPUT} /tmp/m8-input-original',
                    f'hget {url}/{CANARY_NAME} >{CANARY_PATH}; sha1sum -2 256 {CANARY_PATH}',
                    'sha1sum -2 256 /tmp/m8-input-original',
                    f'm={program}; g=(--read-only {INPUT_NAME} {GUEST_INPUT})',
                    f"q='{QUERY}'",
                ])
            markers = {}
            for arch, (name, _) in binaries.items():
                path = f'/tmp/m8-{arch}'
                commands.append(f'hget {url}/{name} > {path}; sha1sum -2 256 {path}')
                for case in cases_by_arch[arch]:
                    prefix = f'{path}-{case}'
                    marker = f'M8_{arch}_{case}_OK'
                    if sqlite:
                        argv = cases_by_arch[arch][case]['argv']
                        guest = " ".join("'" + word.replace("'", "''") + "'" for word in argv)
                        script_name = f'{arch}-{case}.rc'
                        script = output/script_name
                        grant = ''
                        if case == 'disk_read':
                            directory = f'/usr/glenda/sqlite-{arch}'
                            commands.extend([f'mkdir {directory}',
                                             f'hget {url}/{arch}.db >{directory}/phase4.db',
                                             f'chmod +l {directory}/phase4.db',
                                             f'sha1sum -2 256 {directory}/phase4.db'])
                            grant = f'--database phase4.db {directory} '
                        script.write_text(f'{program} --run {grant}{path} -- sqlite3 {guest}\n', encoding='utf-8')
                        commands.append(f'hget {url}/{script_name} >/tmp/{script_name}')
                        commands.append(f'sha1sum -2 256 /tmp/{script_name}')
                        launch = f'rc /tmp/{script_name}'
                    else:
                        args = (f'--run {path} -- jq --version' if case == 'version' else
                                f'--run $g {path} -- jq -c $q {INPUT_NAME}')
                        launch = f'$m {args}'
                    markers[len(commands)] = marker
                    commands.append(
                        f'if({launch} >{prefix}.out >[2]{prefix}.err) echo {marker}; '
                        f'if not cat {prefix}.err')
                    commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
                if not sqlite:
                    for case, filename in DENIALS.items():
                        prefix = f'{path}-{case}'
                        grant = '$g ' if case == 'parent_escape' else ''
                        launch = f'$m --run {grant}{path} -- jq -c $q {filename}'
                        commands.append(f'{launch} >{prefix}.out >[2]{prefix}.err; echo M8_{arch}_{case}_STATUS $status')
                        commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
                    mutation_name, _ = mutations[arch]
                    mutation = f'/tmp/{mutation_name}'
                    commands.append(f'hget {url}/{mutation_name} >{mutation}; sha1sum -2 256 {mutation}')
                    prefix = f'{path}-mutation'
                    launch = f'$m --run $g {mutation} -- probe'
                    marker = f'M8_{arch}_MUTATION_OK'
                    markers[len(commands)] = marker
                    commands.append(f'if({launch} >{prefix}.out >[2]{prefix}.err) echo {marker}; if not cat {prefix}.err')
                    commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
            if not sqlite:
                bundle_hashes = bundle_checks(commands, markers, output, url, binaries, plists)
                stdin_hashes = stdin_checks(commands, markers, output, url)
                stream_hashes = stream_checks(commands, markers, output, url)
                dyld.guest_checks(commands, markers, output, url, references, dyld_probes)
                objc.guest_checks(commands, markers, output, url, references, objc_probes)
                m19_hashes = m19.guest_checks(commands, markers, output, url)
                m20_checks = m20.guest_checks(commands, markers, output, url, references)
                m21_checks = m21.guest_checks(commands, markers, output, url, references)
                m22_checks = m22.guest_checks(commands, markers, output, url, references)
                m23_checks = m23.guest_checks(commands, markers, output, url, references)
                m24_checks = m24.guest_checks(commands, markers, output, url, references)
                m25_checks = m25.guest_checks(commands, markers, output, url, references)
                m26_checks = m26.guest_checks(commands, markers, output, url, references)
                m27_checks = m27.guest_checks(commands, markers, output, url, references)
                m28_checks = m28.guest_checks(commands, markers, output, url, references)
                m29_checks = m29.guest_checks(commands, markers, output, url, references)
                m30_checks = m30.guest_checks(commands, markers, output, url, references)
                m31_checks = m31.guest_checks(commands, markers, output, url, references)
                m32_checks = m32.guest_checks(commands, markers, output, url)
                m33_checks = m33.guest_checks(commands, markers, output, url)
                m34_checks = m34.guest_checks(commands, markers, output, url)
                for key in PROBES:
                    probe_checks(commands, markers, output, url, key, probes[key])
                commands.append(f'if(! test -e /tmp/c2m/{CREATED_NAME}) echo M8_C2_CREATED_ABSENT')
                commands.append(f'sha1sum -2 256 {GUEST_INPUT} {CANARY_PATH}')
            if sqlite:
                commands.append('echo sync >> /srv/hjfs.cmd; sleep 3')
                samples = output / 'fresh-samples.jsonl'
                if samples.exists():
                    raise ValueError('archive previous SQLite samples before running')
                labels = {}
                profiles = ('query', 'transactions')
                for iteration in range(31):
                    for case in ('control', *profiles):
                        stage = len(commands)
                        labels[stage] = ('warmup-' if iteration == 0 else '') + case
                        markers[stage] = f'Q9_SQL_OK_{stage}'
                        command = 'echo ok >/dev/null'
                        if case != 'control':
                            command = (f'rc /tmp/x86_64-{case}.rc >/tmp/q9.out >[2]/tmp/q9.err && '
                                       f'cmp /tmp/q9.out /tmp/m8-x86_64-{case}.out && ! test -s /tmp/q9.err')
                        commands.append(f'{command} && echo {markers[stage]}')
                run = session(image, commands, output, 'fresh', 180, markers, trial_labels=labels)
                summarize_warm(samples, labels, profiles)
                reboot_commands = [setup, f'sha1sum -2 256 {program}']
                required = {}
                for arch, (name, _) in binaries.items():
                    path = f'/tmp/m8-{arch}'
                    script = f'{arch}-disk_read.rc'
                    reboot_commands.extend([
                        f'hget {url}/{name} >{path}; sha1sum -2 256 {path}',
                        f'hget {url}/{script} >/tmp/{script}; sha1sum -2 256 /tmp/{script}',
                        f'sha1sum -2 256 /usr/glenda/sqlite-{arch}/phase4.db',
                    ])
                    marker = f'M8_REOPEN_{arch}_OK'
                    required[len(reboot_commands)] = marker
                    reboot_commands.extend([
                        f'rc /tmp/{script} >{path}.out >[2]{path}.err && echo {marker}',
                        f'sha1sum -2 256 {path}.out {path}.err',
                    ])
                reboot = session(image, reboot_commands, output, 'disk-reopen', 150, required)
                if digest_line(reboot, program) != runner_sha:
                    raise ValueError('database reboot runtime digest differs')
                for arch, (_, binary_digest) in binaries.items():
                    path = f'/tmp/m8-{arch}'
                    script = f'{arch}-disk_read.rc'
                    expected = cases_by_arch[arch]['disk_read']
                    hashes = {
                        path: binary_digest,
                        '/tmp/'+script: sha256(output/script),
                        f'/usr/glenda/sqlite-{arch}/phase4.db': sha256(output/f'{arch}.db'),
                        path+'.out': hashlib.sha256(bytes.fromhex(expected['stdout_hex'])).hexdigest(),
                        path+'.err': hashlib.sha256(bytes.fromhex(expected['stderr_hex'])).hexdigest(),
                    }
                    if any(digest_line(reboot, name) != digest for name, digest in hashes.items()):
                        raise ValueError(f'{arch}: rebooted database read differs')
                guest_commit = qualify_guest_commit(image, output, binaries, url, setup, program, runner_sha, resource)
            else:
                with route_fixture(commit) as route:
                    commands.extend(mount_commands(route))
                    for node, resource in (('a', RESOURCE), ('denied', None), ('b', SECONDARY_RESOURCE)):
                        if node == 'b':
                            commands.extend(recovery_commands(route))
                        if resource:
                            commands.append(f'rg=(--read-only {INPUT_NAME} {resource})')
                        for arch in binaries:
                            prefix = f'/tmp/m8-{arch}-c3-{node}'
                            grant = '$rg ' if resource else ''
                            launch = f'$m --run {grant}/tmp/m8-{arch} -- jq -c . {INPUT_NAME}'
                            if resource:
                                marker = f'M8_{arch}_C3_{node}_OK'
                                markers[len(commands)] = marker
                                commands.append(f'if({launch} >{prefix}.out >[2]{prefix}.err) echo {marker}; if not cat {prefix}.err')
                            else:
                                commands.append(f'{launch} >{prefix}.out >[2]{prefix}.err; echo M8_{arch}_C3_DENIED $status')
                            commands.append(f'sha1sum -2 256 {prefix}.out {prefix}.err')
                    # M6 adds a live dialog (20 s handshake) and two more jq
                    # launches per architecture before the remote grant tests.
                    # Budget the extra guest work without changing the dialog
                    # deadline, instruction limits or required evidence.
                    stream_seconds = len(binaries) * (20 + 2 * 20)
                    # M23 adds two downloads and two launches per CPU,
                    # one of which also starts a second interpreter.
                    vfs_seconds = 15 * len(binaries)
                    # Include the M24-M33 probes and desktop restarts in
                    # the overall boot allowance. Keep the per-probe limits.
                    desktop_seconds = 60 * len(binaries)
                    run = session(image, commands, output, 'fresh',
                                  240 + stream_seconds + vfs_seconds + desktop_seconds, markers)
                    remote_route = transport_evidence(route, commit, run)
        finally:
            server.shutdown()

    if b'Ryzova Kernel' not in run or digest_line(run, program) != runner_sha:
        raise ValueError('native kernel or runtime identity differs')
    report = {}
    for arch, (_, digest) in binaries.items():
        path = f'/tmp/m8-{arch}'
        if digest_line(run, path) != digest:
            raise ValueError(f'{arch}: in-guest executable digest differs')
        for case, reference in cases_by_arch[arch].items():
            for stream, suffix in (('stdout', 'out'), ('stderr', 'err')):
                expected_digest = hashlib.sha256(bytes.fromhex(reference[f'{stream}_hex'])).hexdigest()
                if digest_line(run, f'{path}-{case}.{suffix}') != expected_digest:
                    raise ValueError(f'{arch}: native {case} {stream} differs')
        report[arch] = dict(sha256=digest, cases=cases_by_arch[arch])
        if not sqlite:
            for case, filename in DENIALS.items():
                stderr = f'jq: error: Could not open file {filename}: No such file or directory\n'.encode()
                marker = f'M8_{arch}_{case}_STATUS '.encode()
                status = re.findall(rb'(?m)^' + marker + rb'([^\r\n]*)\r?$', run)
                prefix = f'{path}-{case}'
                if (len(status) != 1 or not re.fullmatch(rb'compact-macos-m8 [1-9]\d*: guest exit 2', status[0]) or
                        digest_line(run, f'{prefix}.out') != hashlib.sha256(b'').hexdigest() or
                        digest_line(run, f'{prefix}.err') != hashlib.sha256(stderr).hexdigest()):
                    raise ValueError(f'{arch}: unexpected native {case} result')
                report[arch][case] = dict(exit_code=2, stdout_hex='', stderr_hex=stderr.hex())
            remote_cases = {}
            denied = f'jq: error: Could not open file {INPUT_NAME}: No such file or directory\n'.encode()
            if not re.search(rb'(?m)^M8_' + arch.encode() + rb'_C3_DENIED compact-macos-m8 [1-9]\d*: guest exit 2\r?$', run):
                raise ValueError(f'{arch}: native remote query without a grant did not exit 2')
            for node in ('a', 'denied', 'b'):
                code, stdout, stderr = (2, b'', denied) if node == 'denied' else (0, payload(commit, node), b'')
                prefix = f'{path}-c3-{node}'
                if (digest_line(run, f'{prefix}.out') != hashlib.sha256(stdout).hexdigest() or
                        digest_line(run, f'{prefix}.err') != hashlib.sha256(stderr).hexdigest()):
                    raise ValueError(f'{arch}: native remote jq output differs for {node}')
                remote_cases[node] = dict(exit_code=code, stdout_hex=stdout.hex(), stderr_hex=stderr.hex())
            report[arch]['remote_cases'] = remote_cases
            mutation_name, mutation_sha = mutations[arch]
            if digest_line(run, f'/tmp/{mutation_name}') != mutation_sha or any(
                    digest_line(run, f'{path}-mutation.{stream}') != hashlib.sha256(b'').hexdigest()
                    for stream in ('out', 'err')):
                raise ValueError(f'{arch}: native read-only mutation evidence mismatch')
            report[arch]['mutation'] = dict(operations=MUTATION_OPERATIONS, fixture_sha256=mutation_sha,
                                            exit_code=0, stdout_hex='', stderr_hex='')

    if sqlite:
        for arch, cases in cases_by_arch.items():
            if digest_line(run, f'/usr/glenda/sqlite-{arch}/phase4.db') != sha256(output/f'{arch}.db'):
                raise ValueError(f'{arch}: native database digest differs')
            for case in cases:
                script_name = f'{arch}-{case}.rc'
                if digest_line(run, '/tmp/'+script_name) != sha256(output/script_name):
                    raise ValueError(f'guest SQLite script differs: {script_name}')
    schema = 'compact-macos-m93-native-sqlite/v1' if sqlite else 'compact-macos-m8-native-jq/v1'
    receipt = dict(schema=schema, source_commit=commit,
                   source_archive_sha256=source_sha, bootstrap_sha256=base_sha, kernel_sha256=kernel_sha,
                   runner_sha256=runner_sha, host_architecture='amd64', architectures=report,
                   launcher='--run')
    if sqlite:
        receipt['sqlite_profile_qualified'] = True
        receipt['imported_database_reopened_after_reboot'] = True
        receipt['native_database_commit'] = guest_commit
    else:
        for path, digest in bundle_hashes.items():
            if digest_line(run, path) != digest:
                raise ValueError(f'guest bundle fixture differs: {path}')
        formats = ['x86_64', 'arm64', 'fat32', 'fat64']
        m4_formats = dict(x86_64='bplist00', arm64='bplist00', fat32='utf-16le', fat64='utf-16be')
        for stage, encoding in [('TOS1_M2', 'xml'), ('TOS1_M3', 'bplist00'), ('TOS1_M4', m4_formats)]:
            for check in [*('OK '+fmt for fmt in formats), 'BIND_OK', 'RECOVERY_OK']:
                marker = stage+'_'+check
                if not re.search(rb'(?m)^' + re.escape(marker.encode()) + rb'\r?$', run):
                    raise ValueError(f'missing native bundle check: {marker}')
            receipt[stage.lower()] = dict(formats=formats, sha256=bundle_hashes, plist=encoding,
                                          direct_parity=['version', 'query', 'missing_grant'],
                                          nested_bind_ignored=True, recovery=True)
        receipt['tos1_m4']['executable'] = M4_EXECUTABLE
        receipt['tos1_m5'] = stdin_receipt(run, formats, stdin_hashes)
        receipt['tos1_m6'] = stream_receipt(run, stream_hashes)
        receipt['tos1_m14'] = dyld.guest_receipt(run, dyld_probes, digest_line)
        receipt['tos1_m15'] = objc.guest_receipt(run, objc_probes, digest_line)
        receipt['tos1_m19'] = m19.guest_receipt(run, m19_hashes, digest_line)
        receipt["tos1_m20"] = m20.guest_receipt(run, m20_checks, digest_line)
        receipt["tos1_m21"] = m21.guest_receipt(run, m21_checks, digest_line)
        receipt["tos1_m22"] = m22.guest_receipt(run, m22_checks, digest_line)
        receipt["tos1_m23"] = m23.guest_receipt(run, m23_checks, digest_line)
        receipt["tos1_m24"] = m24.guest_receipt(run, m24_checks, digest_line)
        receipt["tos1_m25"] = m25.guest_receipt(run, m25_checks, digest_line)
        receipt["tos1_m26"] = m26.guest_receipt(run, m26_checks, digest_line)
        receipt["tos1_m27"] = m27.guest_receipt(run, m27_checks, digest_line)
        receipt["tos1_m28"] = m28.guest_receipt(run, m28_checks, digest_line)
        receipt["tos1_m29"] = m29.guest_receipt(run, m29_checks, digest_line)
        receipt["tos1_m30"] = m30.guest_receipt(run, m30_checks, digest_line)
        receipt["tos1_m31"] = m31.guest_receipt(run, m31_checks, digest_line)
        receipt["tos1_m32"] = m32.guest_receipt(run, m32_checks, digest_line)
        receipt["tos1_m33"] = m33.guest_receipt(run, m33_checks, digest_line)
        receipt["tos1_m34"] = m34.guest_receipt(run, m34_checks, digest_line)
        for key, (_, _, label, _) in PROBES.items():
            receipt[label.lower()] = probe_receipt(run, key, probes[key])
        input_digest = hashlib.sha256(INPUT).hexdigest()
        if any(digest_line(run, name) != input_digest for name in ('/tmp/m8-input-original', GUEST_INPUT)):
            raise ValueError('native input digest changed')
        canary_digests = re.findall(rb'(?m)^([0-9a-f]{64})[ \t]+' +
                                    re.escape(CANARY_PATH.encode()) + rb'\r?$', run)
        if canary_digests != [CANARY_SHA256.encode()] * 2:
            raise ValueError('native C2 outside canary digest mismatch')
        if not re.search(rb'(?m)^M8_C2_CREATED_ABSENT\r?$', run):
            raise ValueError('native C2 unexpected created file')
        receipt.update(remote_file_route=remote_route, outside_canary_sha256=CANARY_SHA256, input_sha256=input_digest, input_unchanged=True, jq_profile_qualified=True,
                       guest_input_alias=INPUT_NAME)
    (output/'qualification.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print(json.dumps(receipt))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image', 'bootstrap', 'references', 'output'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--sqlite', action='store_true')
    args = parser.parse_args()
    verify(args.image, args.bootstrap, args.references, args.output, args.sqlite)
