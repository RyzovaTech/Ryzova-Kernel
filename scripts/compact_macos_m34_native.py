# SPDX-License-Identifier: GPL-3.0-only
"""Self-contained M34 to M36 save/reopen/reboot proof. Only the build boot and
initial fixture download use the loopback HTTP server. A third QEMU
process reopens the same disk with no HTTP setup or fixture injection."""
import argparse
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

from compact_macos_m2_native import digest_line
import compact_macos_m34_check as ref
import compact_macos_m35_check as rich
import compact_macos_m36_check as preview
from compact_windows_w6_native import bootstrap_provenance, session

STORE = '/sys/src/cmd/compact-m8'
PROGRAM = '/amd64/bin/compact-macos-m8'
SETUP = 'ip/ipconfig -d ether /net/ether0; webfs'
URL = 'http://10.0.2.2:8000'


def check_identity(raw, runner):
    if b'Ryzova Kernel' not in raw or digest_line(raw, PROGRAM) != runner:
        raise ValueError('unexpected kernel or runner')


def verify(image, bootstrap, output):
    from compact_macos_m8_native import build_guest, source_archive, source_head

    output.mkdir(parents=True, exist_ok=True)
    base = bootstrap_provenance(image, bootstrap)
    source, _ = source_archive(output, False)
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(output))
    identity = [f"cat '#Z/version'; sha1sum -2 256 {PROGRAM}", f'm={PROGRAM}']
    with ThreadingHTTPServer(('127.0.0.1', 8000), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            kernel, runner = build_guest(image, output, False, SETUP, URL, PROGRAM, source)
            commands, required = [*identity, SETUP], {}
            hashes = ref.guest_checks(commands, required, output, URL, STORE)
            launch, = [cmd for cmd in commands if cmd.startswith('w34=')]
            state = STORE+'/state34'
            commands.append(f'sha1sum -2 256 {state}')
            files = rich.prepare(commands, required, output, URL, STORE)
            pictures = preview.prepare(commands, required, output, URL, STORE)
            commands.append('echo sync >> /srv/hjfs.cmd; sleep 3')
            first = session(image, commands, output, 'documents', 350, required)
            check_identity(first, runner)
            receipt = ref.guest_receipt(first, hashes, digest_line)
            for path, digest in files.items():
                if digest_line(first, path) != digest:
                    raise ValueError('M35 fixture or RTF volume differs '+path)
            saved = rich.receipt(first, digest_line)
            for path, digest in pictures.items():
                if digest_line(first, path) != digest:
                    raise ValueError('M36 fixture or image volume differs '+path)
            exported = preview.receipt(first, digest_line)
        finally:
            server.shutdown()

    # Check all persisted inputs before running any application at reboot.
    disk = {p: h for p, h in hashes.items() if p.startswith(STORE+'/')}
    disk[state] = digest_line(first, state)
    disk.update(files)
    disk.update(pictures)
    disk[STORE+'/state36'] = digest_line(first, STORE+'/state36')
    disk[STORE+'/state35'] = digest_line(first, STORE+'/state35')
    commands = [*identity, *(f'sha1sum -2 256 {p}' for p in disk), launch]
    marker = 'TOS1_M34_REBOOT_OK'
    required = {len(commands): marker}
    commands.extend([f'if($w34 </dev/null >/tmp/reboot34.ppm) echo {marker}',
                     'sha1sum -2 256 /tmp/reboot34.ppm',
                     f'sha1sum -2 256 {STORE}/book34',
                     f'sha1sum -2 256 {state}'])
    rich.capture(commands, required, STORE, reboot=True)
    preview.capture(commands, required, STORE, reboot=True)
    second = session(image, commands, output, 'reboot', 180, required)
    check_identity(second, runner)
    for path, digest in disk.items():
        n = 2 if path in (state, STORE+'/book34', STORE+'/state35', STORE+'/papers.rfs',
                       STORE+'/state36', STORE+'/images.rfs') else 1
        lines = [line for line in second.splitlines() if line.endswith(b'\t'+path.encode())]
        if len(lines) != n or any(digest_line(line, path) != digest for line in lines):
            raise ValueError('disk evidence changed at reboot '+path)
    if (second.splitlines().count(b'W10_CAPTURE frames=1 size=512x352') != 1 or
            digest_line(second, '/tmp/reboot34.ppm') != ref.RASTER):
        raise ValueError('unexpected capture at reboot')

    report = dict(source_commit=source_head(), source_archive_sha256=source,
                  bootstrap_sha256=base, kernel_sha256=kernel, runner_sha256=runner,
                  tos1_m36=dict(exported=exported, reboot=preview.receipt(second, digest_line, reboot=True),
                                sha256=pictures, state_sha256=disk[STORE+'/state36']),
                  tos1_m35=dict(saved=saved, reboot=rich.receipt(second, digest_line, reboot=True),
                                sha256=files, state_sha256=disk[STORE+'/state35']),
                  tos1_m34=receipt, state_sha256=disk[state], reboot_ppm=ref.RASTER)
    for label, raw in [('build', (output/'build-serial.log').read_bytes()),
                       ('documents', first), ('reboot', second)]:
        for line in raw.splitlines():
            if line.startswith((b'M8_', b'TOS1_M34_', b'TOS1_M35_', b'TOS1_M36_', b'W10_CAPTURE ')) or line[64:65] == b'\t':
                print('M34_SERIAL', label, line.decode('ascii'))
    (output/'qualification.json').write_text(json.dumps(report, indent=2)+'\n')
    print('M34_RECEIPT', json.dumps(report, separators=(',', ':')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image', 'bootstrap', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    verify(args.image, args.bootstrap, args.output)
