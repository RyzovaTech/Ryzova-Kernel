# SPDX-License-Identifier: GPL-3.0-only
"""Capture upstream jq macOS references and measure M6 image admission."""
import argparse
import hashlib
import json
import platform
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
from urllib.request import urlopen

import compact_macos_m14_dyld as dyld
import compact_macos_m15_objc as objc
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

from compact_c1_jq_contract import INPUT, INPUT_NAME, QUERY_ARGS, QUERY_STDOUT, RELEASE, VERSION_STDOUT
TARGETS = {
    'x86_64': ('jq-macos-amd64', 855272, 'e80dbe0d2a2597e3c11c404f03337b981d74b4a8504b70586c354b7697a7c27f', 0x01000007, '--dynamic'),
    'arm64': ('jq-macos-arm64', 841408, 'a9fe3ea2f86dfc72f6728417521ec9067b343277152b114f4e98d8cb0e263603', 0x0100000c, '--arm64'),
}
CASES = {
    'version': (['--version'], VERSION_STDOUT),
    'query': (QUERY_ARGS, QUERY_STDOUT),
}
STDIN_CASES = {
    # argv, exact input, exit status, stdout, stderr
    'query': (QUERY_ARGS[:-1], INPUT, 0, QUERY_STDOUT, b''),
    'items': (['-c', '.items'], INPUT, 0, b'[2,3,5]\n', b''),
    'sum': (['-c', 'add'], b'[2,3,5]\n', 0, b'10\n', b''),
    'empty': (['-c', '.'], b'', 0, b'', b''),
    'many': (['-c', '.', '-'], b'12\n13\n14', 0, b'12\n13\n14\n', b''),
    'invalid': (['-c', '.'], b'{"a":', 5, b'',
                b'jq: parse error: Unfinished JSON term at EOF at line 1, column 5\n'),
}
STREAM_ARGS = ['--unbuffered', '-c', '.']
STREAM_LINE = b'"'+b'xy'*256+b'"\n'
STREAM_CASES = {
    'dialog': (STREAM_ARGS, b'6\n7\n', 0, b'6\n7\n', b''),
    'large': (STREAM_ARGS, b' '*69632+STREAM_LINE, 0, STREAM_LINE, b''),
    'partial': (STREAM_ARGS, b'1\n{"a":', 5, b'1\n',
                b'jq: parse error: Unfinished JSON term at EOF at line 2, column 5\n'),
}
TOOLS = {'load-commands': ['otool', '-l'], 'libraries': ['otool', '-L'], 'imports': ['nm', '-m', '-u']}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_head():
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')


def verified_image(arch, image):
    _, size, digest, cpu, _ = TARGETS[arch]
    if len(image) != size or sha256(image) != digest:
        raise ValueError(f'{arch}: release binary size or digest mismatch')
    if struct.unpack_from('<3I', image)[:2] != (0xfeedfacf, cpu):
        raise ValueError(f'{arch}: expected thin Mach-O')
    return image


def expected_cases():
    return {name: dict(argv=argv, exit_code=0, stdout_hex=stdout.hex(), stderr_hex='',
                       input_unchanged=True) for name, (argv, stdout) in CASES.items()}


def expected_stdin(cases=STDIN_CASES):
    return {name: dict(argv=argv, stdin_sha256=sha256(data), exit_code=status,
                       stdout_hex=out.hex(), stderr_hex=err.hex())
            for name, (argv, data, status, out, err) in cases.items()}


M4_EXECUTABLE = 'සිංහල 42'


def bundle_metadata(arch, executable='Engine 42'):
    return {'CFBundleName': 'Signal & පරීක්ෂණය 🧭', 'ReferenceHost': arch,
            'Options': [True, 42, {'CFBundleExecutable': 'decoy'}, bytes(256)],
            'CFBundleExecutable': executable}


def verified_plist(arch, data, digest, executable='Engine 42'):
    if (len(data) > 65536 or not data.startswith(b'bplist00') or sha256(data) != digest or
            plistlib.loads(data) != bundle_metadata(arch, executable)):
        raise ValueError(f'{arch}: binary Info.plist reference mismatch')
    return data


# Reference key, executable, native file prefix, serial marker, input.
PROBES = {
    'fd_probe': ('fd-probe', 'm7', 'TOS1_M7', b'Ryzova7\n'),
    'event_probe': ('event-probe', 'kq8', 'TOS1_M8', b'Ryzova8\n'),
    'dispatch_probe': ('dispatch-probe', 'dq9', 'TOS1_M9', b'Ryzova9\n'),
    'thread_probe': ('thread-probe', 'pt10', 'TOS1_M10', b'Ryzova10\n'),
    'scheduler_probe': ('scheduler-probe', 'sc11', 'TOS1_M11', b'Ryzova11\n'),
    'smp_probe': ('smp-probe', 'smp13', 'TOS1_M13', b'Ryzova13\n'),
    'multicore_probe': ('multicore-probe', 'mc12', 'TOS1_M12', b'Ryzova12\n'),
}


def probe_source(key):
    return Path(__file__).with_name('compact_macos_m8_'+key.removesuffix('_probe')+'.c')


def capture_probe(arch, out, key):
    """Compile a small Darwin CLI, then keep the original reference executable."""
    name, _, _, payload = PROBES[key]
    path = (out/name).resolve()
    subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=13.0', '-Os', '-fno-builtin',
                    '-fno-stack-protector', '-fno-vectorize', '-fno-slp-vectorize',
                    '-Wall', '-Wextra', '-Werror', probe_source(key), '-o', path], check=True, timeout=60)
    image = path.read_bytes()
    run = subprocess.run([path], input=payload, capture_output=True, timeout=10)
    evidence = dict(sha256=sha256(image), source_sha256=sha256(probe_source(key).read_bytes()),
                    exit_code=run.returncode, stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    verify_probe(arch, key, image, evidence)
    return evidence


def verify_probe(arch, key, image, evidence):
    payload = PROBES[key][3]
    if (not 32<=len(image)<=4*1024*1024 or
            struct.unpack_from('<II', image)!=(0xfeedfacf, TARGETS[arch][3]) or
            evidence!=dict(sha256=sha256(image), source_sha256=sha256(probe_source(key).read_bytes()),
                           exit_code=0, stdout_hex=payload.hex(), stderr_hex='')):
        raise ValueError(f'{arch}: invalid {key} or result {evidence}')


def capture(arch, out):
    if platform.system() != 'Darwin' or platform.machine() != arch:
        raise ValueError(f'{arch}: macOS reference host architecture mismatch')
    out.mkdir(parents=True, exist_ok=True)
    name, size, digest, _, _ = TARGETS[arch]
    binary = (out/name).resolve()
    with urlopen(f'{RELEASE}/{name}', timeout=30) as response:
        binary.write_bytes(verified_image(arch, response.read(size+1)))
    binary.chmod(0o755)
    cases = {}
    for case, (argv, _) in CASES.items():
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/INPUT_NAME
            path.write_bytes(INPUT)
            run = subprocess.run([binary, *argv], cwd=work, env={'LC_ALL': 'C'},
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
            cases[case] = dict(argv=argv, exit_code=run.returncode, stdout_hex=run.stdout.hex(),
                               stderr_hex=run.stderr.hex(), input_unchanged=path.read_bytes()==INPUT)
    if cases != expected_cases():
        raise ValueError(f'{arch}: macOS reference differs: {cases}')
    streams = {}
    live = {}
    with tempfile.TemporaryDirectory() as work:
        for case, (argv, data, _, _, _) in {**STDIN_CASES, **STREAM_CASES}.items():
            run = subprocess.run([binary, *argv], cwd=work, env={'LC_ALL': 'C'},
                                 input=data, capture_output=True, timeout=15)
            results = live if case in STREAM_CASES else streams
            results[case] = dict(argv=argv, stdin_sha256=sha256(data), exit_code=run.returncode,
                                 stdout_hex=run.stdout.hex(), stderr_hex=run.stderr.hex())
    if live != expected_stdin(STREAM_CASES):
        raise ValueError(f'{arch}: macOS stream results differ: {live}')
    if streams != expected_stdin():
        raise ValueError(f'{arch}: macOS stdin results differ: {streams}')
    hashes = {}
    for name, tool in TOOLS.items():
        output = subprocess.check_output([*tool, binary], timeout=15)
        (out/f'{name}.txt').write_bytes(output)
        hashes[name] = sha256(output)
    # Pass the actual Apple writer's bytes through to the rebooted guest.
    plist_hashes = {}
    for filename, executable, field in (
            ('Info.plist', 'Engine 42', 'bundle_plist_sha256'),
            ('Unicode.plist', M4_EXECUTABLE, 'unicode_plist_sha256')):
        info = out/filename
        info.write_bytes(plistlib.dumps(bundle_metadata(arch, executable)))
        subprocess.run(['/usr/bin/plutil', '-convert', 'binary1', info], check=True, timeout=15)
        data = info.read_bytes()
        plist_hashes[field] = sha256(data)
        verified_plist(arch, data, plist_hashes[field], executable)
    save_json(out/'reference.json', dict(schema='compact-macos-m8-jq-reference/v1',
              source_commit=source_head(), architecture=arch, platform=platform.platform(),
              sha256=digest, input_sha256=sha256(INPUT), cases=cases, inventory_sha256=hashes,
              stdin_cases=streams, stream_cases=live,
              dyld_probe=dyld.capture(arch, out),
              demand_probe=m20.capture(out) if arch=="x86_64" else None,
              paged_objc=m21.capture(arch, out),
              posix_probe=m22.capture(arch, out),
              vfs_probe=m23.capture(arch, out),
              ipc_probe=m24.capture(arch, out),
              paged_dispatch=m25.capture(arch, out),
              paged_foundation=m26.capture(arch, out),
              paged_graphics=m27.capture(arch, out),
              paged_text=m28.capture(arch, out),
              paged_animation=m29.capture(arch, out),
              paged_appkit=m30.capture(arch, out),
              paged_desktop=m31.capture(arch, out),
              objc_probe=objc.capture(arch, out),
              **{key: capture_probe(arch, out, key) for key in PROBES},
              **plist_hashes))


def audit(references, runner, out, limits):
    commit = source_head()
    results = {}
    for arch, (name, size, digest, _, mode) in TARGETS.items():
        directory = references/f'macos-m8-jq-{arch}'
        binary = directory/name
        verified_image(arch, binary.read_bytes())
        receipt = json.loads((directory/'reference.json').read_text())
        dyld.verify(arch, directory, receipt['dyld_probe'])
        if arch=="x86_64" and "demand_probe" in receipt:
            m20.verify(directory, receipt["demand_probe"])
        if "paged_objc" in receipt:
            m21.verify(arch, directory, receipt["paged_objc"])
        if "posix_probe" in receipt:
            m22.verify(arch, directory, receipt["posix_probe"])
        if "vfs_probe" in receipt:
            m23.verify(arch, directory, receipt["vfs_probe"])
        if "ipc_probe" in receipt:
            m24.verify(arch, directory, receipt["ipc_probe"])
        if "paged_dispatch" in receipt:
            m25.verify(arch, directory, receipt["paged_dispatch"])
        if "paged_foundation" in receipt:
            m26.verify(arch, directory, receipt["paged_foundation"])
        if "paged_graphics" in receipt:
            m27.verify(arch, directory, receipt["paged_graphics"])
        if "paged_text" in receipt:
            m28.verify(arch, directory, receipt["paged_text"])
        if "paged_animation" in receipt:
            m29.verify(arch, directory, receipt["paged_animation"])
        if "paged_appkit" in receipt:
            m30.verify(arch, directory, receipt["paged_appkit"])
        if "paged_desktop" in receipt:
            m31.verify(arch, directory, receipt["paged_desktop"])
        objc.verify(arch, directory, receipt["objc_probe"])
        for key, (probe_name, _, _, _) in PROBES.items():
            verify_probe(arch, key, (directory/probe_name).read_bytes(), receipt[key])
        inventory = {key: (directory/f'{key}.txt').read_bytes() for key in TOOLS}
        expected = dict(schema='compact-macos-m8-jq-reference/v1', source_commit=commit,
                        architecture=arch, sha256=digest, input_sha256=sha256(INPUT),
                        cases=expected_cases(), inventory_sha256={k: sha256(v) for k, v in inventory.items()})
        if not str(receipt.get('platform', '')).startswith('macOS-') or any(
                receipt.get(key) != value for key, value in expected.items()):
            raise ValueError(f'{arch}: invalid reference provenance or result')
        run = subprocess.run([runner.resolve(), mode, binary.resolve()], capture_output=True, timeout=10)
        limit = limits[arch]
        if size <= limit or (run.returncode, run.stdout, run.stderr) != (
                125, b'', b'unsupported Mac reference image or execution fault\n'):
            raise ValueError(f'{arch}: unexpected M6 admission result')
        results[arch] = dict(reference=receipt, image_bytes=size, m6_limit_bytes=limit,
                             m6_admission_exit=run.returncode, first_blocker='image-size-limit',
                             version_executed_on_ryzova=False, query_executed_on_ryzova=False)
        print(f'{arch}: macOS references verified; M6 rejects {size} bytes above {limit}')
    out.mkdir(parents=True, exist_ok=True)
    save_json(out/'qualification.json', dict(schema='compact-macos-m8-admission-audit/v1',
              source_commit=commit, architectures=results, upstream_application_qualified=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    ref = commands.add_parser('reference')
    ref.add_argument('arch', choices=TARGETS)
    ref.add_argument('out', type=Path)
    gate = commands.add_parser('audit')
    for arg in ('references', 'runner', 'out'):
        gate.add_argument(arg, type=Path)
    gate.add_argument('x86_limit', type=int)
    gate.add_argument('arm_limit', type=int)
    args = parser.parse_args()
    if args.command == 'reference':
        capture(args.arch, args.out)
    else:
        audit(args.references, args.runner, args.out, {'x86_64': args.x86_limit, 'arm64': args.arm_limit})


if __name__ == '__main__':
    main()
