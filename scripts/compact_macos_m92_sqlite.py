# SPDX-License-Identifier: GPL-3.0-only
"""Pin the SQLite shell references and measure Compact macOS loader admission."""
import argparse
import ctypes as C
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import struct
import subprocess
import tempfile
from urllib.request import urlopen
import zipfile

from compact_macos_m8_jq import save_json, source_head
from compact_macos_m8_loader_check import ARENA, BASE, GUARD, Image, R, Stop, W, X, UNRESOLVED, changed, commands

RELEASE = 'https://www.sqlite.org/2026'
VERSION = '3.54.1'
TARGETS = {
    'x86_64': ('x64', '6a65ac5bff00b0b5251239462dffc70e704bcf1a49e603d5af9fb2812556d113', 0x01000007),
    'arm64': ('arm64', 'a3106c6db3b50ec9ef4fde4edfafe7504179e9bfd7e0816a280b29c4d56a2e7b', 0x0100000c),
}
IMAGE_SHA256 = {
    'x86_64': '035e09884838dcf79b5f5edc6ee4de6ece2f7553ba8ca4294922d4760599e92f',
    'arm64': '9a538234fe523a7bda07d526950c53f7054e5c41401510d1af3d7adf9ba2026d',
}
EXPECTED_MAP = {
    'x86_64': (2136544, 86176, 2136544, 187, 196, 2680, 1904),
    'arm64': (2069752, 68688, 2097152, 186, 196, 2774, 1872),
}
MAP_LIMIT = 4*1024*1024
RESOLVED = 0x4000
BIND = C.CFUNCTYPE(C.c_ulonglong, C.c_char_p)
CASES = {
    'version': ['--version'],
    'query': ['-batch', '-noheader', '-init', '/dev/null', ':memory:', 'SELECT 6*7;'],
}
TRANSACTION_SQL = (
    'CREATE TABLE c4_items(id INTEGER PRIMARY KEY,value INTEGER NOT NULL);'
    'BEGIN;INSERT INTO c4_items VALUES(1,2),(2,3),(3,5);COMMIT;'
    'BEGIN;INSERT INTO c4_items VALUES(4,99);ROLLBACK;'
    'SELECT count(*),sum(value) FROM c4_items;PRAGMA integrity_check;'
)
CASES['transactions'] = CASES['query'][:-1]+[TRANSACTION_SQL]
DOWNLOAD_LIMIT = 8*1024*1024
IMAGE_LIMIT = 8*1024*1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def inventory(arch, image):
    if not 32 <= len(image) <= IMAGE_LIMIT:
        raise ValueError('SQLite executable is outside the inventory size bound')
    magic, cpu, subtype, kind, count, length, flags, reserved = struct.unpack_from('<8I', image)
    if (magic, cpu, kind, reserved) != (0xfeedfacf, TARGETS[arch][2], 2, 0):
        raise ValueError('expected a matching thin Mach-O executable')
    if count > 256 or length > len(image)-32:
        raise ValueError('invalid load command area')
    offset = 32
    segments, commands, dylibs = [], [], []
    entry = None
    chained = None
    for _ in range(count):
        if offset+8 > 32+length:
            raise ValueError('truncated load command')
        tag, size = struct.unpack_from('<II', image, offset)
        if size < 8 or size%8 or offset+size > 32+length:
            raise ValueError('invalid load command size')
        command = image[offset:offset+size]
        commands.append(hex(tag))
        if tag == 0x19:
            if size < 72:
                raise ValueError('truncated segment command')
            name, va, vm, off, file, maximum, prot, sections, attributes = struct.unpack_from(
                '<16s4Q4I', command, 8)
            if size != 72+sections*80 or off+file > len(image):
                raise ValueError('segment range exceeds file')
            segments.append(dict(name=name.rstrip(b'\0').decode('ascii'), va=va, vm=vm, offset=off,
                                 file=file, maximum=maximum, protection=prot, attributes=attributes))
        elif tag == 0x80000028:
            entry = struct.unpack_from('<Q', command, 8)[0]
        elif tag == 0x80000034:
            start, count_bytes = struct.unpack_from('<II', command, 8)
            if count_bytes < 28 or start+count_bytes > len(image):
                raise ValueError('chained fixup range exceeds file')
            header = struct.unpack_from('<7I', image, start)
            chained = dict(offset=start, bytes=count_bytes, version=header[0], imports=header[4],
                           imports_format=header[5], symbols_format=header[6])
        elif tag in (0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023):
            name = struct.unpack_from('<I', command, 8)[0]
            if not 24 <= name < size or b'\0' not in command[name:]:
                raise ValueError('invalid dylib name')
            dylibs.append(command[name:].split(b'\0', 1)[0].decode('ascii'))
        offset += size
    if offset != 32+length:
        raise ValueError('load commands do not cover their declared area')
    return dict(cpu=cpu, subtype=subtype, flags=flags, entry=entry, segments=segments,
                commands=commands, dylibs=dylibs, chained=chained)


def check_cases(cases):
    if set(cases) != set(CASES):
        raise ValueError('reference case inventory differs')
    for name, argv in CASES.items():
        case = cases[name]
        data = bytes.fromhex(case['stdout_hex'])
        if case['argv'] != argv or case['exit_code'] or case['stderr_hex']:
            raise ValueError(f'SQLite {name} returned an unexpected status or stderr')
        if name == 'version' and not data.startswith(VERSION.encode()+b' '):
            raise ValueError(f'unexpected SQLite version: {data!r}')
        if name in ('query', 'transactions') and data != (b'42\n' if name == 'query' else b'3|10\nok\n'):
            raise ValueError(f'unexpected SQLite query result: {data!r}')


def file_reference(binary):
    """Verify committed and rolled-back rows using three distinct processes."""
    steps = (
        ("commit", "CREATE TABLE items(id PRIMARY KEY);BEGIN;INSERT INTO items VALUES(42);COMMIT;", b""),
        ("rollback", "BEGIN;INSERT INTO items VALUES(99);ROLLBACK;", b""),
        ("reopen", "SELECT id FROM items ORDER BY id;PRAGMA integrity_check;", b"42\nok\n"),
    )
    receipts = {}
    with tempfile.TemporaryDirectory() as work:
        for name, sql, expected in steps:
            argv = ['-batch', '-noheader', '-init', '/dev/null', 'phase4.db', sql]
            result = subprocess.run([binary, *argv], cwd=work, capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=15, env={'LC_ALL': 'C'})
            if (result.returncode, result.stdout, result.stderr) != (0, expected, b''):
                raise ValueError(f'SQLite disk reference {name} differs: {result!r}')
            receipts[name] = dict(argv=argv, exit_code=result.returncode,
                                  stdout_hex=result.stdout.hex(), stderr_hex=result.stderr.hex())
        database = (Path(work)/'phase4.db').read_bytes()
        if not database.startswith(b'SQLite format 3\x00'):
            raise ValueError('SQLite disk reference header differs')
    (binary.parent/'phase4.db').write_bytes(database)
    return dict(database_sha256=sha256(database), database_bytes=len(database), cases=receipts)


def reference(arch, out):
    if platform.system() != 'Darwin' or platform.machine() != arch:
        raise ValueError('SQLite reference runner architecture mismatch')
    flavor, expected, _ = TARGETS[arch]
    name = f'sqlite-tools-osx-{flavor}-3540100.zip'
    with urlopen(f'{RELEASE}/{name}', timeout=45) as response:
        archive = response.read(DOWNLOAD_LIMIT+1)
    if len(archive) > DOWNLOAD_LIMIT or hashlib.sha3_256(archive).hexdigest() != expected:
        raise ValueError('official SQLite archive SHA3-256 differs')
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        members = [item for item in z.infolist() if PurePosixPath(item.filename).name == 'sqlite3']
        if len(members) != 1 or not 32 <= members[0].file_size <= IMAGE_LIMIT:
            raise ValueError('SQLite ZIP lacks a single bounded sqlite3 executable')
        image = z.read(members[0])
    if sha256(image) != IMAGE_SHA256[arch]:
        raise ValueError('SQLite executable SHA-256 differs')
    layout = inventory(arch, image)
    out.mkdir(parents=True, exist_ok=True)
    binary = (out/'sqlite3').resolve()
    binary.write_bytes(image)
    binary.chmod(0o755)
    results = {}
    for case, argv in CASES.items():
        run = subprocess.run([binary, *argv], cwd=out, env={'LC_ALL': 'C'},
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        results[case] = dict(argv=argv, exit_code=run.returncode, stdout_hex=run.stdout.hex(),
                             stderr_hex=run.stderr.hex())
    check_cases(results)
    if arch == 'x86_64':
        from q9_reference import measure
        for name in ('query', 'transactions'):
            timings = measure('sqlite-' + name, [binary, *CASES[name]],
                              bytes.fromhex(results[name]['stdout_hex']), cwd=out, env={'LC_ALL': 'C'})
            save_json(out/f'q9-{name}.json', timings)
    tool_hashes = {}
    for label, cmd in (('load-commands', ['otool', '-l']), ('imports', ['nm', '-m', '-u'])):
        output = subprocess.check_output([*cmd, binary], timeout=15)
        (out/f'{label}.txt').write_bytes(output)
        tool_hashes[label] = sha256(output)
    save_json(out/'reference.json', dict(schema='compact-macos-m92-sqlite-reference/v1',
              reference_os_version=platform.mac_ver()[0], reference_machine=platform.machine(),
              source_commit=source_head(), architecture=arch, archive_sha3_256=expected,
              image_sha256=sha256(image), image_bytes=len(image), cases=results,
              file_reference=file_reference(binary),
              layout=layout, inventory_sha256=tool_hashes))
    print(f'{arch}: pinned {len(image)} SQLite bytes, {len(layout["segments"])} segments, '
          f'dependencies {layout["dylibs"]}')


def check_map(lib, arch, image, layout):
    if sha256(image) != IMAGE_SHA256[arch]:
        raise ValueError(f'{arch}: SQLite executable SHA-256 differs')
    arena, plan = C.create_string_buffer(MAP_LIMIT), Image()
    if lib.mac8_load(image, len(image), arena, len(arena), C.byref(plan)) != 1:
        raise ValueError(f'{arch}: bounded SQLite mapping failed')
    actual = (len(image), plan.entry, plan.mapped_bytes, plan.imports, plan.binds,
              plan.rebases, plan.bss_bytes)
    if actual != EXPECTED_MAP[arch] or plan.cpu != TARGETS[arch][2] or plan.entry != layout['entry']:
        raise ValueError(f'{arch}: mapped inventory differs: {actual}')
    access = lambda addr, size, rights: lib.mac8_access(C.byref(plan), BASE+addr, size, rights)
    text, const, data, link = plan.segments[1:]
    if (arena[:text.file_bytes] != image[:text.file_bytes] or
            arena[plan.bss:plan.bss+plan.bss_bytes] != bytes(plan.bss_bytes) or
            arena[len(image):plan.mapped_bytes] != bytes(plan.mapped_bytes-len(image)) or
            not access(plan.entry, 1, R|X) or access(plan.entry, 1, W) or
            not access(const.offset, const.bytes, R) or access(const.offset, 1, W|X) or
            access(const.offset, 1, W) or access(const.offset, 1, X) or
            not access(data.offset, data.bytes, R|W) or access(data.offset, 1, X) or
            not access(link.offset, link.bytes, R) or access(link.offset, 1, W) or
            access(plan.mapped_bytes, 1, R)):
        raise ValueError(f'{arch}: mapped contents or protections differ')

    fix = layout['chained']['offset']
    starts, imports, names = (fix+i for i in struct.unpack_from('<3I', image, fix+4))
    table = struct.unpack_from(f'<{plan.imports}I', image, imports)
    zlib = layout['dylibs'].index('/usr/lib/libz.1.dylib')+1
    system = layout['dylibs'].index('/usr/lib/libSystem.B.dylib')+1
    wanted_system = [int((value&511)==system) for value in table]
    if list(plan.system_import[:plan.imports]) != wanted_system or wanted_system.count(0) != 12:
        raise ValueError(f'{arch}: library identity differs')
    resolved, resolved_plan = C.create_string_buffer(MAP_LIMIT), Image()
    def resolve(_):
        return RESOLVED
    resolver = BIND(resolve)
    if lib.mac8_load_bound(image, len(image), resolved, len(resolved),
                           C.byref(resolved_plan), resolver) != 1:
        raise ValueError(f'{arch}: resolver mapping failed')
    counts = [0, 0]
    for index in (2, 3):
        rec = starts+struct.unpack_from('<I', image, starts+4+4*index)[0]
        pages = struct.unpack_from('<H', image, rec+20)[0]
        for page in range(pages):
            off = struct.unpack_from('<H', image, rec+22+page*2)[0]
            if off == 0xffff:
                continue
            slot = plan.segments[index].offset+page*plan.page+off
            while True:
                raw = struct.unpack_from('<Q', image, slot)[0]
                found = struct.unpack_from('<Q', arena, slot)[0]
                bound = struct.unpack_from('<Q', resolved, slot)[0]
                if raw>>63:
                    ordinal = raw&0xffffff
                    expected = UNRESOLVED+16*ordinal
                    mapped = RESOLVED if wanted_system[ordinal] else expected
                    counts[0] += 1
                else:
                    expected = mapped = BASE+(raw&0xfffffffff)
                    counts[1] += 1
                if (found, bound) != (expected, mapped):
                    raise ValueError(f'{arch}: incorrect fixup at {slot:#x}')
                step = ((raw>>51)&4095)*4
                if not step:
                    break
                slot += step
    if counts != [plan.binds, plan.rebases]:
        raise ValueError(f'{arch}: fixup counts differ')
    for i, value in enumerate(table):
        if plan.names[i] != names+(value>>9) or (value&511) not in (zlib, system):
            raise ValueError(f'{arch}: import inventory differs')

    load_commands = list(commands(image))
    rpath = next(off for tag, off in load_commands if tag == 0x8000001c)
    dylib = next(off for tag, off in load_commands if tag == 0xc)
    data_off = [off for tag, off in load_commands if tag == 0x19][3]
    chain = starts+struct.unpack_from('<I', image, starts+12)[0]
    invalid = {
        'unknown-library-ordinal': changed(image, imports, 'I', (table[0]&~511)|3),
        'weak-import': changed(image, imports, 'I', table[0]|256),
        'unsupported-dylib': changed(image, dylib+24, 'B', ord('x')),
        'unsupported-rpath': changed(image, rpath+12, 'B', ord('x')),
        'common-outside-data': changed(image, data_off+72+2*80+32, 'Q',
                                       layout['segments'][4]['va']),
        'chain-page-count': changed(image, chain+20, 'H', 0xffff),
    }
    sentinel = b'\xa5'*MAP_LIMIT
    denied = C.create_string_buffer(sentinel, MAP_LIMIT)
    reject_plan = Image()
    for name, bad in invalid.items():
        if (lib.mac8_load(bad, len(bad), denied, len(denied), C.byref(reject_plan)) or
                denied.raw != sentinel or any(bytes(reject_plan))):
            raise ValueError(f'{arch}: loader accepted or modified state for {name}')
    return dict(loader_admitted=True, mapped_bytes=plan.mapped_bytes, binds=plan.binds,
                rebases=plan.rebases, libz_imports=12, rejected=sorted(invalid))


def check_database_open(lib, arch, image, arena, database_bytes):
    io_callback = C.CFUNCTYPE(C.c_long, C.c_int, C.c_void_p, C.c_uint, C.c_ulong)

    size_callback = C.CFUNCTYPE(C.c_long, C.c_int)

    action = C.CFUNCTYPE(C.c_int, C.c_int)
    open_callback = C.CFUNCTYPE(C.c_int, C.c_int, C.c_int)

    class Journal(C.Structure):
        _fields_ = [('open', open_callback), ('close', action),
                    ('remove', action), ('sync', action)]

    class Database(C.Structure):
        _fields_ = [('name', C.c_char_p), ('fd', C.c_int), ('exclusive', C.c_int),
                    ('size', size_callback), ('read_at', io_callback), ('write_at', io_callback), ('journal', C.POINTER(Journal))]

    @io_callback
    def read_at(fd, dest, size, offset):
        try:
            data = os.pread(fd, size, offset)
        except OSError:
            return -1
        C.memmove(dest, data, len(data))
        return len(data)

    @io_callback
    def write_at(fd, src, size, offset):
        try:
            return os.pwrite(fd, C.string_at(src, size), offset)
        except OSError:
            return -1

    lib.mac9_run_database.argtypes = lib.mac9_run.argtypes[:-1]+[C.POINTER(Database), C.POINTER(Stop)]
    argv = [b'sqlite3', b'-batch', b'-noheader', b'-init', b'/dev/null',
            b'phase4.db', b'SELECT id FROM items ORDER BY id;PRAGMA integrity_check;']
    stop = Stop()
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)/'phase4.db'
        journal_path = Path(work)/'phase4.db-journal'
        path.write_bytes(database_bytes)
        events = []

        @open_callback
        def open_journal(fd, create):
            if not create:
                return -1
            try:
                return os.open(journal_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError:
                return -1

        @action
        def close_journal(fd):
            try:
                os.close(fd)
                return 0
            except OSError:
                return -1

        def sync_directory():
            directory = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

        @action
        def remove_journal(fd):
            try:
                journal_path.unlink()
                sync_directory()
                events.append('remove')
                return 0
            except OSError:
                return -1

        @action
        def sync_file(fd):
            try:
                os.fsync(fd)
                if fd != database.fd:
                    sync_directory()
                events.append('database' if fd == database.fd else 'journal')
                return 0
            except OSError:
                return -1

        journal = Journal(open_journal, close_journal, remove_journal, sync_file)
        with path.open('r+b') as file:
            fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            database = Database(b'phase4.db', file.fileno(), 1,
                                size_callback(lambda fd: os.fstat(fd).st_size), read_at, write_at)

            def execute(sql):
                args = argv[:-1]+[sql]
                status = lib.mac9_run_database(image, len(image), arena, len(arena), GUARD, len(args),
                                               (C.c_char_p*len(args))(*args), 16777216, None, None, 0,
                                               C.byref(database), C.byref(stop))
                return (status, stop.exit_code, bytes(stop.stdout_data[:stop.stdout_bytes]),
                        bytes(stop.stderr_data[:stop.stderr_bytes]))

            insert = b'BEGIN;INSERT INTO items VALUES(73);COMMIT;'
            expected_error = b'Error in attempt to write a readonly database\n'
            if execute(insert) != (2, 1, b'', expected_error) or path.read_bytes() != database_bytes:
                raise ValueError(f'{arch}: database-only grant did not preserve bytes')
            if execute(argv[-1]) != (2, 0, b'42\nok\n', b'') or path.read_bytes() != database_bytes:
                raise ValueError(f'{arch}: file-backed SQLite read differs')
            read_steps = stop.steps
            database.journal = C.pointer(journal)
            if execute(insert) != (2, 0, b'', b'') or journal_path.exists():
                raise ValueError(f'{arch}: file-backed SQLite commit failed')
            if not events or events[-1] != 'remove' or 'database' not in events or 'journal' not in events:
                raise ValueError(f'{arch}: commit did not sync database and journal')
            if events.index('journal') > events.index('database'):
                raise ValueError(f'{arch}: database synced before the journal')

        with path.open('r+b') as file:
            fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            database.fd = file.fileno()
            database.journal = None
            if execute(argv[-1]) != (2, 0, b'42\n73\nok\n', b''):
                raise ValueError(f'{arch}: committed SQLite row missing on reopen')
    return dict(stdout_hex=b'42\nok\n'.hex(), steps=read_steps,
                database_sha256=sha256(database_bytes),
                transaction_without_journal_grant_rejected=True,
                hosted_journal_commit_reopened=True, commit_events=events)


def check_execution(lib, arch, image, cases, database_bytes):
    lib.mac9_run.argtypes = [C.c_void_p, C.c_uint, C.c_void_p, C.c_uint, C.c_ulonglong,
                            C.c_uint, C.POINTER(C.c_char_p), C.c_uint, C.c_char_p,
                            C.c_void_p, C.c_uint, C.POINTER(Stop)]
    arena = C.create_string_buffer(ARENA)

    def run(name, argv, expected):
        words = [b'sqlite3', *(arg.encode('ascii') for arg in argv)]
        args = (C.c_char_p*len(words))(*words)
        stop = Stop()
        status = lib.mac9_run(image, len(image), arena, len(arena), GUARD, len(args), args,
                              16777216, None, None, 0, C.byref(stop))
        stdout = bytes(stop.stdout_data[:stop.stdout_bytes]).hex()
        stderr = bytes(stop.stderr_data[:stop.stderr_bytes]).hex()
        if (status, stdout, stderr, stop.exit_code, stop.file_reads) != (
                2, expected['stdout_hex'], expected['stderr_hex'], expected['exit_code'], 0):
            symbol = image[stop.name:].split(b'\0', 1)[0] if stop.name else b''
            raise ValueError(f'{arch} {name}: status {status} at {stop.last_pc:#x}, {symbol!r}; '
                             f'{stop.steps} steps, stdout {stdout}, stderr {stderr}')
        return dict(stdout_hex=stdout, stderr_hex=stderr, exit_code=stop.exit_code, steps=stop.steps)

    executions = {name: run(name, reference['argv'], reference) for name, reference in cases.items()}
    run('alternate SQL', CASES['query'][:-1]+['SELECT 7*8;'],
        dict(stdout_hex=b'56\n'.hex(), stderr_hex='', exit_code=0))
    database = 'phase4.db'
    error = f'Error: unable to open database "{database}": unable to open database file\n'
    executions['disk_without_grant'] = run(
        'disk without grant', [*CASES['query'][:-2], database, 'CREATE TABLE items(id PRIMARY KEY);'],
        dict(stdout_hex='', stderr_hex=error.encode().hex(), exit_code=1))
    executions['disk_read'] = check_database_open(lib, arch, image, arena, database_bytes)
    return executions


def audit(lib, references, output, execute=False):
    lib = C.CDLL(str(lib.resolve()))
    lib.mac8_load.argtypes = [C.c_void_p, C.c_uint, C.c_void_p, C.c_uint, C.POINTER(Image)]
    lib.mac8_load_bound.argtypes = lib.mac8_load.argtypes+[BIND]
    lib.mac8_access.argtypes = [C.POINTER(Image), C.c_ulonglong, C.c_uint, C.c_uint]
    commit = source_head()
    results = {}
    for arch in TARGETS:
        ref = references/f'macos-m92-sqlite-{arch}'
        image = (ref/'sqlite3').read_bytes()
        receipt = json.loads((ref/'reference.json').read_text())
        tools = {name: sha256((ref/f'{name}.txt').read_bytes()) for name in ('load-commands', 'imports')}
        layout = inventory(arch, image)
        if any(receipt.get(key) != value for key, value in dict(
                schema='compact-macos-m92-sqlite-reference/v1', source_commit=commit, architecture=arch,
                archive_sha3_256=TARGETS[arch][1], image_sha256=sha256(image), image_bytes=len(image),
                layout=layout, inventory_sha256=tools).items()):
            raise ValueError(f'{arch}: SQLite receipt provenance differs')
        check_cases(receipt['cases'])
        mapped = check_map(lib, arch, image, layout)
        results[arch] = dict(reference=receipt, **mapped, guest_execution_verified=execute)
        if execute:
            database = (ref/'phase4.db').read_bytes()
            if sha256(database) != receipt['file_reference']['database_sha256']:
                raise ValueError(f'{arch}: reference database digest differs')
            results[arch]['hosted_cases'] = check_execution(lib, arch, image, receipt['cases'], database)
            if arch == 'arm64':
                from compact_c4_arm_instructions import check_arm_instructions
                results[arch].update(check_arm_instructions(lib, image))
        print(f'{arch}: mapped {mapped["mapped_bytes"]} bytes, {mapped["binds"]} binds, '
              f'{mapped["rebases"]} rebases')
    output.parent.mkdir(parents=True, exist_ok=True)
    save_json(output, dict(schema='compact-macos-m92-sqlite-admission/v1',
                           source_commit=commit, architectures=results))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest='command', required=True)
    ref = subcommands.add_parser('reference')
    ref.add_argument('arch', choices=TARGETS)
    ref.add_argument('out', type=Path)
    gate = subcommands.add_parser('audit')
    for arg in ('loader', 'references', 'output'):
        gate.add_argument(arg, type=Path)
    gate.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    if args.command == 'reference':
        reference(args.arch, args.out)
    else:
        audit(args.loader, args.references, args.output, args.execute)
