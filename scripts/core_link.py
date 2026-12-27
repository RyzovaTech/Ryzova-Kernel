# SPDX-License-Identifier: GPL-3.0-only
"""Original PE images exercising the private demand linker."""
import struct
from pathlib import Path

from compact_windows_w2 import pe, PREFERRED

VIRTUAL = 240087040  # W13 pinned desktop image SizeOfImage
IMPORTS = 537        # W13 ordinary import slots
DELAYED = 735        # W13 delay import slots
OPT = 0x98
DATA = 0x2000
IAT = 0x3000
RAW = 1024


def call(code, slot):
    code.extend(b'\xff\x15' + struct.pack('<i', IAT + 8*slot - (0x1000 + len(code) + 6)))


def image(base, name=None, dep=None, imports=1, exports=1, pressure=False, delayed=0,
          provider=0x180000000):
    code = bytearray()
    data = bytearray(IAT-DATA)
    directories = {}

    def alloc(payload, align=1):
        data.extend(bytes(-len(data) % align))
        rva = DATA + len(data)
        data.extend(payload)
        return rva

    if dep:
        directories[1] = (DATA, 40)
        directories[12] = (IAT, (imports+1)*8)
        data[160:161+len(dep)] = dep.upper().encode() + b'\0'
        first = alloc(bytes(8*(imports+1)))
        lookup = alloc(bytes(8*(imports+1)))
        struct.pack_into('<5I', data, 0, lookup, 0, 0, DATA+160, first)
        for i in range(imports):
            # The last client slot is an ordinal, the others are import-by-name.
            value = (1 << 63 | (i+1) if i and i == imports-1
                     else alloc(b'\0\0' + f'func{i:04d}'.encode() + b'\0', 2))
            for table in first, lookup:
                struct.pack_into('<Q', data, table-DATA+8*i, value)
        if delayed:
            directories[13] = (DATA+256, 64)
            handle = alloc(bytes(8), 8)
            slots = alloc(bytes(8*(delayed+1)), 8)
            names = alloc(bytes(8*(delayed+1)), 8)
            struct.pack_into('<8I', data, 256, 1, DATA+160, handle, slots, names, 0, 0, 0)
            for i in range(delayed):
                value, = struct.unpack_from('<Q', data, lookup-DATA+8*(i % imports))
                if i == delayed-1:
                    value = (1 << 63) | 1
                struct.pack_into('<Q', data, names-DATA+8*i, value)

        def check_delay():
            # Require both a real module handle and callable first/last slots.
            code.extend(bytes.fromhex('83f82a 7401 cc 488b05'))
            code.extend(struct.pack('<i', handle-(0x1000+len(code)+4)))
            code.extend(bytes.fromhex('48ba') + struct.pack('<Q', provider))
            code.extend(bytes.fromhex('4839d0 7401 cc'))
            call(code, (slots-IAT)//8)
            code.extend(bytes.fromhex('83f82a 7401 cc'))
            call(code, (slots-IAT)//8+delayed-1)

        code.extend(bytes.fromhex('4883ec28'))
        call(code, 0)
        if delayed:
            check_delay()
        if pressure:
            # Check the nested call. Displace both the clean IAT and library
            # text by reading 2048 fresh pages, then execute the call again.
            code.extend(bytes.fromhex('83f82a 7401 cc b900080000 48ba'))
            code.extend(struct.pack('<Q', base+(1 << 20)))
            code.extend(bytes.fromhex('8b02 4881c200100100 ffc9 75f3'))
            call(code, 0)
            code.extend(bytes.fromhex('83f82a 7401 cc'))
            call(code, imports-1)
            if delayed:
                check_delay()
        code.extend(bytes.fromhex('4883c428'))
        code.extend(bytes.fromhex('83c001' if name else '83e82a'))
    else:
        code.extend(bytes.fromhex('b829000000'))
    code.append(0xc3)
    if delayed:
        # A missed patch reaches an unsupported instruction in the local thunk.
        for i in range(delayed):
            struct.pack_into('<Q', data, slots-DATA+8*i, base+0x1000+len(code))
        code.extend(b'\x0f\x0b')
    if name:
        directories[0] = (DATA+64, 40)
        data[128:129+len(name)] = name.encode() + b'\0'
        funcs = alloc(struct.pack('<I', 0x1000)*exports, 4)
        names = [alloc(f'func{i:04d}'.encode()+b'\0') for i in range(exports)]
        pointers = alloc(struct.pack(f'<{exports}I', *names), 4)
        ordinals = alloc(struct.pack(f'<{exports}H', *range(exports)), 2)
        struct.pack_into('<7I', data, 64+12, DATA+128, 1, exports, exports,
                         funcs, pointers, ordinals)
    result = bytearray(pe(code, data))
    if name:
        struct.pack_into('<H', result, 0x96, 0x2022)
        struct.pack_into('<I', result, OPT+16, 0)
    struct.pack_into('<Q', result, OPT+24, base)
    struct.pack_into('<I', result, OPT+56, VIRTUAL)
    struct.pack_into('<I', result, 0x188+40+8, VIRTUAL-DATA)
    struct.pack_into('<I', result, 0x188+40+36, 0xc0000040 if delayed else 0x40000040)
    for i, bounds in directories.items():
        struct.pack_into('<II', result, OPT+112+8*i, *bounds)
    return result


def images(folder, pressure=True):
    (folder/'client.exe').write_bytes(image(PREFERRED, dep='bridge.dll',
                                             imports=IMPORTS, pressure=pressure))
    (folder/'mixed.exe').write_bytes(image(PREFERRED, dep='bridge.dll', imports=IMPORTS,
                                            pressure=pressure, delayed=DELAYED))
    (folder/'bridge.dll').write_bytes(image(0x180000000, 'bridge.dll', 'leaf.dll',
                                              exports=IMPORTS))
    (folder/'leaf.dll').write_bytes(image(0x1c0000000, 'leaf.dll'))


def gnu_images(folder):
    """Exercise actual GNU PE tables without rewriting any linker output."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        def run(*args, source=None):
            subprocess.run(args, cwd=tmp, check=True, text=True, input=source)

        run('cc', '-x', 'assembler', '-c', '-', '-o', 'lib.o',
            source='.global answer\nanswer: mov $42,%eax\nret\n')
        run('cc', '-x', 'assembler', '-c', '-', '-o', 'main.o',
            source='.global start\nstart: sub $40,%rsp\ncall *__imp_answer(%rip)\n'
                   'add $40,%rsp\nsub $42,%eax\nret\n')
        linker = ['ld', '-mi386pep', '--disable-reloc-section', '--disable-dynamicbase',
                  '--no-insert-timestamp', '--subsystem', 'console']
        run(*linker, '--image-base', '0x180000000', '--dll', '--export-all-symbols',
            '--out-implib', 'answer.a', '-e', '0', '-o', 'answer.dll', 'lib.o')
        run(*linker, '--image-base', '0x400000', '-e', 'start', '-o', 'linked.exe',
            'main.o', 'answer.a')
        for name in ('answer.dll', 'linked.exe'):
            (folder/name).write_bytes((Path(tmp)/name).read_bytes())


def lld_images(folder, linker):
    """Link a delay-only client. The helper traps if it is ever executed."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        def run(*args, source=None):
            subprocess.run(args, cwd=tmp, check=True, text=True, input=source)

        for unit, source in [
                ('dll', '.global answer\nanswer: mov $42,%eax\nret\n'),
                ('app', '.global start, __delayLoadHelper2\nstart: sub $40,%rsp\n'
                        'movabs $__imp_answer,%rdx\ncall *(%rdx)\nadd $40,%rsp\n'
                        'sub $42,%eax\nret\n__delayLoadHelper2: ud2\n')]:
            run('as', '--64', '-o', unit+'.o', source='.text\n'+source)
            run('objcopy', '-O', 'pe-x86-64', unit+'.o', unit+'.obj')
        flags = [linker, '/fixed', '/nodefaultlib', '/subsystem:console', '/timestamp:0']
        run(*flags, '/dll', '/noentry', '/export:answer', '/out:real.dll', 'dll.obj')
        run(*flags, '/entry:start', '/delayload:real.dll', '/out:real.exe', 'app.obj', 'real.lib')
        for name in ('real.dll', 'real.exe'):
            (folder/name).write_bytes((Path(tmp)/name).read_bytes())


def gnu_pair(folder):
    """Two unmodified GNU DLLs use the same preferred base and distinct data."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        def assemble(unit, source):
            subprocess.run(['cc', '-x', 'assembler', '-c', '-', '-o', unit+'.o'],
                           input=source, text=True, cwd=tmp, check=True)

        def build(*args, movable=False):
            flags = (['--enable-reloc-section', '--dynamicbase'] if movable
                     else ['--disable-reloc-section', '--disable-dynamicbase'])
            subprocess.run(['ld', '-mi386pep', '--no-insert-timestamp', '--subsystem',
                            'console', *flags, *args], cwd=tmp, check=True)

        for unit, value, address, pointer in [('alpha', 19, 'lea value', '0'),
                                              ('beta', 23, 'mov ptr', 'value')]:
            assemble(unit, f'.text\n.global {unit}_value\n{unit}_value:\n'
                     f'{address}(%rip),%rax\nmov (%rax),%eax\nret\n.data\n.balign 8\n'
                     f'ptr: .quad {pointer}\nvalue: .long {value}\n')
            build('--image-base', '0x180000000', '--dll', '--export-all-symbols',
                  '--out-implib', unit+'.a', '-e', '0', '-o', unit+'.dll', unit+'.o',
                  movable=unit == 'beta')
        # Without rebasing beta's pointer, both loads would read alpha's 19.
        assemble('pair', '.text\n.global start\nstart: sub $40,%rsp\n'
                 'call *__imp_alpha_value(%rip)\nmov %eax,32(%rsp)\n'
                 'call *__imp_beta_value(%rip)\nadd 32(%rsp),%eax\n'
                 'add $40,%rsp\nsub $42,%eax\nret\n')
        build('--image-base', '0x400000', '-e', 'start', '-o', 'pair.exe',
              'pair.o', 'alpha.a', 'beta.a')
        for name in ('pair.exe', 'alpha.dll', 'beta.dll'):
            (folder/name).write_bytes((Path(tmp)/name).read_bytes())


SITES = 0x10000


def movable(name, dep=None, count=1024, base=0x180000000, dirty=False, answer=41):
    """Exercise relocations across pages. Validate pointers inside guest code."""
    result = image(base, name, dep, exports=IMPORTS if dep else 1)
    assert len(result) <= RAW+SITES-DATA
    result.extend(bytes(RAW+SITES-DATA-len(result)))
    result.extend(struct.pack('<Q', base+0x1000)*count)
    table = SITES+8*count
    for first in range(0, count, 512):
        n = min(512, count-first)
        result.extend(struct.pack('<II', SITES+first*8, 8+2*(n+n%2)))
        result.extend(struct.pack('<'+'H'*n, *(0xa000+8*i for i in range(n))))
        if n%2:
            result.extend(bytes(2))
    struct.pack_into('<II', result, OPT+152, table, len(result)-(RAW+table-DATA))
    result.extend(bytes(-len(result) % 512))
    struct.pack_into('<I', result, 0x188+40+16, len(result)-RAW)
    code = bytearray()

    def relative(op, rva):
        code.extend(bytes.fromhex(op))
        code.extend(struct.pack('<i', rva-(0x1000+len(code)+4)))

    if dirty:
        # The caller expects 41 only the first time. Retain the zeroed slot
        # through eviction, so later calls take the early return of 42.
        struct.pack_into('<I', result, 0x188+40+36, 0xc0000040)
        relative('488b05', SITES)
        code.extend(bytes.fromhex('4885c0 7506 b82a000000 c3'))
    relative('488d15', 0x1000)
    for site in (SITES, SITES+8*(count-1)):
        relative('488b05', site)
        code.extend(bytes.fromhex('4839d0 7401 cc'))
    if dirty:
        code.extend(bytes.fromhex('31c0'))
        relative('488905', SITES)
    if dep:
        code.extend(bytes.fromhex('4883ec28'))
        call(code, 0)
        code.extend(bytes.fromhex('4883c428 83c001 c3'))
    else:
        code.extend(struct.pack('<BIB', 0xb8, answer, 0xc3))
    result[512:512+len(code)] = code
    struct.pack_into('<I', result, 0x188+8, len(code))
    return result


def rebase_images(folder):
    (folder/'shift.dll').write_bytes(movable('shift.dll', 'base.dll'))
    (folder/'base.dll').write_bytes(image(0x180000000, 'base.dll'))
    (folder/'rebase.exe').write_bytes(image(PREFERRED, dep='shift.dll', imports=IMPORTS,
                                             pressure=True, delayed=DELAYED, provider=0x200000000))


def linked_forwarder(folder, linker=None):
    """GNU name or LLVM ordinal forwarder. Keep all linker outputs unchanged."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        def run(*args, source=None):
            subprocess.run(args, cwd=tmp, check=True, text=True, input=source)

        call_value = ('movabs $__imp_value,%rdx\ncall *(%rdx)' if linker
                      else 'call *__imp_value(%rip)')
        for unit, code in [('calc', '.global answer\nanswer: mov $42,%eax\nret'),
                           ('stub', 'ud2'),
                           ('app', '.global start\nstart: sub $40,%rsp\n' + call_value
                            + '\nadd $40,%rsp\nsub $42,%eax\nret')]:
            run('as', '--64', '-o', unit+'.o', source='.text\n'+code+'\n')
            if linker:
                run('objcopy', '-O', 'pe-x86-64', unit+'.o', unit+'.obj')
        if linker:
            flags = [linker, '/fixed', '/nodefaultlib', '/subsystem:console', '/timestamp:0']
            run(*flags, '/dll', '/noentry', '/export:answer', '/out:calc.dll', 'calc.obj')
            run(*flags, '/dll', '/noentry', '/export:value=calc.#1', '/base:0x1c0000000',
                '/out:relay.dll', 'stub.obj')
            run(*flags, '/entry:start', '/out:fwd.exe', 'app.obj', 'relay.lib')
        else:
            (Path(tmp)/'relay.def').write_text('LIBRARY relay.dll\nEXPORTS\n value = CaLc.answer\n')
            flags = ['ld', '-mi386pep', '--disable-reloc-section', '--disable-dynamicbase',
                     '--no-insert-timestamp', '--subsystem', 'console']
            run(*flags, '--image-base', '0x180000000', '--dll', '--export-all-symbols',
                '-e', '0', '-o', 'calc.dll', 'calc.o')
            run(*flags, '--image-base', '0x1c0000000', '--dll', '--out-implib', 'relay.a',
                '-e', '0', '-o', 'relay.dll', 'relay.def', 'stub.o')
            run(*flags, '--image-base', '0x400000', '-e', 'start', '-o', 'fwd.exe',
                'app.o', 'relay.a')
        for name in ('fwd.exe', 'relay.dll', 'calc.dll'):
            (folder/name).write_bytes((Path(tmp)/name).read_bytes())


def forwarder(name, base, targets, ordinal=1):
    """Replace selected EAT slots with forwarders. None keeps the code export."""
    result = image(base, name, exports=len(targets))
    struct.pack_into('<I', result, RAW+64+16, ordinal)
    functions, = struct.unpack_from('<I', result, RAW+64+28)
    for i, target in enumerate(targets):
        if target is None:
            continue
        struct.pack_into('<I', result, RAW+functions-DATA+4*i, DATA+len(result)-RAW)
        result.extend(target.encode('ascii')+b'\0')
    # Terminate the directory at the last NUL, before raw section padding.
    struct.pack_into('<I', result, OPT+116, len(result)-RAW-64)
    result.extend(bytes(-len(result) % 512))
    struct.pack_into('<I', result, 0x188+40+16, len(result)-RAW)
    return result


def forward_images(folder):
    """A three-hop chain ending at a rebased provider. Only worker returns 42."""
    (folder/'chain.exe').write_bytes(image(PREFERRED, dep='front.dll', imports=IMPORTS,
                                            pressure=True, delayed=DELAYED))
    (folder/'front.dll').write_bytes(forwarder('front.dll', 0x180000000,
                                               ['Via.#65535']*IMPORTS))
    (folder/'via.dll').write_bytes(forwarder('via.dll', 0x1c0000000,
                                             [None, 'mid.func0000'], ordinal=65534))
    (folder/'mid.dll').write_bytes(forwarder('mid.dll', 0x240000000, ['WORKER.#1']))
    (folder/'worker.dll').write_bytes(movable('worker.dll', answer=42))
