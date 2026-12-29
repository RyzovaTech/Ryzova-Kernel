# SPDX-License-Identifier: GPL-3.0-only
"""Run the unmodified x64 SQLite tools in disposable native and interpreter workspaces."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
from zipfile import ZipFile

URL = 'https://www.sqlite.org/2026/sqlite-tools-win-x64-3550000.zip'
ARCHIVE = '44f171f4e6a60b71f07863c30047862cf0a0d0dc980e9db2c11bb14ed447d890'
SQL = 'sqlite3.exe'
DIFF = 'sqldiff.exe'
TOOLS = {
    SQL: '12fcfacba589ec810d824688074c7b5065e0f117378fc5a50a3816a9dc158b18',
    DIFF: '4d8c4b9c074b67ddf2ee36d7f80c8780cd541ca9584e5bb136aa9357ec06502b',
}
DATABASES = {
    'ledger': '94f51bd3a1695c0d2071730a64cf4c650532850780df7f334f02495d58b47979',
    'backup': '130bd1310438dc1e325c5442f231b294ff800755efa36bab6b6f360e4e040979',
    'edited': '32ac832f48262528937e4a98346a8bf11c67523777e71904c91b82ff3e6daffa',
}
CREATE = (
    'PRAGMA journal_mode; PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE; '
    'CREATE TABLE city(id INTEGER PRIMARY KEY, name TEXT UNIQUE); '
    'CREATE TABLE sale(id INTEGER PRIMARY KEY, city_id INTEGER REFERENCES city, '
    'amount INTEGER CHECK(amount>0)); CREATE INDEX by_city ON sale(city_id); '
    "INSERT INTO city VALUES(1,'කොළඹ'),(2,'ගාල්ල'); "
    'INSERT INTO sale(city_id,amount) VALUES(1,125),(1,75),(2,300); '
    'SAVEPOINT edit; UPDATE sale SET amount=1; ROLLBACK TO edit; RELEASE edit; COMMIT; '
    'BEGIN; DELETE FROM sale; ROLLBACK; SELECT count(*),sum(amount) FROM sale; PRAGMA integrity_check;'
)
QUERY = (
    'SELECT name, count(*),sum(amount) FROM city c JOIN sale s INDEXED BY by_city '
    'ON c.id=s.city_id GROUP BY c.id ORDER BY c.id; PRAGMA integrity_check; PRAGMA foreign_key_check;'
)
UPDATE = (
    'BEGIN IMMEDIATE; UPDATE sale SET amount=130 WHERE id=1; DELETE FROM sale WHERE id=2; '
    'INSERT INTO sale VALUES(4,2,80); COMMIT; SELECT count(*),sum(amount) FROM sale; PRAGMA integrity_check;'
)
MEMORY = ("WITH RECURSIVE series(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM series WHERE n<100) "
          "SELECT sqlite_version(),sum(n),'සිංහල' FROM series;")
ROWS = ('[{"name":"කොළඹ","count(*)":2,"sum(amount)":200},\n'
        '{"name":"ගාල්ල","count(*)":1,"sum(amount)":300}]\n[{"integrity_check":"ok"}]\n').encode()
CITY = b'city: 0 changes, 0 inserts, 0 deletes, 2 unchanged\r\n'


@dataclass(frozen=True)
class Case:
    app: str
    args: tuple
    stdout: bytes
    inputs: tuple = ()
    dest: str = ''
    stderr: bytes = b''
    code: int = 0
    stdin: bytes = b''


CASES = {
    'memory': Case(SQL, ('-batch', ':memory:', MEMORY), '3.55.0|5050|සිංහල\n'.encode()),
    'create': Case(SQL, ('-batch', 'db.sqlite', CREATE), b'delete\n3|500\nok\n', dest='ledger'),
    'failure': Case(SQL, ('-batch', '-bail', 'db.sqlite',
                          'CREATE TABLE t(x UNIQUE); INSERT INTO t VALUES(1),(1);'), b'',
                    dest='reject', code=1,
                    stderr=b'Error in 4th command line argument: UNIQUE constraint failed: t.x\r\n'),
    'query': Case(SQL, ('-batch', '-readonly', '-json', 'source.db', QUERY), ROWS, ('ledger',)),
    'csv': Case(SQL, ('-batch', '-readonly', 'source.db'), b'id,amount\r\n1,125\r\n2,75\r\n3,300\r\n',
                ('ledger',), stdin=b'.mode csv\n.headers on\nSELECT id,amount FROM sale ORDER BY id;\n'),
    'copy': Case(SQL, ('-batch', '-readonly', 'source.db', '.backup db.sqlite'),
                 b'', ('ledger',), 'backup'),
    'identical': Case(DIFF, ('--summary', 'source.db', 'other.db'),
                      CITY+b'sale: 0 changes, 0 inserts, 0 deletes, 3 unchanged\r\n', ('ledger', 'backup')),
    'restore': Case(SQL, ('-batch', 'db.sqlite', '.restore source.db', UPDATE),
                    b'3|510\nok\n', ('backup',), 'edited'),
    'changed': Case(DIFF, ('--summary', 'source.db', 'other.db'),
                    CITY+b'sale: 1 changes, 1 inserts, 1 deletes, 1 unchanged\r\n', ('ledger', 'edited')),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unpack(archive, root):
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha3_256').hexdigest() != ARCHIVE:
            raise ValueError('SQLite tools archive checksum')
        stream.seek(0)
        with ZipFile(stream) as package:
            for name, sha in TOOLS.items():
                blob = package.read(name)
                if digest(blob) != sha:
                    raise ValueError(name)
                with (root/name).open('xb') as f:
                    f.write(blob)


def inputs(case):
    return zip(('source.db', 'other.db')[:len(case.inputs)], case.inputs, strict=True)


def options(case, direct=False):
    opts = ['-cli', '-b', '16777216', '-swap', 'private']
    if case.inputs or case.dest:
        opts += ['-workdir', 'work']
    for name, directory in inputs(case):
        opts += ['-input-file', 'work/'+name, directory+'/db.sqlite']
    if case.dest:
        opts += ['-output-dir', case.dest, '-output-file', 'work/db.sqlite', 'db.sqlite',
                 '-output-file', 'work/db.sqlite-journal', 'journal']
    if case.stdin:
        opts += ['-stdin']
    if not direct:
        opts += ['-stdio']
    return opts+['-argv', case.app, *case.args]


def receipt():
    return dict(source=os.environ.get('GITHUB_SHA'), archive=ARCHIVE, tools=TOOLS, databases=DATABASES,
                cases={label: dict(exit=c.code, out=digest(c.stdout), err=digest(c.stderr), stdin=digest(c.stdin))
                       for label, c in CASES.items()})


def compare(root, native):
    if native:
        if os.name != 'nt' or platform.machine().lower() != 'amd64':
            raise ValueError('Windows x64 control required')
    else:
        from compact_windows_w20_rg import build
        build(root/'scale')
    for label, case in CASES.items():
        work = root
        if native:
            # A failed native statement may leave the earlier committed schema
            # on disk. Isolate it from the next case. Ryzova discards the job.
            work = root/(case.dest or label)
            work.mkdir()
            for name, directory in inputs(case):
                (work/name).write_bytes((root/directory/'db.sqlite').read_bytes())
            cmd = [root/case.app, *case.args]
        else:
            cmd = [root/'scale', *options(case)]
        p = subprocess.run(cmd, cwd=work, input=case.stdin, capture_output=True, timeout=150)
        if (p.returncode, p.stdout, p.stderr) != (case.code, case.stdout, case.stderr):
            raise ValueError(label, p.returncode, p.stdout[:512], p.stderr[:1024])
        if not native and ((root/'private').exists() or (root/'reject').exists()):
            raise ValueError(label+' leaked scratch or failed transaction')
        if case.dest and not case.code:
            directory = root/case.dest
            names = {'db.sqlite'}
            if native:
                names.update(name for name, _ in inputs(case))
            if {p.name for p in directory.iterdir()} != names:
                raise ValueError(label+' unexpected sidecar')
            if digest((directory/'db.sqlite').read_bytes()) != DATABASES[case.dest]:
                raise ValueError(label+' database bytes')
    for directory, sha in DATABASES.items():
        if digest((root/directory/'db.sqlite').read_bytes()) != sha:
            raise ValueError(directory+' modified')
    for name, sha in TOOLS.items():
        if digest((root/name).read_bytes()) != sha:
            raise ValueError(name+' modified')
    return receipt()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--windows', action='store_true')
    parser.add_argument('--reference', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        unpack(args.archive, root)
        record = compare(root, args.windows)
        if args.reference and record != json.loads(args.reference.read_text()):
            raise ValueError('Windows receipt mismatch')
        print(json.dumps(record, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
