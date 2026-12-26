# SPDX-License-Identifier: GPL-3.0-only
"""Import an orders CSV or report on an existing private SQLite database."""
import argparse
import csv
import importlib.util
import os
from pathlib import Path
import sys


def extension(directory, name):
    spec = importlib.util.spec_from_file_location(name, directory / (name + ".so"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules[name] = module
    return module


def snapshot(directory, busybox):
    mmap = extension(directory, "mmap")
    with mmap.mmap(-1, 896 * 1024 * 1024, flags=mmap.MAP_PRIVATE) as buf:
        pages = range(0, 32 * 1024 * 1024, 4096)
        for i in pages:
            buf[i] = 31
        buf[-1] = 11
        pid = os.fork()
        if not pid:
            if buf[-1] != 11 or sum(buf[i] for i in pages) != 31 * len(pages):
                os._exit(7)
            buf[0], buf[-1] = 60, 62
            os.execv(busybox, ["busybox", "echo", "child exec OK"])
            os._exit(8)
        if os.waitpid(pid, 0) != (pid, 0) or (buf[0], buf[-1]) != (31, 11):
            raise RuntimeError("private mapping changed")
    print("896 MiB snapshot OK")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site")
    parser.add_argument("libs", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--import-csv", type=Path)
    parser.add_argument("--fork-check")
    args = parser.parse_args()
    sys.path.insert(0, args.site)
    from report_db import summary
    if args.fork_check:
        snapshot(args.libs, args.fork_check)
    array = extension(args.libs, "array")
    extension(args.libs, "_sqlite3")
    import sqlite3

    # This test requires an exclusive directory. The native mount has no
    # POSIX advisory locks or fsync. Never open an existing file for write.
    mode = "ro"
    if args.import_csv:
        with args.import_csv.open(newline="", encoding="utf-8") as data:
            rows = [(int(i), int(amount)) for i, amount in csv.reader(data)]
        with args.database.open("xb"):
            pass
        mode = "rw"
    uri = args.database.as_uri() + "?mode=" + mode + "&vfs=unix-none"
    db = sqlite3.connect(uri, uri=True)
    try:
        if args.import_csv:
            if db.execute("PRAGMA journal_mode=MEMORY").fetchone() != ("memory",):
                raise RuntimeError("journal mode")
            db.execute("PRAGMA synchronous=OFF")
            db.execute("BEGIN")
            with db:
                db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER NOT NULL)")
                db.executemany("INSERT INTO orders VALUES (?, ?)", rows)
            db.execute("DELETE FROM orders")
            db.rollback()
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("integrity")
        values = array.array("q", (r[0] for r in db.execute("SELECT amount FROM orders ORDER BY id")))
        count, total = db.execute("SELECT count(*), coalesce(sum(amount), 0) FROM orders").fetchone()
        if count != len(values) or total != sum(values):
            raise RuntimeError("aggregate")
        if args.import_csv and (count != len(rows) or total != sum(row[1] for row in rows)):
            raise RuntimeError("import")
        print("SQLite", sqlite3.sqlite_version, mode, count, summary(total))
    finally:
        db.close()


if __name__ == "__main__":
    run()
