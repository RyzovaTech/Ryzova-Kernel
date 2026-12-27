# SPDX-License-Identifier: GPL-3.0-only
"""Sparse fork, BusyBox exec and transactional SQLite reporting."""
import importlib.util
import os
import sys

site, libs, busybox, path, mode = sys.argv[1:]
sys.path.insert(0, site)
from report_db import summary


def native(name):
    spec = importlib.util.spec_from_file_location(name, libs + "/" + name + ".so")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules[name] = module
    return module


def fork_test():
    mmap = native("mmap")
    with mmap.mmap(-1, 448 * 1024 * 1024, flags=mmap.MAP_PRIVATE) as buf:
        buf[0], buf[-1] = 19, 23
        pid = os.fork()
        if not pid:
            if buf[0] + buf[-1] != 42 or buf[4096]:
                os._exit(7)
            buf[0], buf[4096] = 9, 41
            os.execv(busybox, ["busybox", "echo", "child exec OK"])
            os._exit(8)
        if os.waitpid(pid, 0) != (pid, 0) or (buf[0], buf[4096], buf[-1]) != (19, 0, 23):
            raise RuntimeError("fork isolation")
    print("private mapping 448 MiB OK")


if mode == "create":
    fork_test()
native("_sqlite3")
import sqlite3

db = sqlite3.connect(":memory:")
if mode == "create":
    with db:
        db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER NOT NULL)")
        db.executemany("INSERT INTO orders VALUES (?, ?)", ((i, 3 * i) for i in range(1, 129)))
    db.execute("DELETE FROM orders WHERE id > 64")
    db.rollback()
    with open(path, "xb") as stream:
        stream.write(db.serialize())
elif mode == "reload":
    with open(path, "rb") as stream:
        db.deserialize(stream.read())
else:
    raise ValueError(mode)
if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
    raise RuntimeError("integrity")
count, total = db.execute("SELECT count(*), sum(amount) FROM orders").fetchone()
if (count, total) != (128, 24768):
    raise RuntimeError("transaction")
print("SQLite", sqlite3.sqlite_version, mode, count, summary(total))
db.close()
