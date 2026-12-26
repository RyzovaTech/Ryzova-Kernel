# SPDX-License-Identifier: GPL-3.0-only
"""Process release records, recycle scratch memory and pipe a summary to tr."""
import csv
from datetime import date
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading

from packaging.version import Version


def worker(batch, results):
    records = list(csv.reader(batch))
    latest = max(Version(row[0]) for row in records)
    results.put((str(latest), sum(int(row[1]) for row in records)))


def main():
    rows = [f"{version},{i}" for i in range(1, 33)
            for version in ("1.0rc2", "1.0rc11", "1.0", "2.0rc1")]
    results = queue.Queue()
    tasks = [threading.Thread(target=worker, args=(rows[start:start+48], results))
             for start in range(0, len(rows), 48)]
    for task in tasks:
        task.start()
    for task in tasks:
        task.join()
    report = sorted(results.get_nowait() for task in tasks)
    if report != [("2.0rc1", 312), ("2.0rc1", 888), ("2.0rc1", 912)]:
        raise RuntimeError(report)
    print("CPython", sys.version.split()[0], "workers", len(tasks), "rows", len(rows))
    print("release", max(map(Version, ["1.0rc2", "1.0rc11"])), "totals",
          *(total for version, total in report))
    for cycle in range(2):
        data = bytearray(20 * 1024 * 1024)
        if any(data[i] for i in range(0, len(data), 4096)) or data[-1]:
            raise RuntimeError("dirty allocation")
        for offset in range(0, len(data), 4096):
            data[offset] = 5
        data[-1] = 9
        print("buffer", cycle, len(data), data[0] + data[-1])
        del data
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.json"
        path.write_text(json.dumps(dict(date=str(date(2024, 2, 29)), batches=report)),
                        encoding="utf-8")
        saved = json.loads(path.read_text(encoding="utf-8"))
    summary = "release %s %s total %d\n" % (
        saved["batches"][0][0], saved["date"], sum(row[1] for row in saved["batches"]))
    if len(sys.argv) == 2:
        child = subprocess.run([sys.argv[1], "tr", "a-z", "A-Z"], input=summary.encode(),
                               stdout=subprocess.PIPE, check=True)
        if child.stdout != summary.upper().encode():
            raise RuntimeError(child.stdout)
        print(child.stdout.decode(), end="")
    else:
        print(summary, end="")


if __name__ == "__main__":
    main()
