# SPDX-License-Identifier: GPL-3.0-only
"""Exercise interpreter startup, imports, argv and a private file round trip."""
import json
from pathlib import Path
import sys
import tempfile

from tos1_l13_calc import fib

print(sys.implementation.name, sys.version.split()[0])
data = {"fib": fib(int(sys.argv[1])), "sum": sum(x*x for x in range(101)),
        "unicode": "ලංකා", "ratio": 1.25}
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "report.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    result = json.loads(path.read_text(encoding="utf-8"))
    assert result == data
    print(json.dumps(result, sort_keys=True))
assert not Path(directory).exists()
print("cleanup ok")
