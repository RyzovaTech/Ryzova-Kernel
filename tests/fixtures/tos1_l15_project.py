# SPDX-License-Identifier: GPL-3.0-only
"""Import a freshly installed dependency and a granted Linux C extension."""
import importlib.util
import sys

sys.path.insert(0, sys.argv[1])
from release_report import summary

spec = importlib.util.spec_from_file_location("_l15", sys.argv[2])
metrics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metrics)
dense = sys.argv[3] == "dense"
value = metrics.measure(dense)
if value != (3668006 if dense else 12881):
    raise RuntimeError("bad page checksum")
print("CPython", sys.version.split()[0], metrics.__name__, sys.argv[3])
print(summary(value))
