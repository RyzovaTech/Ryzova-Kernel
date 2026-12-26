# SPDX-License-Identifier: GPL-3.0-only
"""Load the granted zlib extension before zipfile selects a decoder."""
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("zlib", "/lib/zlib.so")
zlib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zlib)
sys.modules["zlib"] = zlib

from install import install

print("zlib", zlib.ZLIB_RUNTIME_VERSION)
print("installed", *install(Path("/wheels/lock.txt"), Path("/store/site"), "report-db==1.0"))
