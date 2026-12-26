# SPDX-License-Identifier: GPL-3.0-only
"""Alternate two runners on the same L13 ELF, library, demo and 16 MiB span."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess as sp
import time

from compact_linux_l13 import LIMIT, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('l13', type=Path, help='completed L13 driver output')
    parser.add_argument('l14', type=Path, help='completed L14 driver output')
    args = parser.parse_args()
    old, new = args.l13.resolve(), args.l14.resolve()
    exe = old / 'python'
    results = {'--large': [], '--app': []}
    expected = None
    for i in range(6):
        order = [(old, '--large'), (new, '--app')]
        if i % 2:
            order.reverse()
        for directory, mode in order:
            start = time.perf_counter()
            run = sp.run([directory / 'runner', '-r', mode, str(LIMIT), '-B', '50331648',
                          '-M', 'r:/py=' + str(old / 'py'), exe, '-B',
                          '/py/tos1_l13_demo.py', '100'], capture_output=True, timeout=120)
            elapsed = time.perf_counter() - start
            if expected is None:
                expected = run.stdout
            if (run.returncode or run.stdout != expected or b'cleanup ok\n' not in run.stdout
                    or b'status=0 exited=1 exit=0' not in run.stderr
                    or b'arena_peak=16777216 ' not in run.stderr):
                raise RuntimeError((run.stderr, run.stdout))
            if i:  # Exclude the warm-up pair.
                results[mode].append(round(elapsed, 6))
    medians = {mode: statistics.median(times) for mode, times in results.items()}
    print(json.dumps(dict(elf_sha256=digest(exe), seconds=results, medians=medians,
                          elapsed_reduction_pct=round(100*(1-medians['--app']/medians['--large']), 2)),
                     indent=2))


if __name__ == '__main__':
    main()
