# SPDX-License-Identifier: GPL-3.0-only
"""OS-native process wall time. Guest timings additionally include serial and validation."""
import hashlib
import json
import platform
import statistics
import subprocess
import time


def measure(profile, argv, expected, *, cwd=None, env=None):
    rows = []
    host = platform.platform()
    sha = hashlib.sha256(argv[0].read_bytes()).hexdigest()
    for i in range(31):
        start = time.perf_counter_ns()
        try:
            result = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=30)
        except Exception as exc:
            print(json.dumps(dict(profile=profile, iteration=i, error=str(exc))), flush=True)
            raise
        elapsed = time.perf_counter_ns() - start
        row = dict(profile=profile, host=host, executable_sha256=sha, iteration=i,
                   warmup=i == 0, elapsed_ns=elapsed, exit_code=result.returncode,
                   stdout_hex=result.stdout.hex(), stderr_hex=result.stderr.hex())
        print(json.dumps(row), flush=True)
        if result.returncode or result.stdout != expected or result.stderr:
            raise ValueError(f'{profile} native output mismatch at iteration {i}')
        rows.append(row)
    times = sorted(r['elapsed_ns'] for r in rows[1:])
    summary = dict(profile=profile, median_ns=statistics.median(times), p95_ns=times[28],
                   range_ns=times[-1]-times[0], count=len(times))
    print(json.dumps(summary), flush=True)
    return dict(samples=rows, summary=summary)
