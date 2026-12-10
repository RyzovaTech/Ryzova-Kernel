# SPDX-License-Identifier: GPL-3.0-only
"""Measure five process-cold boots of a stopped, standalone qcow2 guest."""
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

from compact_windows_w6_native import session


def main(image, out):
    image = image.resolve(strict=True)
    out.mkdir(parents=True, exist_ok=False)
    with image.open('rb') as source:
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    times = []
    for index in range(5):
        label = f'q9-boot-{index}'
        record = dict(image_sha256=digest, revision=revision, trial=index, passed=False)
        try:
            with tempfile.TemporaryDirectory() as temp:
                overlay = Path(temp) / 'trial.qcow2'
                subprocess.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2',
                                '-b', str(image), str(overlay)], check=True)
                session(overlay, ['echo Q9_READY'], out, label, 180,
                        required={0: 'Q9_READY'}, boot_sample=record)
                elapsed = record['prompt_ns'] - record['launch_ns']
                record['elapsed_ns'] = elapsed
                record['passed'] = 0 < elapsed <= 120_000_000_000
                times.append(elapsed)
        except Exception as error:
            record['error'] = str(error)
        finally:
            (out / (label + '.json')).write_text(json.dumps(record) + '\n')
    if len(times) != 5:
        raise SystemExit('Incomplete boots. Inspect individual records.')
    print(json.dumps(dict(median_ns=statistics.median(times), p95_ns=max(times),
                          range_ns=max(times)-min(times))))
    if min(times) <= 0 or max(times) > 120_000_000_000:
        raise SystemExit('Cold boot budget missed')


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))
