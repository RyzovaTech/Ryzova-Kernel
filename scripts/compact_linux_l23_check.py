# SPDX-License-Identifier: GPL-3.0-only
"""Verify a stopped Ryzova test disk and optional terminal log against L23 results."""
import argparse
import json
from pathlib import Path
import re
import tempfile

from compact_linux_l23 import ORDERS, RECEIPTS, validate
from compact_linux_l23_store import inspect


def terminal(log, workload):
    """Require each job once, in order, including the duplicate dispatch."""
    segments = log.split('rc /usr/glenda/l23/office.rc ')[1:]
    if len(segments) != 6:
        raise ValueError('expected six commands')
    results = []
    for segment, job in zip(segments, workload['jobs'][:6]):
        command = ' '.join(job['command'])
        if (not segment.startswith(command+' &&') or '\n'+job['stdout'] not in segment or
                '\nRUN_OK\n' not in segment or 'status=0 exited=1 exit=0 ' not in segment):
            raise ValueError(command+' differs from Linux')
        line = re.search(r'^COMPACT_VOLUME .+$', segment, re.M)
        if not line or 'storage=virtio-scsi' not in line[0]:
            raise ValueError('missing native volume counters')
        stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', segment)}
        if (stats['cache_bytes'] != 524288 or stats['peak'] != job['peak'] or
                stats['forks'] != job['forks'] or stats['pipebytes'] != job['pipebytes']):
            raise ValueError('wrong process or cache profile')
        if job['command'][0] == 'dispatch':
            if not stats['hits'] or stats['writes'] != job['writes']:
                raise ValueError('unexpected dispatch I/O')
        elif stats['writes'] or stats['barriers']:
            raise ValueError('unexpected report write')
        results.append(dict(command=command, **{k: stats[k] for k in
                       ('steps', 'peak_pages', 'peak', 'pipebytes', 'barriers', 'reads',
                        'writes', 'hits', 'evictions', 'generation')}))
    if results[-1]['reads'] < 2048 or results[-2]['reads'] >= results[-1]['reads']:
        raise ValueError('expected the covering index to save reads')
    return results


def check(image, workload, log=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'trade.db'
        generation, files = inspect(image, path)
        length, sha = files['trade.db']
        if length != workload['mib']*1048576 or sha != workload['final']:
            raise ValueError('wrong database size or digest')
        validate(path, ORDERS+RECEIPTS, workload['invoices'])
    report = dict(mib=workload['mib'], invoices=workload['invoices'], generation=generation,
                  sha256=sha, integrity_check='ok', entries=len(ORDERS+RECEIPTS))
    if log:
        report['jobs'] = terminal(log.read_text(errors='replace'), workload)
        if report['jobs'][-1]['generation'] != generation:
            raise ValueError('stale disk or log')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('--mib', type=int, choices=(256, 512), required=True)
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()
    results = json.loads(args.results.read_text())
    workload, = [w for w in results['workloads'] if w['mib'] == args.mib]
    print(json.dumps(check(args.image, workload, args.log), indent=2))
