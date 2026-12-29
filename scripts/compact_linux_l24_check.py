# SPDX-License-Identifier: GPL-3.0-only
"""Verify a stopped L24 disk plus a three-command native terminal transcript."""
import argparse
import json
from pathlib import Path
import re

from compact_linux_l24 import check_disk, check_output


def terminal(log, reference):
    segments = log.split('rc /usr/glenda/l24/firm.rc ')[1:]
    if len(segments) != 3:
        raise ValueError('expected settlement, replay and portfolio')
    jobs = []
    for index, (cmd, segment) in enumerate(zip(('settle 64', 'settle 64', 'portfolio'), segments)):
        if not segment.startswith(cmd+' &&') or segment.count('\nRUN_OK\n') != 1:
            raise ValueError('wrong command or exit')
        result = re.search(r'^COMPACT_LINUX_RESULT status=0 exited=1 exit=0 .+$', segment, re.M)
        processes = re.search(r'^COMPACT_JOBS_STATS .+$', segment, re.M)
        volume = re.search(r'^COMPACT_VOLUME .+ storage=virtio-scsi .+$', segment, re.M)
        if not result or not processes or not volume:
            raise ValueError('missing job or disk diagnostics')
        stdout = segment.split('\n', 1)[1].split('COMPACT_LINUX_RESULT ', 1)[0]
        if index < 2:
            check_output(stdout, 64, index == 1)
        elif stdout != reference['linux'][2]:
            raise ValueError('portfolio differs from Linux')
        stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', result[0]+' '+processes[0]+' '+volume[0])}
        if stats['cache_bytes'] != 524288 or stats['waits']:
            raise ValueError('wrong cache or lease')
        if index < 2 and (stats['forks'], stats['peak'], stats['pipebytes']) != (1, 2, 10):
            raise ValueError('missing second writer or notifications')
        if bool(stats['writes']) != (index == 0) or bool(stats['barriers']) != (index < 2):
            raise ValueError('unexpected write or sync activity')
        if index == 1 and stats['generation'] <= jobs[0]['generation']:
            raise ValueError('expected a new lease generation')
        if index == 2 and (stats['forks'] or stats['generation'] != jobs[1]['generation']):
            raise ValueError('portfolio changed volume')
        jobs.append(dict(command=cmd, stdout=stdout, **stats))
    return jobs


def check(image, log, reference):
    jobs = terminal(log.read_text(errors='replace'), reference)
    report = check_disk(image, reference['invoices'])
    if jobs[-1]['generation'] != report['generation']:
        raise ValueError('stale volume or log')
    return dict(report, jobs=jobs, invoices=reference['invoices'], postings=512,
                identical_to_hosted=report['sha256'] == reference['disk']['sha256'],
                identical_to_linux=report['sha256'] == reference['linux_final'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.image, args.log, json.loads(args.reference.read_text())), indent=2))
