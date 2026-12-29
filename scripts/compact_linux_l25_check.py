# SPDX-License-Identifier: GPL-3.0-only
"""Verify L25 guest interruption, recovery on restart and a stopped data disk."""
import argparse
import json
from pathlib import Path
import re

from compact_linux_l25 import check_disk, check_output


def segments(text):
    if ('Ryzova Kernel' not in text or 'RYZOVA-L25' not in text or
            'geometry 37749248 512' not in text):
        raise ValueError('missing kernel or v5 disk identification')
    return text.split('rc /usr/glenda/l25/hub.rc ')[1:]


def scan(text, reference):
    if ('geometry 37749248 512' not in text or 'RYZOVA-L25' not in text or
            text.count('\nPROBE_OK\n') != 2 or text.count('status=0 exited=1 exit=0 ') != 2):
        raise ValueError('missing v5 volume tests')
    parts = text.split('/tmp/probe scan &&')
    if len(parts) != 2 or '\n'+reference['probe']+'\n' not in parts[1]:
        raise ValueError('wrong page sample')
    if not re.search(r'^COMPACT_VOLUME generation=\d+ barriers=0 storage=virtio-scsi waits=0 '
                     r'reads=65536 writes=0 hits=32 evictions=65520 cache_bytes=524288$',
                     parts[1], re.M):
        raise ValueError('incomplete page walk')


def terminal(cut, apps, reference):
    stopped, started = segments(cut), segments(apps)
    if len(stopped) != 1 or len(started) != 3:
        raise ValueError('expected interruption and three restart commands')
    jobs = []
    for cmd, part in zip(('cut 64', 'status', 'settle 64', 'brief 1'), stopped+started):
        failure = cmd == 'cut 64'
        if not part.startswith(cmd+(';' if failure else ' &&')) or (
                part.count('\nRUN_OK\n') != (0 if failure else 1)):
            raise ValueError('unexpected command or shell status')
        body = part.split('\n', 1)[1]
        stdout, sep, diagnostics = body.partition('COMPACT_LINUX_RESULT ')
        if not sep or not diagnostics.startswith('status=0 exited=1 exit=%d ' % (86 if failure else 0)):
            raise ValueError('missing or unexpected exit status')
        stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', diagnostics)}
        if cmd == 'brief 1':
            if (stdout != reference['linux'][cmd] or stats['writes'] or stats['barriers'] or
                    stats['forks'] or stats['generation'] != jobs[-1]['generation']):
                raise ValueError('incorrect or mutating client report')
        else:
            if (stats['forks'], stats['peak'], stats['arena_peak']) != (3, 4, 536870912):
                raise ValueError('four-writer profile required')
            if failure:
                if stdout != 'interrupted after first commit\n':
                    raise ValueError('unexpected interruption point')
            elif cmd == 'status':
                prefix = 'auto-recovered\nresumed pending batch\n'
                if not stdout.startswith(prefix) or not stats['writes']:
                    raise ValueError('missing automatic recovery')
                check_output(stdout[len(prefix):], 64, 128)
            else:
                check_output(stdout, 64, 512)
                if stats['generation'] <= jobs[-1]['generation'] or stats['writes'] != 1:
                    raise ValueError('expected only the request page on replay')
        if not failure and ('storage=virtio-scsi' not in diagnostics or
                            stats['cache_bytes'] != 524288 or stats['waits']):
            raise ValueError('wrong storage, cache or lease')
        jobs.append(dict(command=cmd, stdout=stdout, **stats))
    return jobs


def check(image, probe, cut, apps, reference):
    scan(probe.read_text(errors='replace'), reference)
    jobs = terminal(cut.read_text(errors='replace'), apps.read_text(errors='replace'), reference)
    report = check_disk(image, reference['invoices'])
    if jobs[-1]['generation'] != report['generation']:
        raise ValueError('stale disk or transcript')
    return dict(report, jobs=jobs, invoices=reference['invoices'], postings=512,
                identical_to_hosted=report['sha256'] == reference['disk']['sha256'],
                identical_to_linux=report['sha256'] == reference['linux_final'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('reference', 'image', 'probe', 'cut', 'apps'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.image, args.probe, args.cut, args.apps,
                           json.loads(args.reference.read_text())), indent=2))
