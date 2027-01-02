# SPDX-License-Identifier: GPL-3.0-only
"""Check the L26 guest scan, drive-cache loss, fresh boot and offline database."""
import argparse
import json
from pathlib import Path
import re

from compact_linux_l26 import check_disk, check_output
from compact_linux_l26_store import inspect


def identify(text):
    if not all(token in text for token in ('Ryzova Kernel', 'RYZOVA-L26',
                                           'geometry 75498496 512', 'binding sd0 virtio')):
        raise ValueError('missing kernel or V6 drive identification')


def scan(text, reference):
    identify(text)
    parts = text.split('/tmp/probe scan &&')
    if (len(parts) != 2 or text.count('\nPROBE_OK\n') != 2 or
            text.count('status=0 exited=1 exit=0 ') != 2 or
            not reference['probe'].startswith('pages 131072 sample ') or
            '\n'+reference['probe']+'\n' not in parts[1]):
        raise ValueError('missing V6 volume tests or incorrect sample')
    if not re.search(r'^COMPACT_VOLUME generation=\d+ barriers=0 storage=virtio-scsi waits=0 '
                     r'reads=131072 writes=0 hits=32 evictions=131056 cache_bytes=524288$',
                     parts[1], re.M):
        raise ValueError('incomplete page walk')


def loss(cut, cache, snapshot, reference):
    identify(cut)
    if ('rc /usr/glenda/l26/branch.rc blackout 16\nPOWER WINDOW OPEN\n' not in cut
            or 'QEMU killed -9' not in cut or 'COMPACT_LINUX_RESULT' in cut):
        raise ValueError('expected VM termination inside the second transaction')
    syncs = cache['sectors_per_sync']
    offsets = cache['discarded_offsets']
    if (cache['flush'] < 2 or cache['sectors_saved'] <= 0 or
            len(syncs) != cache['flush']+cache['fua'] or sum(syncs) != cache['sectors_saved']
            or cache['discarded_sectors'] != len(set(offsets)) or
            cache['discarded_bytes'] != len(offsets)*512 or cache['discarded_bytes'] < 32768):
        raise ValueError('missing flush or discarded sectors')
    files = snapshot['files']
    if (set(files) != {'trade.db', 'trade.db-wal', 'trade.db.pending'} or
            tuple(files['trade.db']) != (2**32, reference['initial']) or
            files['trade.db-wal'][0] <= 32 or
            tuple(files['trade.db.pending']) != tuple(reference['interrupted']['trade.db.pending'])):
        raise ValueError('incorrect durable prefix')


def restart(text, reference):
    identify(text)
    parts = text.split('rc /usr/glenda/l26/branch.rc ')
    if (len(parts) != 2 or not parts[1].startswith('start 1 &&') or
            parts[1].count('\nRUN_OK\n') != 1):
        raise ValueError('expected one successful start')
    stdout, sep, diag = parts[1].split('\n', 1)[1].partition('COMPACT_LINUX_RESULT ')
    if not sep or not diag.startswith('status=0 exited=1 exit=0 ') or 'storage=virtio-scsi' not in diag:
        raise ValueError('missing successful native job')
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', diag)}
    expected = dict(forks=7, peak=8, arena_peak=536870912, span=67108864,
                    waits=0, cache_bytes=524288)
    if any(stats.get(k) != v for k, v in expected.items()) or not stats.get('writes'):
        raise ValueError('expected eight writers with bounded resources')
    prefix = 'auto-recovered\nresumed pending batch\n'
    brief = reference['linux']['brief 1']
    if not stdout.startswith(prefix) or not brief or not stdout.endswith(brief):
        raise ValueError('missing recovery or incorrect client brief')
    check_output(stdout[len(prefix):-len(brief)], 16, 32)
    return dict(command='start 1', stdout=stdout, **stats)


def check(image, probe, cut, cache, snapshot, apps, reference):
    scan(probe, reference)
    loss(cut, cache, snapshot, reference)
    job = restart(apps, reference)
    report = check_disk(image, reference['invoices'])
    if not snapshot['generation'] < job['generation'] == report['generation']:
        raise ValueError('stale disk or transcript')
    return dict(report, job=job, invoices=reference['invoices'], postings=512,
                identical_to_hosted=report['sha256'] == reference['disk']['sha256'],
                identical_to_linux=report['sha256'] == reference['linux_final'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--verify', nargs=6, type=Path,
                        metavar=('PROBE', 'CUT', 'CACHE', 'SNAPSHOT', 'APPS', 'REFERENCE'))
    args = parser.parse_args()
    if args.verify:
        result = check(args.image, *(p.read_text(errors='replace') if i in (0, 1, 4)
                                    else json.loads(p.read_text())
                                    for i, p in enumerate(args.verify)))
    else:
        generation, files = inspect(args.image)
        result = dict(generation=generation, files=files)
    print(json.dumps(result, indent=2))
