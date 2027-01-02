# SPDX-License-Identifier: GPL-3.0-only
"""Check the L28 guest scan, drive-cache loss, fresh boot and offline database."""
import argparse
import json
from pathlib import Path
import re

from compact_linux_l28 import check_disk, check_output, recovery_prefix
from compact_linux_l28_store import PAGE, V8, inspect


def identify(text):
    if not all(token in text for token in ('Ryzova Kernel', 'RYZOVA-L28',
                                           'geometry 301992448 512', 'binding sd0 virtio')):
        raise ValueError('missing kernel or V8 drive identification')


def scan(text, reference):
    identify(text)
    parts = text.split('/usr/glenda/probe28 scan &&')
    if (len(parts) != 2 or text.count('\nPROBE_OK\n') != 2 or
            text.count('status=0 exited=1 exit=0 ') != 2 or
            not reference['probe'].startswith('pages 524288 sample ') or
            '\n'+reference['probe']+'\n' not in parts[1]):
        raise ValueError('missing V8 volume tests or incorrect sample')
    if not re.search(r'^COMPACT_VOLUME generation=\d+ barriers=0 storage=virtio-scsi waits=0 '
                     r'reads=262144 writes=0 hits=32 evictions=524272 cache_bytes=524288$',
                     parts[1], re.M):
        raise ValueError('incomplete page walk')


def loss(cut, cache, snapshot, reference):
    identify(cut)
    if ('rc /usr/glenda/l28/region.rc blackout 8\nwriters 32 busy 31 committed 16\nPOWER WINDOW OPEN\n' not in cut
            or 'QEMU killed -9' not in cut or 'COMPACT_LINUX_RESULT' in cut):
        raise ValueError('expected VM termination inside the second transaction')
    syncs = cache['sectors_per_sync']
    offsets = cache['discarded_offsets']
    if (cache['flush'] < 2 or cache['sectors_saved'] <= 0 or
            len(syncs) != cache['flush']+cache['fua'] or sum(syncs) != cache['sectors_saved']
            or cache['discarded_sectors'] != len(set(offsets)) or
            cache['discarded_bytes'] != len(offsets)*512 or cache['discarded_bytes'] < 32768):
        raise ValueError('missing flush or discarded sectors')
    if len(offsets) != cache['discarded_sectors'] or any(
            address % 512 or address < 2*V8.meta or address >= V8.size for address in offsets):
        raise ValueError('invalid discarded block address')
    slots = snapshot['slots']
    wal_slot = slots['trade.db-wal'][0]
    # The supervised fault also dirties one scratch page in the unused
    # slot. Its loss alone would not demonstrate discarded SQLite data.
    occupied = {slot for slot, _ in slots.values()}
    lost_wal = 0
    for address in offsets:
        block = (address-2*V8.meta)//PAGE
        slot, page = divmod(block % (4*V8.pages), V8.pages)
        if slot == wal_slot:
            lost_wal += 512
        elif slot in occupied or page:
            raise ValueError('unexpected dirty sector outside WAL and scratch')
    if lost_wal < PAGE:
        raise ValueError('no discarded WAL page')
    files = snapshot['files']
    if (set(files) != {'trade.db', 'trade.db-wal', 'trade.db.pending'} or
            tuple(files['trade.db']) != (2**34, reference['initial']) or
            files['trade.db-wal'][0] <= 32 or
            tuple(files['trade.db.pending']) != tuple(reference['interrupted']['trade.db.pending'])):
        raise ValueError('incorrect durable prefix')


def terminal(text, command, tasks):
    identify(text)
    parts = text.split('rc /usr/glenda/l28/region.rc ')
    if (len(parts) != 2 or not parts[1].startswith(command+' &&') or
            parts[1].count('\nRUN_OK\n') != 1):
        raise ValueError('expected one successful command')
    stdout, sep, diag = parts[1].split('\n', 1)[1].partition('COMPACT_LINUX_RESULT ')
    if not sep or not diag.startswith('status=0 exited=1 exit=0 ') or 'storage=virtio-scsi' not in diag:
        raise ValueError('missing successful native job')
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', diag)}
    expected = dict(forks=tasks-1, peak=tasks, arena_peak=tasks*33554432, span=33554432,
                    waits=0, cache_bytes=524288)
    if any(stats.get(k) != v for k, v in expected.items()) or not stats.get('writes'):
        raise ValueError('incorrect native task or resource profile')
    return dict(command=command, stdout=stdout, **stats)


def writers(text):
    result = terminal(text, 'settle 8', 32)
    check_output(result['stdout'], 8)
    return result


def restart(text, reference):
    result = terminal(text, 'start 1', 1)
    brief = reference['linux']['brief 1']
    if not brief or result['stdout'] != recovery_prefix()+brief:
        raise ValueError('missing recovery or incorrect client brief')
    return result


def check(image, probe, cut, cache, snapshot, apps, reference, sales):
    scan(probe, reference)
    loss(cut, cache, snapshot, reference)
    job = restart(apps, reference)
    settlement = writers(sales)
    report = check_disk(image, reference['invoices'])
    if not snapshot['generation'] < job['generation'] == report['generation']:
        raise ValueError('stale disk or transcript')
    return dict(report, job=job, settlement=settlement, invoices=reference['invoices'], postings=512,
                identical_to_hosted=report['sha256'] == reference['disk']['sha256'],
                identical_to_linux=report['sha256'] == reference['linux_final'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--verify', nargs=7, type=Path,
                        metavar=('PROBE', 'CUT', 'CACHE', 'SNAPSHOT', 'APPS', 'REFERENCE', 'SALES'))
    args = parser.parse_args()
    if args.verify:
        result = check(args.image, *(p.read_text(errors='replace') if i in (0, 1, 4, 6)
                                    else json.loads(p.read_text())
                                    for i, p in enumerate(args.verify)))
    else:
        generation, files = inspect(args.image)
        result = dict(generation=generation, files=files)
    print(json.dumps(result, indent=2))
