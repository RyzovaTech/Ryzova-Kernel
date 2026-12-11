# SPDX-License-Identifier: GPL-3.0-only
"""Compare a two-file BusyBox report on Linux and across Ryzova guest boots."""
import functools
import hashlib
import http.server
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading

from compact_windows_w6_native import session
from phase9_shell import DIGEST

SCRIPT = b"""set -e
cd "$1"
printf '%s\\n' "$2" >first
printf '%s\\n' "$3" >second
{ read -r a <first && read -r b <second && printf '%s %s\\n' "$a" "$b"; } |
    { read -r a b && printf 'sum=%s\\n' "$((a+b))"; } >report
"""
STATE = '/usr/glenda/compact-report'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_hash(log, path, expected):
    pattern = rb'(?m)^([0-9a-f]{64})[ \t]+' + re.escape(path.encode()) + rb'\r?$'
    if re.findall(pattern, log) != [expected.encode()]:
        raise ValueError(f'guest SHA-256 mismatch for {path}')


def main(image):
    out = Path('artifacts/phase3').resolve()
    binary = out / 'busybox'
    if digest(binary.read_bytes()) != DIGEST:
        raise ValueError('BusyBox SHA-256 mismatch')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    a, b = [str(int(head[i:i+4], 16)) for i in (0, 4)]
    script = out / 'busybox-report.sh'
    script.write_bytes(SCRIPT)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run([binary, 'ash', script, work, a, b], check=True, timeout=15)
        expected = (Path(work) / 'report').read_bytes()
        reference_files = {name: digest((Path(work) / name).read_bytes())
                           for name in ('first', 'second', 'report')}
        from q9_reference import measure
        native = measure('busybox-read', [binary, 'cat', 'report'], expected, cwd=work)
        (out/'q9-busybox-native.json').write_text(json.dumps(native))
        missing = subprocess.run([binary, 'cat', 'absent'], cwd=work,
                                 capture_output=True, timeout=15)
        if missing.returncode != 1 or missing.stdout or not missing.stderr:
            raise ValueError('unexpected native missing-file behavior')
    if expected != f'sum={int(a)+int(b)}\n'.encode():
        raise ValueError('incorrect Linux report')

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=out)
    commands = ["ip/ipconfig -d ether /net/ether0; webfs",
                f'mkdir {STATE} && echo REPORT_DIR_OK',
                f'hget http://10.0.2.2:8000/busybox > {STATE}/busybox; sha1sum -2 256 {STATE}/busybox',
                f'hget http://10.0.2.2:8000/busybox-report.sh >/tmp/report.sh; sha1sum -2 256 /tmp/report.sh',
                f'/amd64/bin/compact-linux -j -W {STATE}/snapshot -i /tmp/report.sh {STATE}/busybox ash /input /tmp {a} {b} && echo REPORT_CREATED',
                f'sha1sum -2 256 {STATE}/snapshot; echo sync >> /srv/hjfs.cmd; sleep 5']
    with http.server.ThreadingHTTPServer(('127.0.0.1', 8000), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            before = session(image, commands, out, 'busybox-report-write', 180,
                             required={1: 'REPORT_DIR_OK', 4: 'REPORT_CREATED'})
        finally:
            server.shutdown()
    check_hash(before, STATE+'/busybox', DIGEST)
    check_hash(before, '/tmp/report.sh', digest(SCRIPT))
    snapshots = re.findall(rb'(?m)^([0-9a-f]{64})\s+/usr/glenda/compact-report/snapshot\r?$', before)
    if len(snapshots) != 1:
        raise ValueError('missing snapshot digest')
    commands = [f'sha1sum -2 256 {STATE}/busybox {STATE}/snapshot',
                f'/amd64/bin/compact-linux -j -R {STATE}/snapshot {STATE}/busybox cat /tmp/report >/tmp/report-read && echo REPORT_READ',
                'sha1sum -2 256 /tmp/report-read']
    for name in ('first', 'second'):
        commands.append(f'/amd64/bin/compact-linux -j -R {STATE}/snapshot {STATE}/busybox cat /tmp/{name} >/tmp/q2-{name} && sha1sum -2 256 /tmp/q2-{name}')
    required = {1: 'REPORT_READ'}
    for command, marker in (
        (f'runner=/amd64/bin/compact-linux; state={STATE}; test -f $state/snapshot', 'Q2_READY'),
        ('! $runner -j $state/busybox cat /tmp/report >/tmp/q7-empty >[2]/tmp/q7-error', 'Q7_UNGRANTED'),
        ("test ! -s /tmp/q7-empty && grep -s '^COMPACT_LINUX_RESULT status=0 exited=1 exit=1 ' /tmp/q7-error && grep -s /tmp/report /tmp/q7-error", 'Q7_DENIAL'),
        ('echo invalid >/tmp/q7-invalid-snapshot', 'Q7_INVALID_SETUP'),
        ('! $runner -j -R /tmp/q7-invalid-snapshot $state/busybox cat /tmp/report >/tmp/q7-invalid-out >[2]/tmp/q7-invalid-err', 'Q7_INVALID_REJECTED'),
        ('test ! -s /tmp/q7-invalid-out && test -s /tmp/q7-invalid-err && test `{wc -c </tmp/q7-invalid-err} -le 512', 'Q7_INVALID_DIAGNOSTIC'),
        ('$runner -j -R $state/snapshot $state/busybox cat /tmp/report >/tmp/q7-restored && cmp /tmp/report-read /tmp/q7-restored', 'Q7_REGRANTED'),
        ('! $runner -j -R $state/snapshot $state/busybox cat /tmp/absent >/tmp/q2-empty >[2]/tmp/q2-error', 'Q2_REJECTED'),
        ('cat /tmp/q2-error && ! test -s /tmp/q2-empty', 'Q2_EMPTY'),
        ("grep -s '^COMPACT_LINUX_RESULT status=0 exited=1 exit=1 ' /tmp/q2-error", 'Q2_EXIT'),
        ("grep -s absent /tmp/q2-error", 'Q2_ABSENT'),
    ):
        required[len(commands)] = marker
        commands.append(f'{command} && echo {marker}')
    # Reuse the verified post-reboot report and the same running guest.
    labels = {}
    read = '$runner -j -R $state/snapshot $state/busybox cat /tmp/report >/tmp/q9-read && cmp /tmp/report-read /tmp/q9-read'
    for index in range(31):
        for profile, command in [('control', 'echo ok >/dev/null'), ('busybox-read', read)]:
            stage = len(commands)
            marker = f'Q9_OK_{stage}'
            labels[stage] = ('warmup-' if index == 0 else '') + profile
            required[stage] = marker
            commands.append(f'{command} && echo {marker}')
    samples = out / 'busybox-report-read-samples.jsonl'
    if samples.exists():
        raise RuntimeError('retain previous samples and use a clean evidence directory')
    after = session(image, commands, out, 'busybox-report-read', 150, required=required, trial_labels=labels)
    check_hash(after, STATE+'/busybox', DIGEST)
    check_hash(after, STATE+'/snapshot', snapshots[0].decode())
    check_hash(after, '/tmp/report-read', digest(expected))
    for name in ('first', 'second'):
        check_hash(after, '/tmp/q2-' + name, reference_files[name])
    receipt = dict(reference_file_sha256=reference_files, native_missing_exit=missing.returncode,
                   native_missing_stderr_sha256=digest(missing.stderr), source_commit=head, busybox_sha256=DIGEST, inputs=[a,b],
                   linux_report=expected.decode(), report_sha256=digest(expected),
                   snapshot_sha256=snapshots[0].decode(), reboot_verified=True)
    (out/'busybox-report.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print(json.dumps(receipt))
    summarize(samples, labels)


def summarize(samples, labels):
    import statistics
    rows = [json.loads(line) for line in samples.read_text().splitlines()]
    if [(r['stage'], r['profile']) for r in rows] != list(labels.items()) or not all(r['passed'] for r in rows):
        raise ValueError('invalid Q9 trial receipts')
    for profile in ('control', 'busybox-read'):
        trials = [r for r in rows if r['profile'] == profile]
        times = sorted(r['elapsed_ns'] for r in trials)
        if len(times) != 30 or times[0] <= 0:
            raise ValueError('incomplete warm trials')
        peak_cpu = max(r['cpu_seconds'] for r in trials)
        print(json.dumps(dict(profile=profile, count=len(times), median_ns=statistics.median(times),
                              p95_ns=times[28], range_ns=times[-1]-times[0], max_cpu_s=peak_cpu)))
        if profile == 'busybox-read' and (times[28] > 5_000_000_000 or peak_cpu > 8):
            raise ValueError('Q9 BusyBox read budget exceeded')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
