# SPDX-License-Identifier: GPL-3.0-only
"""Compare an OS-native jq run to the receipt from the common guest session."""
from q9_reference import measure
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

target = sys.argv[1]
record = json.loads(Path('guest.json').read_text())[target]
asset = record['asset']
with urlopen('https://github.com/jqlang/jq/releases/download/jq-1.8.1/' + asset, timeout=60) as remote:
    binary = remote.read(4 * 1024 * 1024)
assert hashlib.sha256(binary).hexdigest() == record['sha256']
path = Path(asset).resolve()
path.write_bytes(binary)
path.chmod(0o755)
for name, expected in record['cases'].items():
    Path('input.json').write_bytes(bytes.fromhex(expected['input_hex']))
    cmd = [path] + (['-b'] if target == 'windows' else [])
    result = subprocess.run([*cmd, '-c', '{count: (.items | length), sum: (.items | add)}', 'input.json'],
                            capture_output=True, timeout=30)
    assert result.returncode == expected['exit_code'], (name, result.returncode)
    for stream in ('stdout', 'stderr'):
        data = getattr(result, stream)
        assert hashlib.sha256(data).hexdigest() == expected[stream], (name, stream, data)
    print(target, name, result.returncode)
    if name == 'valid':
        timing = measure('jq-' + target, [*cmd, '-c', '{count: (.items | length), sum: (.items | add)}',
                                          'input.json'], result.stdout)

# Compare the same exported portable executable against its guest observation.
portable = json.loads(Path('portable.json').read_text())[target]
cli = Path('portable', target, 'app.exe' if target == 'windows' else 'app').resolve()
assert hashlib.sha256(cli.read_bytes()).hexdigest() == portable['binary_sha256']
cli.chmod(0o755)
result = subprocess.run([cli], capture_output=True, timeout=30)
assert result.returncode == portable['guest_exit'] and not result.stderr
assert hashlib.sha256(result.stdout).hexdigest() == portable['stdout_sha256']
if set(record['cases']) != {'valid', 'invalid'}:
    raise ValueError('incomplete jq workload matrix')
Path('qualified.json').write_text(json.dumps({
    'schema': 'ryzova-c8/v1', 'target': target,
    'portable_case': 'terminal-cli/v1', 'portable': portable,
    'upstream_version': 'jq-1.8.1', 'jq': record, 'q9_native': timing,
}, indent=2))
