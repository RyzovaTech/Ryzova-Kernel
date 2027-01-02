# SPDX-License-Identifier: GPL-3.0-only
"""Use the M33 Reader and its independent checkpoint encoder via Core."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
import compact_macos_m33_check as ref
from test_tos1_m30_appkit import Desk


def inputs(work):
    contents = work/'Reader33.app/Contents'
    (contents/'MacOS').mkdir(parents=True)
    (contents/'Info.plist').write_bytes(ref.INFO)
    (contents/'MacOS/Reader').write_bytes(ref.reader(Desk))
    yield 'Reader33.app'
    catalog = ref.CATALOG.replace(b'/tmp/', b'./')
    bad = catalog + b'app\tlk.invalid\tInvalid\t-\t-\tisland33\n'
    for name, data in [('island33',ref.BODY), ('apps24',catalog), ('bad24',bad),
                       ('keys24',ref.KEYS), ('expected24.state',ref.checkpoint(catalog))]:
        (work/name).write_bytes(data)
        yield name
