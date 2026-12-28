# SPDX-License-Identifier: GPL-3.0-only
"""Qualify installed native Git and the Universal Terminal in one offline guest."""
from pathlib import Path
import sys

from compact_windows_w6_native import session


def main(image):
    out = Path('artifacts/phase3').resolve()
    stages = [
        (". /rc/lib/ryz-env; cd /tmp && ryz start", 'SESSION'),
        ("ryz git init -b front s2-origin && cd s2-origin", 'INIT'),
        ("echo 'int main(void){return 0;}' >main.c && echo 'ryz run' >test.rc && ryz git add main.c test.rc && ryz git commit -m baseline main.c test.rc", 'BASE'),
        ("cd /tmp && ryz git clone -b front /tmp/s2-origin s2-work && cd s2-work && cmp main.c ../s2-origin/main.c && cmp .git/refs/heads/front ../s2-origin/.git/refs/heads/front", 'CLONE'),
        ("ryz build && ryz test && cp .git/refs/heads/front /tmp/s2-parent", 'CLEAN'),
        ("echo 'int main(void){return 7;}' >main.c && ryz build && ! ryz test", 'FAIL'),
        ("echo 'int main(void){int result=0;return result;}' >main.c && ryz build && ryz test && ryz git commit -m fixed main.c", 'FIX'),
        ("! cmp .git/refs/heads/front /tmp/s2-parent && cmp ../s2-origin/.git/refs/heads/front /tmp/s2-parent && cat .git/refs/heads/front && sha1sum -2 256 main.c build/native/app", 'COMMIT'),
        ("tar cf /tmp/s2.tar main.c test.rc build/native/app && mkdir /tmp/s2-unpack && cd /tmp/s2-unpack && tar xf /tmp/s2.tar && ryz test && ryz build && ryz test && ryz stop", 'PACKAGE'),
        ("cd /tmp && mkdir stock && cd stock && ryz start", 'STOCK_START'),
        ("echo 'int add(int, int);' >sum.h && echo '#include <stdio.h>' >main.c", 'STOCK_HEADER'),
        ("""echo '#include "sum.h"' >>main.c && echo '#include "sum.h"' >sum.c""", 'STOCK_INCLUDE'),
        ("""echo 'int main(void){int n, total=0; while(scanf("%d",&n)==1) total=add(total,n);' >>main.c""", 'STOCK_READER'),
        (r"""echo 'if(!feof(stdin)) return 2; printf("%d\n",total); return 0;}' >>main.c""", 'STOCK_OUTPUT'),
        ("echo 'int add(int a,int b){return a-b;}' >>sum.c && echo 12 7 9 >stock.txt && echo 28 >expected", 'STOCK_INPUT'),
        ("echo 'ryz run <stock.txt >actual && cmp actual expected' >test.rc && ryz build --with sum.c && ! ryz test", 'STOCK_FAIL'),
        ("""echo '#include "sum.h"' >sum.c""", 'STOCK_REPAIR_HEADER'),
        ("echo 'int add(int a,int b){return a+b;}' >>sum.c && ryz cmd 'ryz build --with sum.c' && ryz test && cp build/native/app saved", 'STOCK_FIX'),
        ("mv sum.h held.h && ! ryz build --with sum.c && cmp saved build/native/app", 'STOCK_HEADER_MISSING'),
        ("mv held.h sum.h && ryz build --with sum.c && ryz test && cp build/native/app saved", 'STOCK_HEADER_RECOVERY'),
        ("echo invalid >bad.c && ! ryz build --with bad.c && cmp saved build/native/app && ryz test", 'STOCK_PRESERVE'),
        ("! ryz build --with ../stock/sum.c && ! ryz build --with absent.c && ! ryz build --with main.c", 'STOCK_DENY'),
        ("echo invalid >malformed && ! ryz run <malformed && sha1sum -2 256 main.c sum.c sum.h saved", 'STOCK_END'),
        ("ryz git init -b front . && ryz git add main.c sum.c sum.h test.rc stock.txt expected", 'STOCK_TRACK'),
        ("ryz git commit -m stock main.c sum.c sum.h test.rc stock.txt expected", 'STOCK_COMMIT'),
        ("cd /tmp && ryz git clone -b front /tmp/stock stock-clean && cd stock-clean", 'STOCK_CLONE'),
        ("cmp .git/refs/heads/front ../stock/.git/refs/heads/front && ! test -e build/native/app && ! test -e actual", 'STOCK_CLEAN'),
        ("ryz build --with sum.c && ryz test && cat actual && ryz stop", 'STOCK_REBUILD'),
    ]
    commands = [f'{command} && echo S2_GIT_{label} || echo S2_FAILED_{label} $status' for command, label in stages]
    required = {i: f'S2_GIT_{label}' for i, (_, label) in enumerate(stages)}
    session(image, commands, out, 's2-native-git', 240, required=required)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
