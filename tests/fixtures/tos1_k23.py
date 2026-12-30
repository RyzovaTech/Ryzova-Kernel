# SPDX-License-Identifier: GPL-3.0-only
"""Two-client M32 message exchange and a four-process desktop mosaic."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
import compact_macos_m32_check as m32
from test_tos1_m31_desktop import Desk, Session
from test_tos1_m32_workspace import arm_sender, finish


def tile(n, color):
    client = Session(32,32).call('ryz_ws_apps').check(15)
    client.call('ryz_ws_app_id').check(n+1).call('ryz_ws_frontmost').check(4)
    client.window(1,2,(16*(n%2),16*(n//2),16,16)).nscolor(2,color)
    return finish(client,1)


def inputs(work):
    reader = Session().step()
    m32.receive(reader,2,55,1,b'arm')
    files = [('send23',m32.scene(Desk,1).image()), ('recv23',m32.scene(Desk,2).image()),
             ('keys23',m32.KEYS), ('pair23.ppm',m32.frame(True)),
             ('intel23',finish(reader)), ('arm23',arm_sender()),
             ('mixed23.ppm',b'P6\n160 120\n255\n'+bytes.fromhex('123456')*(160*120))]
    colors = [('red','ff0000'), ('blue','0000ff'), ('green','00ff00'), ('white','ffffff')]
    for n,(color,_) in enumerate(colors):
        files.append(('tile23'+str(n+1),tile(n,color)))
    # AppKit starts at the bottom left. P6 starts with the top scanline.
    pixels = b''.join((bytes.fromhex(colors[i][1])*16 + bytes.fromhex(colors[i+1][1])*16)*16
                      for i in (2,0))
    files.append(('tiles23.ppm',b'P6\n32 32\n255\n'+pixels))
    for name,data in files:
        (work/name).write_bytes(data)
        yield name
