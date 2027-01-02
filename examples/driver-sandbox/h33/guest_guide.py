#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise H33 advice through native pc64 watch sessions and inspect control traffic."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h32"))
from guest_follow import Follow, exercise, profiles

BUILD = ("mk -f ../h33/mkfile h33usb && echo H33_BUILT; sha1sum -2 256 h33usb h7worker h11worker", ["H33_BUILT"])


class Guide(Follow):
    def finish(self, stdin):
        stdin.write(b"guide 1 1\r")
        time.sleep(.2)
        super().finish(stdin)


def check(block, expected):
    lines = block.decode().splitlines()
    actual = [s for s in lines if s.startswith(("H33_PORT ", "H33_PAUSED ", "H33_END "))]
    if (actual != expected or b"H33_HOLD" in block or b"H24_ISOLATED" in block or
            not any(s.startswith("H33_HELP ") for s in lines) or
            re.search(rb"^H33_.*(?:ticket=|approval=|slot=|profile=)", block, re.M)):
        raise ValueError(("guide response or scope", actual, expected))


def verify(image, output, work, url, hashes):
    # Keep the module absent through the query. The producer and the
    # monitor run independently and writing to the pipe can return early.
    pause = ("echo test >h4-registry/.pending; {sleep 5; echo alerts; echo guide 1 2; sleep 1; "
             "rm h4-registry/.pending; sleep 3; echo alerts; echo guide; echo health; echo quit} | ./h33usb watch")
    modules = ("{sleep 2; for(i in 1 2 3){mv ../h20/pointer.rzmod ../h20/hidden; sleep 2; echo guide 1 2; sleep 2; "
               "mv ../h20/hidden ../h20/pointer.rzmod; sleep 2}; echo alerts 1 2; echo guide; "
               "echo health; echo quit} | ./h33usb watch")
    result, hot, gap, driver = exercise(image, output, work, url, hashes, BUILD, "h33usb", Guide, pause, modules)
    one = "H33_END query=guide shown=1 total=1 paused=0 skipped=0 hardware=0"
    check(hot, ["H33_PORT hub=1 port=1 group=0 peers=0 flagged_peers=0 disconnects=1 changes=0 "
                "link=vacant driver=- next=vacant", one])
    check(gap, ["H33_PAUSED reason=registry",
                "H33_END query=guide shown=0 total=0 paused=1 skipped=0 hardware=0",
                "H33_END query=guide shown=0 total=0 paused=0 skipped=0 hardware=0"])
    target = "H33_PORT hub=1 port=2 group=1 peers=0 flagged_peers=0 disconnects=0 changes=0 link=- "
    check(driver, [target+"driver=missing next=module", one]*3 + [target+"driver=candidate next=review", one])
    if driver.count(b"enter hold 1 2 in guard.") != 3 or b"enter hold" in hot+gap:
        raise ValueError("unsafe hold guidance")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h33=True)
    print("PASS H33 vacant port, registry pause, module guidance, candidate review and control traffic")
