#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify warning follow-up on the native pc64 lab and ordinary boot refusal."""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h31"))
from guest_alerts import Alerts, exercise, profiles

BUILD = ("mk -f ../h32/mkfile h32usb && echo H32_BUILT; sha1sum -2 256 h32usb h7worker h11worker", ["H32_BUILT"])


class Follow(Alerts):
    def finish(self, stdin):
        stdin.write(b"follow 1 1\r")
        time.sleep(.2)
        super().finish(stdin)


def check(block, key, rows):
    lines = block.decode().splitlines()
    actual = [s for s in lines if s.startswith("H32_") and not s.startswith(("H32_HELP ", "H32_READY "))]
    expected = []
    for tag, detail in rows:
        if tag == "END":
            expected.append(f"H32_END query=follow {detail} overwritten=0 saturated=0")
        else:
            expected.append(f"H32_{tag} {key} {detail}")
    if actual != expected or any(not lines[i+1].startswith("H32_HELP ") for i, s in enumerate(lines)
                                 if s in actual and not s.startswith("H32_END ")):
        raise ValueError(("follow-up sequence or guidance", actual, expected))


def verify(image, output, work, url, hashes):
    # Only the separate rc producer modifies the disposable guest.
    pause = ("echo test >h4-registry/.pending; {sleep 5; echo alerts; echo follow; sleep 1; "
             "rm h4-registry/.pending; sleep 3; echo alerts; echo follow 1 2; echo health; echo quit} | ./h32usb watch")
    modules = ("{sleep 2; for(i in 1 2 3){mv ../h20/pointer.rzmod ../h20/hidden; sleep 2; "
               "mv ../h20/hidden ../h20/pointer.rzmod; sleep 2}; echo alerts 1 2; echo follow 1 2; "
               "echo health; echo quit} | ./h32usb watch")
    result, hot, gap, driver = exercise(image, output, work, url, hashes, BUILD, "h32usb", Follow, pause, modules)
    live = ("END", "active=1 closed=0 retained=0")
    check(hot, "type=disconnects hub=1 port=1", [
        ("UPDATE", "state=vacant"), ("UPDATE", "state=settling"), ("UPDATE", "state=vacant"),
        ("CURRENT", "state=vacant"), live])
    check(gap, "type=registry hub=0 port=0", [
        ("UPDATE", "state=retrying"), ("CURRENT", "state=retrying"), live,
        ("CLOSE", "last=retrying reason=scan-ok"), ("PAST", "last=retrying reason=scan-ok"),
        ("END", "active=0 closed=1 retained=1")])
    check(driver, "type=driver hub=1 port=2", [
        ("UPDATE", "state=missing"), ("UPDATE", "state=candidate"), ("CURRENT", "state=candidate"), live])
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h32=True)
    print("PASS H32 watch follow-up, scan recovery, candidate return, control-only traffic and boot refusal")
