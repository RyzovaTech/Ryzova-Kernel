#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify six occupied ports on two pc64 layouts, including an already open control endpoint."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h26"))
from guest_inventory import control, profiles, q

BUILD = "mk -f ../h34/mkfile h34usb && echo H34_BUILT; sha1sum -2 256 h34usb h7worker h11worker"
BINARIES = ("h34usb", "h7worker", "h11worker")
PASS = "H3 NATIVE PASS workers=0 auto-bind=no"


class Six(profiles.Profiles):
    def attach(self, request, qmp):
        super().attach(request, qmp)
        for name, bus, port in (("usb-kbd", self.buses[0], "1"), ("usb-tablet", self.buses[1], "2")):
            request(qmp, "device_add", driver=name, bus=bus, port=port, id=name+"-extra",
                    pcap=str(self.output/(name+"-extra.pcap")))
            time.sleep(2)


def expected(fixture, selected, busy, details):
    (_, mh, _), (_, local, _), (_, peer, _), (_, kh, _) = fixture.ports
    types = {(mh, 1): (3, 1, 1), (mh, 2): (3, 1, 2), (kh, 1): (3, 1, 1),
             (kh, 2): (3, 0, 0), (local, 3): (8, 6, 80), (peer, 4): (8, 6, 80)}
    rows = []
    occupied = 0
    for (h, p), (cls, sub, proto) in sorted(types.items()):
        if selected and (h, p) != selected:
            continue
        group = 2 if fixture.reverse and h == 3 else 1
        held = busy and (h, p) == (kh, 1)
        occupied += int(held)
        state = "busy" if held else "inspected" if details else "idle"
        rows.append(f"H34_PORT hub={h} port={p} group={group} state={state}")
        if details and not held:
            family, shape = ("hid", "out=0 bulk=0 interrupt=1") if cls == 3 else ("storage", "out=1 bulk=2 interrupt=0")
            rows.append(f"H34_INTERFACE hub={h} port={p} interface=0 family={family} class={cls} "
                        f"subclass={sub} protocol={proto} in=1 {shape} iso=0")
    if occupied:
        rows.append("H34_HELP Busy ports were skipped. Check the owner before retrying.")
    count = 1 if selected else 6
    mode = "port" if selected else "details" if details else "list"
    rows.append(f"H34_END mode={mode} ports=6 shown={count} idle={0 if details else count-occupied} "
                f"busy={occupied} inspected={count-occupied if details else 0} unknown=0 auto-bind=no")
    return rows


def replay(kernel, output, work, setup, label, result):
    path = output/label
    path.mkdir()
    fixture = Six(work, path, q.move, label)
    mouse = fixture.ports[0][1:]
    keyboard = fixture.ports[3][1:]
    cases = [(None, False, False), (None, False, True), (mouse, False, True),
             (keyboard, True, True), (None, True, True), (keyboard, False, True)]
    stages = [("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
              q.IDENTITY, *setup, (BUILD, ["H34_BUILT"]),
              ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
              ("! ./h34usb scan && ! ./h34usb guard && ! ./h34usb survey 127 127 && echo H34_REFUSED",
               ["H34_REFUSED", "H34_DENIED port absent from the current USB inventory"])]
    checks = []
    for chosen, busy, details in cases:
        args = " %d %d" % chosen if chosen else " details" if details else ""
        # The shell keeps endpoint zero open without sending a request.
        redirect = " </dev/usb/ep5.0/data" if busy else ""
        rows = expected(fixture, chosen, busy, details)
        checks.append((len(stages), rows))
        stages.append(("./h34usb survey"+args+redirect, [rows[-1], PASS]))
    stages.append(("sleep 2; cat /dev/usb/ctl; ps | grep 'h[137]'", []))
    logs = q.session(q.overlay(work/(label+".qcow2"), kernel, "raw"), output, label, stages, storage=fixture)
    base = checks[0][0]
    if any(q.file_hash(logs[base-3], b) != result[b] for b in BINARIES):
        raise ValueError("native builds differ")
    if logs[base-1].count(b"H19_DENIED") != 2 or b"H19_SLOT" in logs[base-1]:
        raise ValueError("guard or scan widened")
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in logs):
        raise ValueError("guest build warning or crash")
    for index, rows in checks:
        actual = [s for s in logs[index].decode().splitlines() if s.startswith("H34_")]
        if actual != rows or re.search(rb"ticket=|approval=|START slot=|H16_|H20_|H19_SLOT", logs[index]):
            raise ValueError(("unexpected survey", actual, rows))
    eps = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", logs[-1], re.M)
    if (len(eps) != 14 or not all(ep.endswith(b" idle") for ep in eps) or
            re.search(rb"\bh(?:7worker|11worker|34usb)\b", logs[-1])):
        raise ValueError(("cleanup", eps))
    counts = {p.stem: control(p, 3 if p.stem == "usb-mouse" else 2) for p in path.glob("*.pcap")}
    if set(counts) != {"disk0", "disk1", "usb-kbd", "usb-mouse", "usb-kbd-extra", "usb-tablet-extra"}:
        raise ValueError("capture set")
    print(label, "PASS six devices, selective reads, busy skip, release and guard refusal")
    return counts


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    normal = q.session(q.overlay(work/"normal.qcow2", kernel), output, "native", [
        q.IDENTITY, *setup, (BUILD, ["H34_BUILT"]),
        ("! ./h34usb survey && ! ./h34usb survey details && ! ./h34usb survey 1 1 && echo H34_REFUSED",
         ["H34_REFUSED"])])
    if (normal[-1].count(b"H34_DENIED") != 3 or b"H34_END" in normal[-1] or
            any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in normal)):
        raise ValueError("ordinary boot or build")
    result = dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1])
    for name in BINARIES:
        result[name] = q.file_hash(normal[-2], name)
    for label in ("auto2", "auto3"):
        result[label] = replay(raw, output, work, setup, label, result)
    return result


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h34=True)
    print("PASS H34 two controllers, two layouts, six direct ports and 12 USB captures")
