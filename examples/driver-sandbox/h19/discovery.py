# SPDX-License-Identifier: GPL-3.0-only
"""Two pc64 topologies, using the same two read-only disks as H18."""
import re
import time

import domains
import guest
from blocktrace import bulk
from scheduling import STALE

BUILD = "mk -f ../h19/mkfile h19usb"
HASHES = "sha1sum -2 256 h19usb h7worker h11worker"


def ordinary():
    return (BUILD+" && ! ./h19usb scan && echo H19_SCAN_DENIED; ! ./h19usb guard && echo H19_GUARD_DENIED; "
            + HASHES, ["H19_SCAN_DENIED", "H19_GUARD_DENIED"])


class Automatic(domains.Controllers):
    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        def send(command):
            offset = len(data)
            line = command.encode()+b"\r"
            for i in range(0, len(line), 8):
                terminal.write(line[i:i+8])
                time.sleep(0.03)
            return offset

        def expect(offset, slot, pattern):
            row = rb"H18\[%d\] " % slot + pattern.encode()
            end = wait(rb"^(?:"+row+b"|"+marker+rb")\r?\n", offset)
            match = re.search(b"^"+row+b"$", bytes(data[offset:end]).replace(b"\r", b""), re.M)
            if not match:
                raise ValueError(("H19 session ended early", pattern))
            return match

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def state(offset, slot, name="ready"):
            hub, port, _ = self.expected[slot-1]
            driver = "hid.report.v1 op=sample" if port <= 2 else "storage.capacity.v1 op=size"
            return expect(offset, slot, f"H16_STATE slot={slot} hub={hub} port={port} id=[0-9]+ "
                          + "driver="+re.escape(driver)+f" state={name} ticket=([0-9-]+)")[1].decode()

        def grant(slot, token):
            offset = send(f"grant {slot} {token} size")
            token = state(offset, slot, "granted")
            done(offset, slot)
            return token

        def capacity(slot, token, index):
            offset = send(f"run {slot} {token}")
            expect(offset, slot, f"H16_SIZE slot={slot} block=512 bytes={guest.SIZES[index]}")
            done(offset, slot)

        # Logical port numbers identify the four devices in this fixture.
        self.expected = sorted((hub, port, 3-g if self.reverse else 1) for g, hub, port in self.ports)
        slots = {p: i for i, (_, p, _) in enumerate(self.expected, 1)}
        mouse, local, peer = slots[2], slots[3], slots[4]
        group = 2 if self.reverse else 1
        tokens = {i: state(start, i) for i in range(1, 5)}
        old = grant(local, tokens[local])
        other = grant(peer, tokens[peer])
        if any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0, 1)):
            raise ValueError("unexpected bulk transfer before grant redemption")
        removed = len(data)
        request(qmp, "device_del", id="h2mouse")
        expect(removed, 0, f"GROUP hold group={group} slot={mouse}")
        expect(removed, mouse, f"H16_DETACHED slot={mouse} id=[0-9]+")
        status = send("status")
        for i, (_, _, g) in enumerate(self.expected, 1):
            mode = "held" if g == group else "open"
            expect(status, 0, f"GROUP slot={i} group={g} state={mode}")
        expect(send(f"run {local} {old}"), 0, f"DENIED group={group} state=held")
        if self.reverse:
            capacity(peer, other, 1)
        else:
            expect(send(f"run {peer} {other}"), 0, "DENIED group=1 state=held")
        barrier = send(f"recover {group}")
        expect(barrier, 0, f"RECOVERY complete group={group}")
        for slot, token, index in [(local, old, 0)] + ([] if self.reverse else [(peer, other, 1)]):
            fresh = state(barrier, slot)
            offset = send(f"run {slot} {token}")
            expect(offset, slot, STALE)
            done(offset, slot)
            if list(bulk(self.output/f"disk{index}.pcap")):
                raise ValueError("old grant reached disk")
            capacity(slot, grant(slot, fresh), index)
        offset = len(data)
        request(qmp, "device_add", driver="usb-mouse", id="h2mouse", bus=self.buses[0], port="2")
        if state(offset, mouse) == tokens[mouse]:
            raise ValueError("reconnected mouse kept previous ticket")
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def run(session, disk, output, work, setup, packages, file_hash, normal, move, label):
    path = output/label
    path.mkdir()
    fixture = Automatic(work, path, move, label)
    groups = 2 if fixture.reverse else 1
    plan = f"H19_PLAN ports=4 groups={groups} auto-bind=no"
    stages = session(disk, output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[packages[i] for i in (0, 5, 7)],
        (BUILD+" && echo H19_BUILT; "+HASHES, ["H19_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h19usb scan", [plan, "H3 NATIVE PASS workers=0 auto-bind=no"]),
        ("./h19usb guard", [plan, "H3 NATIVE PASS workers=0 auto-bind=no"], "h19-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[17]'; ./h4pkg list && echo H19_UNLOCKED", ["H19_UNLOCKED"])
    ], storage=fixture)
    built, before, scan, live, idle = stages[-5:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in stages+[normal]):
        raise ValueError("guest warning or crash")
    if b"H18[" in scan or b"H19_SLOT" in normal or normal.count(b"H19_DENIED") != 2:
        raise ValueError("unexpected startup")
    rows = []
    for i, (hub, port, group) in enumerate(fixture.expected, 1):
        dev, root = re.findall(rb"^ep(\d+)\.0 enabled .* hub %d port %d rootport (\d+) .* idle$" %
                               (hub, port), before, re.M)[0]
        rows.append(f"H19_SLOT slot={i} group={group} hub={hub} port={port} rootport={int(root)} id={int(dev)}".encode())
    for section in (scan, live):
        if re.findall(rb"^H19_SLOT .*", section, re.M) != rows:
            raise ValueError("unexpected slot assignments")
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|19usb)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    for token, count in ((b"H16_SIZE ", 2), (b"H8_READY", 0), (b"EXIT slot=", 4), (b"GROUP hold ", 1),
                         (b"OFFLINE", 0), (b"H16_ABORT", 0), (STALE.encode(), 3-groups)):
        if live.count(token) != count:
            raise ValueError(("unexpected H19 count", token, live.count(token)))
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    for binary in ("h19usb", "h7worker", "h11worker"):
        if file_hash(normal, binary) != file_hash(built, binary):
            raise ValueError(("different builds", binary))
    print(label, "H19 PASS automatic grouping, detach, recovery, fresh grants and cleanup", flush=True)
    return {"h19_"+label: dict(groups=groups, ports=4, retries=retries, h19usb=file_hash(built, "h19usb"))}
