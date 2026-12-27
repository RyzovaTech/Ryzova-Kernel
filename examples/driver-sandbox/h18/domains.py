# SPDX-License-Identifier: GPL-3.0-only
"""Exercise two independent xHCI controllers and one local recovery."""
import re
import time

import guest
from blocktrace import bulk
from scheduling import MOUSE, READY, STALE
from supervisor import KEYBOARD

BUILD = "mk -f ../h18/mkfile h18usb"
HASHES = "sha1sum -2 256 h18usb h7worker h11worker"
# Group, root hub and port for mouse, local disk, peer disk and keyboard.
USB3 = ((1, 1, 2), (1, 2, 3), (2, 4, 4), (2, 3, 1))
USB2 = ((1, 3, 2), (1, 3, 3), (2, 1, 4), (2, 1, 1))


class Controllers(guest.Disks):
    def __init__(self, work, output, move, label):
        self.reverse = label in ("groups2", "auto2")
        self.ports = USB2 if self.reverse else USB3
        self.buses = ("peer.0", "h2usb.0") if self.reverse else ("h2usb.0", "peer.0")
        directory = work/label
        directory.mkdir()
        super().__init__(directory, output)
        self.move = move

    def controllers(self):
        # Limit SuperSpeed ports to force both disks onto USB 2 in the
        # reverse fixture. Each disk now shares its HID's root hub.
        return ["-device", "qemu-xhci,id=peer"+(",p3=1" if self.reverse else ""),
                "-device", f"usb-kbd,bus={self.buses[1]},port=1",
                "-device", f"usb-mouse,id=h2mouse,bus={self.buses[0]},port=2"]

    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        def send(text):
            offset = len(data)
            line = text.encode()+b"\r"
            for i in range(0, len(line), 8):
                terminal.write(line[i:i+8])
                time.sleep(0.03)
            return offset

        def expect(offset, slot, pattern):
            row = rb"H18\[%d\] " % slot + pattern.encode()
            end = wait(rb"^(?:"+row+b"|"+marker+rb")\r?\n", offset)
            text = bytes(data[offset:end]).replace(b"\r", b"")
            match = re.search(b"^"+row+b"$", text, re.M)
            if not match:
                raise ValueError(("H18 ended early", pattern, text[-300:]))
            return match

        def done(offset, slot):
            expect(offset, 0, f"DONE slot={slot}")

        def state(offset, slot, name="ready"):
            _, hub, port = self.ports[slot-1]
            driver = "hid.report.v1 op=sample" if slot in (1, 4) else "storage.capacity.v1 op=size"
            row = f"H16_STATE slot={slot} hub={hub} port={port} id=[0-9]+ driver="+re.escape(driver)
            return expect(offset, slot, row+f" state={name} ticket=([0-9-]+)")[1].decode()

        def grant(slot, ticket, op):
            offset = send(f"grant {slot} {ticket} {op}")
            token = state(offset, slot, "granted")
            done(offset, slot)
            return token

        def run(slot, ticket, result):
            offset = send(f"run {slot} {ticket}")
            expect(offset, slot, result)
            done(offset, slot)

        mouse, local, peer, keyboard = [state(start, i) for i in range(1, 5)]
        mouse = grant(1, mouse, MOUSE)
        local = grant(2, local, "size")
        peer = grant(3, peer, "size")
        keyboard = grant(4, keyboard, KEYBOARD)
        if any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0, 1)):
            raise ValueError("storage I/O before redemption")
        pending = send("run 1 "+mouse)
        expect(pending, 1, READY)
        expect(send("recover 1"), 0, "DENIED recovery group=1 unavailable")
        request(qmp, "device_del", id="h2mouse")
        expect(pending, 0, "GROUP hold group=1 slot=[12]")
        expect(pending, 1, "H16_DETACHED slot=1 id=[0-9]+")
        done(pending, 1)
        self.reset = b"need recover" in data[pending:]
        if self.reset:
            expect(pending, 2, "H16_DETACHED slot=2 id=[0-9]+")
            state(pending, 2)
        if b"H16_POINTER" in data[pending:]:
            raise ValueError("unexpected mouse result after removal")
        expect(send("run 2 "+local), 0, "DENIED group=1 state=held")
        status = send("status")
        for slot, (group, _, _) in enumerate(self.ports, 1):
            mode = "held" if group == 1 else "open"
            expect(status, 0, f"GROUP slot={slot} group={group} state={mode}")

        # Use both original peer approvals. The keyboard must still be
        # waiting when the unrelated pair has finished its review.
        run(3, peer, "H16_SIZE slot=3 block=512 bytes=34603008")
        key = send("run 4 "+keyboard)
        expect(key, 4, READY)
        barrier = send("recover 1")
        expect(barrier, 0, "RECOVERY complete group=1")
        for slot in (1, 2):
            done(barrier, slot)
        expect(barrier, 1, f"H16_WAIT slot=1 hub={self.ports[0][1]} port=2")
        fresh = state(barrier, 2)
        expect(send("status"), 0, f"PORT slot=4 hub={self.ports[3][1]} port=1 state=busy")
        if b"DONE slot=4" in data[key:] or b"DONE slot=3" in data[barrier:]:
            raise ValueError("peer joined local recovery")
        request(qmp, "send-key", keys=[{"type": "qcode", "data": "shift"}])
        expect(key, 4, "H16_KEYBOARD slot=4 interface=0 keys=0 modifiers=1 released=yes")
        done(key, 4)

        run(2, local, STALE)
        if list(bulk(self.output/"disk0.pcap")):
            raise ValueError("revoked permission reached disk")
        run(2, grant(2, fresh, "size"), "H16_SIZE slot=2 block=512 bytes=16777216")
        offset = len(data)
        request(qmp, "device_add", driver="usb-mouse", id="h2mouse", bus=self.buses[0], port="2")
        index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
        request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
        ticket = state(offset, 1)
        run(1, mouse, STALE)
        pending = send("run 1 "+grant(1, ticket, MOUSE))
        expect(pending, 1, READY)
        self.move(qmp, -4, 3)
        expect(pending, 1, "H16_POINTER slot=1 interface=0 buttons=0 dx=6 dy=4")
        done(pending, 1)
        if re.search(rb"H16_DETACHED slot=[34]", data[start:]):
            raise ValueError("peer device detached")
        expect(send("quit"), 0, "STOP ports=4 ok=1")


def run(session, disk, output, work, setup, packages, file_hash, normal, move, label):
    path = output/label
    path.mkdir()
    controllers = Controllers(work, path, move, label)
    guard = "./h18usb guard " + " ".join(str(n) for port in controllers.ports for n in port)
    sections = session(disk, output, label, [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[packages[i] for i in (0, 5, 7)],
        (BUILD+" && echo H18_BUILT; "+HASHES, ["H18_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        (guard, ["H3 NATIVE PASS workers=0 auto-bind=no"], "h18-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[17]'; ./h4pkg list && echo H18_UNLOCKED", ["H18_UNLOCKED"])
    ], storage=controllers)
    before, live, idle = sections[-3:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections):
        raise ValueError("guest warning or crash")
    if len(re.findall(rb"^roothub csp 0x000009 ports [14] xhci$", before, re.M)) != 4:
        raise ValueError("missing xHCI root")
    speed = b"high" if controllers.reverse else b"super"
    for _, hub, port in controllers.ports[1:3]:
        if not re.search(rb"^ep[0-9]+\.0 enabled control rw speed "+speed+
                         rb" .* hub %d port %d .* idle$" % (hub, port), before, re.M):
            raise ValueError("wrong disk speed or attachment")
    for token, count in ((b"H16_POINTER ", 1), (b"H16_KEYBOARD ", 1), (b"H16_SIZE ", 2),
                         (STALE.encode(), 2), (b"RECOVERY complete", 1), (b"EXIT slot=", 4),
                         (b"GROUP hold ", 1), (b"OFFLINE", 0), (b"H16_ABORT", 0)):
        if live.count(token) != count:
            raise ValueError(("unexpected H18 count", token, live.count(token)))
    endpoints = re.findall(rb"^ep(?:[5-9]|[1-9]\d+)\.\d+ enabled .*", idle, re.M)
    if (re.search(rb"\bh(?:7worker|11worker|18usb)\b", idle) or len(endpoints) != 10 or
            not all(ep.endswith(b" idle") for ep in endpoints)):
        raise ValueError("leftover process or device")
    retries = [guest.audit(path/f"disk{i}.pcap", size, 1) for i, size in enumerate(guest.SIZES)]
    result = {}
    for name in ("h18usb", "h7worker", "h11worker"):
        digest = file_hash(sections[-4], name)
        if digest != file_hash(normal, name):
            raise ValueError(("different builds", name))
        result["h18_"+name] = digest
    result.update(h18_controllers=2, h18_peer_grants_preserved=True,
                  h18_disk_retries=retries, h18_xhci_recovery=controllers.reset)
    if controllers.reverse:
        result = {k.replace("h18_", "h18_usb2_"): v for k, v in result.items()}
    print(label, "H18 PASS two xHCI controllers, local recovery, independent disk and keyboard, cleanup", flush=True)
    return result
