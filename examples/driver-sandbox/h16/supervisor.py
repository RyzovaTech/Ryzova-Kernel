# SPDX-License-Identifier: GPL-3.0-only
"""Live four-port grant, worker exit and controlled restart checks."""
import re
import time

import guest as classes
from blocktrace import bulk

BUILD = "mk -f ../h16/mkfile h16usb h16fault"
HASHES = "sha1sum -2 256 h16usb h16fault h7worker h11worker"
MOUSE = "sample 0 motion.1.pointer.any rotate 01020403020405"
KEYBOARD = "sample 0 keys.1.keyboard.any presence 010102010d"
STALE = b"H16_DENIED stale or wrong slot"
DENIED = b"H16_DENIED command or permission"


class Guard(classes.Disks):
    def __init__(self, work, output, move):
        # H11 will create disk0.raw and disk1.raw at the work root later.
        folder = work/"guard"
        folder.mkdir()
        super().__init__(folder, output)
        self.move = move
        self.session = 0

    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        self.session += 1
        offset = start
        tickets = set()

        def expect(pattern):
            nonlocal offset
            end = wait(rb"^(?:" + pattern + b"|" + marker + rb")\r?\n", offset)
            chunk = bytes(data[offset:end]).replace(b"\r", b"")
            offset = end
            match = re.search(rb"^" + pattern + rb"$", chunk, re.M)
            if not match:
                raise ValueError(("H16 session ended early", chunk[-250:]))
            return match

        def command(line):
            raw = line.encode()+b"\r"
            for i in range(0, len(raw), 8):
                terminal.write(raw[i:i+8])
                time.sleep(0.03)

        def state(slot, name):
            loc = {1:(1,2,4), 2:(2,3,5), 3:(2,4,6), 4:(1,1,3)}[slot]
            driver = "hid.report.v1 op=sample" if slot in (1,4) else "storage.capacity.v1 op=size"
            row = "H16_STATE slot=%d hub=%d port=%d id=%d driver=%s state=%s ticket=" % (slot,*loc,driver,name)
            ticket = expect(re.escape(row.encode()) + rb"([0-9-]+)")[1].decode()
            if ticket in tickets:
                raise ValueError("reused ticket")
            tickets.add(ticket)
            return ticket

        def grant(slot, ticket, action):
            command(f"grant {slot} {ticket} {action}")
            return state(slot, "granted")

        def sample(permit, dx, dy):
            command(f"run 1 {permit}")
            expect(rb"H8_READY workers=1 protocol=report")
            self.move(qmp, dx, dy)

        expect(b"H16_GUARD slots=4 auto-bind=no")
        mouse, first, second, keyboard = [state(i, "ready") for i in range(1,5)]
        if self.session == 1:
            command(f"grant 1 {mouse} size")
            expect(DENIED)
            command(f"grant 2 {first} size extra")
            expect(DENIED)
            two = grant(2, first, "size")
            command(f"run 3 {two}")
            expect(STALE)
            command(f"revoke 2 {two}")
            first = state(2, "ready")
            command(f"run 2 {two}")
            expect(STALE)
            two = grant(2, first, "size")
            if any(list(bulk(self.output/f"disk{i}.pcap")) for i in range(2)):
                raise ValueError("bulk traffic before redemption")
            command(f"run 2 {two}")
            expect(b"H16_SIZE slot=2 block=512 bytes=16777216")
            state(2, "ready")
            command(f"run 2 {two}")
            expect(STALE)
            four = grant(4, keyboard, KEYBOARD)
            command(f"run 4 {four}")
            expect(rb"H8_READY workers=1 protocol=report")
            request(qmp, "send-key", keys=[{"type":"qcode", "data":"shift"}])
            expect(rb"H16_KEYBOARD slot=4 interface=0 keys=0 modifiers=1 released=yes")
            state(4, "ready")
            if list(bulk(self.output/"disk1.pcap")):
                raise ValueError("cross-device bulk transfer")
        else:
            one = grant(1, mouse, MOUSE)
            two = grant(2, first, "size")
            three = grant(3, second, "size")
            sample(one, 8, 3)
            expect(b"H16_ABORT slot=1")
            failed = state(1, "failed")
            command(f"run 1 {one}")
            expect(STALE)
            command(f"grant 1 {failed} {MOUSE}")
            expect(DENIED)
            command(f"run 3 {three}")
            expect(b"H16_SIZE slot=3 block=512 bytes=34603008")
            state(3, "ready")
            command(f"restart 1 {failed}")
            fresh = state(1, "ready")
            command(f"run 1 {one}")
            expect(STALE)
            sample(grant(1, fresh, MOUSE), 9, -5)
            expect(b"H16_POINTER slot=1 interface=0 buttons=0 dx=-10 dy=-9")
            state(1, "ready")
            request(qmp, "device_del", id="disk0dev")
            expect(b"H16_DETACHED slot=2 id=5")
            command(f"run 2 {two}")
            expect(STALE)
        command("quit")
        expect(b"H16_STOP slots=4")


def run(session, disk, output, work, setup, packages, file_hash, normal, move):
    path = output/"guard"
    path.mkdir()
    hot = Guard(work, path, move)
    args = " guard 1 2 2 3 2 4 1 1"
    done = ["H3 NATIVE PASS workers=0 auto-bind=no"]
    sections = session(disk, output, "guard", [
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[packages[i] for i in (0,5,7)],
        (BUILD+" && echo H16_BUILT; "+HASHES, ["H16_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h16usb"+args, done, "h16-guard"),
        ("./h16fault"+args, done, "h16-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[17]'", []),
    ], storage=hot)
    standard, failed, idle = sections[-3:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections):
        raise ValueError("compiler warning or guest crash")
    if b"H16_TEST" in standard or b"H16_ABORT" in standard or b"H16_POINTER" in standard:
        raise ValueError("unexpected standard guard result")
    if (failed.count(b"\nH16_TEST exit-before-reply slot=1") != 1 or failed.count(b"\nH16_ABORT ") != 1 or
            failed.count(b"\nH16_POINTER ") != 1 or b"H16_KEYBOARD" in failed or
            failed.index(b"H16_ABORT ") > failed.index(b"H16_SIZE ") or
            failed.index(b"H16_SIZE ") > failed.index(b"H16_POINTER ")):
        raise ValueError("unexpected fault recovery order")
    if re.search(rb"\bh(?:7worker|11worker|16usb|16fault)\b", idle) or b"ep5." in idle:
        raise ValueError("leftover process or removed disk")
    for address, n in ((3,2),(4,2),(6,3)):
        if len(re.findall(rb"^ep%d\.\d+ enabled .* idle$" % address, idle, re.M)) != n:
            raise ValueError(("endpoint not released", address))
    retries = [classes.audit(path/f"disk{i}.pcap", size, 1) for i,size in enumerate(classes.SIZES)]
    result = {}
    for name in ("h16usb", "h16fault", "h7worker", "h11worker"):
        digest = file_hash(sections[-5], name)
        if file_hash(normal, name) != digest:
            raise ValueError(("different H16 builds", name))
        result["h16_"+name] = digest
    result.update(h16_slots=4, h16_exit_recovered=True, h16_disk_retries=retries,
                  h16_stale_denials=(standard+failed).count(b"\n"+STALE))
    print("H16 PASS four ports, revoked and stale grants, worker exit, surviving peer, fresh input and detach", flush=True)
    return result
