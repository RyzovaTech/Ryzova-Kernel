# SPDX-License-Identifier: GPL-3.0-only
"""Exercise a pending HID read, independent storage and xHCI re-enumeration."""
import re
import time

import guest as classes
from blocktrace import bulk

BUILD = "mk -f ../h17/mkfile h17usb"
HASHES = "sha1sum -2 256 h17usb h7worker h11worker"
MOUSE = "sample 0 motion.1.pointer.any rotate 01020403020405"
READY = "H8_READY workers=1 protocol=report"
STALE = "H16_DENIED stale or wrong slot"


class Ports(classes.Disks):
    def __init__(self, work, output, move):
        folder = work/"parallel"
        folder.mkdir()
        super().__init__(folder, output)
        self.move = move

    def exercise(self, request, qmp, wait, data, terminal, start, marker):
        def send(text):
            offset = len(data)
            line = text.encode()+b"\r"
            for i in range(0,len(line),8):
                terminal.write(line[i:i+8])
                time.sleep(0.03)
            return offset

        # Any port may report first. Look back only to the command under test.
        def expect(offset, slot, pattern):
            row = rb"H17\[%d\] " % slot + pattern.encode()
            end = wait(rb"^(?:"+row+b"|"+marker+rb")\r?\n", offset)
            text = bytes(data[offset:end]).replace(b"\r",b"")
            match = re.search(b"^"+row+b"$", text, re.M)
            if not match:
                raise ValueError(("H17 ended early", pattern, text[-300:]))
            return match

        def done(offset, slot):
            expect(offset,0,f"DONE slot={slot}")

        def state(offset, slot, name="ready"):
            hub,port = [(1,2),(2,3),(2,4),(1,1)][slot-1]
            driver = "hid.report.v1 op=sample" if slot in (1,4) else "storage.capacity.v1 op=size"
            row = f"H16_STATE slot={slot} hub={hub} port={port} id=([0-9]+) driver=" + re.escape(driver)
            m = expect(offset,slot,row+f" state={name} ticket=([0-9-]+)")
            return int(m[1]),m[2].decode()

        def grant(slot, ticket, op):
            offset = send(f"grant {slot} {ticket} {op}")
            _,token = state(offset,slot,"granted")
            done(offset,slot)
            return token

        def stale(slot, ticket):
            offset = send(f"run {slot} {ticket}")
            expect(offset,slot,STALE)
            done(offset,slot)

        def recover():
            offset = send("recover")
            expect(offset,0,"RECOVERY complete ports=4")
            for slot in range(1,5):
                done(offset,slot)
            return offset

        initial = [state(start,i) for i in range(1,5)]
        if len({t for _,t in initial}) != 4:
            raise ValueError("non-unique tickets")
        mouse = grant(1,initial[0][1],MOUSE)
        first = grant(2,initial[1][1],"size")
        second = grant(3,initial[2][1],"size")
        if any(list(bulk(self.output/f"disk{i}.pcap")) for i in (0,1)):
            raise ValueError("bulk traffic with grants only")
        pending = send("run 1 "+mouse)
        expect(pending,1,READY)
        expect(send("run 1 "+mouse),0,"DENIED slot=1 busy")
        expect(send("recover"),0,"DENIED recovery slot=1 unavailable")
        disk = send("run 2 "+first)
        expect(disk,2,"H16_SIZE slot=2 block=512 bytes=16777216")
        done(disk,2)
        expect(send("status"),0,"PORT slot=1 hub=1 port=2 state=busy")
        if b"DONE slot=1" in data[pending:] or list(bulk(self.output/"disk1.pcap")):
            raise ValueError("no overlap or unexpected peer I/O")
        print("H17 disk completed before mouse input",flush=True)
        self.move(qmp,9,-5)
        expect(pending,1,"H16_POINTER slot=1 interface=0 buttons=0 dx=-10 dy=-9")
        done(pending,1)

        barrier = recover()
        _,fresh = state(barrier,1)
        _,review = state(barrier,3)
        stale(3,second)
        second = grant(3,review,"size")
        mouse = grant(1,fresh,MOUSE)
        pending = send("run 1 "+mouse)
        expect(pending,1,READY)
        print("H17 removing mouse during input with peer grant outstanding",flush=True)
        request(qmp,"device_del",id="h2mouse")
        expect(pending,1,"H16_DETACHED slot=1 id=[0-9]+")
        done(pending,1)
        # A controller reset can invalidate the peer too. Require proof
        # of a new review before using the disk in either case.
        if b"need recover" in data[pending:]:
            for i in (2,3,4):
                expect(pending,i,f"H16_DETACHED slot={i} id=[0-9]+")
                state(pending,i)
        if b"H16_POINTER" in data[pending:]:
            raise ValueError("result after disconnect")
        self.reset = b"need recover" in data[pending:]
        barrier = recover()
        expect(barrier,1,"H16_WAIT slot=1 hub=1 port=2")
        self.peer,review = state(barrier,3)
        stale(3,second)
        if list(bulk(self.output/"disk1.pcap")):
            raise ValueError("replayed disk permission")
        permit = grant(3,review,"size")
        disk = send("run 3 "+permit)
        expect(disk,3,"H16_SIZE slot=3 block=512 bytes=34603008")
        done(disk,3)
        offset = len(data)
        request(qmp,"device_add",driver="usb-mouse",id="h2mouse",bus="h2usb.0",port="2")
        idx, = [m["index"] for m in request(qmp,"query-mice") if m["name"]=="QEMU HID Mouse"]
        request(qmp,"human-monitor-command",**{"command-line":"mouse_set %d"%idx})
        self.new,review = state(offset,1)
        stale(1,mouse)
        permit = grant(1,review,MOUSE)
        pending = send("run 1 "+permit)
        expect(pending,1,READY)
        self.move(qmp,-4,3)
        expect(pending,1,"H16_POINTER slot=1 interface=0 buttons=0 dx=6 dy=4")
        done(pending,1)
        expect(send("quit"),0,"STOP ports=4 ok=1")


def run(session, disk, output, work, setup, packages, file_hash, normal, move):
    path = output/"parallel"
    path.mkdir()
    ports = Ports(work,path,move)
    sections = session(disk,output,"parallel",[
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
        *setup, *[packages[i] for i in (0,5,7)],
        (BUILD+" && echo H17_BUILT; "+HASHES, ["H17_BUILT"]),
        ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
        ("./h17usb guard 1 2 2 3 2 4 1 1",["H3 NATIVE PASS workers=0 auto-bind=no"],"h17-guard"),
        ("sleep 2; cat /dev/usb/ctl; ps | grep 'h[17]'; ./h4pkg list && echo H17_UNLOCKED", ["H17_UNLOCKED"])
    ], storage=ports)
    live, idle = sections[-2:]
    if any(re.search(rb"^warning:|^.*: suicide:", s, re.M) for s in sections):
        raise ValueError("guest warning or crash")
    if (live.count(b"H16_POINTER ") != 2 or live.count(b"H16_SIZE ") != 2 or
        live.count(STALE.encode()) != 3 or live.count(b"RECOVERY complete") != 2 or
        live.count(b"EXIT slot=") != 4 or b"OFFLINE" in live or b"H16_ABORT" in live):
        raise ValueError("unexpected H17 outcomes")
    if re.search(rb"\bh(?:7worker|11worker|17usb)\b",idle) or len(re.findall(rb"^ep(?:[3-9]|[1-9]\d+)\.\d+ enabled .* idle$",idle,re.M)) != 10:
        raise ValueError("leftover process or device")
    retries = [classes.audit(path/f"disk{i}.pcap",size,1) for i,size in enumerate(classes.SIZES)]
    result = {}
    for name in ("h17usb","h7worker","h11worker"):
        digest = file_hash(sections[-4],name)
        if digest != file_hash(normal,name):
            raise ValueError(("different builds",name))
        result["h17_"+name] = digest
    result.update(h17_overlap=True,h17_disk_retries=retries,h17_recoveries=2,
                  h17_xhci_recovery=ports.reset,h17_peer_id=ports.peer,h17_new_mouse_id=ports.new)
    print("H17 PASS independent guarded I/O, recovery, fresh approval and cleanup",flush=True)
    return result
