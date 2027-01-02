#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise read-only monitoring with 24 direct HID devices on four emulated xHCI controllers."""
from pathlib import Path
import re
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"h34"))
from guest_survey import profiles, q, PASS

BUILD = "mk -f ../h35/mkfile h35usb && echo H35_BUILT; sha1sum -2 256 h35usb h7worker h11worker"
BUSES = (("h2usb",4), ("b",8), ("c",8), ("d",3))


def enumeration(path):
    """Require paired control transfers and no traffic after SET_CONFIGURATION."""
    data = path.read_bytes()
    if data[:4] != bytes.fromhex("d4c3b2a1") or int.from_bytes(data[20:24],"little") != 220:
        raise ValueError("USB capture header")
    pos = 24
    requests = []
    pending = None
    while pos < len(data):
        size, full = struct.unpack_from("<II", data, pos+8)
        pos += 16
        block = data[pos:pos+size]
        pos += size
        if size != full or len(block) != size or size < 64 or block[9] != 2 or block[10] not in (0,128):
            raise ValueError(("unexpected transfer", path))
        if pending is None and block[8] == 83:
            pending = block[:8]
            requests.append(block[40:48].hex())
        elif pending == block[:8] and block[8] == 67 and block[28:32] == bytes(4):
            pending = None
        else:
            raise ValueError(("control completion", path))
    if (pending is not None or len(requests) != 10 or requests[-1] != "0009010000000000" or
            requests[:2] != ["8006000100000800","8006000100001200"] or
            any(not r.startswith("8006") for r in requests[:-1])):
        raise ValueError(("unexpected enumeration or additional reads", path, requests))
    return len(requests)


class Crowded:
    def __init__(self, output):
        self.output = output.resolve()
        self.captures = []

    def controllers(self):
        args = []
        for name, _ in BUSES[1:]:
            args.extend(["-device", "qemu-xhci,id="+name+",p2=8,p3=4"])
        return args

    def add(self, request, qmp, bus, port, name, driver):
        path = self.output/(name+".pcap")
        self.captures.append(path)
        request(qmp, "device_add", driver=driver, id=name, bus=bus+".0", port=str(port), pcap=str(path))

    def attach(self, request, qmp):
        for bus, count in BUSES:
            for p in range(1,count+1):
                self.add(request,qmp,bus,p,f"{bus}-{p}","usb-kbd" if p%2 else "usb-mouse")
                time.sleep(.6)

    def exercise(self, request, qmp, wait, data, stdin, start, marker):
        def frame(kind, count, change=None):
            nonlocal start
            end = wait(rb"^(?:H35_END|H35_PAUSED|H35_STOP|"+marker+rb")[^\n]*\n", start)
            lines = [s for s in data[start:end].decode().splitlines() if s.startswith("H35_")]
            start = end
            expected = []
            if kind == "initial":
                expected.append("H35_WATCH mode=ports auto-bind=no commands=status,quit")
            expected.append(f"H35_BEGIN kind={kind} ports={count}")
            if change:
                state = "absent" if change == "detached" else "idle"
                expected.append(f"H35_PORT event={change} hub=7 port=4 state={state}")
            else:
                for i, (_, n) in enumerate(BUSES):
                    for p in range(1,n+1+int(i==3 and count==24)):
                        state = "busy" if (i,p)==(0,1) else "idle"
                        expected.append(f"H35_PORT event=present hub={2*i+1} port={p} state={state}")
            expected.append(f"H35_END events={1 if change else count} idle={count-1} busy=1 auto-bind=no")
            if lines != expected:
                raise ValueError(("monitor mismatch", kind, change, lines))
        frame("initial",23)
        for driver in ("usb-mouse","usb-kbd"):
            print("QMP attach", driver, "on d.0 port 4", flush=True)
            self.add(request,qmp,"d",4,driver,driver)
            frame("change",24,"attached")
            stdin.write(b"status\r")
            frame("status",24)
            print("QMP detach", driver, flush=True)
            request(qmp,"device_del",id=driver)
            frame("change",23,"detached")
        stdin.write(b"quit\r")


def verify(image, output, work, url, hashes):
    kernel, digest, raw, setup = q.bootstrap(image,output,work,url,hashes)
    fixture = Crowded(output)
    build = (BUILD,["H35_BUILT"])
    normal = q.session(q.overlay(work/"normal.qcow2",kernel),output,"native",[
        q.IDENTITY, *setup, build,
        ("! ./h35usb survey watch && echo H35_REFUSED",["H35_REFUSED"])])
    if b"H34_DENIED " not in normal[-1] or b"H35_WATCH" in normal[-1]:
        raise ValueError("ordinary boot")
    stages = q.session(q.overlay(work/"wide.qcow2",raw,"raw"),output,"auto3",[
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3",[]),
        q.IDENTITY, *setup, build,
        ("sleep 6; cat /dev/usb/ep*.0/ctl; echo",[],"h11-attach"),
        ("./h35usb survey watch <[3] /dev/usb/ep9.0/data",["H35_STOP quit",PASS],"h29-watch"),
        ("./h35usb survey",["H34_END mode=list ports=23 shown=23 idle=23 busy=0 inspected=0 unknown=0 auto-bind=no",PASS]),
        ("! ./h35usb guard && ! ./h35usb scan && echo H35_LIMIT",["H35_LIMIT"]),
        ("cat /dev/usb/ep*/ctl; echo; ps | grep 'h[137]'",[])
    ],storage=fixture,timeout=240)
    if any(re.search(rb"^warning:|^.*: suicide:",s,re.M) for s in stages+normal):
        raise ValueError("guest build warning or crash")
    if (stages[-2].count(b"H19_DENIED") != 2 or b"H19_SLOT" in stages[-2] or
            re.search(rb"ticket=|approval=|H16_|H20_|START slot=|H28_|H29_",stages[-4]) or
            re.search(rb"\bh(?:7worker|11worker|35usb)\b",stages[-1]) or
            len(re.findall(rb"^enabled (?:control|interrupt) .* idle$",stages[-1],re.M)) != 46):
        raise ValueError("authority, cleanup or legacy limits")
    result = dict(bootstrap=q.PIN,kernel=digest,source_kernel_tgz=hashes[0],source_h2_tgz=hashes[1])
    for name in ("h35usb","h7worker","h11worker"):
        result[name] = q.file_hash(normal[-2],name)
        if q.file_hash(stages[5],name) != result[name]:
            raise ValueError("native binaries differ")
    result["control"] = {p.stem:enumeration(p) for p in fixture.captures}
    if len(result["control"]) != 25:
        raise ValueError("missing capture")
    return result


if __name__ == "__main__":
    profiles.run_cli(verify,__doc__,h35=True)
    print("PASS H35 four controllers, 24 devices, busy port, two hotplugs and 25 enumeration-only captures")
