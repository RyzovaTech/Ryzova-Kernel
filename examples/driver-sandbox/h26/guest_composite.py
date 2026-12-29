#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise a changing synthetic composite device via the H8 USB redirection fixture."""
import re
import struct

from guest_inventory import q, profiles, BUILD, HASHES
import peripheral


class Changing(peripheral.Composite):
    reads = 0

    def control(self, payload, tag):
        fmt = "<4B3H"
        ep, req, rt, _, value, iface, size = struct.unpack_from(fmt, payload)
        if (rt, req, value, size) == (128, 6, 512, 110):
            self.reads += 1
            # Change only the polling interval, leaving the class and endpoint
            # counts identical. Comparing only the displayed rows would miss it.
            if self.reads == 4:
                data = peripheral.CONFIG[:-1]+b"\x09"
                print("H26 changed interval during inspection 2", flush=True)
                self.send(100, struct.pack(fmt, ep, req, rt, 0, value, iface, len(data))+data, tag)
                return
        super().control(payload, tag)


class Bus:
    def controllers(self):
        return []

    def attach(self, request, qmp):
        self.device = Changing()
        peripheral.attach(request, qmp, self.device, port="1")


def exercise(raw, output, work, setup):
    bus = Bus()
    end = "H26_END ports=1 groups=1 auto-bind=no"
    try:
        stages = q.session(q.overlay(work/"composite.qcow2", raw, "raw"), output, "auto3", [
            ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3", []),
            *setup, (BUILD+" && echo H26_BUILT; "+HASHES, ["H26_BUILT"]),
            ("sleep 3; cat /dev/usb/ctl", [], "h11-attach"),
            ("./h26usb inspect", [end]),
            ("! ./h26usb inspect && echo H26_CHANGE_REFUSED", ["H26_CHANGE_REFUSED"]),
            ("./h26usb inspect", [end]),
            ("cat /dev/usb/ctl; ps | grep 'h[127]'", []),
        ], storage=bus)
    finally:
        if hasattr(bus, "device"):
            bus.device.close()
    built, _, a, fail, b, idle = stages[-6:]
    if b"H26_DENIED slot=1" not in fail or re.search(rb"H26_DEVICE|H26_INTERFACE|H26_END", fail):
        raise ValueError("changing descriptors produced a partial inventory")
    expected = [b"interface=0 family=vendor class=255 subclass=0 protocol=0",
                b"interface=1 family=hid class=3 subclass=1 protocol=1",
                b"interface=2 family=hid class=3 subclass=1 protocol=2"]
    for block in (a, b):
        rows = [s for s in block.splitlines() if s.startswith(b"H26_INTERFACE ")]
        if (len(rows) != 3 or b"interfaces=3 candidate=hid.report.v1" not in block or
                any(token not in row or not row.endswith(b"in=1 out=0 bulk=0 interrupt=1 iso=0")
                    for token, row in zip(expected, rows))):
            raise ValueError(("unexpected interfaces", rows))
    dev = bus.device
    if dev.reads != 6 or dev.starts or dev.switches or dev.active or dev.pending:
        raise ValueError(("control-only checks", dev.reads, dev.starts, dev.switches))
    ep = re.findall(rb"^ep\d+\.[123] enabled interrupt r .*", idle, re.M)
    if len(ep) != 3 or any(not e.endswith(b" idle") for e in ep) or re.search(rb"\bh(?:7worker|11worker|26usb)\b", idle):
        raise ValueError(("composite cleanup", ep))
    return dict(h26usb=q.file_hash(built, "h26usb"), reads=dev.reads, starts=dev.starts, switches=dev.switches)


def verify(image, output, work, url, hashes):
    _, digest, raw, setup = q.bootstrap(image, output, work, url, hashes)
    return dict(bootstrap=q.PIN, kernel=digest, source_kernel_tgz=hashes[0], source_h2_tgz=hashes[1],
                **exercise(raw, output, work, [q.IDENTITY, *setup]))


if __name__ == "__main__":
    profiles.run_cli(verify, __doc__, h26=True, h8=True)
    print("PASS H26 composite, changed descriptor refusal, fresh inspection and idle endpoints")
