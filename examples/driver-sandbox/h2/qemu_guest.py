#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build pc64 and verify H2 through H19 in disposable AMD64 guests."""
import argparse
import functools
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
LAB = "examples/driver-sandbox"
PIN = "3c1b57c4b609525e76cb0abac48bc657f71187fd3506674dba4e49b42141729c"
NETWORK = "ip/ipconfig -d ether /net/ether0; webfs"
IDENTITY = ("cat '#Z/version'; cat '#Z/foundation'; cat '#Z/abi'",
            ["Ryzova Kernel 0.1.0-dev", "9front-derived", "experimental-0"])
READY = "H2 NATIVE PASS fixtures-only hardware-verified=no auto-bind=no"


def sha(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE).stdout


def archive(dest, paths):
    run("tar", "--sort=name", "--format=ustar", "--owner=0", "--group=0",
        "--mtime=@1700000000", "-czf", dest, "-C", ROOT, *paths)
    return sha(dest)


def prepare(web, h3=False, h4=False, h5=False, h6=False, h7=False, h8=False, h9=False, h10=False, h11=False, h12=False, h13=False, h14=False, h15=False, h16=False, h17=False, h18=False, h19=False, h20=False, h21=False, h22=False, h23=False, h24=False, h25=False, h26=False, h27=False, h28=False, h29=False, h30=False, h31=False, h32=False, h33=False, h34=False, h35=False):
    h34 = h34 or h35
    h33 = h33 or h34
    h32 = h32 or h33
    h31 = h31 or h32
    h30 = h30 or h31
    h29 = h29 or h30
    h28 = h28 or h29
    h27 = h27 or h28
    h26 = h26 or h27
    h25 = h25 or h26
    h24 = h24 or h25
    h23 = h23 or h24
    h22 = h22 or h23
    h21 = h21 or h22
    h20 = h20 or h21
    h19 = h19 or h20
    h18 = h18 or h19
    h17 = h17 or h18
    h16 = h16 or h17
    h15 = h15 or h16
    h14 = h14 or h15
    h13 = h13 or h14
    h12 = h12 or h13
    h11 = h11 or h12
    h10 = h10 or h11
    h9 = h9 or h10
    h8 = h8 or h9
    h7 = h7 or h8
    h6 = h6 or h7
    h5 = h5 or h6
    h4 = h4 or h5
    h3 = h3 or h4
    kernel = archive(web / "kernel.tgz", ["sys/src/9", "sys/include", "amd64/include",
                                         "arm64/include", "sys/src/cmd/nusb"])
    inputs = [LAB + "/hid.c", LAB + "/worker.h", LAB + "/h2/mkfile"]
    for pattern in [LAB + "/h2/*.[ch]", "sys/src/cmd/nusb/lib/*.[ch]",
                    "sys/src/9/port/ryzovadrvmatch.[ch]"]:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(pattern))
    if h3:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h3/*.[ch]"))
    if h4:
        for pattern in [LAB + "/h4/*.[ch]", LAB + "/h4/packages/*.rzdrv"]:
            inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(pattern))
    if h5:
        for pattern in [LAB + "/h5/*.[ch]", LAB + "/h5/modules/*.rzmod"]:
            inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(pattern))
    if h6:
        for name in ("class.c", "usb.c", "h6.h", "presence.rzmod"):
            inputs.append(LAB + "/h6/" + name)
    if h7:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h7/*.[ch]"))
    if h8:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h8/*.[ch]"))
    if h9:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h9/*.[ch]"))
    if h10:
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h10/*.[ch]"))
    if h11:
        inputs.append(LAB + "/h11/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h11/*.[ch]"))
    if h12:
        inputs.append(LAB + "/h12/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h12/*.[ch]"))
    if h13:
        inputs.append(LAB + "/h13/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h13/*.[ch]"))
    if h15:
        inputs.append(LAB + "/h15/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h15/*.[ch]"))
    if h16:
        inputs.append(LAB + "/h16/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h16/*.[ch]"))
    if h17:
        inputs.append(LAB + "/h17/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h17/*.[ch]"))
    if h18:
        inputs.append(LAB + "/h18/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h18/*.[ch]"))
    if h19:
        inputs.append(LAB + "/h19/mkfile")
        inputs.extend(str(p.relative_to(ROOT)) for p in ROOT.glob(LAB + "/h19/*.[ch]"))
    if h20:
        for name in ("h20.h", "profiles.c", "pointer.rzmod", "mkfile"):
            inputs.append(LAB + "/h20/" + name)
    if h21:
        inputs.append(LAB + "/h21/mkfile")
    if h22:
        inputs.append(LAB + "/h22/mkfile")
    if h23:
        for name in ("h23.h", "health.c", "mkfile"):
            inputs.append(LAB + "/h23/" + name)
    if h24:
        inputs.append(LAB + "/h24/mkfile")
    if h25:
        inputs.extend([LAB + "/h25/mkfile", LAB + "/h25/policy.c"])
    if h26:
        inputs.extend(LAB + "/h26/" + name for name in ("mkfile", "h26.h", "inspect.c"))
    if h27:
        inputs.extend(LAB + "/h27/" + name for name in ("mkfile", "h27.h", "match.c"))
    if h28:
        inputs.extend(LAB + "/h28/" + name for name in ("mkfile", "h28.h", "diagnose.c"))
    if h29:
        inputs.extend(LAB + "/h29/" + name for name in ("mkfile", "h29.h", "watch.c"))
    if h30:
        inputs.extend(LAB + "/h30/" + name for name in ("mkfile", "h30.h", "history.c"))
    if h31:
        inputs.extend(LAB + "/h31/" + name for name in ("mkfile", "h31.h", "reliability.c"))
    if h32:
        inputs.extend(LAB + "/h32/" + name for name in ("mkfile", "h32.h", "follow.c"))
    if h33:
        inputs.extend(LAB + "/h33/" + name for name in ("mkfile", "h33.h", "guide.c"))
    if h34:
        inputs.extend(LAB + "/h34/" + name for name in ("mkfile", "h34.h", "survey.c"))
    if h35:
        inputs.extend(LAB + "/h35/" + name for name in ("mkfile", "h35.h", "monitor.c"))
    return kernel, archive(web / "h2.tgz", sorted(inputs))


def request(stream, command, **arguments):
    stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
    while True:
        message = json.loads(stream.readline())
        if "error" in message:
            raise RuntimeError(message)
        if "return" in message:
            return message["return"]


def move(stream, dx, dy):
    mice = request(stream, "query-mice")
    if not any(m["current"] and m["name"] == "QEMU HID Mouse" for m in mice):
        raise RuntimeError(f"USB mouse not selected: {mice}")
    events = [{"type": "rel", "data": {"axis": axis, "value": value}}
              for axis, value in (("x", dx), ("y", dy))]
    print("QMP input-send-event", events, flush=True)
    request(stream, "input-send-event", events=events)


def reconnect(stream):
    if any(m["name"] == "QEMU HID Mouse" for m in request(stream, "query-mice")):
        raise RuntimeError("old USB mouse still attached")
    print("QMP device_add h2mouse", flush=True)
    request(stream, "device_add", driver="usb-mouse", id="h2mouse", bus="h2usb.0")
    # Unplug selects the emulated PS/2 mouse. Target the new HID device explicitly.
    index, = [m["index"] for m in request(stream, "query-mice") if m["name"] == "QEMU HID Mouse"]
    request(stream, "human-monitor-command", **{"command-line": "mouse_set %d" % index})


def session(disk, output, label, stages, timeout=180, composite=None, manager=None, multi=None, storage=None):
    """Use serial stdio and a host-loopback monitor for generated motion."""
    with socket.socket() as listener, (output / (label + ".log")).open("wb") as trace, \
            (output / (label + "-qemu.log")).open("wb") as log:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        # Give H8 a fresh port after H2 unplugs the original mouse.
        controller = "qemu-xhci,id=h2usb" + (",p2=5" if composite else "")
        if label in ("blocks2", "files2", "parts2", "inventory2", "groups2", "auto2"):
            controller += ",p3=1"
        cmd = ["qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "qemu64",
               "-m", "2048", "-smp", "2", "-device", "virtio-scsi-pci,id=scsi",
               "-drive", f"if=none,id=vd0,file={disk},format=qcow2",
               "-device", "scsi-hd,drive=vd0,scsi-id=0", "-device", "virtio-net-pci,netdev=n0",
               "-netdev", "user,id=n0", "-vga", "std", "-display", "none",
               "-serial", "stdio", "-monitor", "none", "-no-reboot", "-no-shutdown",
               "-device", controller]
        if label in ("groups", "groups2", "auto2", "auto3"):
            cmd += storage.controllers()
        else:
            cmd += ["-device", "usb-kbd,bus=h2usb.0", "-device", "usb-mouse,id=h2mouse,bus=h2usb.0"]
        cmd += ["-qmp", f"tcp:127.0.0.1:{listener.getsockname()[1]}"]
        log.write((json.dumps(cmd) + "\n").encode())
        log.flush()
        guest = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                 bufsize=0)
        fixture = managed = None
        end = time.monotonic() + timeout
        data = bytearray()

        def wait(pattern, offset=0):
            regex = re.compile(pattern, re.M)
            while time.monotonic() < end:
                match = regex.search(data, offset)
                if match:
                    return match.end()
                if select.select([guest.stdout], [], [], 1)[0]:
                    block = os.read(guest.stdout.fileno(), 65536)
                    if not block:
                        raise RuntimeError(f"{label} serial closed")
                    data.extend(block)
                    trace.write(block)
                    trace.flush()
            raise TimeoutError((label, pattern))

        try:
            client, _ = listener.accept()
            client.settimeout(10)
            with client, client.makefile("rwb", buffering=0) as qmp:
                if "QMP" not in json.loads(qmp.readline()):
                    raise RuntimeError("missing QMP greeting")
                request(qmp, "qmp_capabilities")
                wait(rb"bootargs is ")
                guest.stdin.write(b"\r")
                wait(rb"user(?:\[glenda\])?:")
                guest.stdin.write(b"glenda\r")
                wait(rb"term% ")
                # Check H8 before H10 reuses its peripheral and changes the trace.
                composite_end = len(stages)
                if composite and manager:
                    composite_end -= len(manager.stages())
                if multi:
                    composite_end -= len(multi.stages())
                sections = []
                devices = {}
                for i, (command, markers, *actions) in enumerate(stages):
                    for key, token in devices.items():
                        command = command.replace(key, token)
                    print(label, i, command[:68], flush=True)
                    action = actions[0] if actions else None
                    if action in ("h15-audit", "h15-detach", "h15-preflight"):
                        storage.step(action, request, qmp)
                        action = None
                    if action == "h11-attach":
                        storage.attach(request, qmp)
                        action = None
                    if action == "h8-attach":
                        fixture = composite.Composite()
                        composite.attach(request, qmp, fixture)
                    if fixture:
                        fixture.change = action == "h8-change"
                    if action == "tablet":
                        request(qmp, "device_add", driver="usb-tablet", id="h6tablet", bus="h2usb.0")
                    if action == "reconnect":
                        reconnect(qmp)
                    start = len(data)
                    marker = f"H2_END_{i}".encode()
                    line = command.encode() + b"; echo " + marker + b"\r"
                    for off in range(0, len(line), 8):
                        guest.stdin.write(line[off:off + 8])
                        time.sleep(0.03)
                    if action in ("h12-watch", "h13-watch", "h16-guard", "h17-guard", "h18-guard", "h19-guard", "h20-guard", "h21-guard", "h22-guard", "h23-guard", "h24-guard", "h25-guard", "h29-watch"):
                        storage.exercise(request, qmp, wait, data, guest.stdin, start, marker)
                    elif action == "h11-motion":
                        wait(rb"^(?:H8_READY workers=1 protocol=report|" + marker + rb")\r?\n", start)
                        if b"H8_READY workers=1" not in data[start:]:
                            raise RuntimeError("H11 did not acquire the pointer")
                        move(qmp, 8, 3)
                    elif action == "h10-watch":
                        multi.exercise(managed, fixture, wait, data, guest.stdin, start, marker)
                    elif action in ("h9-watch", "h9-single"):
                        if action == "h9-watch":
                            managed = manager.Device()
                        manager.exercise(action, request, qmp, wait, data, guest.stdin, start, marker, move, managed)
                    elif action in ("h8-solo", "h8-pair", "h8-held", "h8-reverse"):
                        wait(rb"^(?:H8_READY workers=[12] protocol=report|" + marker + rb")\r?\n", start)
                        if b"H8_READY workers=" not in data[start:]:
                            raise RuntimeError("H8 acquisition failed")
                        fixture.inject(action)
                    elif action in ("h7-motion", "h7-keys"):
                        wait(rb"^(?:H7_READY protocol=report|" + marker + rb")\r?\n", start)
                        if b"H7_READY protocol=report" not in data[start:].splitlines():
                            raise RuntimeError("H7 did not confirm report mode")
                        if action == "h7-motion":
                            index, = [m["index"] for m in request(qmp, "query-mice") if m["name"] == "QEMU HID Mouse"]
                            request(qmp, "human-monitor-command", **{"command-line": "mouse_set %d" % index})
                            move(qmp, 9, -5)
                        else:
                            print("QMP send-key shift (emulated modifier only)", flush=True)
                            request(qmp, "send-key", keys=[{"type": "qcode", "data": "shift"}])
                    elif action in ("h6-motion", "h6-keys"):
                        wait(rb"^(?:H6_READY workers=1|" + marker + rb")\r?\n", start)
                        if b"H6_READY workers=1" not in data[start:].splitlines():
                            raise RuntimeError("H6 did not acquire the selected interface")
                        if action == "h6-motion":
                            move(qmp, -6, 4)
                        else:
                            print("QMP send-key shift (emulated modifier only)", flush=True)
                            request(qmp, "send-key", keys=[{"type": "qcode", "data": "shift"}])
                    elif action in ("pair", "registry-pair", "module-pair"):
                        wait(rb"^(?:H3_PAIR_READY workers=2|" + marker + rb")\r?\n", start)
                        if b"H3_PAIR_READY workers=2" not in data[start:].splitlines():
                            raise RuntimeError("H3 did not acquire both interfaces")
                        print("QMP send-key shift (emulated modifier only)", flush=True)
                        request(qmp, "send-key", keys=[{"type": "qcode", "data": "shift"}])
                        dx, dy = {"pair": (12, -4), "registry-pair": (-9, 3), "module-pair": (7, -3)}[action]
                        move(qmp, dx, dy)
                    elif action and action not in ("reconnect", "tablet", "h8-attach", "h8-change"):
                        wait(rb"^(?:H2_USB_READY|" + marker + rb")\r?\n", start)
                        if b"H2_USB_READY" not in data[start:].splitlines():
                            raise RuntimeError("USB broker did not acquire mouse")
                        if action == "unplug":
                            print("QMP device_del h2mouse", flush=True)
                            request(qmp, "device_del", id="h2mouse")
                        else:
                            move(qmp, *action)
                    done = wait(rb"^" + marker + rb"\r?\n", start)
                    section = bytes(data[start:done]).replace(b"\r", b"")
                    for expected in markers:
                        if section.splitlines().count(expected.encode()) != 1:
                            raise ValueError((label, i, expected, section[-1200:]))
                    if command.startswith("./h15hw select disk"):
                        token, = re.findall(rb"^H15_TOKEN ([0-9a-f]{2,256})$", section, re.M)
                        devices["@disk@"] = token.decode()
                    if command.startswith("./h11usb scan "):
                        address = command.split()[2]
                        token, = re.findall(rb"^H11_DEVICE ([0-9a-f]{2,256})$", section, re.M)
                        devices["@class" + address + "@"] = token.decode()
                        if address == "4":
                            binding, = re.findall(rb"^H8_BIND ([0-9a-f]{2,514})$", section, re.M)
                            devices["@binding4@"] = binding.decode()
                    if command.startswith("./h7usb scan "):
                        address = command.split()[2]
                        device, = re.findall(rb"^H7_DEVICE ([a-f0-9]{106})$", section, re.M)
                        report, = re.findall(rb"^H7_DESCRIPTOR ([a-f0-9]{2,512})$", section, re.M)
                        if len(report) != (104 if address == "4" else 126):
                            raise ValueError("H7 unexpected descriptor length")
                        devices["@device" + address + "@"] = device.decode()
                        devices["@report" + address + "@"] = report.decode()
                    if command.startswith(("! ./h7usb", "./h7usb scan ")) and any(
                            m in section for m in (b"H7_READY", b"H7_POINTER", b"H7_KEYBOARD")):
                        raise ValueError("H7 access before approval")
                    if command.startswith("./h6usb scan "):
                        token, = re.findall(rb"^H6_DEVICE ([a-f0-9]{106})$", section, re.M)
                        devices["@id" + command.split()[2] + "@"] = token.decode()
                    if command.startswith(("! ./h6usb", "./h6usb scan ")):
                        if b"H6_READY" in section and "H2_USB_TIMEOUT" not in markers:
                            raise ValueError("unexpected H6 input session")
                        if b"H6_POINTER" in section or b"H6_KEYBOARD" in section:
                            raise ValueError("H6 produced an event without a successful sample")
                    if command.startswith(("! ./h4usb", "./h4usb scan", "! ./h5usb")) and (
                            b"H3_PAIR_READY" in section or b"H4_APPROVED" in section):
                        raise ValueError("USB discovery or denial started a session")
                    if action == "unplug" or "H2_USB_TIMEOUT" in markers:
                        if b"H2_USB_EVENT" in section or b"H2_USB_CLOSED" in section:
                            raise ValueError("event or success reported after failed read")
                    if command.endswith("ps | grep h2") and re.search(rb"^.*\bh2(lab|usb)\b", section, re.M):
                        raise ValueError("H2 process still running")
                    sections.append(section)
                    wait(rb"^(?:term%|ryz\[[^\]]+\]>) ", done)
                    if fixture and len(sections) == composite_end:
                        composite.verify(fixture, sections[-len(composite.stages()):])
                return sections
        finally:
            guest.terminate()
            try:
                guest.wait(timeout=8)
            except subprocess.TimeoutExpired:
                guest.kill()
                guest.wait()
            guest.stdin.close()
            guest.stdout.close()
            try:
                if managed:
                    managed.close()
            finally:
                if fixture:
                    fixture.close()


def overlay(path, base, fmt="qcow2"):
    run("qemu-img", "create", "-f", "qcow2", "-F", fmt, "-b", base, path)
    return path


def usb_disk(kernel, raw, expected):
    """Check the installed kernel independently. Change only a private raw copy."""
    run("qemu-img", "convert", "-O", "raw", "-S", "4k", kernel, raw)
    with raw.open("rb") as disk:
        for pos in range(0, 128 * 1024 * 1024, 512):
            block = disk.read(512)
            if block[510:] != b"\x55\xaa" or b"FAT" not in (block[54:57], block[82:85]):
                continue
            fat = f"{raw}@@{pos}"
            if hashlib.sha256(run("mcopy", "-i", fat, "::9pc64", "-")).hexdigest() != expected:
                raise ValueError("FAT kernel mismatch")
            config = run("mcopy", "-i", fat, "::plan9.ini", "-")
            if b"bootfile=9pc64" not in config.splitlines():
                raise ValueError("unexpected boot file")
            ini = raw.with_suffix(".ini")
            ini.write_bytes(config.rstrip() + b"\nnousbrc=1\nh2qemu=1\n")
            run("mcopy", "-i", fat, "-o", ini, "::plan9.ini")
            if hashlib.sha256(run("mcopy", "-i", fat, "::9pc64", "-")).hexdigest() != expected:
                raise ValueError("kernel changed while preparing USB guest")
            return
    raise ValueError("9fat unavailable")


def file_hash(section, name):
    values = re.findall(rb"^([0-9a-f]{64})[ \t]+" + re.escape(name.encode()) + rb"$", section, re.M)
    if len(values) != 1:
        raise ValueError("missing or duplicate digest for " + name)
    return values[0].decode()


def h3tests():
    found = "H3_DISCOVER keyboard=3 mouse=4 workers=0"
    clean = "H3 NATIVE PASS workers=0 auto-bind=no"
    return [
        ("mk h3usb && echo H3_BUILT; sha1sum -2 256 h3usb", ["H3_BUILT"]),
        ("./h3usb list && echo H3_LISTED", [found, clean, "H3_LISTED"]),
        ("./h3usb pair && echo H3_PAIRED", [found, "H3_PAIR_READY workers=2",
         "H3_MOUSE buttons=0 dx=12 dy=-4", "H3_KEYBOARD keys=0 modifiers=1",
         "H3_KEYBOARD_RELEASED", clean, "H3_PAIRED"], "pair"),
        ("cat /dev/usb/ep3.1/ctl /dev/usb/ep4.1/ctl; ps | grep h[23]", [])]


def h4tests():
    k, m, q = "keys.1.keyboard.any", "motion.1.pointer.any", "qmouse.1.pointer.0627-0001"
    packages = "../h4/packages"
    scan = "./h4usb scan && echo H4_SCANNED"
    pair = f"./h4usb pair {k} "
    denied = ["H4_DENIED no matching approval", "H4_REJECTED"]
    fallback = f"H4_SCAN keyboard={k} pointer={m} workers=0"
    exact = f"H4_SCAN keyboard={k} pointer={q} workers=0"
    return [
        ("mk h4pkg h4usb && ./h4pkg init && echo H4_BUILT; sha1sum -2 256 h4pkg h4usb",
         ["registry ready", "H4_BUILT"]),
        (scan, ["H4_SCAN keyboard=none pointer=none workers=0", "H4_SCANNED"]),
        (f"./h4pkg inspect {packages}/keys.rzdrv", [f"approval={k} capability=key-counts"]),
        (f"! ./h4pkg install {packages}/keys.rzdrv {m} && echo H4_WRONG_TOKEN",
         ["approval mismatch", "H4_WRONG_TOKEN"]),
        ("./h4pkg list", ["installed=0 auto-bind=no"]),
        (f"./h4pkg install {packages}/keys.rzdrv {k} && echo H4_KEYS", [f"installed {k}", "H4_KEYS"]),
        ("! " + pair + m + " && echo H4_REJECTED", denied),
        (f"./h4pkg install {packages}/motion.rzdrv {m} && echo H4_MOTION", [f"installed {m}", "H4_MOTION"]),
        (f"! ./h4pkg install {packages}/motion.rzdrv {m} && echo H4_DUPLICATE",
         ["registry full or conflicting package", "H4_DUPLICATE"]),
        ("echo invalid >/tmp/invalid.rzdrv && ! ./h4pkg inspect /tmp/invalid.rzdrv && echo H4_MALFORMED",
         ["invalid driver package", "H4_MALFORMED"]),
        (scan, [fallback, "H4_SCANNED"]),
        (f"./h4pkg install {packages}/qmouse.rzdrv {q} && echo H4_EXACT", [f"installed {q}", "H4_EXACT"]),
        ("! " + pair + m + " && echo H4_REJECTED", [exact, *denied]),
        (pair + q + " && echo H4_PAIRED", [exact, "H4_APPROVED key-counts pointer-events",
         "H3_PAIR_READY workers=2", "H3_MOUSE buttons=0 dx=-9 dy=3", "H3_KEYBOARD keys=0 modifiers=1",
         "H3_KEYBOARD_RELEASED", "H3 NATIVE PASS workers=0 auto-bind=no", "H4_PAIRED"], "registry-pair"),
        (f"./h4pkg remove {q} && echo H4_REMOVED", [f"removed {q}", "H4_REMOVED"]),
        ("! " + pair + q + " && echo H4_REJECTED", [fallback, *denied]),
        ("echo partial >h4-registry/.pending && echo H4_INCOMPLETE", ["H4_INCOMPLETE"]),
        ("! ./h4usb scan && echo H4_CORRUPT", ["H4_DENIED registry missing, busy or invalid", "H4_CORRUPT"]),
        ("rm h4-registry/.pending && ./h4pkg list", ["installed=2 auto-bind=no"]),
        ("cat /dev/usb/ep3.1/ctl /dev/usb/ep4.1/ctl; ps | grep h[234]", [])]


H5_PAIR = "./h5usb pair keys.1.keyboard.any motion.1.pointer.any ../h5/modules/rotate.rzmod 01020403020405"


def h5tests():
    # H4 leaves the two class profiles installed and the exact match removed.
    return [
        ("mk h5usb && echo H5_BUILT; sha1sum -2 256 h5usb h5worker", ["H5_BUILT"]),
        ("! " + H5_PAIR[:-1] + "6 && echo H5_BAD_MODULE",
         ["H5_DENIED invalid module or approval", "H5_BAD_MODULE"]),
        ("! " + H5_PAIR.replace("motion.1.pointer.any", "qmouse.1.pointer.0627-0001") + " && echo H5_STALE",
         ["H4_DENIED no matching approval", "H5_STALE"]),
        (H5_PAIR + " && echo H5_PAIRED", ["H4_APPROVED key-counts pointer-events", "H3_PAIR_READY workers=2",
         "H3_MOUSE buttons=0 dx=-6 dy=-7", "H3_KEYBOARD keys=0 modifiers=1", "H3_KEYBOARD_RELEASED",
         "H3 NATIVE PASS workers=0 auto-bind=no", "H5_PAIRED"], "module-pair"),
        ("cat /dev/usb/ep3.1/ctl /dev/usb/ep4.1/ctl; ps | grep h[2345]", [])]


def h6tests():
    mouse = "./h6usb run 4 @id4@ motion.1.pointer.any ../h5/modules/rotate.rzmod 01020403020405"
    keys = "./h6usb run 3 @id3@ keys.1.keyboard.any ../h6/presence.rzmod 010102010d"
    denied = ["H6_DENIED device, package or profile", "H6_REJECTED"]
    clean = "H3 NATIVE PASS workers=0 auto-bind=no"
    return [
        ("mk h6usb && echo H6_BUILT; sha1sum -2 256 h6usb", ["H6_BUILT"]),
        ("./h6usb scan 4", ["H6_SCAN id=4 capability=pointer-events package=motion.1.pointer.any workers=0", clean]),
        ("./h6usb scan 3", ["H6_SCAN id=3 capability=key-counts package=keys.1.keyboard.any workers=0", clean]),
        ("! " + mouse.replace("@id4@", "@id3@") + " && echo H6_REJECTED", denied),
        ("! " + mouse.replace("motion.1.pointer.any", "qmouse.1.pointer.0627-0001") + " && echo H6_REJECTED", denied),
        ("! " + mouse.replace("rotate.rzmod 01020403020405", "private.rzmod 010104020d0c") +
         " && echo H6_REJECTED", denied),
        ("! " + mouse[:-1] + "6 && echo H6_BAD_MODULE", ["H6_DENIED module", "H6_BAD_MODULE"]),
        ("! " + mouse + " && echo H6_NO_INPUT", ["H6_READY workers=1", "H2_USB_TIMEOUT", "H6_NO_INPUT"]),
        (mouse + " && echo H6_MOTION_OK",
         ["H6_READY workers=1", "H6_POINTER buttons=0 dx=8 dy=6", clean, "H6_MOTION_OK"], "h6-motion"),
        (keys + " && echo H6_KEYS_OK",
         ["H6_READY workers=1", "H6_KEYBOARD keys=0 modifiers=1 released=yes", clean, "H6_KEYS_OK"], "h6-keys"),
        ("sleep 4; cat /dev/usb/ctl", [], "tablet"),
        ("! ./h6usb scan 5 && echo H6_TABLET_DENIED", ["H6_UNSUPPORTED descriptor", "H6_TABLET_DENIED"]),
        ("cat /dev/usb/ep3.1/ctl /dev/usb/ep4.1/ctl; ps | grep h[23456]", [])]


def h7tests():
    mouse = "./h7usb run 4 @device4@ @report4@ motion.1.pointer.any ../h5/modules/rotate.rzmod 01020403020405"
    keys = "./h7usb run 3 @device3@ @report3@ keys.1.keyboard.any ../h6/presence.rzmod 010102010d"
    denied = ["H7_DENIED descriptor, device, package or profile", "H7_REJECTED"]
    clean = "H3 NATIVE PASS workers=0 auto-bind=no"
    return [
        ("mk h7usb && echo H7_BUILT; sha1sum -2 256 h7usb h7worker", ["H7_BUILT"]),
        ("./h7usb scan 4", ["H7_SCAN id=4 bytes=4 report-id=0 package=motion.1.pointer.any", clean]),
        ("./h7usb scan 3", ["H7_SCAN id=3 bytes=8 report-id=0 package=keys.1.keyboard.any", clean]),
        ("! " + mouse.replace("@report4@", "@report3@") + " && echo H7_REJECTED", denied),
        ("! " + keys.replace("@device3@", "@device4@") + " && echo H7_REJECTED", denied),
        ("! " + mouse.replace("motion.1.pointer.any", "qmouse.1.pointer.0627-0001") + " && echo H7_REJECTED", denied),
        ("! " + keys[:-1] + "e && echo H7_BAD_MODULE", ["H7_DENIED module", "H7_BAD_MODULE"]),
        (mouse + " && echo H7_MOTION_OK",
         ["H7_READY protocol=report", "H7_POINTER buttons=0 dx=-10 dy=-9", clean, "H7_MOTION_OK"], "h7-motion"),
        (keys + " && echo H7_KEYS_OK",
         ["H7_READY protocol=report", "H7_KEYBOARD keys=0 modifiers=1 released=yes", clean, "H7_KEYS_OK"], "h7-keys"),
        ("! ./h7usb scan 5 && echo H7_TABLET_DENIED", ["H7_DENIED unsupported or unavailable", "H7_TABLET_DENIED"]),
        ("cat /dev/usb/ep3.1/ctl /dev/usb/ep4.1/ctl; ps | grep h[234567]", [])]


def bootstrap(image, output, work, url, hashes):
    """Build and check the kernel once for disposable guest overlays."""
    def fetch(name, digest):
        return (f"hget {url}/{name}.tgz >/tmp/{name}.tgz && sha1sum -2 256 /tmp/{name}.tgz",
                [digest + "\t/tmp/" + name + ".tgz"])

    base = work / "base.qcow2"
    with gzip.open(image) as src, base.open("wb") as dest:
        shutil.copyfileobj(src, dest)
    kernel = overlay(work / "kernel.qcow2", base)
    build = session(kernel, output, "build", [
        (NETWORK, []), fetch("kernel", hashes[0]),
        ("cd / && tar xzf /tmp/kernel.tgz && echo H2_UNPACKED", ["H2_UNPACKED"]),
        ("cd /sys/src/9/pc64 && mk clean >/tmp/clean.log >[2=1] && mk >/tmp/build.log >[2=1] "
         "&& echo H2_KERNEL_BUILT; tail -n 35 /tmp/build.log", ["H2_KERNEL_BUILT"]),
        ("9fs 9fat; cd /sys/src/9/pc64; cp 9pc64 /n/9fat/9pc64 && cmp 9pc64 /n/9fat/9pc64 "
         "&& echo H2_KERNEL_COPIED; sha1sum -2 256 9pc64; sha1sum -2 256 /n/9fat/9pc64",
         ["H2_KERNEL_COPIED"]),
        ("echo sync >>/srv/hjfs.cmd && sleep 3 && echo H2_SYNCED", ["H2_SYNCED"])], 800)
    kernel_sha = file_hash(build[4], "9pc64")
    if kernel_sha != file_hash(build[4], "/n/9fat/9pc64"):
        raise ValueError("kernel copy mismatch")
    raw = work / "usb.raw"
    usb_disk(kernel, raw, kernel_sha)
    print("Verified compiled, installed and independently extracted 9pc64", kernel_sha, flush=True)
    setup = [(NETWORK, []), fetch("h2", hashes[1]),
             ("mkdir -p /tmp/src; cd /tmp/src && tar xzf /tmp/h2.tgz && "
              "cd examples/driver-sandbox/h2 && echo H2_UNPACKED", ["H2_UNPACKED"])]
    return kernel, kernel_sha, raw, setup


def verify(image, output, work, url, hashes, h3=False, h4=False, h5=False, h6=False, h7=False, h8=False, h9=False, h10=False, h11=False, h12=False, h13=False, h14=False, h15=False, h16=False, h17=False, h18=False, h19=False):
    h18 = h18 or h19
    h17 = h17 or h18
    h16 = h16 or h17
    h15 = h15 or h16
    h14 = h14 or h15
    h13 = h13 or h14
    h12 = h12 or h13
    h11 = h11 or h12
    h10 = h10 or h11
    h9 = h9 or h10
    h8 = h8 or h9
    h7 = h7 or h8
    h6 = h6 or h7
    h5 = h5 or h6
    h4 = h4 or h5
    h3 = h3 or h4
    kernel, kernel_sha, raw, setup = bootstrap(image, output, work, url, hashes)
    extra = [
        ("mk h3check && echo H3_CHECK_OK; sha1sum -2 256 h3lab",
         ["PASS H3 class discovery and explicit approval",
          "PASS H3 four simultaneous grants and reverse collection",
          "PASS H3 composite detach and stale grant rejection",
          "PASS H3 healthy peer served while sibling stalled",
          "PASS H3 exit order, corrupt replies and shutdown",
          "H3 demo models=2 pointer-workers=2 reverse-collect=ok survivor=ok", "H3_CHECK_OK"]),
        ("mk h3usb && ! ./h3usb pair && echo H3_NORMAL_DENIED",
         ["H3 requires a dedicated USB test guest", "H3_NORMAL_DENIED"])] if h3 else []
    if h4:
        extra.extend([
            ("mk h4pkg h4usb && ./h4pkg init && ./h4pkg list", ["registry ready", "installed=0 auto-bind=no"]),
            ("! ./h4usb scan && echo H4_NORMAL_DENIED",
             ["H3 requires a dedicated USB test guest", "H4_NORMAL_DENIED"])])
    if h5:
        extra.extend([
            ("mk h5check h5usb && echo H5_CHECK_OK; sha1sum -2 256 h5lab h5worker",
             ["PASS H5 worker verifier, profile and approval",
              "PASS H5 independent worker fuel and report limits",
              "PASS H5 exit, approved restart, stale handle, no replay, retained budget",
              "PASS H5 stall, single retry, peer survived, workers=0",
              "H5 approval=01020403020405 capability=pointer-events reports=4 ops=3 fuel=64",
              "H5 pointer buttons=1 dx=-4 dy=-5", "H5 keyboard keys=1 modifiers=0", "H5_CHECK_OK"]),
            ("! ./h5lab run ../h5/modules/rotate.rzmod 01020403020406 0105fe && echo H5_WRONG_TOKEN",
             ["H5_WRONG_TOKEN"]),
            ("! " + H5_PAIR + " && echo H5_NORMAL_DENIED",
             ["H3 requires a dedicated USB test guest", "H5_NORMAL_DENIED"])])
    if h6:
        extra.append(("mk h6usb && ! ./h6usb scan 4 && echo H6_NORMAL_DENIED",
                      ["H6_DENIED dedicated USB guest and numeric address required", "H6_NORMAL_DENIED"]))
    if h7:
        extra.extend([
            ("mk h7check h7usb && echo H7_CHECK_OK; sha1sum -2 256 h7lab h7worker",
             ["PASS H7 unaligned 12-bit signed axes and report ID",
              "PASS H7 bitmap keyboard and unmasked release validation",
              "PASS H7 wrong ID, length, exit, timeout and corrupt replies", "H7_CHECK_OK"]),
            ("! ./h7usb scan 4 && echo H7_NORMAL_DENIED",
             ["H7_DENIED dedicated USB guest and numeric address required", "H7_NORMAL_DENIED"])])
    composite = None
    if h8:
        sys.path.insert(0, str(ROOT / LAB / "h8"))
        import peripheral as composite
        extra.append(("mk h8usb && ! ./h8usb scan 6 && echo H8_NORMAL_DENIED; sha1sum -2 256 h8usb",
                      ["H8_DENIED dedicated USB guest and numeric address required", "H8_NORMAL_DENIED"]))
    manager = None
    if h9:
        sys.path.insert(0, str(ROOT / LAB / "h9"))
        import recovery as manager
        extra.append(("mk h9usb && ! ./h9usb watch 1 2 && echo H9_NORMAL_DENIED; sha1sum -2 256 h9usb",
                      ["H9_DENIED use watch HUB PORT in dedicated USB guest", "H9_NORMAL_DENIED"]))
    multi = None
    if h10:
        sys.path.insert(0, str(ROOT / LAB / "h10"))
        import multi
        extra.append(("mk h10usb && ! ./h10usb watch 1 2 1 5 && echo H10_NORMAL_DENIED; sha1sum -2 256 h10usb",
                      ["H10[0] DENIED use watch HUB PORT HUB PORT ... in dedicated USB guest", "H10_NORMAL_DENIED"]))
    if h11:
        sys.path.insert(0, str(ROOT / LAB / "h11"))
        import guest as classes
        extra.append((classes.BUILD+" && ! ./h11usb scan 4 && echo H11_NORMAL_DENIED; "+classes.HASHES,
                      ["H11_DENIED dedicated USB guest and valid request required", "H11_NORMAL_DENIED"]))
    if h12:
        sys.path.insert(0, str(ROOT / LAB / "h12"))
        import blocks
        extra.append((blocks.BUILD + " && ! ./h12usb watch 2 3 && echo H12_NORMAL_DENIED; " + blocks.HASHES,
                      ["H12_DENIED use watch HUB PORT in dedicated USB guest", "H12_NORMAL_DENIED"]))
    if h13:
        sys.path.insert(0, str(ROOT / LAB / "h13"))
        import filesystem
        extra.append((filesystem.BUILD + " && ! ./h13usb watch 2 3 && echo H13_NORMAL_DENIED; " + filesystem.HASHES,
                      ["H12_DENIED use watch HUB PORT in dedicated USB guest", "H13_NORMAL_DENIED"]))
    if h15:
        sys.path.insert(0, str(ROOT / LAB / "h15"))
        import inventory
        extra.append((inventory.BUILD + " && ! ./h15hw list && echo H15_NORMAL_DENIED; " + inventory.HASHES,
                      ["H15_DENIED dedicated USB guest required", "H15_NORMAL_DENIED"]))
    if h16:
        sys.path.insert(0, str(ROOT / LAB / "h16"))
        import supervisor
        extra.append((supervisor.BUILD + " && ! ./h16usb guard 1 2 && echo H16_NORMAL_DENIED; " + supervisor.HASHES,
                      ["H16_DENIED use guard HUB PORT [HUB PORT ...] in dedicated USB guest", "H16_NORMAL_DENIED"]))
    if h17:
        sys.path.insert(0, str(ROOT / LAB / "h17"))
        import scheduling
        extra.append((scheduling.BUILD + " && ! ./h17usb guard 1 2 2 3 && echo H17_NORMAL_DENIED; " + scheduling.HASHES,
                      ["H17[0] DENIED use guard HUB PORT HUB PORT ... in dedicated USB guest", "H17_NORMAL_DENIED"]))
    if h18:
        sys.path.insert(0, str(ROOT / LAB / "h18"))
        import domains
        extra.append((domains.BUILD + " && ! ./h18usb guard 1 1 2 1 2 3 && echo H18_NORMAL_DENIED; " + domains.HASHES,
                      ["H18[0] DENIED use guard GROUP HUB PORT GROUP HUB PORT ... in dedicated USB guest",
                       "H18_NORMAL_DENIED"]))
    if h19:
        sys.path.insert(0, str(ROOT / LAB / "h19"))
        import discovery
        extra.append(discovery.ordinary())
    normal = session(overlay(work / "normal.qcow2", kernel), output, "native", [
        IDENTITY, *setup,
        ("mk clean && mk check && echo H2_CHECK_OK; sha1sum -2 256 h2lab",
         [READY, "H2_CHECK_OK", "fixture buttons=1 dx=5 dy=-2", "fixture keys=2 modifiers=1"]),
        ("! ./h2lab mouse 080000 && echo H2_BUTTON_DENIED", ["H2_BUTTON_DENIED"]),
        ("! ./h2lab keyboard 0000040400000000 && echo H2_KEYS_DENIED", ["H2_KEYS_DENIED"]),
        ("./h2lab mouse 02f906 && echo H2_RESTART_OK", ["fixture buttons=2 dx=-7 dy=6", "H2_RESTART_OK"]),
        ("mk h2usb && ! ./h2usb qemu-mouse 4 && echo H2_NORMAL_DENIED",
         ["H2 requires a dedicated USB test guest", "H2_NORMAL_DENIED"]), *extra])
    idle = ("cat /dev/usb/ep4.1/ctl; ps | grep h2", [])
    registry_tests = h4tests() if h4 else []
    module_tests = h5tests() if h5 else []
    class_tests = h6tests() if h6 else []
    report_tests = h7tests() if h7 else []
    composite_tests = composite.stages() if h8 else []
    watch_tests = manager.stages() if h9 else []
    multi_tests = multi.stages() if h10 else []
    usb = session(overlay(work / "mouse.qcow2", raw, "raw"), output, "usb", [
        IDENTITY,
        ("bind -a '#u' /dev && mkdir -p -m 700 '#σc/usb' && nusb/usbd && sleep 3; cat /dev/usb/ctl", []),
        *setup, ("mk clean && mk h2usb && echo H2_USB_BUILT; sha1sum -2 256 h2usb h2lab", ["H2_USB_BUILT"]),
        ("! ./h2usb qemu-mouse 3 && echo H2_KEYBOARD_DENIED", ["H2_KEYBOARD_DENIED"]),
        ("./h2usb qemu-mouse 4", ["H2_USB_READY", "H2_USB_EVENT buttons=0 dx=5 dy=-2", "H2_USB_CLOSED"], (5, -2)),
        idle,
        ("! ./h2usb qemu-mouse 4 && echo H2_NO_INPUT", ["H2_USB_READY", "H2_USB_TIMEOUT", "H2_NO_INPUT"]),
        idle,
        ("! ./h2usb qemu-mouse 4 && echo H2_UNPLUG_DENIED", ["H2_USB_READY", "H2_UNPLUG_DENIED"], "unplug"),
        ("sleep 3; cat /dev/usb/ctl; ps | grep h2", []),
        ("sleep 4; cat /dev/usb/ctl", [], "reconnect"),
        ("./h2usb qemu-mouse 4", ["H2_USB_READY", "H2_USB_EVENT buttons=0 dx=-7 dy=6", "H2_USB_CLOSED"], (-7, 6)),
        idle] + (h3tests() if h3 else []) + registry_tests + module_tests + class_tests + report_tests +
        composite_tests + watch_tests + multi_tests, timeout=400 if h10 else 360 if h9 else 300 if h8 else 180,
        composite=composite, manager=manager, multi=multi)
    more = {}
    all_usb = usb
    if h19:
        for label in ("auto2", "auto3"):
            more.update(discovery.run(session, overlay(work/(label+".qcow2"), raw, "raw"), output, work,
                                      [IDENTITY, *setup], registry_tests, file_hash, normal[-1], move, label))
        normal = normal[:-1]
    if h18:
        for label in ("groups", "groups2"):
            more.update(domains.run(session, overlay(work/(label+".qcow2"), raw, "raw"), output, work,
                                    [IDENTITY, *setup], registry_tests, file_hash, normal[-1], move, label))
        normal = normal[:-1]
    if h17:
        more.update(scheduling.run(session, overlay(work/"parallel.qcow2", raw, "raw"), output, work,
                                   [IDENTITY, *setup], registry_tests, file_hash, normal[-1], move))
        normal = normal[:-1]
    if h16:
        more.update(supervisor.run(session, overlay(work/"guard.qcow2", raw, "raw"), output, work,
                                   [IDENTITY, *setup], registry_tests, file_hash, normal[-1], move))
        normal = normal[:-1]
    if h15:
        more.update(inventory.run(session, overlay, raw, output, work, [IDENTITY, *setup], file_hash, normal[-1]))
        normal = normal[:-1]
    if h13:
        if h14:
            sys.path.insert(0, str(ROOT / LAB / "h14"))
            import partguest
            more.update(partguest.run(session, overlay, raw, output, work, [IDENTITY, *setup], file_hash, normal[-1]))
        more.update(filesystem.run(session, overlay, raw, output, work, [IDENTITY, *setup], file_hash, normal[-1]))
        normal = normal[:-1]
    if h12:
        more.update(blocks.run(session, overlay, raw, output, work, [IDENTITY, *setup], file_hash, normal[-1]))
        normal = normal[:-1]
    if h11:
        more.update(classes.run(session, overlay(work / "classes.qcow2", raw, "raw"), output,
                                work, [IDENTITY, *setup], registry_tests, file_hash, normal[-1]))
        normal = normal[:-1]
    if h10:
        ports = usb[-len(multi_tests):]
        multi.verify(ports)
        if file_hash(ports[0], "h10usb") != file_hash(normal[-1], "h10usb"):
            raise ValueError("H10 native/USB binaries disagree")
        more.update(usb_h10usb=file_hash(ports[0], "h10usb"), h10_ports=[2, 5],
                    h10_concurrent_batches=True, h10_peer_survived=True)
        normal = normal[:-1]
        usb = usb[:-len(multi_tests)]
    if h9:
        watch = usb[-len(watch_tests):]
        manager.verify(watch)
        if file_hash(watch[0], "h9usb") != file_hash(normal[-1], "h9usb"):
            raise ValueError("H9 native/USB binaries disagree")
        more.update(usb_h9usb=file_hash(watch[0], "h9usb"), h9_port=2, h9_generations=3,
                    h9_stale_denied=True, h9_interrupt_disconnect=True)
        normal = normal[:-1]
        usb = usb[:-len(watch_tests)]
    if h8:
        built = usb[-len(composite_tests)]
        if (file_hash(built, "h8usb") != file_hash(normal[-1], "h8usb") or
                file_hash(built, "h7worker") != file_hash(normal[-3], "h7worker")):
            raise ValueError("H8 native/USB binaries disagree")
        more.update(usb_h8usb=file_hash(built, "h8usb"), h8_composite_stages=len(composite_tests),
                    h8_emulated_interfaces=3, h8_selected_interfaces=2, h8_vendor_endpoint_used=False)
        normal = normal[:-1]
        usb = usb[:-len(composite_tests)]
    if h7:
        reports = usb[-len(report_tests):]
        if (len(re.findall(rb"^enabled interrupt r .* idle$", reports[-1], re.M)) != 2 or
                re.search(rb"\bh[234567](?:lab|usb|pkg|worker)\b", reports[-1])):
            raise ValueError("H7 endpoint or worker still active")
        more.update(usb_h7usb=file_hash(reports[0], "h7usb"), usb_h7worker=file_hash(reports[0], "h7worker"),
                    native_h7lab=file_hash(normal[-2], "h7lab"), native_h7worker=file_hash(normal[-2], "h7worker"),
                    h7_report_stages=len(reports), h7_report_protocol=True)
        usb = usb[:-len(report_tests)]
    if h6:
        classes = usb[-len(class_tests):]
        if b"QEMU USB Tablet" not in classes[-3] or b"ep5.0 " not in classes[-3]:
            raise ValueError("H6 negative control missing")
        if (len(re.findall(rb"^enabled interrupt r .* idle$", classes[-1], re.M)) != 2 or
                re.search(rb"\bh[23456](?:lab|usb|pkg|worker)\b", classes[-1])):
            raise ValueError("H6 endpoint or worker still active")
        more.update(usb_h6usb=file_hash(classes[0], "h6usb"), h6_class_stages=len(classes),
                    h6_nonboot_tablet_rejected=True)
        usb = usb[:-len(class_tests)]
    if h5:
        modules = usb[-len(module_tests):]
        if (len(re.findall(rb"^enabled interrupt r .* idle$", modules[-1], re.M)) != 2 or
                re.search(rb"\bh[2345](?:lab|usb|pkg|worker)\b", modules[-1])):
            raise ValueError("H5 endpoint or worker still active")
        checked = normal[13]
        more.update(native_h5lab=file_hash(checked, "h5lab"), native_h5worker=file_hash(checked, "h5worker"),
                    usb_h5usb=file_hash(modules[0], "h5usb"), usb_h5worker=file_hash(modules[0], "h5worker"),
                    h5_module_stages=len(modules), h5_emulated_usb_workers=2)
    if h4:
        start = len(usb) - len(module_tests) - len(registry_tests)
        registry = usb[start:start+len(registry_tests)]
        if (len(re.findall(rb"^enabled interrupt r .* idle$", registry[-1], re.M)) != 2 or
                re.search(rb"\bh[234](?:lab|usb|pkg)\b", registry[-1])):
            raise ValueError("H4 endpoint or worker still active")
        more.update(usb_h4pkg=file_hash(registry[0], "h4pkg"), usb_h4usb=file_hash(registry[0], "h4usb"),
                    h4_registry_stages=len(registry), h4_emulated_usb_workers=2)
    if h3:
        pair = usb[16:16+len(h3tests())]
        if (len(re.findall(rb"^enabled interrupt r .* idle$", pair[-1], re.M)) != 2 or
                re.search(rb"\bh[23](?:lab|usb)\b", pair[-1])):
            raise ValueError("H3 endpoint or worker still active")
        if normal[9].splitlines().count(b"H3 NATIVE PASS workers=0 auto-bind=no") != 2:
            raise ValueError("H3 native test or SDK example incomplete")
        more.update(native_h3lab=file_hash(normal[9], "h3lab"), usb_h3usb=file_hash(pair[0], "h3usb"),
                    h3_fixture_workers=4, h3_emulated_usb_workers=2)
    if any(not re.search(rb"^enabled interrupt r .* idle$", section, re.M)
           for section in (usb[8], usb[10], usb[15])) or b"H2_USB_READY" in usb[6]:
        raise ValueError("unexpected USB ownership")
    if (b"QEMU USB Keyboard" not in usb[12] or b"QEMU USB Mouse" in usb[12] or
            b"ep4.1" in usb[12] or b"QEMU USB Mouse" not in usb[13]):
        raise ValueError("guest USB enumeration mismatch across unplug")
    if any(re.search(rb"^warning:|^.*: suicide:", stage, re.M) for stage in normal + all_usb):
        raise ValueError("native compiler warning or process crash")
    return {**more, "image_sha256": PIN, "source_kernel_tgz": hashes[0], "source_h2_tgz": hashes[1],
            "kernel_sha256": kernel_sha, "native_h2lab": file_hash(normal[4], "h2lab"),
            "usb_h2lab": file_hash(usb[5], "h2lab"), "usb_h2usb": file_hash(usb[5], "h2usb"),
            "qemu": run("qemu-system-x86_64", "--version").decode().splitlines()[0],
            "emulated_mouse_reconnected": True,
            "xhci_recovery_logged": any(b"need recover" in s for s in usb),
            "physical_hardware_verified": False, "automatic_binding": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--h3", action="store_true", help="include multi-worker and dual USB checks")
    parser.add_argument("--h4", action="store_true", help="include H3 and package registry checks")
    parser.add_argument("--h5", action="store_true", help="include H3, H4 and restricted module checks")
    parser.add_argument("--h6", action="store_true", help="include H3–H5 and descriptor class checks")
    parser.add_argument("--h7", action="store_true", help="include H3–H6 and HID report protocol checks")
    parser.add_argument("--h8", action="store_true", help="include H3–H7 and a synthetic USB composite via usb-redir")
    parser.add_argument("--h9", action="store_true", help="include H3–H8 and same-port hotplug recovery")
    parser.add_argument("--h10", action="store_true", help="include H3–H9 and independent multi-port batches")
    parser.add_argument("--h11", action="store_true", help="include H3–H10 and HID/storage driver dispatch")
    parser.add_argument("--h12", action="store_true", help="include H3–H11 and USB read-only block recovery")
    parser.add_argument("--h13", action="store_true", help="include H3–H12 and read-only FAT16 browsing")
    parser.add_argument("--h14", action="store_true", help="include H3–H13 and partitioned FAT16/FAT32 media")
    parser.add_argument("--h15", action="store_true", help="include H3–H14 and USB/PCI discovery")
    parser.add_argument("--h16", action="store_true", help="include H3–H15 and per-device grants and recovery")
    parser.add_argument("--h17", action="store_true", help="include H3–H16 and independent USB port guards")
    parser.add_argument("--h18", action="store_true", help="include H3–H17 and two-controller recovery")
    parser.add_argument("--h19", action="store_true", help="include H3–H18 and automatic USB grouping")
    parser.add_argument("image", type=Path, help="pinned 9front-11952.amd64.qcow2.gz")
    parser.add_argument("output", type=Path, help="fresh directory for evidence")
    args = parser.parse_args()
    if sha(args.image) != PIN:
        parser.error("unexpected bootstrap image digest")
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="h2-") as folder:
        work = Path(folder)
        web = work / "web"
        web.mkdir()
        inputs = prepare(web, args.h3, args.h4, args.h5, args.h6, args.h7, args.h8, args.h9, args.h10, args.h11, args.h12, args.h13, args.h14, args.h15, args.h16, args.h17, args.h18, args.h19)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(web))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                result = verify(args.image, args.output, work, f"http://10.0.2.2:{server.server_port}",
                                inputs, args.h3, args.h4, args.h5, args.h6, args.h7, args.h8, args.h9, args.h10, args.h11, args.h12, args.h13, args.h14, args.h15, args.h16, args.h17, args.h18, args.h19)
            finally:
                server.shutdown()
    summary = json.dumps(result, indent=2) + "\n"
    (args.output / "summary.json").write_text(summary)
    suites = "H2/H3/H4/H5" if args.h5 else "H2/H3/H4" if args.h4 else "H2/H3" if args.h3 else "H2"
    if args.h19:
        suites = "/".join("H"+str(i) for i in range(2, 20))
    elif args.h18:
        suites = "/".join("H"+str(i) for i in range(2, 19))
    elif args.h17:
        suites = "/".join("H"+str(i) for i in range(2, 18))
    elif args.h16:
        suites = "/".join("H"+str(i) for i in range(2, 17))
    elif args.h15:
        suites = "/".join("H"+str(i) for i in range(2, 16))
    elif args.h14:
        suites = "/".join("H"+str(i) for i in range(2, 15))
    elif args.h13:
        suites = "H2/H3/H4/H5/H6/H7/H8/H9/H10/H11/H12/H13"
    elif args.h12:
        suites = "H2/H3/H4/H5/H6/H7/H8/H9/H10/H11/H12"
    elif args.h11:
        suites = "H2/H3/H4/H5/H6/H7/H8/H9/H10/H11"
    elif args.h10:
        suites = "H2/H3/H4/H5/H6/H7/H8/H9/H10"
    elif args.h9:
        suites = "H2/H3/H4/H5/H6/H7/H8/H9"
    elif args.h8:
        suites = "H2/H3/H4/H5/H6/H7/H8"
    elif args.h7:
        suites = "H2/H3/H4/H5/H6/H7"
    elif args.h6:
        suites = "H2/H3/H4/H5/H6"
    print(summary, "PASS", suites, "native and QEMU USB tests")


if __name__ == "__main__":
    main()
