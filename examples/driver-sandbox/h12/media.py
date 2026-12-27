# SPDX-License-Identifier: GPL-3.0-only
"""Disposable FAT16 volume and read-only test medium with a controlled delay."""
import os
import socket
import struct
import subprocess
import threading

SIZE = 16 * 1024**2
HELD = 20000


def volume(work):
    disk = work / "volume.raw"
    seed = work / "PROBE.BIN"
    # All byte values, including control sequences. No host files are imported.
    payload = b"RYZOVA USB LAB\x00\x1b[2J\xff" + bytes(range(256))*20
    seed.write_bytes(payload)
    os.utime(seed, (1700000000, 1700000000))
    with disk.open("xb") as stream:
        stream.truncate(SIZE)
    subprocess.run(["mformat", "-i", disk, "-N", "42", "-v", "RYZOVALAB", "::"], check=True)
    subprocess.run(["mcopy", "-m", "-i", disk, seed, "::PROBE.BIN"], check=True)
    if subprocess.check_output(["mtype", "-i", disk, "::PROBE.BIN"]) != payload:
        raise ValueError("unexpected FAT file")
    data = disk.read_bytes()
    start = data.index(payload)
    if start % 512 or data[54:62] != b"FAT16   " or data[510:512] != b"\x55\xaa":
        raise ValueError("unexpected FAT layout")
    return data, start//512


def exact(conn, count):
    buf = bytearray()
    while len(buf) < count:
        part = conn.recv(count-len(buf))
        if not part:
            raise EOFError
        buf.extend(part)
    return bytes(buf)


class Medium:
    """Single loopback QEMU client, fixed old-style read-only NBD export."""
    def __init__(self, data, held=HELD):
        self.held = held
        self.data = data
        self.pending = threading.Event()
        self.resume = threading.Event()
        self.error = None
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(30)
        self.port = str(self.listener.getsockname()[1])
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        try:
            with self.listener, self.listener.accept()[0] as conn:
                conn.settimeout(30)
                conn.sendall(b"NBDMAGIC"+struct.pack(">QQI", 0x420281861253, len(self.data), 3)+bytes(124))
                while True:
                    magic, op, cookie, offset, size = struct.unpack(">IIQQI", exact(conn, 28))
                    if magic != 0x25609513:
                        raise ValueError("invalid NBD request")
                    if op == 2:
                        return
                    if op != 0 or size == 0 or offset+size > len(self.data):
                        raise ValueError(("unexpected backend request", op, offset, size))
                    if offset == self.held*512 and size == 512:
                        self.pending.set()
                        if not self.resume.wait(8):
                            raise TimeoutError("test did not release the pending read")
                    conn.sendall(struct.pack(">IIQ", 0x67446698, 0, cookie)+self.data[offset:offset+size])
        except (EOFError, ConnectionResetError, BrokenPipeError):
            if not self.pending.is_set():
                self.error = RuntimeError("backend disconnected prematurely")
        except Exception as exc:
            self.error = exc

    def attach(self, request, qmp, capture):
        self.thread.start()
        request(qmp, "blockdev-add", driver="nbd",
                server={"type": "inet", "host": "127.0.0.1", "port": self.port},
                **{"node-name": "first", "read-only": True})
        request(qmp, "device_add", driver="usb-storage", id="old", drive="first",
                bus="h2usb.0", port="3", pcap=str(capture.resolve()))
