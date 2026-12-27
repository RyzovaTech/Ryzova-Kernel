# SPDX-License-Identifier: GPL-3.0-only
"""Negative controls for the USB trace assertions used by the guest runner."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from blocktrace import audit

SIZE = 16 * 1024**2
LBA = SIZE//4096-1
PAYLOAD = bytes(reversed(range(256)))*16


def record(kind, endpoint, data=b""):
    header = bytearray(64)
    header[8:11] = bytes([ord(kind), 3, endpoint])
    struct.pack_into("<I", header, 32, len(data))
    return struct.pack("<IIII", 0, 0, 64+min(len(data), 256), 64+len(data))+header+data[:256]


def trace():
    raw = bytearray(b"\xd4\xc3\xb2\xa1"+bytes(16)+struct.pack("<I", 220))
    for i in range(5):
        tag = bytes([i+1, 0, 0, 0])
        data = PAYLOAD if i == 4 else struct.pack(">II", LBA, 4096)
        cmd = bytearray(b"USBC"+tag+struct.pack("<I", len(data))+b"\x80\0\x0a\x25"+bytes(15))
        if i == 4:
            cmd[15] = 0x28
            cmd[17:21] = LBA.to_bytes(4, "big")
            cmd[23] = 1
        status = b"USBS"+tag+(bytes(5) if i else b"\x08\0\0\0\x01")
        raw += record("S", 2, cmd)+record("C", 2)
        raw += record("S", 129)+record("C", 129, data)
        raw += record("S", 129)+record("C", 129, status)
    return raw


class Capture(unittest.TestCase):
    def check_trace(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"capture.pcap"
            path.write_bytes(raw)
            audit(path, SIZE, 287, False, {LBA: PAYLOAD})

    def test_reference(self):
        self.check_trace(trace())

    def test_altered_read_command(self):
        raw = trace()
        for offset in range(31):
            if 4 <= offset < 8:
                continue
            altered = raw.copy()
            altered[raw.rindex(b"USBC")+offset] ^= 2
            with self.assertRaises(ValueError):
                self.check_trace(altered)

    def test_mismatched_status(self):
        for offset in range(13):
            raw = trace()
            raw[raw.rindex(b"USBS")+offset] ^= 1
            with self.assertRaises(ValueError):
                self.check_trace(raw)

    def test_extra_or_truncated(self):
        raw = trace()
        for sample in (raw[:-1], raw[:-93], raw[:23], raw+record("S", 2, b"extra")):
            with self.assertRaises(ValueError):
                self.check_trace(sample)

    def test_bad_read_payload_or_length(self):
        for offset in (0, 255, -32, -72):
            raw = trace()
            raw[raw.index(PAYLOAD[:256])+offset] ^= 1
            with self.assertRaises(ValueError):
                self.check_trace(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
