import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cheeseburger_wifi_audit import check_modem, load_segments


class FirmwareAudit(unittest.TestCase):
    def setUp(self):
        self.mdt = bytearray(52 + 4 * 32)
        self.mdt[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<I", self.mdt, 28, 52)
        struct.pack_into("<HH", self.mdt, 42, 32, 4)
        for idx, addr, size in [(2, 0x1000, 4), (3, 0x1010, 0)]:
            struct.pack_into("<8I", self.mdt, 52 + idx * 32,
                             1, 512, 0, addr, size, 16, 5, 0)

    def audit(self, data=b"test"):
        files = {"MODEM.B00": self.mdt[:52], "MODEM.B01": self.mdt[52:],
                 "MODEM.B02": data}
        return check_modem(self.mdt, files.__getitem__, (0x1000, 32))

    def test_zero_fill_without_file(self):
        segments = self.audit()
        self.assertNotIn("file", segments[1])
        self.assertEqual(segments[0]["file"], "MODEM.B02")

    def test_table_truncated(self):
        with self.assertRaises(ValueError):
            load_segments(self.mdt[:-1], split=True)

    def test_inline_truncated(self):
        with self.assertRaises(ValueError):
            load_segments(self.mdt)

    def test_split_truncated(self):
        with self.assertRaises(ValueError):
            self.audit(b"abc")

    def test_bounds_and_overlap(self):
        for addr in (0x1008, 0x1011, 0xfffffff8):
            struct.pack_into("<I", self.mdt, 52 + 3 * 32 + 12, addr)
            with self.assertRaises(ValueError):
                self.audit()

    def test_metadata(self):
        with self.assertRaises(ValueError):
            check_modem(self.mdt, lambda _: b"", (0x1000, 32))
