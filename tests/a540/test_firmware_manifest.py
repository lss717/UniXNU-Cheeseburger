import io
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import firmware_manifest as fw  # noqa: E402


class TransferMapTests(unittest.TestCase):
    def test_ranges_map_sequential_new_blocks_and_sparse_zeros(self):
        mapping = fw.TransferMap("4\n3\n0\n0\nnew 2,1,3\nzero 2,3,5\n", 4096)
        self.assertEqual(2, mapping.stream_blocks)
        self.assertEqual(5, mapping.logical_blocks)
        self.assertIsNone(mapping.find(0))
        self.assertEqual(0, mapping.find(1).stream_block)
        self.assertEqual(0, mapping.find(2).stream_block)
        self.assertEqual(3, mapping.find(2).end)
        self.assertIsNone(mapping.find(3))
        reader = fw.BlockReader(mapping, io.BytesIO(b"A" * 4096 + b"B" * 4096))
        self.assertEqual(b"\0" * 4096, reader.read_block(0))
        self.assertEqual(b"A" * 4096, reader.read_block(1))
        self.assertEqual(b"B" * 4096, reader.read_block(2))
        self.assertEqual(b"\0" * 4096, reader.read_block(4))

    def test_overlapping_output_ranges_are_rejected(self):
        with self.assertRaisesRegex(fw.FirmwareManifestError, "overlap"):
            fw.TransferMap("4\n3\n0\n0\nnew 2,0,3\nnew 2,2,4\n", 4096)

    def test_bad_version_and_odd_endpoint_count_are_rejected(self):
        with self.assertRaisesRegex(fw.FirmwareManifestError, "version"):
            fw.TransferMap("3\n1\n0\n0\nnew 2,0,1\n")
        with self.assertRaisesRegex(fw.FirmwareManifestError, "range count"):
            fw.TransferMap("4\n1\n0\n0\nnew 3,0,1,2\n")


class Ext4ParserTests(unittest.TestCase):
    def test_superblock_geometry_and_wrong_magic(self):
        raw = bytearray(1024)
        struct.pack_into("<II", raw, 0, 1024, 262144)
        struct.pack_into("<I", raw, 0x18, 2)
        struct.pack_into("<I", raw, 0x20, 32768)
        struct.pack_into("<I", raw, 0x28, 8192)
        struct.pack_into("<H", raw, 0x38, fw.EXT4_MAGIC)
        struct.pack_into("<H", raw, 0x58, 256)
        parsed = fw.parse_superblock(bytes(raw), 4096)
        self.assertEqual(4096, parsed.block_bytes)
        self.assertEqual(262144, parsed.blocks_count)
        raw[0x38] ^= 1
        with self.assertRaisesRegex(fw.FirmwareManifestError, "magic"):
            fw.parse_superblock(bytes(raw), 4096)

    def test_leaf_extent_parsing_uninitialized_and_truncation(self):
        leaf = struct.pack("<HHHHI", 0xF30A, 2, 4, 0, 0)
        leaf += struct.pack("<IHHI", 0, 3, 0, 100)
        leaf += struct.pack("<IHHI", 4, 0x8002, 0, 200)
        extents, children = fw.parse_extent_node(leaf, 0)
        self.assertEqual([], children)
        self.assertEqual((0, 100, 3, True), (extents[0].logical, extents[0].physical, extents[0].blocks, extents[0].initialized))
        self.assertEqual((4, 200, 2, False), (extents[1].logical, extents[1].physical, extents[1].blocks, extents[1].initialized))
        with self.assertRaisesRegex(fw.FirmwareManifestError, "truncated|magic"):
            fw.parse_extent_node(b"\0" * 8, 0)

    def test_index_extent_exposes_children(self):
        node = struct.pack("<HHHHI", 0xF30A, 1, 4, 1, 0)
        node += struct.pack("<IIHH", 0, 77, 0, 0)
        extents, children = fw.parse_extent_node(node, 1)
        self.assertEqual([], extents)
        self.assertEqual([77], children)


class FirmwarePinsTests(unittest.TestCase):
    def test_manifest_pins_all_eight_firmware_files(self):
        spec = json.loads((ROOT / "tools/a540/target_20g81.json").read_text())
        firmware = spec["firmware"]
        self.assertEqual("OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip", firmware["ota_filename"])
        self.assertEqual(2583359039, firmware["ota_bytes"])
        self.assertEqual("a02c9be11787472d4ab0173ed8552afbde1f31b1e81bcd87adf1fcea97b6115f",
                         firmware["files"]["a530_pm4.fw"]["sha256"])
        self.assertEqual("efac89c56dd23caad79ba247f61c54a2624b4e0f61c391d2c92f3065c22a6f40",
                         firmware["files"]["a540_zap.elf"]["sha256"])


if __name__ == "__main__":
    unittest.main()
