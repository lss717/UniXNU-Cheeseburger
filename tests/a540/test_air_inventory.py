import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import air_inventory as air  # noqa: E402


HEADER = bytes.fromhex("4d544c42010002000700008210000600")


def record(name: str, module_type: int, wrapper: bytes, *, version=(2, 5, 3, 0), offt=None,
           tags_extra=b"", missing=b"") -> bytes:
    offt = (0, 0, 0) if offt is None else offt
    values = {
        b"NAME": name.encode() + b"\0",
        b"TYPE": bytes([module_type]),
        b"HASH": hashlib.sha256(wrapper).digest(),
        b"OFFT": struct.pack("<3Q", *offt),
        b"VERS": struct.pack("<4H", *version),
        b"MDSZ": struct.pack("<Q", len(wrapper)),
        b"RFLT": struct.pack("<Q", 0),
    }
    body = tags_extra
    for tag, value in values.items():
        if tag in missing:
            continue
        body += tag + struct.pack("<H", len(value)) + value
    body += b"ENDT"
    return struct.pack("<I", 4 + len(body)) + body


def make_metallib(records: list[bytes], wrapper: bytes, *, version=(2, 5, 3, 0), reflection=b"R" * 32) -> bytes:
    table = struct.pack("<I", len(records)) + b"".join(records)
    section0 = (88, len(table) - 4)
    section1_start = 88 + len(table) + 48
    section1 = (section1_start, 16)
    section2 = (section1_start + 16, 16)
    section3 = (section2[0] + section2[1], len(wrapper))
    reflection_at = section3[0] + section3[1]
    trailer = (b"RLST\x10\x00" + struct.pack("<2Q", reflection_at, len(reflection)) +
               b"UUID\x10\x00" + bytes(range(16)) + b"ENDT")
    assert len(trailer) == 48
    sections = b"".join(struct.pack("<2Q", *item) for item in (section0, section1, section2, section3))
    prefix = HEADER + struct.pack("<Q", 0) + sections
    total = len(prefix) + len(table) + 48 + 16 + 16 + len(wrapper) + len(reflection)
    return HEADER + struct.pack("<Q", total) + sections + table + trailer + b"S" * 16 + b"T" * 16 + wrapper + reflection


def wrapper_for(payload=b"not-a-real-module", *, magic=0x0B17C0DE) -> bytes:
    bitcode = b"BC\xc0\xde" + payload
    return struct.pack("<5I", magic, 0, 20, len(bitcode), 0xFFFFFFFF) + bitcode


def spec_for(wrapper: bytes, *, functions=1, stages=None):
    return {
        "target": {
            "mtlb_header_hex": HEADER.hex(),
            "mtlb_version": [2, 5, 3, 0],
            "air_triple": "air64-apple-ios16.6.0",
            "air_version": [2, 5, 0],
        },
        "functions": functions,
        "stages": stages or {"vertex": 1},
        "required_modules": {
            "0": {
                "name": "test_vertex", "type": 0,
                "wrapper_sha256": hashlib.sha256(wrapper).hexdigest(),
                "bitcode_sha256": hashlib.sha256(wrapper[20:]).hexdigest(),
            }
        },
    }


class MetallibTests(unittest.TestCase):
    def setUp(self):
        self.wrapper = wrapper_for()
        self.valid = make_metallib([record("test_vertex", 0, self.wrapper)], self.wrapper)
        self.spec = spec_for(self.wrapper)

    def assert_fail(self, data, text, spec=None):
        with self.assertRaises(air.InventoryError) as caught:
            air.parse_metallib(data, "Test", (spec or self.spec)["target"], spec or self.spec)
        self.assertIn(text, str(caught.exception))

    def test_valid_container_reports_exact_hashes(self):
        modules, summary = air.parse_metallib(self.valid, "Test", self.spec["target"], self.spec)
        self.assertEqual(1, len(modules))
        self.assertEqual("test_vertex", modules[0].name)
        self.assertEqual(hashlib.sha256(self.wrapper).hexdigest(), modules[0].wrapper_sha256)
        self.assertEqual(hashlib.sha256(self.wrapper[20:]).hexdigest(), modules[0].bitcode_sha256)
        self.assertEqual({"vertex": 1}, summary["stages_from_type"])

    def test_truncated_total_is_rejected(self):
        self.assert_fail(self.valid[:-1], "total")

    def test_wrong_header_profile_is_rejected(self):
        broken = bytearray(self.valid)
        broken[12] ^= 1
        self.assert_fail(bytes(broken), "MTLB header")

    def test_wrapper_hash_mismatch_is_rejected(self):
        wrapper = wrapper_for(b"X" * 17)
        data = make_metallib([record("test_vertex", 0, self.wrapper)], wrapper)
        spec = spec_for(wrapper)
        self.assert_fail(data, "HASH", spec)

    def test_bitcode_offset_past_section_is_rejected(self):
        wrapper = self.wrapper
        bad_record = record("test_vertex", 0, wrapper, offt=(0, 0, len(wrapper) + 100))
        data = make_metallib([bad_record], wrapper)
        self.assert_fail(data, "module extent")

    def test_duplicate_tag_is_rejected(self):
        extra = b"TYPE" + struct.pack("<H", 1) + b"\x00"
        bad = record("test_vertex", 0, self.wrapper, tags_extra=extra)
        data = make_metallib([bad], self.wrapper)
        self.assert_fail(data, "duplicate")

    def test_missing_endt_is_rejected(self):
        wrapper = self.wrapper
        bad = record("test_vertex", 0, wrapper)[:-4]
        # Keep the declared record size, but remove the ENDT bytes.
        bad = struct.pack("<I", len(bad)) + bad[4:]
        data = make_metallib([bad], wrapper)
        self.assert_fail(data, "missing ENDT")

    def test_wrong_version_is_rejected(self):
        bad = record("test_vertex", 0, self.wrapper, version=(2, 5, 4, 0))
        data = make_metallib([bad], self.wrapper)
        self.assert_fail(data, "MTLB VERS")

    def test_wrong_bitcode_magic_is_rejected(self):
        wrapper = wrapper_for(magic=0x0B17C0DF)
        data = make_metallib([record("test_vertex", 0, wrapper)], wrapper)
        self.assert_fail(data, "wrapper magic", spec_for(wrapper))

    def test_declared_count_mismatch_is_rejected(self):
        self.assert_fail(self.valid, "expected 2", spec_for(self.wrapper, functions=2))


class InterfaceTests(unittest.TestCase):
    def test_metadata_entries_extract_names_types_locations_and_interpolation(self):
        text = '''
!20 = !{i32 2, !"air.fragment_input", !"air.center", !"air.perspective", !"air.arg_type_name", !"float4", !"air.arg_name", !"texmat0"}
!21 = !{i32 4, !"air.texture", !"air.location_index", i32 3, i32 1, !"air.sample", !"air.arg_type_name", !"texture2d<float, sample>", !"air.arg_name", !"texture0"}
!22 = !{i32 6, !"air.buffer", !"air.buffer_size", i32 4, !"air.location_index", i32 6, i32 1, !"air.arg_type_name", !"float", !"air.arg_name", !"edr_scale"}
'''
        entries = air._parse_interface_entries(text)
        self.assertEqual("texmat0", entries[0]["name"])
        self.assertEqual(["perspective", "center"], entries[0]["interpolation"])
        self.assertEqual(3, entries[1]["location_index"])
        self.assertEqual(4, entries[2]["buffer_size"])
        self.assertEqual(6, entries[2]["location_index"])


class TargetManifestTests(unittest.TestCase):
    def test_manifest_pins_exact_target_and_upstream_commits(self):
        spec = json.loads((ROOT / "tools/a540/target_20g81.json").read_text())
        self.assertEqual("0x05040001", spec["target"]["physical_chip_id"])
        self.assertEqual(5, spec["target"]["fd_dev_generation"])
        self.assertEqual("63fc2b4633bac3af8e57dadab9f5a8d4cb940438", spec["upstream"]["hakios"]["commit"])
        self.assertEqual("742a20f48c59e8649533c84c4d49dd95b403f5da", spec["upstream"]["mesa"]["commit"])
        self.assertEqual(141, spec["libraries"]["QuartzCore"]["functions"])
        self.assertEqual(47, spec["libraries"]["RenderBox"]["functions"])
        self.assertEqual("590d0de59bb7fc64e81e059105517472da7476e81782f6c251aaf4988c5c8030",
                         spec["libraries"]["QuartzCore"]["required_modules"]["2"]["bitcode_sha256"])
        self.assertEqual("22de9a7742fb452a892544410a528864e850dc9cd69a39fe9899f825ac4f56d0",
                         spec["libraries"]["QuartzCore"]["required_modules"]["17"]["bitcode_sha256"])


class CompactInventoryTests(unittest.TestCase):
    def test_compact_inventory_drops_raw_module_metadata(self):
        report = {
            "schema": 1, "target": {"x": 1}, "tool": {"llvm": "20"}, 
            "inputs": [{"name": "A", "bytes": 1, "sha256": "aa", "functions": 1,
                        "stages_from_type": {"vertex": 1}, "extra": "drop"}],
            "modules": [{"library": "A", "index": 0, "name": "f", "container_type": 0,
                         "stage": "vertex", "wrapper_sha256": "bb", "bitcode_sha256": "cc",
                         "module_offset": 0, "module_bytes": 4, "air_intrinsics": ["drop"]}],
            "stage_counts": {"vertex": 1}, "selected": {"A#0:f": {"name": "f"}},
            "stage_link_contract": {"status": "contract"}, "qualification": {"air_container": True},
            "policies": {"hardware_access": False},
        }
        compact = air.compact_inventory(report)
        self.assertEqual(1, len(compact["modules"]))
        self.assertNotIn("air_intrinsics", compact["modules"][0])
        self.assertNotIn("extra", compact["inputs"][0])
        self.assertEqual(report["stage_link_contract"], compact["stage_link_contract"])


if __name__ == "__main__":
    unittest.main()
