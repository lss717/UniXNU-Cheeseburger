import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import board_inventory as board  # noqa: E402


def be32(*values):
    return struct.pack(">" + "I" * len(values), *values)


def make_fdt(nodes):
    strings = bytearray()
    string_offsets = {}

    def string_offset(name):
        if name not in string_offsets:
            string_offsets[name] = len(strings)
            strings.extend(name.encode() + b"\0")
        return string_offsets[name]

    body = bytearray()

    def emit_node(path, name):
        body.extend(struct.pack(">I", board.FDT_BEGIN_NODE))
        raw = name.encode() + b"\0"
        body.extend(raw)
        body.extend(b"\0" * ((-len(body)) % 4))
        for prop, value in nodes[path].items():
            body.extend(struct.pack(">III", board.FDT_PROP, len(value), string_offset(prop)))
            body.extend(value)
            body.extend(b"\0" * ((-len(value)) % 4))
        prefix = path.rstrip("/") + "/"
        children = [child for child in nodes
                    if child != path and child.startswith(prefix) and "/" not in child[len(prefix):]]
        for child in sorted(children):
            emit_node(child, child.rsplit("/", 1)[-1])
        body.extend(struct.pack(">I", board.FDT_END_NODE))

    emit_node("/", "")
    body.extend(struct.pack(">I", board.FDT_END))
    rsvmap = b"\0" * 16
    off_struct = 40 + len(rsvmap)
    off_strings = off_struct + len(body)
    total = off_strings + len(strings)
    header = struct.pack(">10I", board.FDT_MAGIC, total, off_struct, off_strings, 40, 17, 16, 0,
                         len(strings), len(body))
    return header + rsvmap + body + strings


class FdtTests(unittest.TestCase):
    def setUp(self):
        self.nodes = {
            "/": {"qcom,board-id": be32(8, 0, 16859, 24)},
            "/soc": {},
            "/soc/test@1": {"reg": be32(1, 4), "phandle": be32(7)},
        }
        self.raw = make_fdt(self.nodes)

    def test_valid_fdt_and_board_selection(self):
        parsed = board.parse_fdt(self.raw, 0, 0)
        self.assertEqual(421383 - 400000, 21383)  # sanity only, no external input
        selected = board.select_board([parsed], [8, 0, 16859, 24])
        self.assertEqual(7, board.u32_values(selected.nodes["/soc/test@1"]["phandle"], "phandle")[0])

    def test_wrong_board_id_is_rejected(self):
        with self.assertRaises(board.BoardInventoryError):
            board.select_board([board.parse_fdt(self.raw, 0, 0)], [8, 0, 0, 24])

    def test_bad_magic_is_rejected(self):
        broken = bytearray(self.raw)
        broken[0] ^= 1
        with self.assertRaises(board.BoardInventoryError):
            board.parse_fdt(bytes(broken), 0, 0)

    def test_truncated_fdt_is_rejected(self):
        with self.assertRaises(board.BoardInventoryError):
            board.parse_fdt(self.raw[:-1], 0, 0)

    def test_duplicate_phandle_is_rejected(self):
        nodes = {"/": {}, "/soc": {}, "/soc/a": {"phandle": be32(7)}, "/soc/b": {"phandle": be32(7)}}
        parsed = board.parse_fdt(make_fdt(nodes), 0, 0)
        with self.assertRaises(board.BoardInventoryError):
            board._phandles(parsed)

    def test_container_count_and_trailing_bytes_are_checked(self):
        two = self.raw + self.raw
        self.assertEqual(2, len(board.parse_container(two, 2)))
        with self.assertRaises(board.BoardInventoryError):
            board.parse_container(two, 3)
        with self.assertRaises(board.BoardInventoryError):
            board.parse_container(two + b"X", 2)

    def test_pinned_manifest_keeps_exact_board_and_firmware_digests(self):
        spec = json.loads((ROOT / "tools/a540/target_20g81.json").read_text())
        self.assertEqual("29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1",
                         spec["board"]["dtb"]["sha256"])
        self.assertEqual("6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd",
                         spec["firmware"]["ota_sha256"])
        self.assertEqual(8, len(spec["firmware"]["files"]))
        self.assertEqual("530c0a89308b275231bbcbaf0eb3104cccbb885e9014993aea5d6d81aa9063be",
                         spec["firmware"]["files"]["a540_zap.mdt"]["sha256"])


class NegativeLookupTests(unittest.TestCase):
    def base_nodes(self, *, iommu_cells=1, iommu_raw=None, interrupts=None):
        return {
            "/": {"interrupt-parent": be32(1)},
            "/intc": {"interrupt-controller": b"", "#interrupt-cells": be32(3),
                      "compatible": b"arm,gic-v3\0", "phandle": be32(1)},
            "/smmu": {"#iommu-cells": be32(iommu_cells), "phandle": be32(7),
                      "compatible": b"qcom,smmu-v2\0",
                      "interrupts": interrupts if interrupts is not None else be32(0, 329, 4)},
            "/dev": {"iommus": iommu_raw if iommu_raw is not None else be32(7, 0)},
        }

    def test_missing_iommu_phandle_is_rejected(self):
        fdt = board.parse_fdt(make_fdt(self.base_nodes(iommu_raw=be32(9, 0))), 0, 0)
        with self.assertRaisesRegex(board.BoardInventoryError, "missing phandle"):
            board._resolve_iommu_request(fdt, "/dev", fdt.nodes["/dev"], board._phandles(fdt))

    def test_wrong_iommu_cell_count_is_rejected(self):
        fdt = board.parse_fdt(make_fdt(self.base_nodes(iommu_cells=2, iommu_raw=be32(7, 0))), 0, 0)
        with self.assertRaisesRegex(board.BoardInventoryError, "requires 2"):
            board._resolve_iommu_request(fdt, "/dev", fdt.nodes["/dev"], board._phandles(fdt))

    def test_truncated_interrupt_specifier_is_rejected(self):
        fdt = board.parse_fdt(make_fdt(self.base_nodes(interrupts=be32(0, 329))), 0, 0)
        with self.assertRaisesRegex(board.BoardInventoryError, "truncated/unaligned"):
            board._parse_interrupts(fdt, "/smmu", fdt.nodes["/smmu"], board._phandles(fdt))

    def test_one_cell_iommu_argument_is_recorded_as_stream_id(self):
        fdt = board.parse_fdt(make_fdt(self.base_nodes()), 0, 0)
        requests = board._resolve_iommu_request(fdt, "/dev", fdt.nodes["/dev"], board._phandles(fdt))
        self.assertEqual([0], requests[0]["arg_cells"])
        self.assertIn("stream ID", requests[0]["lineage_interpretation"])


if __name__ == "__main__":
    unittest.main()
