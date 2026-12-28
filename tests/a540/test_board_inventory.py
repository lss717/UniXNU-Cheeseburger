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


class SupplyConsumerTests(unittest.TestCase):
    def test_reverse_lookup_uses_only_nonempty_supply_properties(self):
        nodes = {
            "/": {},
            "/regulator": {"phandle": be32(7), "regulator-name": b"pm8005_s1\0"},
            "/consumer-a": {"vdd-supply": be32(7), "compatible": b"qcom,cpr4\0"},
            "/consumer-b": {"parent-supply": be32(7)},
            "/optional": {"vdd-supply": b""},
            "/decoy": {"qcom,not-a-rail": be32(7)},
            "/other": {"vdd-supply": be32(8)},
            "/unrelated": {"phandle": be32(8)},
        }
        fdt = board.parse_fdt(make_fdt(nodes), 0, 0)
        result = board._reverse_supply_consumers(fdt, board._phandles(fdt), 7)
        self.assertEqual(result["supplier"]["path"], "/regulator")
        self.assertEqual(result["supplier"]["phandle"], "0x7")
        self.assertEqual(result["supplier"]["regulator_name"], "pm8005_s1")
        self.assertEqual([(c["path"], c["property"]) for c in result["consumers"]],
                         [("/consumer-a", "vdd-supply"),
                          ("/consumer-b", "parent-supply")])
        self.assertEqual(result["consumers"][0]["compatible"], ["qcom,cpr4"])

    def test_reverse_lookup_rejects_multi_cell_supply(self):
        nodes = {
            "/": {},
            "/regulator": {"phandle": be32(7)},
            "/consumer": {"vdd-supply": be32(7, 0)},
        }
        fdt = board.parse_fdt(make_fdt(nodes), 0, 0)
        with self.assertRaisesRegex(board.BoardInventoryError, "one phandle"):
            board._reverse_supply_consumers(fdt, board._phandles(fdt), 7)

    def test_reverse_lookup_rejects_unknown_supplier(self):
        nodes = {"/": {}, "/regulator": {"phandle": be32(7)}}
        fdt = board.parse_fdt(make_fdt(nodes), 0, 0)
        with self.assertRaisesRegex(board.BoardInventoryError, "unresolved supplier"):
            board._reverse_supply_consumers(fdt, board._phandles(fdt), 9)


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


class GpuPowerInventoryTests(unittest.TestCase):
    def make_nodes(self):
        speed = [0, 0, 0]
        mx = [0, 0]
        for corner, (freq, mx_level) in enumerate((
                (180000000, 0x80), (257000000, 0x80), (342000000, 0x80),
                (414000000, 0x80), (515000000, 0x100), (596000000, 0x100),
                (670000000, 0x180), (710000000, 0x180)), 1):
            speed += [freq, corner, mx_level]
            mx += [freq, mx_level]
        return {
            "/soc/qcom,gpucc@5065000": {"reg": be32(0x05065000, 0x9000)},
            "/soc/qcom,gfxcc@5065000": {
                "compatible": b"qcom,gfxcc-8998-v2\0",
                "reg": be32(0x05065000, 0x9000),
                "vdd_gpucc-supply": be32(0x2c),
                "vdd_mx-supply": be32(0x5a),
                "vdd_gpu_mx-supply": be32(0x5a),
                "qcom,gfxfreq-speedbin0": be32(*speed),
                "qcom,gfxfreq-mx-speedbin0": be32(*mx),
            },
            "/soc/qcom,gdsc@5066004": {
                "reg": be32(0x05066004, 4, 0x05066008, 4),
                "reg-names": b"base\0hw_ctrl_addr\0",
            },
            "/soc/qcom,gdsc@5066094": {
                "reg": be32(0x05066094, 4, 0x05065130, 4, 0x05066090, 4),
                "reg-names": b"base\0domain_addr\0sw_reset\0",
            },
            "/soc/cpr4-ctrl@5061000": {
                "compatible": b"qcom,cpr4-msm8998-v2-mmss-regulator\0",
                "reg": be32(0x05061000, 0x4000, 0x00784000, 0x1000, 0x05065204, 4),
                "reg-names": b"cpr_ctrl\0fuse_base\0aging_allowed\0",
                "qcom,cpr-ctrl-name": b"gfx\0",
                "vdd-supply": be32(0xd0),
                "mem-acc-supply": be32(0xd1),
                "qcom,cpr-aging-ref-voltage": be32(0x109a00),
                "qcom,voltage-step": be32(4000),
                "qcom,cpr-enable": b"",
            },
            "/soc/cpr4-ctrl@5061000/thread@0/regulator": {
                "phandle": be32(0x2c),
                "regulator-name": b"gfx_corner\0",
                "qcom,cpr-corners": be32(8),
                "qcom,cpr-fuse-corners": be32(4),
                "qcom,cpr-fuse-combos": be32(8),
                "qcom,cpr-corner-fmax-map": be32(1, 3, 5, 8),
                "qcom,corner-frequencies": be32(
                    180000000, 257000000, 342000000, 414000000,
                    515000000, 596000000, 670000000, 710000000),
                "qcom,mem-acc-voltage": be32(1, 1, 1, 2, 2, 2, 2, 2),
                "qcom,cpr-target-quotients": be32(*(list(range(128)))),
                "qcom,cpr-ro-scaling-factor": be32(*([1] * 128)),
                "qcom,cpr-closed-loop-voltage-adjustment": be32(*([0] * 64)),
                "qcom,cpr-fused-closed-loop-voltage-adjustment-map": be32(
                    0, 0, 0, 0, 1, 2, 3, 4),
                "qcom,cpr-voltage-floor": be32(*([500000] * 8)),
                "qcom,cpr-voltage-ceiling": be32(*([700000] * 64)),
                "qcom,cpr-open-loop-voltage-fuse-adjustment": be32(*([0] * 32)),
                "qcom,cpr-floor-to-ceiling-max-range": be32(*([40000] * 8)),
                "qcom,allow-voltage-interpolation": b"",
                "qcom,cpr-scaled-open-loop-voltage-as-ceiling": b"",
                "qcom,cpr-aging-ref-corner": be32(8),
                "qcom,cpr-aging-ro-scaling-factor": be32(1620),
                "qcom,allow-aging-voltage-adjustment": be32(0),
                "qcom,allow-aging-open-loop-voltage-adjustment": be32(1),
                "qcom,cpr-aging-max-voltage-adjustment": be32(15000),
                "regulator-min-microvolt": be32(1),
                "regulator-max-microvolt": be32(8),
            },
            "/soc/qcom,spmi@800f000": {
                "compatible": b"qcom,spmi-pmic-arb\0",
                "qcom,channel": be32(0),
                "qcom,ee": be32(0),
                "qcom,reserved-chan": be32(0x1ff),
            },
            "/soc/qcom,spmi@800f000/qcom,pm8005@5": {
                "compatible": b"qcom,spmi-pmic\0",
                "reg": be32(5, 0),
            },
            "/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400": {
                "phandle": be32(0xd0),
                "compatible": b"qcom,qpnp-regulator\0",
                "reg": be32(0x1400, 0x100),
                "regulator-name": b"pm8005_s1\0",
                "qcom,enable-time": be32(500),
                "regulator-min-microvolt": be32(516000),
                "regulator-max-microvolt": be32(1088000),
            },
            "/soc/regulator@1fcf004": {
                "phandle": be32(0xd1),
                "compatible": b"qcom,mem-acc-regulator\0",
                "reg": be32(0x01fcf004, 4),
                "regulator-name": b"gfx_mem_acc_corner\0",
                "qcom,corner-acc-map": be32(1, 0),
                "qcom,acc-sel-l1-bit-pos": be32(0),
                "qcom,acc-sel-l1-bit-size": be32(1),
                "regulator-min-microvolt": be32(1),
                "regulator-max-microvolt": be32(2),
            },
            "/soc/qcom,rpm-smd/rpm-regulator-smpa9": {
                "compatible": b"qcom,rpm-smd-regulator-resource\0",
                "qcom,resource-name": b"rwmx\0",
                "qcom,resource-id": be32(0),
                "qcom,regulator-type": be32(1),
            },
            "/soc/qcom,rpm-smd/rpm-regulator-smpa9/regulator-s9-level": {
                "phandle": be32(0x5a),
                "compatible": b"qcom,rpm-smd-regulator\0",
                "regulator-name": b"pm8998_s9_level\0",
                "qcom,set": be32(3),
                "regulator-min-microvolt": be32(16),
                "regulator-max-microvolt": be32(384),
            },
        }

    def call(self, nodes):
        fdt = board.Fdt(0, 0, 1, nodes)
        phandles = board._phandles(fdt)
        return board._gfx_power(
            fdt, phandles, kgsl={}, kgsl_path="/soc/qcom,kgsl-3d0@5000000",
            gpucc_path="/soc/qcom,gpucc@5065000",
            gpucc=nodes["/soc/qcom,gpucc@5065000"],
            gfxcc_path="/soc/qcom,gfxcc@5065000",
            gfxcc=nodes["/soc/qcom,gfxcc@5065000"],
            cx_path="/soc/qcom,gdsc@5066004",
            cx=nodes["/soc/qcom,gdsc@5066004"],
            gx_path="/soc/qcom,gdsc@5066094",
            gx=nodes["/soc/qcom,gdsc@5066094"],
            initial_pwrlevel=6,
            pwrlevels=[{"index": 6, "frequency_hz": 257000000}])

    def test_positive_gfxcc_cpr4_and_mx_contract(self):
        power = self.call(self.make_nodes())
        self.assertEqual(power["initial_target"]["frequency_hz"], 257000000)
        self.assertEqual(power["initial_target"]["gfx_corner"], 2)
        self.assertEqual(power["initial_target"]["mx_level"], "0x80")
        self.assertEqual(power["cpr4"]["corners"], 8)
        self.assertEqual(power["cpr4"]["pm8005_s1"]["transport"], "spmi")
        spmi = power["cpr4"]["pm8005_s1"]["spmi"]
        self.assertEqual(spmi["sid"], 5)
        self.assertEqual(spmi["usid"], 0)
        self.assertEqual(spmi["ppid"], "0x514")
        self.assertEqual(spmi["ee"], 0)
        self.assertEqual(spmi["reserved_chan"], 0x1ff)
        self.assertFalse(spmi["force_type_present"])
        self.assertEqual(power["cpr4"]["mem_acc_supply"]["label"], "gfx_mem_acc_corner")
        self.assertEqual(power["shared_mx"]["resource_name"], "rwmx")
        self.assertEqual(power["shared_mx"]["resource_id"], 0)
        self.assertEqual(power["hwio_reference"]["registers"]["GPU_GX_BCR"], "0x1090")
        self.assertTrue(power["shared_mx"]["must_use_single_owner"])
        self.assertEqual(len(power["blockers"]), 4)
        cpr = power["cpr4"]
        self.assertEqual(cpr["target_quotients_by_corner"][0], list(range(16)))
        self.assertEqual(cpr["ro_scaling_factors_by_corner"][7], [1] * 16)
        self.assertEqual(cpr["closed_loop_voltage_adjustment_by_combo_uv"][2],
                         [0] * 8)
        self.assertEqual(cpr["fused_closed_loop_voltage_adjustment_map"],
                         [0, 0, 0, 0, 1, 2, 3, 4])
        self.assertEqual(cpr["aging_ro_scaling_factor"], 1620)
        self.assertEqual(cpr["aging_allow_voltage_adjustment"], 0)
        self.assertEqual(cpr["aging_allow_open_loop_voltage_adjustment"], 1)
        self.assertEqual(cpr["aging_max_voltage_adjustment_uv"], 15000)

    def test_wrong_gx_bcr_address_is_rejected(self):
        nodes = self.make_nodes()
        nodes["/soc/qcom,gdsc@5066094"]["reg"] = be32(
            0x05066094, 4, 0x05065130, 4, 0x05066098, 4)
        with self.assertRaisesRegex(board.BoardInventoryError, "GX BCR offset differs"):
            self.call(nodes)

    def test_bad_fmax_row_count_is_rejected(self):
        nodes = self.make_nodes()
        nodes["/soc/qcom,gfxcc@5065000"]["qcom,gfxfreq-speedbin0"] = be32(
            0, 0, 0, 180000000, 1)
        with self.assertRaisesRegex(board.BoardInventoryError, "3-cell rows"):
            self.call(nodes)

    def test_mx_alias_mismatch_is_rejected(self):
        nodes = self.make_nodes()
        nodes["/soc/qcom,rpm-smd/rpm-regulator-smpa9/regulator-s9-level-other"] = {
            "phandle": be32(0x5b),
            "compatible": b"qcom,rpm-smd-regulator\0",
            "regulator-name": b"other_mx\0",
            "qcom,set": be32(3),
            "regulator-min-microvolt": be32(16),
            "regulator-max-microvolt": be32(384),
        }
        nodes["/soc/qcom,gfxcc@5065000"]["vdd_gpu_mx-supply"] = be32(0x5b)
        with self.assertRaisesRegex(board.BoardInventoryError, "same shared MX regulator"):
            self.call(nodes)

    def test_pm8005_must_be_spmi_qpnp_not_rpm(self):
        nodes = self.make_nodes()
        nodes["/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400"]["compatible"] = \
            b"qcom,rpm-smd-regulator\0"
        with self.assertRaisesRegex(board.BoardInventoryError,
                                    "pm8005_s1 is not a qcom,qpnp-regulator"):
            self.call(nodes)

    def test_missing_cpr4_calibration_arrays_are_rejected(self):
        nodes = self.make_nodes()
        del nodes["/soc/cpr4-ctrl@5061000/thread@0/regulator"]["qcom,cpr-target-quotients"]
        with self.assertRaisesRegex(board.BoardInventoryError, "target quotients"):
            self.call(nodes)

    def test_bad_fused_adjustment_map_and_aging_length_are_rejected(self):
        nodes = self.make_nodes()
        nodes["/soc/cpr4-ctrl@5061000/thread@0/regulator"][
            "qcom,cpr-fused-closed-loop-voltage-adjustment-map"] = be32(
                0, 0, 0, 0, 1, 2, 3, 3)
        with self.assertRaisesRegex(board.BoardInventoryError,
                                    "fused closed-loop adjustment map"):
            self.call(nodes)
        nodes = self.make_nodes()
        nodes["/soc/cpr4-ctrl@5061000/thread@0/regulator"][
            "qcom,cpr-ro-scaling-factor"] = be32(*([1] * 127))
        with self.assertRaisesRegex(board.BoardInventoryError,
                                    "target quotient/RO scale arrays"):
            self.call(nodes)


if __name__ == "__main__":
    unittest.main()
