from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r254_owner_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r254_owner_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

ASSETS = ROOT.parent / "img/a7-boot-handoff-20261228/extracted-boot"
HAVE_ASSETS = all((ASSETS / name).is_file() for name in audit.EXPECTED_SHA256)


class R254DecoderTests(unittest.TestCase):
    def test_known_aarch64_evidence_words(self):
        self.assertEqual(audit.decode_instruction(0xD0000688, 0x1C0344C0), {
            "mnemonic": "adrp", "rd": 8, "page": 0x1C106000})
        self.assertEqual(audit.decode_instruction(0xF942E509, 0x1C0344C4), {
            "mnemonic": "ldr64", "rt": 9, "rn": 8, "imm": 0x5C8})
        self.assertEqual(audit.decode_instruction(0xB900013F, 0x1C0344C8), {
            "mnemonic": "str32", "rt": 31, "rn": 9, "imm": 0})
        self.assertEqual(audit.decode_instruction(0x52ACEE49, 0x1C0340A8)["imm"], 0x67720000)
        self.assertEqual(audit.decode_instruction(0x728E8609, 0x1C0340AC)["imm"], 0x7430)
        cmp_word = audit.decode_instruction(0x6B09019F, 0x1C0340C0)
        self.assertEqual(cmp_word["mnemonic"], "subs32_reg")
        self.assertEqual((cmp_word["rd"], cmp_word["rn"], cmp_word["rm"]), (31, 12, 9))
        cbnz = audit.decode_instruction(0x350000D2, 0x1C01B978)
        self.assertEqual((cbnz["mnemonic"], cbnz["rt"], cbnz["target"]),
                         ("cbnz", 18, 0x1C01B990))
        self.assertEqual(audit.decode_instruction(0x940055FC, 0x1C01B97C)["target"], 0x1C03116C)
        self.assertEqual(audit.decode_instruction(0x14000CD5, 0x1C03116C)["target"], 0x1C0344C0)
        movz = audit.decode_instruction(0x52A002A8, 0x1C095018)
        movk = audit.decode_instruction(0x729E0008, 0x1C09501C)
        self.assertEqual((movz["mnemonic"], movz["imm"], movz["hw"]), ("movz32", 0x150000, 1))
        self.assertEqual((movk["mnemonic"], movk["imm"], movk["hw"]), ("movk32", 0xF000, 0))
        self.assertEqual(audit._movz_movk_value([0x52A002A8, 0x729E0008], 8), 0x15F000)
        self.assertEqual(audit.decode_instruction(0x2A1303E0, 0x1C04FAF8)["mnemonic"], "orr32")

    def test_truncated_elf_is_rejected(self):
        with self.assertRaises(ValueError):
            audit.ELFImage(b"\x7fELF" + b"\0" * 60, "truncated")


@unittest.skipUnless(HAVE_ASSETS, "local 200908 boot artifacts are unavailable")
class R254AssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {name: (ASSETS / name).read_bytes() for name in audit.EXPECTED_SHA256}

    def test_workspace_audit_matches_expected_static_scope(self):
        report = audit.audit_workspace(ROOT.parent)
        self.assertTrue(report["all_static_checks_ok"], {
            section: {key: value for key, value in report[section]["checks"].items() if not value}
            for section in ("tz", "xbl", "hyp", "abl", "rpm")
        })
        self.assertTrue(report["provenance"]["all_match"])
        pair = report["tz"]["static_client_record"]
        self.assertEqual(pair["first_id"]["name"], "tz2r")
        self.assertEqual(pair["second_id"]["name"], "r2tz")
        self.assertEqual(pair["preceding_string"], "rpm")
        self.assertEqual(report["tz"]["conditional_shared_toc_clear_path"]["resolved_write_address"],
                         "0x77ef00")
        self.assertEqual(report["tz"]["unknown_mmio_helper_path"]["resolved_address"],
                         "0x15f000")
        self.assertEqual(report["xbl"]["rpm_msg_region_table_records"][0]["size"], "0x7000")
        self.assertEqual(report["xbl"]["embedded_addmem_templates"][0]["size"], "0x8000")
        self.assertEqual(report["hyp"]["rpm_msgram_qword_pairs"][0]["file_offset"], "0x2afe0")
        verdict = report["verdict"]
        self.assertFalse(verdict["tz_runtime_path_execution_proven"])
        self.assertFalse(verdict["predecessor_exit_proven"])
        self.assertFalse(verdict["ap_fifo_global_exclusion_proven"])
        self.assertFalse(verdict["rpm_remote_reset_proven"])
        self.assertFalse(verdict["same_boot_evidence_generated"])
        self.assertFalse(verdict["r3_authorized"])
        self.assertFalse(verdict["production_enabled"])

    def test_tz_clear_sequence_mutation_is_rejected(self):
        raw = bytearray(self.raw["tz.mbn"])
        image = audit.ELFImage(raw, "tz.mbn")
        off = image.va_to_file(0x1C0344C8)
        struct.pack_into("<I", raw, off, 0xB9000120)  # str w0,[x9] instead of wzr
        report = audit.analyze_tz(bytes(raw), expected_sha256=None)
        self.assertFalse(report["checks"]["toc_clear_sequence_resolves_to_0x77ef00"])

    def test_tz_mmio_sequence_mutation_is_rejected(self):
        raw = bytearray(self.raw["tz.mbn"])
        image = audit.ELFImage(raw, "tz.mbn")
        off = image.va_to_file(0x1C095018)
        struct.pack_into("<I", raw, off, 0x52A002C8)  # movz w8,#0x16,lsl#16
        report = audit.analyze_tz(bytes(raw), expected_sha256=None)
        self.assertFalse(report["checks"]["unknown_mmio_helper_sequence_verified"])

    def test_tz_ap_id_mutation_is_rejected(self):
        raw = bytearray(self.raw["tz.mbn"])
        image = audit.ELFImage(raw, "tz.mbn")
        off = image.va_to_file(0x1C0D46A8)
        struct.pack_into("<I", raw, off, audit.AP_TX_FIFO_ID)
        report = audit.analyze_tz(bytes(raw), expected_sha256=None)
        self.assertFalse(report["checks"]["unique_tz_fifo_pair"])
        self.assertGreater(report["ap_fifo_id_data_word_counts"]["ap2r"], 0)

    def test_xbl_region_size_mutation_is_rejected(self):
        raw = bytearray(self.raw["xbl.elf"])
        image = audit.ELFImage(raw, "xbl.elf")
        off = image.va_to_file(0x85E5914C)  # size field at record + 4
        struct.pack_into("<I", raw, off, 0x6FF0)
        report = audit.analyze_xbl(bytes(raw), expected_sha256=None)
        self.assertFalse(report["checks"]["unique_rpm_msg_region_table_record"])


if __name__ == "__main__":
    unittest.main()
