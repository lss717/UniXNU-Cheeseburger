from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
MODULE = ROOT / "scripts/cheeseburger_rpm_r255_hyp_path_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r255_hyp_path_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

ASSETS = ROOT.parent / "img/a7-boot-handoff-20261228/extracted-boot"
HEADER = ROOT.parent / "img/a7-boot-handoff-20261228/scm_sip_interface.h"
HAVE_ASSETS = (ASSETS / "hyp.mbn").is_file() and HEADER.is_file()


class R255DecoderTests(unittest.TestCase):
    def test_hyp_instruction_subset(self):
        self.assertEqual(audit.decode_instruction(0x52A04015, 0x85814E1C)["imm"], 0x02000000)
        self.assertEqual(audit.decode_instruction(0x728061F5, 0x85814E20)["imm"], 0x030F)
        add = audit.decode_instruction(0x110006A0, 0x85814E2C)
        self.assertEqual((add["mnemonic"], add["rd"], add["rn"], add["imm"]),
                         ("add_imm", 0, 21, 1))
        self.assertEqual(audit.decode_instruction(0x94000650, 0x85814E48),
                         {"mnemonic": "bl", "target": 0x85816788})
        self.assertEqual(audit.decode_instruction(0x92A004C8, 0x85814E8C)["mnemonic"], "movn64")
        self.assertEqual(audit.decode_instruction(0xF2900008, 0x85814E90)["mnemonic"], "movk64")
        self.assertEqual(audit.decode_instruction(0x321307EA, 0x85814F00)["imm"], 0x6000)
        add_addr = audit.decode_instruction(0x9153A26B, 0x85814F04)
        self.assertEqual((add_addr["mnemonic"], add_addr["rd"], add_addr["rn"], add_addr["imm"]),
                         ("add_imm", 11, 19, 0x4E8000))
        self.assertEqual(audit.decode_instruction(0xA900AFEA, 0x85814F10)["imm"], 8)
        self.assertEqual(audit.decode_instruction(0xF9000FEB, 0x85814F14)["imm"], 0x18)

    def test_header_macro_evaluation(self):
        text = (
            "#define TZ_OWNER_SIP 2\n"
            "#define TZ_SVC_DUMP 3\n"
            "#define TZ_DUMP_RPM_ONLINE_ID \\\n"
            "  TZ_SYSCALL_CREATE_SMC_ID(TZ_OWNER_SIP, TZ_SVC_DUMP, 0x0F)\n"
            "#define TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID \\\n"
            "  TZ_SYSCALL_CREATE_SMC_ID(TZ_OWNER_SIP, TZ_SVC_DUMP, 0x10)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "header.h"
            path.write_text(text, encoding="utf-8")
            parsed = audit.parse_header_ids(path)
        self.assertEqual(parsed["evaluated"]["TZ_DUMP_RPM_ONLINE_ID"], "0x200030f")
        self.assertEqual(parsed["evaluated"]["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"], "0x2000310")
        self.assertTrue(all(parsed["checks"].values()))


@unittest.skipUnless(HAVE_ASSETS, "local 200908 HYP/header artifacts are unavailable")
class R255AssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw_hyp = (ASSETS / "hyp.mbn").read_bytes()

    def test_static_hyp_path_and_table(self):
        report = audit.audit_workspace(ROOT.parent)
        self.assertTrue(all(report["checks"].values()), {
            key: value for key, value in report["checks"].items() if not value
        })
        table = report["candidate_dispatch_table"]
        self.assertEqual(table["entry_count"], 25)
        by_id = {entry["smc_id"]: entry for entry in table["entries"]}
        self.assertEqual(by_id["0x200030f"]["handler"], "0x85814e04")
        self.assertEqual(by_id["0x32000105"]["handler"], "0x85814f80")
        handler = report["rpm_online_handler"]
        self.assertEqual(handler["constants"]["first_smc_id_w0"], "0x2000310")
        self.assertEqual(handler["constants"]["second_smc_id_w0"], "0x200030f")
        self.assertEqual(handler["rpm_unlock_error_string"],
                         "Syscall into TZ to Halt and XPU unlock RPM Regions failed!")
        self.assertEqual(handler["message_descriptor"]["slots_qwords"],
                         ["0x6000", "0x778000", "0x778000"])
        self.assertEqual(handler["direct_branch_callers"], [])
        verdict = report["verdict"]
        self.assertFalse(verdict["direct_call_reachability_proven"])
        self.assertFalse(verdict["runtime_execution_proven"])
        self.assertFalse(verdict["xnu_handoff_proven"])
        self.assertFalse(verdict["r3_authorized"])
        self.assertFalse(verdict["production_enabled"])

    def test_msg_base_mutation_is_rejected(self):
        base_image = audit.r254.ELFImage(self.raw_hyp, "hyp.mbn")
        off = base_image.va_to_file(0x85814F04)
        mutated = bytearray(self.raw_hyp)
        struct.pack_into("<I", mutated, off, 0x9153A66B)  # add #0x4e9<<12
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            artifacts = tmp / "artifacts"
            artifacts.mkdir()
            (artifacts / "hyp.mbn").write_bytes(bytes(mutated))
            shutil.copyfile(HEADER, tmp / "scm_sip_interface.h")
            report = audit.audit_workspace(tmp, Path("artifacts"), Path("scm_sip_interface.h"))
        self.assertFalse(report["checks"]["message_descriptor_is_0x6000_at_0x778000"])


if __name__ == "__main__":
    unittest.main()
