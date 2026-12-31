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
MODULE = ROOT / "scripts/cheeseburger_rpm_r256_tz_dispatch_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r256_tz_dispatch_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

ASSETS = ROOT.parent / "img/a7-boot-handoff-20261228/extracted-boot"
HEADER = ROOT.parent / "img/a7-boot-handoff-20261228/scm_sip_interface.h"
HAVE_ASSETS = (ASSETS / "tz.mbn").is_file() and HEADER.is_file()


class R256ConstantTests(unittest.TestCase):
    def test_table_geometry(self):
        self.assertEqual(audit.TZ_DISPATCH_STRIDE, 0x18)
        self.assertEqual((audit.TZ_DISPATCH_END - audit.TZ_DISPATCH_START) // audit.TZ_DISPATCH_STRIDE, 126)
        self.assertEqual(audit.TZ_DUMP_RPM_ONLINE_ID, 0x0200030F)
        self.assertEqual(audit.TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID, 0x02000310)


@unittest.skipUnless(HAVE_ASSETS, "local 200908 TZ/header artifacts are unavailable")
class R256AssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw_tz = (ASSETS / "tz.mbn").read_bytes()

    def test_tz_dispatch_records_and_handler_shapes(self):
        report = audit.audit_workspace(ROOT.parent)
        self.assertTrue(all(report["checks"].values()), {
            key: value for key, value in report["checks"].items() if not value
        })
        records = report["dispatch_table"]["target_records"]
        self.assertEqual(records["TZ_DUMP_RPM_ONLINE_ID"]["handler"], "0x1c0178fc")
        self.assertEqual(records["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"]["handler"], "0x1c019ce0")
        self.assertEqual(records["HYP_XPU_PROTECT_ID"]["handler"], "0x1c05afbc")
        rpm_first = report["handlers"]["TZ_DUMP_RPM_ONLINE_ID"]["first_instructions"]
        self.assertEqual(len(rpm_first), 1)
        self.assertEqual(rpm_first[0]["word"], "0xd65f03c0")
        self.assertFalse(report["handlers"]["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"]["entry_is_single_ret"])
        self.assertFalse(report["handlers"]["HYP_XPU_PROTECT_ID"]["entry_is_single_ret"])
        self.assertEqual([p["va"] for p in report["dispatch_table"]["pointer_pair_copies"]],
                         ["0x1c108dc8", "0x1c109488"])
        verdict = report["verdict"]
        self.assertFalse(verdict["rpm_online_handler_effect_proven"])
        self.assertFalse(verdict["runtime_execution_proven"])
        self.assertFalse(verdict["xnu_handoff_proven"])
        self.assertFalse(verdict["r3_authorized"])
        self.assertFalse(verdict["production_enabled"])

    def test_rpm_online_ret_mutation_is_rejected(self):
        base_image = audit.r254.ELFImage(self.raw_tz, "tz.mbn")
        off = base_image.va_to_file(0x1C0178FC)
        mutated = bytearray(self.raw_tz)
        struct.pack_into("<I", mutated, off, 0xD503201F)  # NOP instead of RET
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            artifacts = tmp / "artifacts"
            artifacts.mkdir()
            (artifacts / "tz.mbn").write_bytes(bytes(mutated))
            shutil.copyfile(HEADER, tmp / "scm_sip_interface.h")
            report = audit.audit_workspace(tmp, Path("artifacts"), Path("scm_sip_interface.h"))
        self.assertFalse(report["checks"]["rpm_online_handler_is_single_ret"])


if __name__ == "__main__":
    unittest.main()
