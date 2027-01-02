from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r258_coresight_audit.py"
REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r258-coresight-feasibility-20261231.json"
SPEC = importlib.util.spec_from_file_location("rpm_r258_coresight_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

WORKSPACE = ROOT.parent
HAVE_ASSETS = all(
    (WORKSPACE / rel).is_file()
    for rel in (
        audit.R253_FD_REL,
        audit.ANDROID_DTB_REL,
        audit.PVT1_DTB_REL,
        audit.ANDROID_CONFIG_REL,
        audit.Q10_CORESIGHT_REL,
        audit.Q10_DTSI_REL,
        audit.LINEAGE_CORESIGHT_REL / "coresight-remote-etm.c",
        audit.REPO_ROOT / audit.NATIVE_REL,
    )
)


class R258HostTests(unittest.TestCase):
    def test_arm64_decode_helpers_match_real_dtplatform_consumer_words(self):
        self.assertEqual(audit._decode_adr(0x44D8, 0x10010960), 0x6604)
        self.assertEqual(audit._decode_bl(0x44EC, 0x940000A5), 0x4780)

    def test_committed_report_has_fail_closed_verdict(self):
        data = json.loads(REPORT.read_text(encoding="utf-8"))
        self.assertTrue(all(data["checks"].values()))
        self.assertEqual(data["uefi_fd"]["embedded_dtb"]["fdt"]["coresight_node_count"], 17)
        self.assertEqual(data["uefi_fd"]["embedded_dtb"]["fdt"]["coresight_disabled_count"], 17)
        self.assertEqual(data["uefi_fd"]["embedded_dtb"]["fdt"]["remote_etm_count"], 0)
        self.assertEqual(data["uefi_fd"]["dalsys_qdss"]["qdss_identifier_count"], 164)
        entry = data["uefi_fd"]["dalsys_qdss"]["resource_entries"][0]
        self.assertEqual(entry["base"], 0x06000000)
        self.assertEqual(entry["size"], 0x02000000)
        self.assertEqual(data["uefi_fd"]["direct_code_mmio_scan"]["hit_count"], 0)
        self.assertFalse(data["android_config"]["flags"]["CONFIG_CORESIGHT_REMOTE_ETM"])
        self.assertFalse(data["android_config"]["flags"]["CONFIG_CORESIGHT_SOURCE_ETM4X"])
        self.assertEqual(data["android_dtb"]["fdt"]["remote_etm_names"], ["modem_etm0", "audio_etm0", "rpm_etm0"])
        verdict = data["verdict"]
        self.assertFalse(verdict["existing_supported_coresight_path_can_cover_pre_ebs_callbacks"])
        self.assertFalse(verdict["existing_supported_coresight_path_can_distinguish_open_early_from_apss_tx"])
        self.assertFalse(verdict["existing_supported_coresight_path_provides_independent_rpm_execution_evidence"])
        self.assertFalse(verdict["existing_supported_coresight_path_proves_ap_fifo_exclusive_writer"])
        self.assertFalse(verdict["diagnostic_image_recommended"])
        self.assertFalse(verdict["r3_authorized"])
        self.assertFalse(verdict["production_enabled"])

    def test_feasibility_table_uses_explicit_unknowns_and_stop(self):
        data = json.loads(REPORT.read_text(encoding="utf-8"))
        rows = data["feasibility_table"]
        self.assertEqual(len(rows), 6)
        by_question = {row["question"]: row for row in rows}
        self.assertIn("GlinkDxe", next(k for k in by_question if "cover GlinkDxe" in k))
        rpm_row = next(row for question, row in by_question.items() if "RPM executed" in question)
        self.assertEqual(rpm_row["verdict"], "unknown / not collected")
        image_row = next(row for question, row in by_question.items() if "diagnostic boot image" in question)
        self.assertEqual(image_row["verdict"], "no")


@unittest.skipUnless(HAVE_ASSETS, "local R2.58 offline evidence assets are unavailable")
class R258AssetTests(unittest.TestCase):
    def test_r258_rebuild_matches_core_facts(self):
        report = audit.audit_workspace(WORKSPACE)
        self.assertTrue(all(report["checks"].values()), {
            key: value for key, value in report["checks"].items() if not value
        })
        self.assertEqual(report["android_config"]["lines"]["CONFIG_CORESIGHT_REMOTE_ETM"],
                         "# CONFIG_CORESIGHT_REMOTE_ETM is not set")
        self.assertEqual(report["android_config"]["lines"]["CONFIG_CORESIGHT_SOURCE_ETM4X"],
                         "# CONFIG_CORESIGHT_SOURCE_ETM4X is not set")
        self.assertEqual(report["reference_sources"]["q10"]["lines"]["rpm_etm_inst_id"]["line"], 1553)
        self.assertEqual(report["reference_sources"]["lineage"]["qmi_header"]["lines"]["qmi_service_id"]["line"], 18)
        self.assertEqual(report["reference_sources"]["lineage"]["remote_etm"]["lines"]["qmi_unavailable"]["line"], 78)
        self.assertEqual(report["uefi_fd"]["embedded_dtb"]["consumer"]["adr_target"], 0x6604)
        self.assertEqual(report["uefi_fd"]["embedded_dtb"]["consumer"]["bl_target"], 0x4780)
        self.assertIn(report["uefi_fd"]["direct_code_mmio_scan"].get("hit_count"), (None, 0))


if __name__ == "__main__":
    unittest.main()