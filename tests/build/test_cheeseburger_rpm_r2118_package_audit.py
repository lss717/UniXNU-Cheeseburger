from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2118_package_audit as audit  # noqa: E402

ARCHIVE = next((
    path for path in (
        ROOT.parent / "img/ab-runs/r2118-handoff-evidence-20270102",
        ROOT.parent / "r2118-handoff-evidence-20270102",
    ) if path.is_dir()
), ROOT.parent / "img/ab-runs/r2118-handoff-evidence-20270102")


class R2118PackageAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARCHIVE.is_dir():
            raise unittest.SkipTest("R2.118 local package archive is absent")
        cls.evidence = audit.collect_evidence(ARCHIVE)

    def test_positive_candidate(self) -> None:
        checks = audit.evaluate_evidence(self.evidence)
        failed = [key for key, ok in checks.items() if not ok]
        self.assertEqual(failed, [])
        self.assertEqual(self.evidence["fd"]["module_count"], 81)
        self.assertEqual(self.evidence["image"]["sha256"], audit.IMAGE_SHA256)
        self.assertEqual(self.evidence["payload"]["args_bytes_with_nul"], 993)
        self.assertEqual(
            self.evidence["adt"]["placeholders"]["unixnu,rpm-handoff-evidence-v1"],
            {"length": 256, "all_zero": True, "expected_length": 256},
        )

    def test_negative_checks_are_specific(self) -> None:
        evidence = copy.deepcopy(self.evidence)
        evidence["payload"]["tokens"].append("cb-usbdiag=1")
        evidence["payload"]["args_bytes_with_nul"] = 1025
        evidence["adt"]["placeholders"]["unixnu,rpm-handoff-evidence-v1"]["all_zero"] = False
        evidence["fd"]["module_count"] = 80
        evidence["fd"]["modules"]["GlinkDxe"]["sha256"] = "00" * 32
        evidence["kernel_features"]["cb_hev_chunk"] = 0
        checks = audit.evaluate_evidence(evidence)
        for name in (
            "args_no_mixed_diagnostics", "args_bytes_exact",
            "adt_placeholders_all_zero", "fd_module_count_81",
            "vendor_modules_unchanged", "kernel_has_cb_hev_hdr_chunk_end",
        ):
            self.assertFalse(checks[name], name)


if __name__ == "__main__":
    unittest.main()
