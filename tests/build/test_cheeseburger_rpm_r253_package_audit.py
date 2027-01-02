from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r253_package_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r253_package_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

RUN = WORKSPACE / "img/ab-runs/r253-npa-tracker-20261231"
R252_RUN = WORKSPACE / "img/ab-runs/r252-npa-diag-20261231"
R248_RUN = WORKSPACE / "img/ab-runs/r248-npa-token-20261231"
R247_RUN = WORKSPACE / "img/ab-runs/r247-stack-guard-20261231"
R241_RUN = WORKSPACE / "img/ab-runs/r241-ebs-guid-fix-20261231"
R232A_IMAGE = WORKSPACE / "img/ab-runs/r232a-boot-main-a7faf4cb-20261231/boot/cheeseburger-r232a-A-main-d5b4390f.img"
TEMPLATE = WORKSPACE / "img/ab-runs/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img"


class RpmR253PackageTests(unittest.TestCase):
    def test_argument_limit_and_required_fields_are_enforced(self):
        good = "cufsroot=1 offline-scaler-cpu=1 rd=md0-ufs cb-rebs=1 sheng-data-persist=2 allow-root-hash-mismatch=1"
        result = audit.r247.check_args(good)
        self.assertTrue(result["required_present"])
        self.assertEqual(result["count"], 6)
        self.assertLessEqual(result["bytes_with_nul"], 1024)
        bad = audit.r247.check_args("cufsroot=1 offline-scaler-cpu=1")
        self.assertFalse(bad["required_present"])

    @unittest.skipUnless(all(p.is_file() for p in (
        RUN / "cheeseburger-r253-A-rebs.img",
        RUN / "r253.adt", RUN / "r253.toml", RUN / "r253.kernel",
        R252_RUN / "firmware/MSM8998PKG_UEFI.fd",
        R248_RUN / "firmware/MSM8998PKG_UEFI.fd",
        R247_RUN / "firmware/MSM8998PKG_UEFI.fd",
        R241_RUN / "firmware/MSM8998PKG_UEFI.fd",
        R232A_IMAGE, TEMPLATE)), "R2.53 package artifacts are unavailable")
    def test_final_r253_package_cross_checks(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = audit.main([
                "--run-dir", str(RUN),
                "--r252-fd", str(R252_RUN / "firmware/MSM8998PKG_UEFI.fd"),
                "--r248-fd", str(R248_RUN / "firmware/MSM8998PKG_UEFI.fd"),
                "--r247-fd", str(R247_RUN / "firmware/MSM8998PKG_UEFI.fd"),
                "--r241-fd", str(R241_RUN / "firmware/MSM8998PKG_UEFI.fd"),
                "--r232a-image", str(R232A_IMAGE),
                "--template", str(TEMPLATE),
            ])
        self.assertEqual(rc, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
