from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
MODULE = SCRIPTS / "cheeseburger_rpm_r268_audit.py"
SPEC = importlib.util.spec_from_file_location("cheeseburger_rpm_r268_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

WORKSPACE = ROOT.parent
HAVE_R264 = all((WORKSPACE / p).is_file() for p in (
    audit.R264_FD,
    audit.R264_PACKAGE,
    audit.R264_OBS,
    audit.PUBLIC_GLINK,
))


@unittest.skipUnless(HAVE_R264, "R2.64/R2.68 local evidence assets are unavailable")
class R268AssetTests(unittest.TestCase):
    def test_r264_four_identity_levels_and_boundary(self):
        report = audit.build_report()
        self.assertTrue(report["r264_inputs"]["package_firmware_matches"])
        self.assertTrue(report["r264_inputs"]["boot_matches_expected"])
        levels = report["a_identity_levels"]
        self.assertTrue(levels["public_pe_match"])
        self.assertTrue(levels["image_contains_pe"])
        self.assertEqual(levels["r264_fd_glink_pe_sha256"], audit.GLINK_SHA256)
        self.assertTrue(levels["callback_entry_bytes_match"])
        loaded = report["actual_loaded_instance"]
        self.assertTrue(loaded["loaded_instance_observed"])
        self.assertEqual(loaded["boot_nonce"], "9f329ae61a37580b")
        self.assertEqual(loaded["attempt"], 1)
        path = report["callback_path_execution"]
        self.assertTrue(path["entry_and_return_observed"])
        self.assertFalse(path["internal_glink_path_observed"])
        self.assertFalse(path["strict_capture_ready"])
        self.assertIn("capture_not_lossless_during_capture",
                      path["strict_capture_reasons"])

    def test_r268_report_keeps_external_questions_unknown(self):
        report = audit.build_report()
        conclusions = report["conclusions"]
        self.assertEqual(conclusions["predecessor_session_established"], "unknown")
        self.assertEqual(conclusions["predecessor_cleanup_completed"], "unknown")
        self.assertEqual(conclusions["ap_fifo_global_exclusion"], "unknown")
        self.assertFalse(conclusions["production_enabled"])
        self.assertFalse(conclusions["r3_authorized"])
        android = report["android_comparison_evidence"]
        self.assertIn("2009080001", android["fingerprint"])
        self.assertIn("4.4.205-perf+", android["running_kernel"])
        self.assertTrue(android["running_kernel_matches_201203_ota"])
        self.assertIn("unknown", android["live_boot_partition"])


class R268PrototypeTests(unittest.TestCase):
    def test_record_prototype_reuses_rebs_and_never_promotes_authority(self):
        header = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkHandoffRecord.h").read_text(
            encoding="utf-8")
        for token in (
            '#include "RpmEbsCapture.h"',
            "RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER",
            "RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT",
            "RPM_GLINK_HANDOFF_STAGE_TX_PUBLISH",
            "RPM_GLINK_HANDOFF_STAGE_WAIT_RESULT",
            "RPM_GLINK_HANDOFF_STAGE_POST_ACCESS",
            "RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT",
            "RPM_GLINK_HANDOFF_OUTCOME_NEVER_ESTABLISHED",
            "RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE",
            "RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_OPEN_FAILED",
            "RPM_GLINK_HANDOFF_OUTCOME_PUBLISHED_INCOMPLETE",
            "RPM_GLINK_HANDOFF_OUTCOME_POST_CLEANUP_ACCESS",
            "RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE",
            "RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE",
            "RPM_EBS_STAGE_GLINK_BEFORE",
            "RPM_EBS_STAGE_GLINK_AFTER",
            "ExpectedEntryCallback",
            "RPM_GLINK_HANDOFF_BLOCK_REMOTE_UNOBSERVED",
            "RPM_GLINK_HANDOFF_BLOCK_GLOBAL_UNOBSERVED",
        ):
            self.assertIn(token, header)
        for forbidden in (
            "writeMmio", "readMmio", "submitV0WithPolicy",
            "resourceSubmitEnabled", "IODeviceMemory", "IOMemoryMap",
            "RemoteResetProven = 1u", "GlobalExclusionProven = 1u",
        ):
            self.assertNotIn(forbidden, header)
        build = (ROOT / "scripts/build-cheeseburger-input.py").read_text(encoding="utf-8")
        self.assertIn(
            "('cheeseburger_rpm_glink_handoff_record', 'RpmGlinkHandoffRecord.h')",
            build,
        )
        host = (ROOT / "tests/macos/cheeseburger_rpm_glink_handoff_record.cpp").read_text(
            encoding="utf-8")
        for token in (
            "test_established_local_complete",
            "test_callback_envelope_missing_or_partial",
            "test_cleanup_only_history_is_distinct",
            "test_callback_envelope_order_identity_and_return",
            "test_history_conflict_is_rejected",
            "test_never_established_requires_coverage",
            "test_cleanup_open_failed_not_never_established",
            "test_published_incomplete",
            "test_post_cleanup_access",
            "test_history_unknown_is_not_promoted",
            "test_missing_exit_duplicate_and_cross_boot",
            "test_same_attempt_binding_and_crc",
            "test_r2107_wrapper_only_shape_stays_unresolved",
            "test_sealed_record_rejects_late_event_without_change",
            "PASS: R2.68",
            "PASS: R2.69",
        ):
            self.assertIn(token, host)


if __name__ == "__main__":
    unittest.main()
