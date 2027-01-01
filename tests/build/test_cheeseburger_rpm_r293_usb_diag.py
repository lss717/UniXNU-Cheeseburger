from pathlib import Path
import importlib.util
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r293_usb_diag.py"
SPEC = importlib.util.spec_from_file_location("r293_usb_diag", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def real_phases():
    return MOD._observed_phase_defaults(post=False), MOD._observed_phase_defaults(post=True)


def declared_source_mask():
    return (MOD.SOURCE_UEFI_PRE_MAP | MOD.SOURCE_UEFI_POST_EBS |
            MOD.SOURCE_REBS_NONCE_LINK | MOD.SOURCE_STATIC_AUDIT)


class RpmR293UsbDiagTests(unittest.TestCase):
    def test_header_constants_match_wire_layout(self):
        self.assertEqual(MOD.MAGIC, 0x44425355)
        self.assertEqual(MOD.SIZE, 512)
        self.assertEqual(MOD.PHASE_OFFSETS, (0x40, 0x100))
        self.assertEqual(MOD.TRAILER_OFFSET, 0x1c0)
        self.assertEqual(MOD.CRC_OFFSET, 0x1fc)

    def test_default_disabled_produces_no_record(self):
        result = MOD.build_record(enabled=False)
        self.assertEqual(result["status"], "disabled")
        self.assertIsNone(result["record"])
        self.assertFalse(result["hardware_evidence_ready"])

    def test_host_replay_is_diagnostic_only_and_never_handoff(self):
        replay = MOD.host_replay()
        raw = bytes.fromhex(replay["record"]["hex"])
        self.assertEqual(len(raw), 512)
        parsed = MOD.parse_record(raw)
        self.assertEqual(parsed["issues"], [])
        self.assertEqual(parsed["handoff_record_valid"], 0)
        self.assertEqual(parsed["handoff_kind"], MOD.HANDOFF_DIAGNOSTIC_ONLY)
        assess = replay["assessment"]
        self.assertTrue(assess["format_valid"])
        self.assertTrue(assess["simulation_only"])
        self.assertFalse(assess["hardware_observation_record_valid"])
        self.assertFalse(assess["handshake_admission_allowed"])
        self.assertFalse(assess["r3_authorized"])
        self.assertTrue(assess["observations"]["ebs_event_closed_post"])
        self.assertTrue(assess["observations"]["start_event_still_present_post"])

    def test_declared_runtime_record_is_structured_but_not_handshake(self):
        pre, post = real_phases()
        built = MOD.build_record(pre_map=pre, post_ebs=post,
                                 boot_nonce=0x0123456789ABCDEF,
                                 source_mask=declared_source_mask(),
                                 writer_mask=MOD.WRITER_NPA_GLINK_BOUNDARY_STATIC,
                                 enabled=True)
        self.assertEqual(built["status"], "host_model_ready")
        parsed = MOD.parse_record(bytes.fromhex(built["record"]["hex"]))
        self.assertEqual(parsed["issues"], [])
        assess = MOD.assess_record(parsed)
        self.assertTrue(assess["declared_runtime_source"])
        self.assertTrue(assess["hardware_observation_record_valid"])
        self.assertFalse(assess["handoff_record_valid"])
        self.assertFalse(assess["handshake_admission_allowed"])
        self.assertFalse(assess["remote_cleanup_proven"])
        self.assertFalse(assess["global_exclusion_proven"])

    def test_handoff_abi_fields_are_rejected_and_crc_tamper_detected(self):
        pre, post = real_phases()
        blocked = MOD.build_record(pre_map=pre, post_ebs=post, boot_nonce=1,
                                   enabled=True, source_mask=declared_source_mask(),
                                   handoff_record_valid=True)
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("handoff_record_forbidden_for_usb_diag", blocked["blockers"])

        observed_request = MOD.build_record(
            pre_map=pre, post_ebs=post, boot_nonce=1, enabled=True,
            source_mask=declared_source_mask(),
            writer_mask=MOD.WRITER_USB_RPM_REQUEST_OBSERVED)
        self.assertEqual(observed_request["status"], "blocked")
        self.assertIn("writer_mask_observed_request_without_evidence",
                      observed_request["blockers"])

        built = MOD.build_record(pre_map=pre, post_ebs=post, boot_nonce=1,
                                 enabled=True, source_mask=declared_source_mask())
        raw = bytearray.fromhex(built["record"]["hex"])
        raw[10] ^= 1
        parsed = MOD.parse_record(bytes(raw))
        self.assertIn("crc", parsed["issues"])
        self.assertFalse(MOD.assess_record(parsed)["format_valid"])

    def test_unknown_identity_mismatch_and_cross_phase_instance_fail(self):
        pre, post = real_phases()
        post_missing = dict(post, state=MOD.STATE_UNOBSERVABLE)
        built = MOD.build_record(pre_map=pre, post_ebs=post_missing, boot_nonce=1,
                                 enabled=True, source_mask=declared_source_mask())
        assess = MOD.assess_record(MOD.parse_record(bytes.fromhex(built["record"]["hex"])))
        self.assertFalse(assess["hardware_observation_record_valid"])
        self.assertIn("post_ebs_not_observed", assess["blockers"])

        wrong_sha = MOD.build_record(
            pre_map=pre, post_ebs=post, boot_nonce=1, enabled=True,
            source_mask=declared_source_mask(), usb_sha256="00" * 32)
        assessment = MOD.assess_record(MOD.parse_record(bytes.fromhex(wrong_sha["record"]["hex"])))
        self.assertIn("usb_image_identity_mismatch", assessment["blockers"])

        changed_base = dict(post, image_base=post["image_base"] + 0x1000)
        changed = MOD.build_record(
            pre_map=pre, post_ebs=changed_base, boot_nonce=1, enabled=True,
            source_mask=declared_source_mask())
        assessment = MOD.assess_record(MOD.parse_record(bytes.fromhex(changed["record"]["hex"])))
        self.assertIn("image_instance_changed_between_phases", assessment["blockers"])

    def test_audit_package_ready_is_derived_not_hardcoded(self):
        with tempfile.TemporaryDirectory(prefix="r293-audit-") as td:
            root = Path(td)
            (root / "drivers/Test").mkdir(parents=True)
            (root / "devices/cheeseburger").mkdir(parents=True)
            (root / "drivers/Test/plugin.c").write_text(
                'const char *n = "unixnu,rpm-usb-diag-v1";\n', encoding="utf-8")
            (root / "devices/cheeseburger/board.toml").write_text(
                '"unixnu,rpm-usb-diag-v1" = "00"\n', encoding="utf-8")
            fv = root / "FVMAIN.Fv.txt"
            fv.write_text("EFI_FV_TOTAL_SIZE = 0x1000\nEFI_FV_TAKEN_SIZE = 0x0f00\n",
                          encoding="utf-8")
            report = MOD.audit_current(root, fvmain_txt=fv)
            self.assertEqual(report["fvmain"]["bytes"], 0x100)
            self.assertTrue(report["package_ready_for_build"], report["package_blockers"])
            self.assertFalse(report["hardware_handoff_admission"])
            self.assertFalse(report["r3_authorized"])

            fv.write_text("EFI_FV_TOTAL_SIZE = 0x1000\nEFI_FV_TAKEN_SIZE = 0x0ff8\n",
                          encoding="utf-8")
            tight = MOD.audit_current(root, fvmain_txt=fv)
            self.assertFalse(tight["package_ready_for_build"])
            self.assertIn("fvmain_headroom_insufficient_for_new_producer",
                          tight["package_blockers"])

    def test_actual_repository_has_no_integrated_producer(self):
        actual = MOD.audit_current(ROOT)
        self.assertFalse(actual["package_ready_for_build"])
        self.assertIn("usb_diag_uefi_or_xnu_producer_not_integrated",
                      actual["package_blockers"])
        self.assertFalse(actual["hardware_handoff_admission"])
        self.assertFalse(actual["r3_authorized"])


if __name__ == "__main__":
    unittest.main()
