from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2117_local_handoff as local  # noqa: E402

RUN = ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102"
TOC_R260 = ROOT.parent / "img/ab-runs/r260-ondevice-20261231/r260-toc-parse.json"


@unittest.skipUnless(RUN.is_dir(), "R2.112 local evidence directory unavailable")
class R2117LocalHandoffManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.record = local.build_manifest(
            RUN, toc_parse_path=TOC_R260 if TOC_R260.is_file() else None,
            reparse_raw=True)
        cls.raw = local.encode_record(cls.record)

    def test_actual_manifest_binds_same_boot_objects_and_keeps_gaps(self) -> None:
        parsed = local.parse_record(
            self.raw, expected_boot_nonce=self.record["binding"]["boot_nonce"])
        self.assertTrue(parsed["valid"], parsed)
        self.assertTrue(parsed["binding_valid"])
        self.assertEqual(parsed["boot_id"], 108378700)
        self.assertEqual(parsed["boot_nonce"], 0x4DF5836C9681E819)
        self.assertEqual(parsed["attempt"], 1)
        self.assertFalse(parsed["hardware_admission_allowed"])
        self.assertFalse(parsed["version_only_review_ready"])
        self.assertTrue(parsed["integrity_covers_record_only"])
        self.assertFalse(parsed["external_raw_reverified_by_parser"])
        self.assertTrue(parsed["record_claims_raw_capture_verified"])

        checks = self.record["binding"]["checks"]
        self.assertTrue(all(checks.values()), checks)
        self.assertTrue(self.record["binding"]["valid"])

        glink = self.record["images"]["glink"]
        self.assertEqual(glink["status"], "derived_address_only")
        self.assertEqual(glink["loaded_base"], "0x17fe68000")
        self.assertEqual(glink["callback_address"], "0x17fe69464")
        self.assertFalse(glink["runtime_hash_observed"])
        self.assertIsNone(glink["runtime_sha256"])

        npa = self.record["images"]["npa"]
        self.assertEqual(npa["loaded_base"], "0x17fe39000")
        self.assertEqual(npa["callback_address"], "0x17fe3a548")

        usb = self.record["images"]["usbconfig"]
        self.assertEqual(usb["status"], "observed_in_usb_diag")
        self.assertEqual(
            usb["runtime_sha256"],
            "c81450d139adbb7bc1744a2dc21388e35dac7876913224d04b1c298c4f386d6f")
        self.assertTrue(usb["runtime_sha256_matches_fixed"])
        self.assertEqual(self.record["usb_diagnostic"]["handoff_record_valid"], 0)
        self.assertEqual(self.record["usb_diagnostic"]["handoff_kind"], 1)
        self.assertTrue(self.record["usb_diagnostic"]["callback_returned_once"])

        self.assertTrue(self.record["toc"]["layout"]["matches_pvt1"])
        self.assertEqual(self.record["toc"]["full_toc"]["status"],
                         "rejected_nonce_mismatch")
        self.assertIsNone(self.record["toc"]["full_toc"]["digest_sha256"])

        pairs = self.record["timeline"]["pairs"]
        self.assertEqual(pairs["npa_before_after"]["status"], "observed")
        self.assertEqual(pairs["glink_before_after"]["status"], "observed")
        self.assertEqual(pairs["ebs_success"]["status"], "observed")
        self.assertEqual(
            [e["stage"] for e in self.record["timeline"]["events"]],
            [1, 2, 3, 4, 0x100, 5, 0x106, 6])
        self.assertEqual(
            [e["sequence"] for e in self.record["timeline"]["events"]],
            list(range(1, 9)))

        queue = self.record["local_queue"]
        self.assertEqual(queue["sample_timing"],
                         "postebs, first, prelocal after EBS; not cold.finish")
        self.assertTrue(queue["all_samples_valid"])
        self.assertTrue(queue["all_samples_four_words_zero"])
        self.assertEqual(queue["handoff_fence"]["status"], "unknown")
        self.assertTrue(queue["handoff_fence"][
            "observed_later_zero_does_not_substitute"])

        contract = self.record["contract"]
        self.assertFalse(contract["sagit_v3_cold_record_present"])
        self.assertFalse(contract["producer_stopped_observed"])
        self.assertFalse(contract["requests_finish_observed"])
        self.assertIsNone(contract["next_message_id"])
        self.assertFalse(contract["next_message_id_used_by_version_open"])
        self.assertTrue(contract["next_message_id_required_by_v3_struct"])
        self.assertFalse(contract["resource_id_is_in_cold_record"])
        self.assertFalse(contract["version_only_review_ready"])
        self.assertFalse(contract["hardware_admission_allowed"])

        partial = self.record["r2116_partial_acceptance"]
        self.assertFalse(partial["logic_contract_satisfied"])
        self.assertFalse(partial["version_only_contract_satisfied"])
        self.assertFalse(partial["hardware_evidence_ready"])
        self.assertIn("cold_record_invalid_or_missing", partial["blockers"])
        self.assertIn("local_fence_at_cold_finish_observed", partial["blockers"])
        self.assertIn("sagit_protocol_handles_observed", partial["blockers"])
        self.assertIn("producer_stopped_observed", partial["blockers"])
        self.assertIn("rx_prefix_observed", partial["blockers"])
        self.assertEqual(partial["contradictions"], [])

        gap_fields = {
            gap["field"] for gap in self.record["gap_analysis"]["gaps"]
        }
        self.assertIn("ProducerStopped", gap_fields)
        self.assertIn("nextMessageID", gap_fields)
        self.assertIn("Glink protocol handle enumeration", gap_fields)
        self.assertIn("RX initial VERSION prefix", gap_fields)
        gaps = {gap["field"]: gap for gap in self.record["gap_analysis"]["gaps"]}
        self.assertTrue(any("w1RpmSessionEnd" in x for x in
                            gaps["ProducerStopped"]["local_relevant_functions"]))
        self.assertTrue(any("RpmV0WireIdAllocator" in x for x in
                            gaps["nextMessageID"]["local_relevant_functions"]))
        self.assertTrue(any("w1RpmReadToc" in x for x in
                            gaps["same-boot full TOC digest"]["local_relevant_functions"]))
        blocker = self.record["gap_analysis"]["first_decision_blocker"]
        self.assertEqual(blocker["id"], "independent_local_record_producer")
        self.assertTrue(any("RpmEbsCaptureSeal" in x for x in
                            blocker["existing_boundary_functions"]))

    def test_same_boot_toc_can_be_bound_only_with_matching_nonce(self) -> None:
        doc = {
            "cb_rebs_nonces": [f"{self.record['binding']['boot_nonce']:016x}"],
            "diagnosis_complete": True,
            "layout_clean": True,
            "blocks": [{
                "acceptance_ready": True,
                "analysis": {
                    "magic": 0x67727430,
                    "count": 2,
                    "rows": [
                        {"id": 0x61703272, "offset": 0x200, "size": 0x6F8},
                        {"id": 0x72326170, "offset": 0x900, "size": 0x6F8},
                    ],
                },
            }],
        }
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "toc.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            applied = local.build_manifest(
                RUN, toc_parse_path=path, reparse_raw=False)
        full = applied["toc"]["full_toc"]
        self.assertEqual(full["status"], "observed")
        self.assertIsNotNone(full["digest_sha256"])
        self.assertEqual(len(full["rows"]), 2)
        # Even a full same-boot layout does not prove a unique successor writer.
        self.assertFalse(applied["toc"]["global_exclusion_proven"])
        self.assertFalse(applied["contract"]["version_only_review_ready"])
        self.assertTrue(local.parse_record(local.encode_record(applied))["valid"])

    def test_integrity_and_internal_consistency_reject_tampering(self) -> None:
        changed = copy.deepcopy(self.record)
        changed["binding"]["boot_nonce"] ^= 1
        parsed = local.parse_record(local.encode_record(changed))
        self.assertFalse(parsed["valid"])
        self.assertIn("integrity_payload_sha256_mismatch", parsed["issues"])

        flipped = copy.deepcopy(self.record)
        flipped["compatibility"]["hardware_handoff_granted"] = True
        flipped = local.seal_record(flipped)
        parsed = local.parse_record(
            local.encode_record(flipped), expected_boot_nonce=self.record["binding"]["boot_nonce"])
        self.assertFalse(parsed["valid"])
        self.assertIn("compatibility_hardware_handoff_granted_must_be_false",
                      parsed["issues"])

        wrong_attempt = copy.deepcopy(self.record)
        wrong_attempt["binding"]["attempt"] = 2
        wrong_attempt = local.seal_record(wrong_attempt)
        parsed = local.parse_record(local.encode_record(wrong_attempt))
        self.assertFalse(parsed["valid"])
        self.assertIn("timeline_attempt_mismatch", parsed["issues"])

        wrong_base = copy.deepcopy(self.record)
        wrong_base["images"]["glink"]["loaded_base"] = "0x17fe68008"
        wrong_base = local.seal_record(wrong_base)
        parsed = local.parse_record(local.encode_record(wrong_base))
        self.assertFalse(parsed["valid"])
        self.assertIn("glink_base_callback_inconsistent", parsed["issues"])

        inconsistent_binding = copy.deepcopy(self.record)
        inconsistent_binding["binding"]["checks"]["usb_diag_crc_matches"] = False
        inconsistent_binding = local.seal_record(inconsistent_binding)
        parsed = local.parse_record(local.encode_record(inconsistent_binding))
        self.assertFalse(parsed["valid"])
        self.assertIn("binding_valid_without_all_checks", parsed["issues"])

        claimed_ready = copy.deepcopy(self.record)
        claimed_ready["contract"]["version_only_review_ready"] = True
        claimed_ready = local.seal_record(claimed_ready)
        parsed = local.parse_record(local.encode_record(claimed_ready))
        self.assertFalse(parsed["valid"])
        self.assertIn("contract_version_only_review_must_be_false",
                      parsed["issues"])

    def test_wrong_boot_nonce_rejected_by_parser(self) -> None:
        parsed = local.parse_record(
            self.raw, expected_boot_nonce=self.record["binding"]["boot_nonce"] ^ 1)
        self.assertFalse(parsed["valid"])
        self.assertIn("expected_boot_nonce_mismatch", parsed["issues"])


if __name__ == "__main__":
    unittest.main()
