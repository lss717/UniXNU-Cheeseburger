from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2117_local_handoff as local  # noqa: E402
import cheeseburger_rpm_r2120_local_quiescence as q  # noqa: E402

RUN = ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102"


def _positive():
    return q.synthetic_positive_candidate()


def _set_prefix(candidate, payload: bytes, rx_write: int):
    c = candidate["points"]["c"]
    c["indices"]["rx_write"] = rx_write
    c["indices"]["rx_write2"] = rx_write
    c["rx_prefix"] = {
        "observed": True,
        "truncated": False,
        "bytes_hex": payload.hex(),
        "sha256": q.sha256(payload),
    }


class R2120LocalQuiescenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = None
        if RUN.is_dir():
            cls.manifest = local.build_manifest(RUN, reparse_raw=False)

    def test_synthetic_positive_is_model_only_and_never_authorizes(self):
        result = q.assess_candidate(_positive())
        self.assertEqual(result["classification"], "ready_for_human_review")
        self.assertTrue(result["synthetic_only"])
        self.assertTrue(result["synthetic_prototype_only"])
        self.assertFalse(result["captured_same_boot"])
        self.assertFalse(result["captured_material_ready_for_human_review"])
        self.assertFalse(result["send_authorized"])
        self.assertFalse(result["version_send_authorized"])
        self.assertFalse(result["production_gate_changed"])
        self.assertFalse(result["r3_authorized"])
        self.assertFalse(result["writer_exclusivity_proven"])

        captured = _positive()
        captured["source"]["kind"] = "captured_same_boot"
        captured["source"]["capture_id"] = "capture-fixture"
        captured["source"]["raw_evidence_sha256"] = "ab" * 32
        captured_result = q.assess_candidate(captured)
        self.assertEqual(captured_result["classification"], "ready_for_human_review")
        self.assertTrue(captured_result["captured_material_ready_for_human_review"])
        self.assertFalse(captured_result["send_authorized"])

    @unittest.skipUnless(RUN.is_dir(), "R2.112 local evidence unavailable")
    def test_real_r2112_is_insufficient_with_exact_missing_points(self):
        candidate = q.builder_candidate_from_r2112(self.manifest)
        result = q.assess_candidate(candidate)
        self.assertEqual(result["classification"], "insufficient_evidence")
        self.assertTrue(result["captured_same_boot"])
        self.assertFalse(result["captured_material_ready_for_human_review"])
        for code in (
            "point_a_missing", "point_b_missing", "c_tick_missing",
            "toc_digest_missing", "rx_prefix_not_observed",
        ):
            self.assertIn(code, result["blockers"])
        self.assertFalse(result["send_authorized"])

    def test_binding_and_identity_contradictions_falsify(self):
        cases = []
        cross_boot = _positive()
        cross_boot["points"]["c"]["boot_nonce"] ^= 1
        cases.append((cross_boot, "c_boot_nonce_mismatch"))
        wrong_attempt = _positive()
        wrong_attempt["points"]["b"]["attempt"] = 2
        cases.append((wrong_attempt, "b_attempt_mismatch"))
        bad_order = _positive()
        bad_order["points"]["b"]["tick"] = 99
        cases.append((bad_order, "point_order_invalid"))
        bad_pe = _positive()
        bad_pe["points"]["a"]["glink_fixed_sha256"] = "00" * 32
        cases.append((bad_pe, "glink_fixed_pe_mismatch"))
        multi_interface = _positive()
        multi_interface["points"]["a"]["unique_interface_count"] = 2
        cases.append((multi_interface, "protocol_interface_not_unique"))
        for candidate, code in cases:
            with self.subTest(code=code):
                result = q.assess_candidate(candidate)
                self.assertEqual(result["classification"], "falsified")
                self.assertIn(code, result["blockers"])
                self.assertFalse(result["send_authorized"])

    def test_prequeued_ack_and_normal_remote_version_are_distinct(self):
        ack = struct.pack("<II", 1 | (1 << 16), 0)
        stale = _positive()
        _set_prefix(stale, ack, 8)
        stale_result = q.assess_candidate(stale)
        self.assertEqual(stale_result["classification"], "falsified")
        self.assertTrue(stale_result["prequeued_version_ack"])
        self.assertIn("prequeued_version_ack", stale_result["blockers"])

        request = struct.pack("<II", 0 | (1 << 16), 0)
        normal = _positive()
        _set_prefix(normal, request, 8)
        normal_result = q.assess_candidate(normal)
        self.assertEqual(normal_result["classification"], "ready_for_human_review")
        self.assertFalse(normal_result["prequeued_version_ack"])
        self.assertEqual(normal_result["normal_remote_version_requests"], 1)
        self.assertFalse(normal_result["peer_ack_proven"])
        self.assertFalse(normal_result["send_authorized"])

    def test_ap_owned_change_falsifies_but_peer_motion_is_non_atomic(self):
        ap = _positive()
        ap["points"]["c"]["indices"]["tx_write"] = 8
        ap_result = q.assess_candidate(ap)
        self.assertEqual(ap_result["classification"], "falsified")
        self.assertIn("ap_owned_index_changed_without_local_ops", ap_result["blockers"])

        peer = _positive()
        peer["points"]["c"]["indices"]["rx_write2"] = 8
        peer_result = q.assess_candidate(peer)
        self.assertEqual(peer_result["classification"], "insufficient_evidence")
        self.assertIn("peer_owned_index_changed_during_sample", peer_result["blockers"])
        self.assertFalse(peer_result["send_authorized"])

        pending = _positive()
        pending["points"]["c"]["indices"].update({
            "tx_read": 0, "tx_write": 8, "tx_read2": 0, "tx_write2": 8,
        })
        pending_result = q.assess_candidate(pending)
        self.assertEqual(pending_result["classification"], "falsified")
        self.assertIn("preexisting_tx_pending", pending_result["blockers"])

    def test_missing_and_malformed_prefix_never_upgrade(self):
        missing = _positive()
        missing["points"]["c"]["rx_prefix"] = {"observed": False}
        missing_result = q.assess_candidate(missing)
        self.assertEqual(missing_result["classification"], "insufficient_evidence")
        self.assertIn("rx_prefix_not_observed", missing_result["blockers"])

        truncated = _positive()
        truncated["points"]["c"]["rx_prefix"]["truncated"] = True
        truncated_result = q.assess_candidate(truncated)
        self.assertEqual(truncated_result["classification"], "insufficient_evidence")
        self.assertIn("rx_prefix_truncated", truncated_result["blockers"])

        malformed = _positive()
        bad = struct.pack("<II", 2 | (0 << 16), 0)
        _set_prefix(malformed, bad, 8)
        malformed_result = q.assess_candidate(malformed)
        self.assertEqual(malformed_result["classification"], "falsified")
        self.assertIn("rx_prefix_invalid_version_frame", malformed_result["blockers"])

        wrong_length = _positive()
        wrong_length["points"]["c"]["indices"].update({"rx_write": 8, "rx_write2": 8})
        wrong_length_result = q.assess_candidate(wrong_length)
        self.assertEqual(wrong_length_result["classification"], "insufficient_evidence")
        self.assertIn("rx_prefix_length_mismatch", wrong_length_result["blockers"])

    def test_caller_booleans_are_ignored_and_unique_interface_is_not_unique_writer(self):
        broken = _positive()
        broken["points"]["a"]["present"] = False
        broken["claims"] = {
            "predecessor_exit_proven": True,
            "unique_successor_writer_proven": True,
            "producer_stopped": True,
        }
        result = q.assess_candidate(broken)
        self.assertEqual(result["classification"], "insufficient_evidence")
        self.assertIn("point_a_missing", result["blockers"])
        self.assertEqual(result["ignored_caller_claims"], broken["claims"])
        self.assertFalse(result["writer_exclusivity_proven"])
        self.assertFalse(result["send_authorized"])

        complete = _positive()
        complete["points"]["a"]["protocol_handle_count"] = 3
        complete["points"]["a"]["unique_interface_count"] = 1
        self.assertEqual(q.assess_candidate(complete)["classification"],
                         "ready_for_human_review")
        self.assertFalse(q.assess_candidate(complete)["writer_exclusivity_proven"])

    def test_format_dependency_audit_does_not_relabel_formats(self):
        audit = q.audit_format_dependencies()
        main = audit["main"]
        self.assertTrue(main["firmware_stop_abi_defined_size_64"])
        self.assertFalse(main["local_firmware_stop_producer_exists"])
        self.assertFalse(main["rpm_transport_cold_struct_in_drivers"])
        self.assertTrue(main["rpm_usb_diag_is_not_firmware_stop"])
        self.assertTrue(main["darwinboot_forces_usbdiag_handoff_record_zero"])
        self.assertTrue(main["rpm_handoff_evidence_is_256b_not_40_or_64"])
        self.assertEqual(main["rpm_handoff_evidence_unknown_mask"], 0x7F)
        sagit = audit["sagit_reference"]
        if sagit["available"]:
            self.assertTrue(all(sagit["required_tokens_found"].values()))

    def test_record_capacity_is_exact_and_reuses_existing_gate(self):
        cap = q.record_capacity()
        self.assertEqual(cap["bytes"], 640)
        self.assertEqual(cap["header_bytes"], 0x60)
        self.assertEqual(cap["rx_prefix_capacity_bytes"], 256)
        self.assertEqual(cap["rx_prefix_frame_capacity"], 32)
        self.assertEqual(cap["overlaps"], [])
        self.assertEqual(cap["gaps"], [])
        self.assertTrue(cap["not_rebs_slot"])
        self.assertTrue(cap["not_sagit_40b_or_64b"])
        self.assertTrue(cap["requires_new_adt_placeholder"])
        self.assertEqual(q.RECORD_MAGIC.to_bytes(4, "little"), b"CLQ1")
        self.assertEqual(cap["adt_value_plus_property_header_and_name_bytes"], 707)
        self.assertIn("cb-rebs=1 + cb-rpm-desc=1", cap["boot_arg_plan"])
        self.assertIn("cb-rebs=1 alone", cap["boot_arg_plan"])

    @unittest.skipUnless(RUN.is_dir(), "R2.112 local evidence unavailable")
    def test_report_preserves_r2119_and_never_authorizes(self):
        report = q.build_report(RUN, reparse_raw=False)
        self.assertTrue(report["r2119_traceability"]["preserved"])
        self.assertEqual(report["actual_r2112_assessment"]["classification"],
                         "insufficient_evidence")
        self.assertEqual(report["synthetic_positive_assessment"]["classification"],
                         "ready_for_human_review")
        self.assertTrue(report["synthetic_positive_assessment"]["synthetic_only"])
        self.assertFalse(report["decisions"]["version_send_authorized"])
        self.assertFalse(report["decisions"]["open_authorized"])
        self.assertFalse(report["decisions"]["production_gate_changed"])
        self.assertFalse(report["decisions"]["r3_authorized"])
        self.assertFalse(report["decisions"]["hardware_handoff_ready"])
        body = copy.deepcopy(report)
        stored = body.pop("report_sha256")
        self.assertEqual(stored, q.sha256(json.dumps(
            body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")))

    def test_none_candidate_is_insufficient_not_empty_success(self):
        result = q.assess_candidate(None)
        self.assertEqual(result["classification"], "insufficient_evidence")
        self.assertIn("candidate_missing", result["blockers"])
        self.assertFalse(result["send_authorized"])


if __name__ == "__main__":
    unittest.main()
