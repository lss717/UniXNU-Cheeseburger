from __future__ import annotations

import copy
from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2116_acceptance as acceptance  # noqa: E402

RUN = ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102"


def make_cold(*, flags: int = 7, next_id: int = 2,
              tx_offset: int = 0x200) -> bytes:
    return struct.pack(
        "<10I", 1, 40, flags, 0x7000, tx_offset, 0x6F8,
        0x900, 0x6F8, next_id, 0)


def make_usb_stop() -> bytes:
    return struct.pack(
        "<4I2Q4I2Q", 1, 64, 7, 1,
        0x0A800000, 0xCD00, 5, 4, 3, 0, 0, 0)


def version_request_frame() -> bytes:
    # channel 1, VERSION request command 0, reserved word 0
    return struct.pack("<II", 1 << 16, 0)


def positive_candidate(nonce: int) -> dict:
    prefix = version_request_frame()
    return {
        "handoff_mode": "cold_v3",
        "source": "simulation_only",
        "boot_nonce": nonce,
        "cold_record": make_cold(),
        "usb_stop_record": make_usb_stop(),
        "glink_pe_sha256": acceptance.EXPECTED_GLINK_PE_SHA256,
        "glink_runtime_identity_before": "runtime-instance-A",
        "glink_runtime_identity_after": "runtime-instance-A",
        "glink_runtime_identity_reference": "runtime-instance-A",
        "toc_sha256_before": "11" * 32,
        "toc_sha256_after": "11" * 32,
        "toc_reference_sha256": "11" * 32,
        # sagit accepts multiple handles when they resolve to the same
        # protocol instance; only distinct instances are rejected.
        "protocol_handle_instances": ["glink-protocol-A", "glink-protocol-A"],
        "protocol_handle_count": 2,
        "producer_next_message_id": 2,
        "next_message_id_source": "requests_nextMessageID",
        "indices": {
            "tx_read": 0, "tx_write": 0, "rx_read": 0, "rx_write": 0,
        },
        "fence_observed": True,
        "fence_capture_point": "cold_finish",
        "producer_stopped_observed": True,
        "producer_stopped_source": "usb_firmware_stop_after_requests_finish",
        "requests_finish_observed": True,
        "efi_exit_stage": "ebs_success",
        "ebs_attempt": 1,
        "late_version_after_bind": False,
        "post_handoff_rx_version": "version_request",
        "predecessor_exit_proven": True,
        "unique_successor_writer_proven": True,
        "rx_head": len(prefix),
        "rx_prefix": prefix,
    }


@unittest.skipUnless(RUN.is_dir(), "R2.112 local evidence directory unavailable")
class R2116AcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.loaded = acceptance.load_run(RUN, reparse_raw=True)
        cls.parsed = cls.loaded["parsed"]
        cls.acceptance = cls.loaded["acceptance"]
        cls.observation = cls.loaded["observation"]
        cls.nonce = cls.parsed["bundle"]["header"]["boot_nonce"]

    def test_actual_r2112_raw_replay_is_valid_but_not_cold_handoff(self) -> None:
        self.assertTrue(self.parsed.get("_cached_bundle_matches_reparse"))
        self.assertEqual(
            self.parsed["_input_digests"]["raw_sha256"],
            "78635add0e3fcb6d4340386d509ec69cf52b51080360f45235b48067c32cf5e8")
        report = acceptance.evaluate_evidence(
            self.parsed, acceptance=self.acceptance,
            observation=self.observation)
        self.assertTrue(report["direct_evidence_valid"])
        self.assertEqual(report["direct_evidence"]["blockers_mask"],
                         "0x700000")
        self.assertTrue(report["direct_evidence"]["ap"]["all_four_indices_zero"])
        self.assertIn("cold_handoff_record_missing", report["blockers"])
        self.assertIn("producer_stopped_unobserved", report["blockers"])
        self.assertFalse(report["cold_handoff_ready"])
        self.assertFalse(report["hardware_evidence_ready"])
        self.assertFalse(report["version_only_negotiation_review_ready"])
        self.assertFalse(report["resources_allowed"])
        self.assertFalse(report["r3_authorized"])
        self.assertEqual(report["contradictions"], [])
        proof = report["r2114_same_memory_proof"]
        self.assertTrue(proof[
            "proved_no_send_success_with_same_memory_wait_zero"])
        self.assertEqual(proof["state_count"], 223 * 223)
        self.assertNotIn("0/0", proof["outcome_counts_send_return/wait_wrapper"])

    def test_r2115_sagit_reference_keeps_v2_and_v3_separate(self) -> None:
        table = acceptance.sagit_contract_table()
        for key in ("ProducerStopped", "ResetFenced", "EFIExited",
                    "TOCAndInstanceUnchanged", "NextMessageID",
                    "SingleConsumer", "InitialVERSIONPrefix", "V2LiveAdopt",
                    "ResourceIDDomain"):
            self.assertIn(key, table)
        self.assertIn("firmware_rpm_cold.h", table["ResetFenced"]["reference_source"])
        self.assertIn("not remote RPM reset", table["ResetFenced"]["meaning"])
        self.assertIn("not the v3 40-byte cold path",
                      table["V2LiveAdopt"]["meaning"])
        self.assertIn("UNKNOWN", table["ProducerStopped"]["r2112_status"])
        self.assertIn("DIRECT", table["EFIExited"]["r2112_status"])

    def test_simulation_candidate_satisfies_model_only_contract(self) -> None:
        report = acceptance.evaluate_evidence(
            self.parsed, candidate=positive_candidate(self.nonce))
        candidate = report["candidate"]
        self.assertTrue(candidate["logic_contract_satisfied"], candidate)
        self.assertTrue(candidate["model_acceptance_ready"])
        self.assertTrue(candidate["producer_stopped_from_stop_record"])
        self.assertTrue(candidate["reset_fenced_is_local_only"])
        self.assertTrue(candidate["efi_exited_direct_from_r2112"])
        self.assertTrue(candidate["toc_instance_unchanged_model"])
        self.assertTrue(candidate["next_message_id_model"])
        self.assertFalse(candidate["hardware_evidence_ready"])
        self.assertFalse(candidate["version_only_negotiation_review_ready"])
        self.assertFalse(report["version_only_negotiation_review_ready"])
        self.assertTrue(candidate["version_only_contract_satisfied"])
        self.assertTrue(candidate["sagit_protocol_handles_observed_model"])
        self.assertTrue(candidate["unique_protocol_instance_model"])
        self.assertFalse(candidate["unique_consumer_proven"])
        self.assertEqual(candidate["protocol_handle_count"], 2)
        self.assertFalse(candidate["resource_id_required_for_version"])
        self.assertTrue(candidate["next_message_id_required_by_strict_v3_struct"])
        self.assertFalse(candidate["next_message_id_consumed_by_version_open"])

    def test_candidate_negatives_cover_instance_consumer_and_freshness(self) -> None:
        base = positive_candidate(self.nonce)

        wrong_nonce = dict(base, boot_nonce=self.nonce ^ 1)
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, wrong_nonce)["logic_contract_satisfied"])

        wrong_instance = dict(
            base, glink_runtime_identity_after="runtime-instance-B")
        row = acceptance.evaluate_candidate(self.parsed, wrong_instance)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("glink_runtime_instance_bound", row["blockers"])

        distinct_protocol_instances = dict(
            base,
            protocol_handle_instances=["glink-protocol-A", "glink-protocol-B"],
            protocol_handle_count=2, consumer_ids=["apss"])
        row = acceptance.evaluate_candidate(
            self.parsed, distinct_protocol_instances)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("sagit_unique_protocol_instance", row["blockers"])
        self.assertFalse(row["unique_consumer_proven"])

        ack_prefix = struct.pack("<II", (1 << 16) | 1, 0)
        prequeued_ack = dict(
            base, rx_prefix=ack_prefix, rx_head=len(ack_prefix))
        row = acceptance.evaluate_candidate(self.parsed, prequeued_ack)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("prequeued_version_ack_not_fresh", row["contradictions"])
        self.assertIn("no_prequeued_version_ack", row["blockers"])

        malformed = struct.pack("<II", (2 << 16), 0)
        bad_late = dict(base, rx_prefix=malformed, rx_head=len(malformed))
        row = acceptance.evaluate_candidate(self.parsed, bad_late)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("initial_version_prefix_invalid", row["contradictions"])

        nonzero_index = copy.deepcopy(base)
        nonzero_index["indices"]["tx_write"] = 64
        row = acceptance.evaluate_candidate(self.parsed, nonzero_index)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("local_fence_at_cold_finish_observed", row["blockers"])

        v2 = dict(base, handoff_mode="live_v2")
        row = acceptance.evaluate_candidate(self.parsed, v2)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("v2_live_adopt_mixed_with_v3_cold", row["contradictions"])

        bad_record = dict(base, cold_record=make_cold(flags=6))
        row = acceptance.evaluate_candidate(self.parsed, bad_record)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("cold_record_invalid_or_missing", row["blockers"])

        wrong_next = dict(base, producer_next_message_id=3)
        row = acceptance.evaluate_candidate(self.parsed, wrong_next)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("producer_next_message_id_bound", row["blockers"])

        boundary_next = dict(base, next_message_id_source="npa_count_boundary")
        row = acceptance.evaluate_candidate(self.parsed, boundary_next)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("producer_next_message_id_bound", row["blockers"])

        wrong_attempt = dict(base, ebs_attempt=2)
        row = acceptance.evaluate_candidate(self.parsed, wrong_attempt)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("efi_exit_bound", row["blockers"])

        late_version = dict(base, late_version_after_bind=True)
        row = acceptance.evaluate_candidate(self.parsed, late_version)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIn("late_version_after_bind_without_fresh_binding",
                      row["contradictions"])

        missing_late = dict(base)
        missing_late.pop("late_version_after_bind")
        row = acceptance.evaluate_candidate(self.parsed, missing_late)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertFalse(row["checks"]["late_version_after_bind_known"])
        self.assertFalse(row["checks"]["no_late_version_after_bind"])

        missing_prefix = dict(base)
        missing_prefix.pop("rx_prefix")
        row = acceptance.evaluate_candidate(self.parsed, missing_prefix)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIsNone(row["prefix"])
        self.assertFalse(row["checks"]["rx_prefix_observed"])
        self.assertFalse(row["checks"]["initial_version_prefix_well_formed"])

        malformed_prefix = dict(base, rx_prefix_hex="not-hex", rx_head=0)
        malformed_prefix.pop("rx_prefix", None)
        row = acceptance.evaluate_candidate(self.parsed, malformed_prefix)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertIsNone(row["prefix"])
        self.assertFalse(row["checks"]["rx_prefix_observed"])

        observed_empty = dict(
            base, rx_prefix="", rx_head=0,
            post_handoff_rx_version="none")
        row = acceptance.evaluate_candidate(self.parsed, observed_empty)
        self.assertTrue(row["logic_contract_satisfied"], row)
        self.assertEqual(row["prefix"]["bytes"], 0)
        self.assertTrue(row["checks"]["rx_prefix_observed"])

        later_only = dict(
            base, fence_capture_point="post_ebs",
            post_handoff_rx_version="version_request")
        row = acceptance.evaluate_candidate(self.parsed, later_only)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertTrue(row["observed_four_words_zero_at_any_point"])
        self.assertFalse(row["reset_fenced_is_local_only"])

        missing_writer = dict(base, unique_successor_writer_proven=False)
        row = acceptance.evaluate_candidate(self.parsed, missing_writer)
        self.assertTrue(row["logic_contract_satisfied"], row)
        self.assertFalse(row["version_only_contract_satisfied"])

    def test_caller_source_label_cannot_promote_offline_evidence(self) -> None:
        claimed = positive_candidate(self.nonce)
        claimed["source"] = "captured_same_boot"
        report = acceptance.evaluate_evidence(self.parsed, candidate=claimed)
        self.assertTrue(report["candidate"]["logic_contract_satisfied"])
        self.assertFalse(report["candidate"]["simulation_only"])
        self.assertFalse(report["candidate"]["hardware_evidence_ready"])
        self.assertFalse(report["candidate"]["version_only_negotiation_review_ready"])
        self.assertFalse(report["version_only_negotiation_review_ready"])
        self.assertFalse(report["hardware_evidence_ready"])

    def test_version_only_requires_full_binding_and_not_next_message_id(self) -> None:
        base = positive_candidate(self.nonce)
        positive = acceptance.evaluate_candidate(self.parsed, base)
        self.assertTrue(positive["version_only_contract_satisfied"])
        self.assertNotIn(
            "producer_next_message_id_bound",
            positive["version_only_required_evidence"])

        bad_nonce = dict(base, boot_nonce=self.nonce ^ 1)
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, bad_nonce)["version_only_contract_satisfied"])

        bad_pe = dict(base, glink_pe_sha256="00" * 32)
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, bad_pe)["version_only_contract_satisfied"])

        bad_instance = dict(
            base, glink_runtime_identity_after="other-instance")
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, bad_instance)["version_only_contract_satisfied"])

        changed_toc = dict(base, toc_sha256_after="22" * 32)
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, changed_toc)["version_only_contract_satisfied"])

        bad_source = dict(base, source="unverified")
        self.assertFalse(acceptance.evaluate_candidate(
            self.parsed, bad_source)["version_only_contract_satisfied"])

        no_stop = dict(base)
        no_stop.pop("usb_stop_record")
        # Old caller booleans must not substitute for parsed stop bytes.
        no_stop["producer_stopped_observed"] = True
        no_stop["producer_stopped_source"] = (
            "usb_firmware_stop_after_requests_finish")
        no_stop["requests_finish_observed"] = True
        row = acceptance.evaluate_candidate(self.parsed, no_stop)
        self.assertFalse(row["version_only_contract_satisfied"])
        self.assertFalse(row["checks"]["producer_stopped_record_valid"])

        nonzero_w0_parsed = copy.deepcopy(self.parsed)
        nonzero_w0_parsed["bundle"]["return_w0"]["value"] = 1
        nonzero_w0_parsed["bundle"]["return_w0"]["status"] = "valid_nonzero"
        row = acceptance.evaluate_candidate(nonzero_w0_parsed, base)
        self.assertFalse(row["checks"]["return_w0_valid_zero"])
        self.assertFalse(row["version_only_contract_satisfied"])

        # nextMessageID is a strict v3-struct/resource-write field, not a
        # VERSION/OPEN condition. Invalid source breaks only the strict model.
        bad_next = dict(base, next_message_id_source="npa_count_boundary")
        row = acceptance.evaluate_candidate(self.parsed, bad_next)
        self.assertFalse(row["logic_contract_satisfied"])
        self.assertTrue(row["version_only_contract_satisfied"], row)

    def test_direct_evidence_mutations_do_not_become_ready(self) -> None:
        wrong_boot = copy.deepcopy(self.parsed)
        wrong_boot["boot_ids"] = [self.parsed["boot_id"] + 1]
        report = acceptance.evaluate_evidence(wrong_boot)
        self.assertFalse(report["direct_evidence_valid"])
        self.assertFalse(report["hardware_evidence_ready"])

        wrong_nonce = copy.deepcopy(self.parsed)
        wrong_nonce["bundle"]["ap"][0]["nonce"] ^= 1
        report = acceptance.evaluate_evidence(wrong_nonce)
        self.assertIn("ap_nonce_differs_from_bundle_header",
                      report["contradictions"])
        self.assertFalse(report["direct_evidence_valid"])

        blockers_cleared = copy.deepcopy(self.parsed)
        blockers_cleared["bundle"]["ebs"]["blockers"] = 0
        report = acceptance.evaluate_evidence(blockers_cleared)
        self.assertIn("rpm_observation_blockers_missing",
                      report["contradictions"])
        self.assertFalse(report["direct_evidence_valid"])
        self.assertFalse(report["hardware_evidence_ready"])


if __name__ == "__main__":
    unittest.main()
