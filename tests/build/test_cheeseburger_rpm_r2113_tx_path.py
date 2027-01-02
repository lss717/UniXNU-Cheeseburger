from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2113_tx_path as tx  # noqa: E402


def _has_assets() -> bool:
    if not tx.base.PE_PATH.is_file():
        return False
    try:
        import unicorn  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(tx.base.PE_PATH.is_file(), "exact GlinkDxe PE unavailable")
class R2113StaticContractTests(unittest.TestCase):
    def test_fixed_pe_table_and_call_targets_are_pinned(self) -> None:
        contract = tx.static_contract()
        self.assertTrue(contract["contract_ok"], contract["mismatches"])
        self.assertEqual(contract["pe_sha256"], tx.PE_SHA256)
        self.assertEqual(contract["branches"]["4d20_bl_txv"], "0x34b0")
        self.assertEqual(contract["branches"]["4ef0_bl_logger"], "0x2d14")
        self.assertEqual(contract["branches"]["4efc_bl_notify"], "0x4bec")
        self.assertEqual(contract["branches"]["2d54_bl_logger_lock"], "0x4a20")
        self.assertEqual(contract["branches"]["15f0_protocol_28_to_txv"], "0x34b0")
        self.assertEqual(contract["branches"]["1660_protocol_38_to_rxintent"], "0x3654")
        self.assertEqual(contract["interface"]["0x28"], "0x15f0")
        self.assertEqual(contract["interface"]["0x38"], "0x1660")

    def test_pvt1_mapping_and_existing_same_boot_layout_agree(self) -> None:
        mapping = tx.pvt1_mapping_contract()
        self.assertTrue(mapping["required_literals_present"], mapping["missing"])
        self.assertEqual(mapping["tx_write_index"], "0x778204")
        self.assertEqual(mapping["notification_address"], "0x17911008")
        context = tx.r2112_bundle_context()
        if context is not None:
            self.assertTrue(context["usable"], context)
            self.assertEqual(context["layouts"][0]["tx_offset"], "0x200")
            self.assertEqual(context["layouts"][0]["rx_offset"], "0x900")
            self.assertEqual(context["layouts"][0]["tx_bytes"], "0x6f8")


@unittest.skipUnless(_has_assets(), "Unicorn unavailable for exact PE replay")
class R2113TxPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = tx.run_analysis()
        cls.scenarios = cls.report["scenarios"]

    def test_normal_actual_code_path_reaches_real_4ec0_store_and_notifier(self) -> None:
        row = self.scenarios["normal_publish"]
        self.assertTrue(row["returned"], row)
        self.assertEqual(row["return_value"], 0)
        self.assertIsNone(row["unicorn_error"])
        self.assertEqual(row["context_callback"], f"0x{tx.GLINK_BASE + 0x5c9c:x}")
        self.assertEqual(row["notification_pointer"], "0x17911008")
        self.assertEqual(row["key_trace"], [
            "0x34b0", "0x35b8", "0x35bc", "0x5c9c", "0x35d0", "0x35e0",
            "0x50c8", "0x4da8", "0x4ec0", "0x4ef0", "0x4bec",
        ])
        self.assertEqual(row["tx_desc_after"], [0, 64])
        self.assertEqual(row["memory_writes"], [
            {"pc_rva": "0x4ec0", "address": f"0x{tx.TX_DESC + 4:x}",
             "size": 4, "value": 64},
            {"pc_rva": "0x4bfc", "address": "0x17911008", "size": 4, "value": 1},
        ])
        # The 64-byte frame is a 16-byte TX_DATA header followed by the
        # 48-byte APSS cleanup payload.
        ring = bytes.fromhex(row["ring_prefix_hex"])
        self.assertEqual(ring[:16].hex(), "09003412000000003000000000000000")
        self.assertEqual(ring[16:28].hex(), "000000000000000000000000")
        self.assertEqual(ring[28:32].hex(), "05000000")
        self.assertEqual(ring[32:36].hex(), "61707373")

    def test_ring_wrap_can_publish_zero_value_only_after_4ec0(self) -> None:
        row = self.scenarios["ring_wrap_store_zero"]
        self.assertTrue(row["returned"], row)
        self.assertEqual(row["return_value"], 0)
        self.assertEqual(row["tx_desc_after"], [8, 0])
        tx_writes = [w for w in row["memory_writes"] if w["pc_rva"] == "0x4ec0"]
        self.assertEqual(tx_writes, [{
            "pc_rva": "0x4ec0", "address": f"0x{tx.TX_DESC + 4:x}",
            "size": 4, "value": 0,
        }])
        self.assertIn("0x4da8", row["key_trace"])
        self.assertIn("0x4ec0", row["key_trace"])

    def test_insufficient_space_returns_nonzero_without_4ec0(self) -> None:
        row = self.scenarios["insufficient_space"]
        self.assertTrue(row["returned"], row)
        self.assertEqual(row["return_value"], 4)
        self.assertEqual(row["tx_desc_after"], [0, 0x6f8 - 0x40])
        self.assertEqual(row["memory_writes"], [])
        self.assertIn("0x4da8", row["key_trace"])
        self.assertNotIn("0x4ec0", row["key_trace"])

    def test_state_length_and_missing_context_callback_fail_closed(self) -> None:
        state = self.scenarios["wrong_channel_state"]
        self.assertEqual((state["returned"], state["return_value"]), (True, 1))
        self.assertEqual(state["memory_writes"], [])

        zero_len = self.scenarios["zero_length_rejected"]
        self.assertEqual((zero_len["returned"], zero_len["return_value"]), (True, 2))
        self.assertEqual(zero_len["memory_writes"], [])

        missing = self.scenarios["callback_not_installed"]
        self.assertFalse(missing["returned"])
        self.assertIsNotNone(missing["unicorn_error"])
        self.assertEqual(missing["context_callback"], "0x0")
        self.assertEqual(missing["memory_writes"], [])

    def test_nonbinary_callback_bypasses_transport_only_outside_fixed_path(self) -> None:
        cleared = self.scenarios["synthetic_callback_clears_packet"]
        self.assertEqual((cleared["returned"], cleared["return_value"]), (True, 0))
        self.assertEqual(cleared["memory_writes"], [])
        self.assertEqual(cleared["key_trace"], ["0x34b0", "0x35b8", "0x35bc"])
        self.assertNotIn("0x50c8", cleared["key_trace"])

        seven = self.scenarios["synthetic_callback_returns_seven"]
        self.assertEqual((seven["returned"], seven["return_value"]), (True, 7))
        self.assertEqual(seven["memory_writes"], [])
        self.assertEqual(seven["key_trace"], ["0x34b0", "0x35b8", "0x35bc"])

    def test_side_path_3654_is_not_the_cleanup_tx_path(self) -> None:
        side = self.report["side_path_3654"]
        self.assertFalse(side["reachable_from_4c18"])
        self.assertEqual(side["function"], "0x3654")
        self.assertIn("0x40", side["call_sites"]["0x36cc"])
        self.assertIn("0x50", side["call_sites"]["0x3820"])
        self.assertTrue(self.report["fixed_pe_implication"]["satisfied"])

    def test_wait_predicate_truth_table_executes_all_four_reads(self) -> None:
        rows = self.report["wait_path"]["truth_table"]
        self.assertEqual(len(rows), 16)
        for row in rows:
            all_zero = row["all_zero"]
            self.assertEqual(row["predicate_0x5610"], 1 if all_zero else 0, row)
            self.assertEqual(row["wrapper_0x3d20"], 0 if all_zero else 1, row)
            self.assertEqual(row["reads"], row["expected_reads"], row)
            self.assertTrue(row["no_writes"], row)
        self.assertEqual(
            [row["predicate_0x5610"] for row in rows].count(1), 1)

    def test_wait_null_paths_refuse_instead_of_returning_zero(self) -> None:
        paths = self.report["wait_path"]["null_paths"]
        for name in ("null_channel", "null_xport", "null_callback"):
            row = paths[name]
            self.assertFalse(row["returned"], (name, row))
            self.assertTrue(row["refused"], (name, row))
            self.assertEqual(row["memory_writes"], [], (name, row))

    def test_real_logger_readback_and_optional_notification(self) -> None:
        normal = self.scenarios["normal_publish"]
        self.assertFalse(normal["logger_stubbed_only"])
        self.assertIsNone(normal["unicorn_error"])
        self.assertEqual(normal["logger_calls"].count("0x2d14"), 3)
        self.assertEqual(normal["logger_count_before"], 0)
        self.assertEqual(normal["logger_count_after"], 3)
        self.assertGreater(normal["logger_record_write_ops"], 0)
        self.assertEqual(normal["readback_events"], [{
            "pc_rva": "0x4ed4",
            "address": f"0x{tx.TX_DESC + 4:x}",
            "value": 64,
        }])
        self.assertTrue(normal["notification_store_observed"])

        off = self.scenarios["notification_not_installed"]
        self.assertEqual(off["return_value"], 0)
        self.assertEqual(off["tx_desc_after"], [0, 64])
        self.assertEqual(off["notification_pointer"], "0x0")
        self.assertFalse(off["notification_store_observed"])
        self.assertEqual(off["notify_word"], 0)
        self.assertIn("0x4bec", off["key_trace"])
        self.assertNotIn("0x4bfc", off["key_trace"])

    def test_same_memory_send_then_wait_never_reports_empty(self) -> None:
        normal = self.scenarios["normal_send_then_wait"]
        self.assertEqual((normal["return_value"], normal["wait_return_value"]),
                         (0, 1))
        self.assertEqual(normal["tx_desc_after_send"], [0, 64])
        self.assertEqual(normal["wait_reads"], ["tx_write"])

        wrap = self.scenarios["wrap_send_then_wait"]
        self.assertEqual((wrap["return_value"], wrap["wait_return_value"]),
                         (0, 1))
        self.assertEqual(wrap["tx_desc_after_send"], [8, 0])
        self.assertEqual(wrap["wait_reads"], ["tx_write", "tx_read"])

        zero_read = self.scenarios["wrap_read_zero_send_then_wait"]
        self.assertEqual(
            (zero_read["return_value"], zero_read["wait_return_value"]),
            (4, 1))
        self.assertEqual(zero_read["tx_desc_after_send"], [0, 0x6F8 - 0x40])
        self.assertEqual(zero_read["wait_reads"], ["tx_write"])

        proof = self.report["send_then_wait_same_memory"]
        self.assertEqual(proof["state_count"], 223 * 223)
        self.assertTrue(proof[
            "proved_no_send_success_with_same_memory_wait_zero"])
        self.assertEqual(
            proof["send_success_and_wait_all_zero_violations"], [])
        self.assertEqual(
            proof["same_memory_wrap_start_write_0x6b8_violations"], [])
        self.assertNotIn(
            "0/0",
            proof["outcome_counts_send_return/wait_wrapper"])
        # The independent-run pairing from the review is reproducible, but it
        # rewrites the write pointer between the two calls and is not a chain.
        self.assertEqual(
            proof["independent_replay_pairing_for_wrap_start"],
            {"4/0": 1, "0/1": 215, "4/1": 7})
        scan = self.report["same_memory_wrap_unicorn_scan"]
        self.assertEqual(scan["scanned_states"], 223)
        self.assertTrue(scan["all_match_arithmetic"], scan["mismatches"])
        self.assertTrue(scan["no_send_success_with_wait_zero"])
        self.assertEqual(scan["mismatches"], [])
        self.assertEqual(scan["outcome_counts_send_return/wait_return"],
                         {"4/1": 8, "0/1": 215})


if __name__ == "__main__":
    unittest.main()
