from __future__ import annotations

import struct
import sys
import unittest

from test_cheeseburger_rpm_r297_bundle import make_bundle, row_for

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "scripts"))
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402


def order_bytes(*, seq=None, attempt=1, attempts_used=1, success_attempt=1,
                flags=bundle.ORDER_FLAG_INITIALIZED, attempt_mask=None,
                complete_mask=None, next_sequence=None, nested=()):
    seq = seq or {
        "usb_enter": 1, "usb_return": 2,
        "npa_enter": 3, "npa_return": 4,
        "glink_enter": 5, "glink_return": 6,
        "ebs_success": 7,
    }
    nested = set(nested)
    words = []
    observed = 0
    values = []
    for index, name in enumerate(bundle.ORDER_KIND_NAMES):
        value = int(seq.get(name, 0))
        if value:
            observed |= 1 << index
            values.append(value)
        word = value & bundle.ORDER_SEQUENCE_MASK
        if name in nested:
            word |= bundle.ORDER_NESTED_BIT
        words.append(word)
    if nested:
        flags |= bundle.ORDER_FLAG_NESTED
    bit = 1 << (attempt - 1) if 1 <= attempt <= 4 else 0
    if attempt_mask is None:
        attempt_mask = (1 << attempts_used) - 1 if attempts_used else 0
    if complete_mask is None:
        complete_mask = bit if observed == 0x7F else 0
    if next_sequence is None:
        next_sequence = (max(values) + 1) if values else 1
    return struct.pack(
        bundle.ORDER_FMT,
        bundle.ORDER_MAGIC, bundle.ORDER_VERSION, flags, attempt,
        next_sequence, attempt_mask, complete_mask, observed, *words)


class R2100OrderDiagnosticsTests(unittest.TestCase):
    def parse(self, order_payload: bytes, **bundle_overrides):
        payload = make_bundle(order_diag=order_payload, **bundle_overrides)
        return bundle.parse_bundle(payload, row_for(payload))


    def test_wire_glue_and_firmware_patch_wiring(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[2]
        capture = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h").read_text(encoding="utf-8")
        trace = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmTraceBundle.h").read_text(encoding="utf-8")
        core = (root / "drivers/CheeseburgerUsb/RpmTraceBundleCore.h").read_text(encoding="utf-8")
        xnu = (root / "drivers/CheeseburgerInput/CheeseburgerRpmTraceBundleXnu.h").read_text(encoding="utf-8")
        patch = (root / "tools/rpm-trace-probe/uefi-r2100/patch_order_diag.py").read_text(encoding="utf-8")
        self.assertIn("RPM_EBS_CAPTURE_SIZE                     4608u", capture)
        self.assertIn("RPM_EBS_ORDER_DIAG_OFFSET", capture)
        self.assertIn("RPM_EBS_ORDER_DIAG_SIZE                   144u", capture)
        self.assertIn("RpmEbsOrderDiagRecord", capture)
        self.assertIn("RPM_TRACE_BUNDLE_VERSION               1u", trace)
        self.assertIn("RPM_TRACE_ORDER_DIAGNOSTICS", trace)
        self.assertIn("RpmTraceBundleImportOrder", core)
        self.assertIn("source.OrderDiagnosticsPresent = ebs.orderDiagnosticsPresent", xnu)
        self.assertIn("source.OrderDiagnostics = &ebs.orderDiagnostics", xnu)
        for kind in ("USB_ENTER", "USB_RETURN", "NPA_ENTER", "NPA_RETURN",
                     "GLINK_ENTER", "GLINK_RETURN", "EBS_SUCCESS"):
            self.assertIn(f"RPM_EBS_ORDER_KIND_{kind}", patch)
        self.assertIn("mRpmEbsOrderDepth++", patch)
        self.assertIn("RpmEbsOrderDiagValidate", capture)
        self.assertIn("RPM_EBS_ORDER_DIAG_ERROR_MASK", core)

    def test_legacy_bundle_without_order_extension_stays_valid(self):
        parsed = bundle.parse_bundle(make_bundle(), row_for(make_bundle()))
        self.assertTrue(parsed["valid"])
        self.assertTrue(parsed["diagnostic_complete"])
        self.assertFalse(parsed["order_diagnostics"]["present"])
        self.assertFalse(parsed["order_diagnostics"]["valid"])
        self.assertEqual(parsed["order_diagnostics"]["blocked_reason"], "not_present")

    def test_usb_before_npa_order_is_valid_but_not_causal(self):
        parsed = self.parse(order_bytes())
        order = parsed["order_diagnostics"]
        self.assertTrue(order["present"])
        self.assertTrue(order["valid"], order["contradictions"])
        self.assertEqual(order["attempt"], 1)
        self.assertEqual(order["relations"]["usb_vs_npa"], "a_before_b")
        self.assertEqual(order["relations"]["npa_vs_glink"], "a_before_b")
        self.assertTrue(order["npa_glink_matches_ebs_order"])
        self.assertIn("cannot by themselves prove", order["usb_npa_interpretation"])
        self.assertFalse(order["proves_remote_cleanup"])
        self.assertFalse(order["proves_ap_fifo_exclusion"])
        self.assertFalse(order["proves_request_ownership"])

    def test_usb_inside_npa_preserves_nesting_and_sequence(self):
        seq = {
            "usb_enter": 2, "usb_return": 3,
            "npa_enter": 1, "npa_return": 4,
            "glink_enter": 5, "glink_return": 6, "ebs_success": 7,
        }
        parsed = self.parse(order_bytes(seq=seq, nested={"usb_enter", "usb_return"}))
        order = parsed["order_diagnostics"]
        self.assertTrue(order["valid"], order["contradictions"])
        self.assertEqual(order["relations"]["usb_vs_npa"], "a_inside_b")
        self.assertEqual(order["sequence"]["usb_enter"]["value"], 2)
        self.assertTrue(order["sequence"]["usb_enter"]["nested"])
        self.assertIn("NPA AFTER", order["usb_npa_interpretation"])
        self.assertEqual([entry["kind"] for entry in order["ordered"]],
                         ["npa_enter", "usb_enter", "usb_return", "npa_return",
                          "glink_enter", "glink_return", "ebs_success"])

    def test_npa_inside_usb_preserves_opposite_containment(self):
        seq = {
            "usb_enter": 1, "usb_return": 4,
            "npa_enter": 2, "npa_return": 3,
            "glink_enter": 5, "glink_return": 6, "ebs_success": 7,
        }
        parsed = self.parse(order_bytes(seq=seq, nested={"npa_enter", "npa_return"}))
        order = parsed["order_diagnostics"]
        self.assertTrue(order["valid"], order["contradictions"])
        self.assertEqual(order["relations"]["usb_vs_npa"], "b_inside_a")
        self.assertIn("inside the USB callback", order["usb_npa_interpretation"])

    def test_retry_uses_success_attempt_and_global_sequence(self):
        seq = {
            "usb_enter": 8, "usb_return": 9,
            "npa_enter": 10, "npa_return": 11,
            "glink_enter": 12, "glink_return": 13, "ebs_success": 14,
        }
        parsed = self.parse(
            order_bytes(seq=seq, attempt=2, attempts_used=2,
                        success_attempt=2, flags=(bundle.ORDER_FLAG_INITIALIZED |
                                                  bundle.ORDER_FLAG_RETRY |
                                                  bundle.ORDER_FLAG_NESTED),
                        attempt_mask=0b11, complete_mask=0b10,
                        next_sequence=15),
            attempts_used=2, success_attempt=2)
        order = parsed["order_diagnostics"]
        self.assertTrue(order["valid"], order["contradictions"])
        self.assertEqual(order["attempt"], 2)
        self.assertEqual(order["attempt_mask"], 0b11)
        self.assertEqual(order["complete_mask"], 0b10)
        self.assertEqual(order["next_sequence"], 15)

    def test_invalid_order_is_separate_from_legacy_bundle_completeness(self):
        good_seq = {
            "usb_enter": 1, "usb_return": 2,
            "npa_enter": 3, "npa_return": 4,
            "glink_enter": 5, "glink_return": 6, "ebs_success": 7,
        }
        cases = {}
        missing = dict(good_seq)
        missing.pop("usb_return")
        cases["missing"] = order_bytes(seq=missing)
        duplicate = dict(good_seq)
        duplicate["usb_return"] = duplicate["usb_enter"]
        cases["duplicate"] = order_bytes(seq=duplicate)
        cases["overflow"] = order_bytes(
            flags=(bundle.ORDER_FLAG_INITIALIZED | bundle.ORDER_FLAG_OVERFLOW),
            next_sequence=0)
        cases["wrong_attempt"] = order_bytes(attempt=2, attempt_mask=0b11,
                                              complete_mask=0b10,
                                              next_sequence=8)
        bad_success = dict(good_seq)
        bad_success["ebs_success"] = 5
        # Keep duplicate-free by moving GLINK to 6/7.
        bad_success["glink_enter"] = 6
        bad_success["glink_return"] = 7
        cases["ebs_not_last"] = order_bytes(seq=bad_success)
        reversed_pair = dict(good_seq)
        reversed_pair["usb_enter"], reversed_pair["usb_return"] = 2, 1
        cases["pair_reversed"] = order_bytes(seq=reversed_pair)
        cases["nested_flag_missing"] = order_bytes(
            seq=dict(good_seq, usb_enter=2, usb_return=3, npa_enter=1,
                     npa_return=4),
            flags=bundle.ORDER_FLAG_INITIALIZED, nested=(),
            next_sequence=8)
        # Add the nested bit without declaring it in flags.
        nested_word = (2 | bundle.ORDER_NESTED_BIT)
        malformed = bytearray(order_bytes())
        struct.pack_into("<I", malformed, 32 + 0 * 4, nested_word)
        cases["nested_bit_undeclared"] = bytes(malformed)

        for name, order in cases.items():
            with self.subTest(name=name):
                parsed = self.parse(order)
                self.assertTrue(parsed["valid"], parsed["contradictions"])
                self.assertTrue(parsed["diagnostic_complete"], parsed["blockers"])
                self.assertFalse(parsed["order_diagnostics"]["valid"], name)
                self.assertTrue(parsed["order_diagnostics"]["contradictions"])

    def test_order_contradiction_with_rebs_npa_glink_order_is_not_usable(self):
        seq = {
            "usb_enter": 1, "usb_return": 2,
            "npa_enter": 5, "npa_return": 6,
            "glink_enter": 3, "glink_return": 4, "ebs_success": 7,
        }
        parsed = self.parse(order_bytes(seq=seq))
        order = parsed["order_diagnostics"]
        self.assertTrue(parsed["valid"])
        self.assertFalse(order["valid"])
        self.assertFalse(order["npa_glink_matches_ebs_order"])
        self.assertIn("npa_glink_order_mismatch", order["contradictions"])


if __name__ == "__main__":
    unittest.main()
