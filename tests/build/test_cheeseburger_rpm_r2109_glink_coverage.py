from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2109_glink_coverage as model  # noqa: E402


R2107_BUNDLE_PARSE = (
    ROOT.parent
    / "img"
    / "ab-runs"
    / "r2106-ondevice-20270102"
    / "r2106-bundle-parse.json"
)


def find_compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def r2107_wrapper_only_events() -> list[dict[str, object]]:
    return [
        {"sequence": 4, "stage": 4, "flags": 5, "attempt": 1,
         "tick": 75351171232},
        {"sequence": 5, "stage": 0x100, "flags": 0x08020001, "attempt": 1,
         "tick": 75351171368},
        {"sequence": 6, "stage": 5, "flags": 7, "attempt": 1,
         "tick": 75351172408},
        {"sequence": 7, "stage": 6, "flags": 3, "attempt": 1,
         "tick": 75351172433},
    ]


class R2109CoverageModelTests(unittest.TestCase):
    def test_existing_observation_cannot_distinguish_returning_branches(self):
        open_early = model.existing_observation(
            model.TRACES["open_early_return"])
        tx_complete = model.existing_observation(
            model.TRACES["tx_wait_complete"])
        self.assertEqual(open_early, tx_complete)
        self.assertEqual(open_early["classification"],
                         "returned_branch_not_distinguished")
        self.assertEqual(open_early["post_return_indices"], (0, 0, 0, 0))
        self.assertEqual(open_early["body_event_count"], 0)

    def test_wait_incomplete_is_only_a_non_returning_observation(self):
        result = model.existing_observation(model.TRACES["wait_incomplete"])
        self.assertFalse(result["wrapper_return"])
        self.assertFalse(result["record_sealed"])
        self.assertIsNone(result["complete_zero"])
        self.assertEqual(result["classification"], "did_not_return")

    def test_all_four_callback_internal_calls_bypass_protocol_proxy(self):
        invocations = [
            model.Invocation(
                model.PHASE_INSIDE_GLINK,
                model.ROUTE_INTERNAL_DIRECT,
                name,
            )
            for name in model.CALLBACK_INTERNAL_CALLS
        ]
        result = model.proxy_observation(invocations, True)
        self.assertEqual(result["method_entries"], 0)
        self.assertEqual(result["missed_internal_direct"], 4)
        self.assertEqual(result["recorded_before_seal"], 0)
        self.assertFalse(result["tx_publish_observed"])

    def test_cached_raw_pointer_and_absent_proxy_are_missed(self):
        cached = model.proxy_observation([
            model.Invocation(
                model.PHASE_RETURN_TO_SEAL,
                model.ROUTE_CACHED_RAW,
                "glink_txv:0x28",
            )
        ], True)
        self.assertEqual(cached["missed_cached_raw"], 1)
        self.assertEqual(cached["method_entries"], 0)

        no_proxy = model.proxy_observation([
            model.Invocation(
                model.PHASE_RETURN_TO_SEAL,
                model.ROUTE_TABLE,
                "glink_txv:0x28",
            )
        ], False)
        self.assertEqual(no_proxy["missed_no_proxy"], 1)
        self.assertEqual(no_proxy["method_entries"], 0)

    def test_genuine_table_entry_is_not_tx_publication(self):
        entered_only = model.proxy_observation([
            model.Invocation(
                model.PHASE_INSIDE_GLINK,
                model.ROUTE_TABLE,
                "glink_txv:0x28",
                tx_publish_witness=False,
            )
        ], True)
        self.assertEqual(entered_only["method_entries"], 1)
        self.assertEqual(entered_only["recorded_before_seal"], 1)
        self.assertFalse(entered_only["tx_publish_observed"])

        witnessed = model.proxy_observation([
            model.Invocation(
                model.PHASE_INSIDE_GLINK,
                model.ROUTE_TABLE,
                "glink_txv:0x28",
                tx_publish_witness=True,
            )
        ], True)
        self.assertTrue(witnessed["tx_publish_observed"])

    def test_call_after_seal_is_lost_not_zero(self):
        result = model.proxy_observation([
            model.Invocation(
                model.PHASE_SEAL_TO_HANDOFF,
                model.ROUTE_TABLE,
                "glink_txv:0x28",
            )
        ], True)
        self.assertEqual(result["method_entries"], 1)
        self.assertEqual(result["recorded_before_seal"], 0)
        self.assertEqual(result["lost_after_seal"], 1)
        self.assertTrue(result["unknown_after_seal"])

        direct_after_seal = model.proxy_observation([
            model.Invocation(
                model.PHASE_SEAL_TO_HANDOFF,
                model.ROUTE_INTERNAL_DIRECT,
                "glink_open:0x30f0",
            )
        ], True)
        self.assertEqual(direct_after_seal["missed_internal_direct"], 1)
        self.assertEqual(direct_after_seal["post_seal_unobservable"], 1)
        self.assertTrue(direct_after_seal["unknown_after_seal"])

    def test_r2107_wrapper_only_shape_stays_unresolved(self):
        result = model.analyze_r2107_events(r2107_wrapper_only_events())
        self.assertEqual(result["wrapper_probe_enter_count"], 1)
        self.assertEqual(result["body_event_stages"], [])
        self.assertFalse(result["body_evidence_present"])
        self.assertEqual(result["branch_state"], "returned_unresolved")
        self.assertIn("open_early_return_or_open_failure",
                      result["possible_branches"])
        self.assertIn(
            "open_success_then_glink_txv_returns_zero_and_wait_all_zero",
            result["possible_branches"],
        )

    def test_missing_return_is_not_treated_as_zero(self):
        events = r2107_wrapper_only_events()[:2]
        result = model.analyze_r2107_events(events)
        self.assertEqual(result["branch_state"],
                         "did_not_return_unresolved_stage")
        self.assertIn("glink_txv_retry_loop", result["possible_branches"])

    def test_real_r2107_bundle_events_if_local_evidence_is_present(self):
        if not R2107_BUNDLE_PARSE.is_file():
            self.skipTest("R2.107 bundle parse artifact is unavailable")
        events, meta = model.load_r2107_events_from_bundle_parse(
            R2107_BUNDLE_PARSE)
        result = model.analyze_r2107_events(events)
        self.assertEqual(meta["source_kind"], "r2107_type5_bundle_parse_events")
        self.assertTrue(meta["raw_verified"])
        self.assertFalse(meta["capture_window_lossless"])
        self.assertEqual(meta["event_count"], 7)
        self.assertEqual(result["wrapper_probe_enter_count"], 1)
        self.assertFalse(result["body_evidence_present"])
        self.assertEqual(result["branch_state"], "returned_unresolved")

    def test_bundle_loader_rejects_missing_events_instead_of_zero_filling(self):
        with tempfile.TemporaryDirectory(prefix="r2109-loader-") as td:
            path = Path(td) / "bad.json"
            path.write_text(json.dumps({
                "bundle": {"valid": True, "ebs": {}},
                "raw_verified": True,
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "non-empty ebs.events"):
                model.load_r2107_events_from_bundle_parse(path)

    def test_report_keeps_proxy_decision_stopped(self):
        report = model.build_report(r2107_wrapper_only_events(), {
            "source_kind": "synthetic_fixture",
        })
        self.assertTrue(report["open_early_and_tx_wait_complete_indistinguishable"])
        self.assertTrue(report["wait_incomplete_is_did_not_return"])
        self.assertEqual(report["decision"]["protocol_proxy"], "stop")
        self.assertEqual(len(report["coverage_matrix"]), 3)
        self.assertEqual(report["r2107_event_analysis"]["branch_state"],
                         "returned_unresolved")


@unittest.skipUnless(find_compiler() is not None,
                     "C++17 compiler required")
class R2109CppRecordTests(unittest.TestCase):
    def test_record_assessor_rejects_wrapper_only_and_sealed_append(self):
        compiler = find_compiler()
        assert compiler is not None
        with tempfile.TemporaryDirectory(prefix="r2109-cpp-") as td:
            exe_path = Path(td) / ("glink-record.exe" if os.name == "nt"
                                    else "glink-record")
            cmd = [*compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   str(ROOT / "tests/macos/cheeseburger_rpm_glink_handoff_record.cpp"),
                   "-o", str(exe_path)]
            cp = subprocess.run(cmd, cwd=ROOT, text=True,
                                capture_output=True, timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([str(exe_path)], cwd=ROOT, text=True,
                                 capture_output=True, timeout=120)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("PASS: R2.68", run.stdout)
            self.assertIn("PASS: R2.69", run.stdout)


if __name__ == "__main__":
    unittest.main()
