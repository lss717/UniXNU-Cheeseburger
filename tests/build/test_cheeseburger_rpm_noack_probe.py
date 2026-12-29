import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_android_kernel_baseline_audit as baseline_audit  # noqa: E402
import cheeseburger_rpm_noack_probe as probe  # noqa: E402

CAPTURE = ROOT.parent / "img" / "b3e-rpm-trace-20261229"
BASELINE_EVIDENCE = ROOT / "tools/rpm-trace-probe/kernel-baseline-audit.json"
PATCH = ROOT / "tools/rpm-trace-probe/lineage-9932c9e3-passive-trace.patch"
LINEAGE = ROOT.parent / (
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-"
    "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
)


def meta(**overrides):
    data = {
        "boot_id": "a" * 64,
        "trace_clock": "global",
        "window": [9.0, 12.0],
        "lost_events": 0,
        "overrun": False,
        "evidence_class": "synthetic_fixture",
        "kernel_identity_matched": False,
    }
    data.update(overrides)
    return data


def ev(kind, ts, msg_id=7, **fields):
    item = {"kind": kind, "ts": ts, "msg_id": msg_id,
            "event": "rpm_smd_" + {
                "wait_add": "wait_add",
                "send_result": "send_result",
                "ack_process": "ack_process",
                "glink_filtered": "glink_rx_filtered",
                "wait_return": "wait_return",
            }[kind]}
    item.update(fields)
    return item


def success_events(err=0, ack_first=False):
    wait = ev("wait_add", 10.0, delete_on_ack=True, rc=0)
    send = ev("send_result", 10.2, msg_size=56, ret=56, set=0,
              noirq=False, noack=True)
    ack = ev("ack_process", 10.1, err=err, had_entry=True, matched=True,
             delete_on_ack=True, deleted=True)
    return [wait, ack, send] if ack_first else [wait, send, ack]


class RpmNoackProbeParserTests(unittest.TestCase):
    def test_trace_text_parser_reads_all_new_fields(self):
        text = "\n".join([
            "bluetooth-11 [2] .... 10.000000: rpm_smd_wait_add: msg_id:7 delete_on_ack:1 rc:0",
            "bluetooth-11 [2] .... 10.100000: rpm_smd_send_result: msg_id:7 msg_size:56 ret:56 set:0 noirq:0 noack:1",
            "bluetooth-11 [3] .... 10.125000: rpm_smd_ack_process: msg_id:7 err:0 had_entry:1 matched:1 delete_on_ack:1 deleted:1",
            "bluetooth-11 [3] .... 10.150000: rpm_smd_glink_rx_filtered: msg_id:8 err:0",
            "bluetooth-11 [3] .... 10.175000: rpm_smd_wait_return: msg_id:9 rc:0 path:4 noirq:0",
        ])
        events = probe.parse_trace_text(text)
        by_event = {e["event"]: e for e in events}
        self.assertEqual(by_event["rpm_smd_wait_add"]["kind"], "wait_add")
        self.assertTrue(by_event["rpm_smd_wait_add"]["delete_on_ack"])
        self.assertEqual(by_event["rpm_smd_send_result"]["msg_size"], 56)
        self.assertTrue(by_event["rpm_smd_send_result"]["noack"])
        self.assertTrue(by_event["rpm_smd_ack_process"]["matched"])
        self.assertTrue(by_event["rpm_smd_ack_process"]["deleted"])
        self.assertEqual(by_event["rpm_smd_glink_rx_filtered"]["msg_id"], 8)
        self.assertEqual(by_event["rpm_smd_wait_return"]["path"], 4)

    def test_fast_ack_before_send_result_is_structural_success_only(self):
        result = probe.classify(success_events(0, ack_first=True), [7], meta())
        tx = result["transactions"][0]
        self.assertEqual(tx["classification"], "no_wait_ack_success")
        self.assertTrue(tx["proven_by_probe"])
        self.assertFalse(tx["runtime_eligible"])
        self.assertTrue(result["synthetic_fixture_only"])
        self.assertEqual(result["runtime_eligible_count"], 0)

    def test_real_capture_class_requires_identity_match(self):
        result = probe.classify(success_events(), [7], meta(
            evidence_class="captured_probe", kernel_identity_matched=True))
        self.assertEqual(result["transactions"][0]["classification"],
                         "no_wait_ack_success")
        self.assertTrue(result["transactions"][0]["runtime_eligible"])

    def test_nack_is_failure_not_success(self):
        result = probe.classify(success_events(-22), [7], meta())
        tx = result["transactions"][0]
        self.assertEqual(tx["classification"], "no_wait_ack_failure")
        self.assertIn("rpm-errno:-22", tx["notes"])
        self.assertNotIn("no_wait_ack_success", tx["classification"])

    def test_missing_ack_is_not_observed_not_no_ack(self):
        events = success_events()[:2]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "ack_not_observed_in_window")
        self.assertFalse(tx["proven_by_probe"])

    def test_glink_filtered_and_wait_add_failure_are_distinct(self):
        events = [
            ev("wait_add", 10.0, delete_on_ack=True, rc=-12),
            ev("glink_filtered", 10.1, err=0),
        ]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "glink_filtered_after_wait_add_failure")
        self.assertFalse(tx["proven_by_probe"])

    def test_unmatched_and_incomplete_delete_do_not_upgrade(self):
        events = success_events()
        events[2]["matched"] = False
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "ack_unmatched_no_waiter")
        self.assertFalse(tx["proven_by_probe"])

        events = success_events()
        events[2]["deleted"] = False
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "delete_not_confirmed")
        self.assertFalse(tx["proven_by_probe"])

    def test_capture_integrity_and_same_boot_are_gating(self):
        result = probe.classify(success_events(), [7], meta(lost_events=1))
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("nonzero-lost-events",
                      result["transactions"][0]["capture_reasons"])

        events = success_events()
        events[0]["boot_id"] = "b" * 64
        result = probe.classify(events, [7], meta())
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("cross-boot-event",
                      result["transactions"][0]["capture_reasons"])

        result = probe.classify(success_events(), [7], meta(trace_clock="local"))
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("incomparable-trace-clock",
                      result["transactions"][0]["capture_reasons"])

        events = success_events() + [ev("glink_filtered", 12.5, err=0)]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "probe_event_outside_capture_window")
        self.assertFalse(tx["proven_by_probe"])

    def test_duplicate_probe_events_are_ambiguous(self):
        events = success_events()
        events.append(dict(events[-1]))
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "ambiguous_duplicate_probe_events")
        self.assertFalse(tx["proven_by_probe"])

    def test_wait_ack_requires_matching_return_path_and_rc(self):
        events = [
            ev("wait_add", 10.0, delete_on_ack=False, rc=0),
            ev("send_result", 10.05, msg_size=56, ret=56, set=0,
               noirq=False, noack=False),
            ev("ack_process", 10.1, err=0, had_entry=True, matched=True,
               delete_on_ack=False, deleted=False),
            ev("wait_return", 10.2, wait_rc=0, path=4, noirq=False),
        ]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "wait_ack_success")
        self.assertTrue(tx["proven_by_probe"])

        events[-1]["wait_rc"] = -5
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "wait_return_mismatch")
        self.assertFalse(tx["proven_by_probe"])

    def test_legacy_capture_never_upgrades(self):
        if not CAPTURE.is_dir():
            self.skipTest("legacy captured trace not present")
        result = probe.audit_legacy_capture(CAPTURE)
        self.assertEqual(result["transaction_count"], 31)
        self.assertEqual(result["legacy_capture"]["new_probe_event_count"], 0)
        self.assertEqual(result["legacy_capture"]["upgraded_transaction_count"], 0)
        self.assertEqual(result["outcome_counts"],
                         {"legacy_capture_lacks_probe_fields": 31})
        self.assertEqual(result["runtime_eligible_count"], 0)
        self.assertFalse(result["kernel_identity_matched"])


class RpmNoackProbeArtifactTests(unittest.TestCase):
    def test_patch_has_required_events_and_obeys_guard_placement(self):
        text = PATCH.read_text(encoding="utf-8")
        for token in (
            "rpm_smd_wait_add", "rpm_smd_send_result",
            "rpm_smd_ack_process", "rpm_smd_glink_rx_filtered",
            "rpm_smd_wait_return", "wait_rc", "send_ret",
            "delete_on_ack", "deleted", "had_entry",
        ):
            self.assertIn(token, text)
        # All TRACE_EVENT definitions must be inside the header guard.
        trace_hunk = text.split("--- a/drivers/soc/qcom/rpm-smd.c", 1)[0]
        self.assertLess(trace_hunk.rfind("TRACE_EVENT("),
                        trace_hunk.rfind("#endif"))

    @unittest.skipUnless(LINEAGE.is_dir(), "Lineage reference tree not present")
    def test_patch_applies_to_reference_tree_in_temp_copy(self):
        with tempfile.TemporaryDirectory(prefix="rpm-trace-patch-") as td:
            root = Path(td)
            for rel in ("include/trace/events/trace_rpm_smd.h",
                        "drivers/soc/qcom/rpm-smd.c"):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(LINEAGE / rel, dst)
            r = subprocess.run(["git", "apply", "--check", str(PATCH)],
                               cwd=root, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_committed_baseline_evidence_is_quarantined(self):
        data = json.loads(BASELINE_EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(data["current_baseline"]["kernel_identity"], "unknown")
        self.assertFalse(data["current_baseline"]["same_version_source_proven"])
        self.assertEqual(data["current_baseline"]["lineage_9932c9e3_role"],
                         "reference_only")
        self.assertIsNone(data["capture_b3e"]["linux_version_observed"])
        self.assertFalse(data["capture_b3e"]["same_boot_kernel_identity_proven"])
        ops = data["local_candidates"]["ops_200908_boot_candidate"]
        self.assertIn("4.4.205-perf+", ops["linux_version"])
        self.assertTrue(ops["extraction"]["padded_hash_matches_expected"])
        self.assertEqual(ops["config_flags"]["CONFIG_KPROBES"], "n")
        self.assertEqual(ops["config_flags"]["CONFIG_BPF_SYSCALL"], "n")
        self.assertEqual(ops["config_flags"]["CONFIG_TRACING"], "y")
        self.assertEqual(
            data["local_candidates"]["historical_ramoops"]["linux_version"].split()[2],
            "4.4.153-blu_spark-CUSTOM",
        )

    def test_baseline_audit_reproduces_when_external_inputs_present(self):
        ops = ROOT.parent / baseline_audit.OPS_200908_REL
        settings = ROOT.parent / baseline_audit.SETTINGS_200908_REL
        if not ops.is_file() or not settings.is_file() or not CAPTURE.is_dir():
            self.skipTest("external Windows/offline kernel artifacts not present")
        actual = baseline_audit.audit(ROOT.parent)
        expected = json.loads(BASELINE_EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(actual["current_baseline"],
                         expected["current_baseline"])
        self.assertEqual(actual["capture_b3e"], expected["capture_b3e"])
        self.assertEqual(
            actual["local_candidates"]["ops_200908_boot_candidate"]["sha256_4k_padded"],
            expected["local_candidates"]["ops_200908_boot_candidate"]["sha256_4k_padded"],
        )


if __name__ == "__main__":
    unittest.main()
