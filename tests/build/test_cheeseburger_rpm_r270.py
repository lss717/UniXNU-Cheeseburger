from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
MODULE = SCRIPTS / "cheeseburger_rpm_r270_glink_replay.py"
SPEC = importlib.util.spec_from_file_location("cheeseburger_rpm_r270_glink_replay", MODULE)
replay = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = replay
SPEC.loader.exec_module(replay)

WORKSPACE = ROOT.parent
HAVE_REPLAY_INPUTS = replay.PE_PATH.is_file() and (WORKSPACE / "img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/GlinkDxe.efi").is_file()


class R270ArchivedReportTests(unittest.TestCase):
    # Historical artifact from before the R2.71 TX-publish semantics fix.  It
    # remains readable for audit, but new conclusions must use the R2.71 report.
    REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r270-glink-passive-replay-20270101.json"

    def test_archived_replay_report_is_fail_closed(self):
        if not self.REPORT.is_file():
            self.skipTest("archived R2.70 report not present")
        report = json.loads(self.REPORT.read_text(encoding="utf-8"))
        self.assertTrue(report["pe"]["exact_bytes"]["all_expected_words_match"])
        self.assertTrue(all(r["same_non_record_state"] for r in report["replay"]["scenarios"]))
        ev = report["evaluations"]
        self.assertEqual(ev["replay_open_failure"]["outcome"], 3)
        self.assertEqual(ev["replay_open_failure"]["format"], 1)
        self.assertEqual(ev["replay_wait_local_complete"]["outcome"], 6)
        self.assertEqual(ev["replay_wait_local_complete"]["local_path_complete"], 1)
        self.assertEqual(ev["replay_published_stalled_unsealed"]["format"], 0)
        self.assertEqual(ev["synthetic_timeout_published_incomplete"]["outcome"], 4)
        self.assertEqual(ev["synthetic_cleanup_only"]["outcome"], 7)
        self.assertEqual(ev["synthetic_post_access"]["outcome"], 5)
        self.assertEqual(ev["synthetic_wrong_identity"]["blockers"] & 0x10, 0x10)
        self.assertEqual(ev["synthetic_out_of_order"]["format"], 0)
        self.assertEqual(ev["synthetic_capture_overflow"]["format"], 0)
        self.assertEqual(ev["synthetic_capture_overflow"]["local_path_complete"], 0)
        self.assertTrue(report["lifecycle_and_capacity"]["budget"]["full_slot_probe"]["event_array_unchanged_after_overflow"])
        self.assertFalse(report["gates"]["production_enabled"])
        self.assertFalse(report["gates"]["r3_authorized"])


class R271ArchivedReportTests(unittest.TestCase):
    REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r271-pre-ebs-history-and-tx-semantics-20270102.json"

    def test_corrected_replay_report_does_not_promote_tx_return_zero(self):
        if not self.REPORT.is_file():
            self.skipTest("archived R2.71 report not present")
        report = json.loads(self.REPORT.read_text(encoding="utf-8"))
        self.assertIn("corrects R2.70", report["round"])
        self.assertTrue(report["replay_semantics"]["tx_return_zero_is_not_publish_evidence"])
        self.assertIn("does not prove deployable patch equivalence", report["replay_semantics"]["equivalence_scope"])
        ev = report["evaluations"]
        self.assertEqual(ev["replay_tx_return_zero_no_publish"]["tx_published"], 0)
        self.assertEqual(ev["replay_tx_return_zero_no_publish"]["outcome"], 6)
        self.assertEqual(ev["replay_tx_return_zero_no_publish"]["local_path_complete"], 0)
        self.assertEqual(ev["replay_tx_return_zero_no_publish_stalled_unsealed"]["format"], 0)
        self.assertEqual(ev["synthetic_tx_return_no_publish_evidence"]["tx_published"], 0)
        self.assertEqual(ev["synthetic_tx_return_no_publish_evidence"]["outcome"], 6)
        self.assertEqual(report["pre_ebs_history_model"]["status"], "host_only_not_deployed")
        self.assertFalse(report["pre_ebs_history_model"]["rebs_capture_init_clears_sidecar"])
        self.assertTrue(report["pre_ebs_history_model"]["single_use_import"])


class R270StaticTests(unittest.TestCase):
    def test_budget_and_lifecycle_model_is_fail_closed(self):
        budget = replay.make_event_budget_report()
        self.assertEqual(budget["existing_events_per_attempt"], 6)
        self.assertEqual(budget["added_custom_events_per_attempt"], 6)
        self.assertEqual(budget["total_events_per_full_attempt"], 12)
        self.assertEqual(budget["capacity_events"], 32)
        self.assertEqual(budget["max_full_attempts_without_overflow"], 2)
        rows = {r["attempts_requested"]: r for r in budget["rows"]}
        self.assertTrue(rows[1]["fits_without_overflow"])
        self.assertTrue(rows[2]["fits_without_overflow"])
        self.assertFalse(rows[3]["fits_without_overflow"])
        self.assertFalse(rows[4]["fits_without_overflow"])
        self.assertEqual(rows[3]["capture_failures"], 1)
        probe = budget["full_slot_probe"]
        self.assertEqual(probe["filled_event_count"], 32)
        self.assertFalse(probe["thirty_third_accepted"])
        self.assertTrue(probe["event_array_unchanged_after_overflow"])
        self.assertEqual(probe["capture_failures_after_overflow"], 1)
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("pre_ebs_history_result", source)
        self.assertIn("no deployable firmware", source)
        self.assertTrue((ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkPreEbsHistory.h").is_file())
        self.assertTrue((ROOT / "tests/macos/cheeseburger_rpm_glink_pre_ebs_history.cpp").is_file())
        self.assertIn("cheeseburger_rpm_glink_pre_ebs_history", (ROOT / "scripts/build-cheeseburger-input.py").read_text(encoding="utf-8"))

    def test_record_builders_preserve_header_and_crc(self):
        for builder in (replay.build_open_failure, replay.build_wait_complete, replay.build_tx_return_zero_unsealed):
            record = builder()
            self.assertEqual(len(record), replay.CAPTURE_SIZE)
            self.assertEqual(record[:4], b"REBS")
            self.assertEqual(struct.unpack_from("<I", record, replay.EVENT_COUNT_OFF)[0] <= replay.MAX_EVENTS, True)
        record = replay.build_wait_complete()
        self.assertEqual(struct.unpack_from("<I", record, 12)[0], 2)
        self.assertEqual(struct.unpack_from("<I", record, replay.LAST_SUCCESS_OFF)[0], 1)
        self.assertEqual(struct.unpack_from("<I", record, replay.CRC_OFF)[0],
                         __import__("zlib").crc32(record[:replay.CRC_OFF]) & 0xffffffff)
        unsealed = replay.build_tx_return_zero_unsealed()
        self.assertEqual(struct.unpack_from("<I", unsealed, 12)[0], 1)


@unittest.skipUnless(HAVE_REPLAY_INPUTS, "R2.70 exact GlinkDxe replay input is unavailable")
class R270ReplayTests(unittest.TestCase):
    def test_exact_aarch64_paths_and_passive_equivalence(self):
        result = replay.run_replay()
        rows = {r["name"]: r for r in result["scenarios"]}
        self.assertEqual(rows["cleanup_open_failure"]["passive_event_stages"], [0x100, 0x101, 0x105])
        self.assertEqual(rows["cleanup_open_failure"]["passive"]["open_failures"], 1)
        quiet = rows["tx_return_zero_no_publish_evidence"]
        self.assertEqual(quiet["passive_event_stages"], [0x100, 0x101, 0x102, 0x103, 0x105])
        self.assertEqual(quiet["passive"]["tx_return_zero_calls"], 1)
        self.assertEqual(quiet["passive"]["tx_publish_observed"], 0)
        self.assertEqual(quiet["passive"]["tx_published"], 0)
        self.assertEqual(quiet["tx_return_semantics"], "stub_return_zero_is_not_publish_evidence")
        tx_event = next(e for e in quiet["passive"]["events"] if e["stage"] == 0x102)
        self.assertEqual(tx_event["payload"][1], 0)
        self.assertEqual(tx_event["flags"] & replay.FLAG_TX_PUBLISHED, 0)
        self.assertEqual(quiet["passive"]["wait_scans"], 1)
        self.assertEqual(quiet["passive"]["zero_seen"], 1)
        stalled = rows["tx_return_zero_no_publish_stalled"]
        self.assertEqual(stalled["passive_event_stages"], [0x100, 0x101, 0x102, 0x103])
        self.assertEqual(stalled["passive"]["tx_published"], 0)
        self.assertTrue(stalled["passive"]["stalled"])
        self.assertFalse(stalled["passive"]["returned"])
        for row in rows.values():
            self.assertTrue(row["same_simulated_non_record_state"], row["name"])
            self.assertIn("Unicorn model only", row["equivalence_scope"])


if __name__ == "__main__":
    unittest.main()
