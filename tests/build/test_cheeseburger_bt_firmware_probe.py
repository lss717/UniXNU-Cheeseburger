from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = str(ROOT / "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import cheeseburger_bt_firmware_probe as probe  # noqa: E402

SESSION = hashlib.sha256(b"boot-session-a").hexdigest()
PATCH_SHA = "1" * 64
NVM_SHA = "2" * 64


class FirmwareProbeTests(unittest.TestCase):
    def test_extracts_controller_fields_and_separates_candidate_from_runtime(self) -> None:
        candidates = [
            {"name": "CRBTFW21.TLV", "sha256": PATCH_SHA, "container_version": "200908", "role": "patch"},
            {"name": "CRNV21.BIN", "sha256": NVM_SHA, "container_version": "200908", "role": "nvm"},
        ]
        device = [
            {"name": "CRBTFW21.TLV", "sha256": PATCH_SHA},
            {"name": "CRNV21.BIN", "sha256": NVM_SHA},
        ]
        dmesg = (
            "[    2.000000] qca_bt: old selection rampatch_old.bin success rom_ver: 0x1\n"
            "[   12.500000] qca_bt_downloader: product_id: 0x00000001 soc_id: 0x00000002 "
            "rom_ver: 0x00000201 patch_ver: 0x00000123 selected CRBTFW21.TLV success "
            "mac AA:BB:CC:DD:EE:FF serial SERIAL-SECRET\n"
        )
        logcat = (
            "12-28 17:27:18.555   793   900 I vendor.qti.bluetooth@1.0-fwloader: "
            "loading CRNV21.BIN success\n"
            "12-28 17:27:18.600   793   901 I vendor.qti.bluetooth@1.0-fwloader: "
            "Failed to load CRNV11.BIN\n"
        )
        report = probe.analyze_bundle(
            [
                {"source": "dmesg", "boot_id_sha256": SESSION, "text": dmesg},
                {"source": "logcat", "boot_id_sha256": SESSION, "text": logcat},
            ],
            expected_boot_id_sha256=SESSION,
            filters={
                "dmesg_start_seconds": 10.0,
                "dmesg_end_seconds": 20.0,
                "logcat_start": "12-28 17:27:18.000",
                "logcat_end": "12-28 17:27:18.900",
            },
            b0_candidates=candidates,
            device_manifest=device,
        )
        self.assertEqual(report["status"], "controller_firmware_records_extracted")
        self.assertTrue(report["usable_for_controller_selection_claim"])
        self.assertEqual(report["field_values"], {
            "product": ["0x00000001"],
            "soc": ["0x00000002"],
            "rom": ["0x00000201"],
            "patch": ["0x00000123"],
            "controller_version": [],
        })
        self.assertEqual(report["time_window"]["rejected_outside_window_records"], 1)
        actual = {row["name"]: row for row in report["actual_runtime_files"]}
        self.assertEqual(actual["CRBTFW21.TLV"]["load_result"], "success")
        self.assertEqual(actual["CRBTFW21.TLV"]["candidate_binding"],
                         "device_digest_matches_b0_candidate")
        self.assertEqual(actual["CRNV21.BIN"]["load_result"], "success")
        self.assertEqual(actual["CRNV11.BIN"]["load_result"], "failed")
        self.assertEqual(set(report["observed_loaded_files"]),
                         {"CRBTFW21.TLV", "CRNV21.BIN"})
        # Candidate inventory remains separate from observed runtime selection.
        self.assertEqual(len(report["b0_candidate_inventory_separate"]), 2)
        encoded = json.dumps(report)
        for forbidden in ("AA:BB:CC:DD:EE:FF", "SERIAL-SECRET", "qca_bt_downloader",
                          "Failed to load CRNV11.BIN", "old selection"):
            self.assertNotIn(forbidden, encoded)

    def test_missing_logs_old_session_and_outside_window_are_explicit(self) -> None:
        empty = probe.analyze_bundle([], expected_boot_id_sha256=SESSION)
        self.assertEqual(empty["status"], "no_log_sources")
        self.assertFalse(empty["usable_for_controller_selection_claim"])

        old = probe.analyze_bundle(
            [{"source": "dmesg", "boot_id_sha256": "f" * 64,
              "text": "[1.0] qca rom_ver: 0x1 CRBTFW21.TLV success"}],
            expected_boot_id_sha256=SESSION,
        )
        self.assertEqual(old["status"], "session_not_verified")
        self.assertEqual(old["session"]["rejected_sources"][0]["reason"],
                         "different_boot_session")
        self.assertEqual(old["events"], [])

        outside = probe.analyze_bundle(
            [{"source": "dmesg", "boot_id_sha256": SESSION,
              "text": "[1.0] qca rom_ver: 0x1 CRBTFW21.TLV success"}],
            expected_boot_id_sha256=SESSION,
            filters={"dmesg_start_seconds": 5.0},
        )
        self.assertEqual(outside["status"], "no_matching_controller_firmware_records")
        self.assertEqual(outside["time_window"]["rejected_outside_window_records"], 1)

    def test_redacted_power_snapshot_scan_is_session_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            good = root / "on.json"
            good.write_text(json.dumps({
                "device_identity": {"boot_id_sha256": SESSION},
                "logs": {
                    "dmesg": {"matching_lines": [
                        "[ 10.0] Bluetooth: hci0 IBS_WAKE_IND"
                    ]},
                    "logcat": {"matching_lines": [
                        "12-28 17:27:18.555 793 800 I vendor.qti.bluetooth@1.0-ibs_handler: IBS_WAKE_IND"
                    ]},
                },
            }), encoding="utf-8")
            report = probe.analyze_power_snapshots([good])
            self.assertEqual(report["mode"], "offline-b3c-power-snapshot-scan")
            self.assertEqual(report["analysis"]["status"],
                             "no_matching_controller_firmware_records")
            self.assertEqual(report["analysis"]["session"]["matched_sources"],
                             ["dmesg", "logcat"])

            old = root / "old.json"
            old.write_text(json.dumps({
                "device_identity": {"boot_id_sha256": "f" * 64},
                "logs": {"dmesg": {"matching_lines": ["[1.0] qca rom_ver: 0x1"]}},
            }), encoding="utf-8")
            mismatch = probe.analyze_power_snapshots(
                [good, old], expected_boot_id_sha256=SESSION,
            )
            self.assertEqual(mismatch["analysis"]["status"],
                             "no_matching_controller_firmware_records")
            self.assertEqual(mismatch["analysis"]["session"]["rejected_sources"][0]["reason"],
                             "different_boot_session")
    def test_candidate_and_runtime_conflicts_are_not_merged(self) -> None:
        candidates = [
            {"name": "CRBTFW21.TLV", "sha256": "1" * 64, "container_version": "200908", "role": "patch"},
            {"name": "CRBTFW21.TLV", "sha256": "3" * 64, "container_version": "201203", "role": "patch"},
        ]
        text = (
            "[10.0] qca fw: rom_ver: 0x201 patch_ver: 0x1 loading CRBTFW21.TLV success\n"
            "[11.0] qca fw: rom_ver: 0x202 patch_ver: 0x2 loading CRBTFW22.TLV success\n"
        )
        report = probe.analyze_bundle(
            [{"source": "dmesg", "boot_id_sha256": SESSION, "text": text}],
            expected_boot_id_sha256=SESSION,
            b0_candidates=candidates,
            device_manifest=[{"name": "CRBTFW21.TLV", "sha256": "4" * 64}],
        )
        self.assertEqual(report["status"], "conflicting_evidence")
        self.assertIn("rom", report["field_conflicts"])
        self.assertIn("patch", report["field_conflicts"])
        self.assertTrue(report["candidate_conflicts"])
        self.assertTrue(report["selection_conflicts"])
        actual = {row["name"]: row for row in report["actual_runtime_files"]}
        self.assertEqual(actual["CRBTFW21.TLV"]["candidate_binding"],
                         "candidate_conflict")
        self.assertEqual(actual["CRBTFW22.TLV"]["candidate_binding"],
                         "not_in_b0_candidate")
        self.assertFalse(report["usable_for_controller_selection_claim"])

    def test_capture_allowlist_and_sanitized_persistence(self) -> None:
        command_log = []

        class FakeRun:
            def __init__(self, stdout: str):
                self.stdout = stdout.encode()
                self.stderr = b""
                self.returncode = 0
                self.timed_out = False
                self.truncated = False

        def fake_run(argv, *, timeout, max_bytes):
            command = argv[-1]
            command_log.append(command)
            if "boot_id" in command:
                return FakeRun("boot-secret-id\n")
            if "dmesg" in command:
                return FakeRun(
                    "[ 10.0] qca_downloader: product_id: 0x1 soc_id: 0x2 "
                    "rom_ver: 0x201 patch_ver: 0x123 CRBTFW21.TLV success "
                    "AA:BB:CC:DD:EE:FF SERIAL-SECRET\n")
            if "logcat" in command:
                return FakeRun(
                    "12-28 17:27:18.555   793   900 I vendor.qti.bluetooth@1.0-fwloader: "
                    "CRNV21.BIN loaded success AA:BB:CC:DD:EE:FF SERIAL-SECRET\n")
            if "sha256sum" in command:
                return FakeRun(f"{'1' * 64}  /vendor/bt_firmware/CRBTFW21.TLV\n"
                               f"{'2' * 64}  /vendor/bt_firmware/CRNV21.BIN\n")
            raise AssertionError(command)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            b0 = root / "b0.json"
            b0.write_text(json.dumps({"containers": [{
                "version": "200908",
                "files": [
                    {"path": "IMAGE/CRBTFW21.TLV", "sha256": "1" * 64, "size": 1},
                    {"path": "IMAGE/CRNV21.BIN", "sha256": "2" * 64, "size": 1},
                ],
            }]}), encoding="utf-8")
            original = probe.run_process
            probe.run_process = fake_run
            try:
                result = probe.capture_evidence(
                    adb=["adb"], serial="SERIAL-SECRET", privileged=False,
                    b0_manifest_path=b0,
                )
            finally:
                probe.run_process = original

        self.assertEqual(len(command_log), 4)
        allowed = {probe.BOOT_ID_CMD, probe.DMESG_CMD, probe.LOGCAT_CMD, probe.FW_SHA_CMD}
        self.assertEqual(set(command_log), allowed)
        for command in command_log:
            for forbidden in ("settings ", "rfkill", "svc ", "reboot", "mount ", "rm ", "dd "):
                self.assertNotIn(forbidden, command)
        encoded = json.dumps(result)
        self.assertNotIn("boot-secret-id", encoded)
        self.assertNotIn("SERIAL-SECRET", encoded)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", encoded)
        self.assertEqual(result["device_identity"]["boot_id_sha256"],
                         hashlib.sha256(b"boot-secret-id").hexdigest())
        self.assertEqual(result["analysis"]["status"],
                         "controller_firmware_records_extracted")
        actual = {row["name"]: row for row in result["analysis"]["actual_runtime_files"]}
        self.assertEqual(actual["CRBTFW21.TLV"]["candidate_binding"],
                         "device_digest_matches_b0_candidate")
        self.assertEqual(actual["CRNV21.BIN"]["candidate_binding"],
                         "device_digest_matches_b0_candidate")


if __name__ == "__main__":
    unittest.main()
