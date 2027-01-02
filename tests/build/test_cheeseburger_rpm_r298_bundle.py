from __future__ import annotations

import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
import cheeseburger_rpm_r293_usb_diag as usbdiag  # noqa: E402
import log as uxlog  # noqa: E402
from test_cheeseburger_rpm_r297_bundle import (  # noqa: E402
    BOOT_ID, NONCE, make_bundle, make_usb, row_for, write_capture,
)

SCRIPT = ROOT / "scripts/cheeseburger_rpm_r297_bundle.py"


def make_non_synthetic_bundle() -> bytes:
    usb = usbdiag.build_record(
        pre_map=usbdiag._observed_phase_defaults(),
        post_ebs=usbdiag._observed_phase_defaults(post=True, map_valid=True),
        callback=usbdiag._callback_defaults(returned=True),
        boot_nonce=NONCE,
        source_mask=(usbdiag.SOURCE_UEFI_PRE_MAP |
                     usbdiag.SOURCE_UEFI_POST_EBS |
                     usbdiag.SOURCE_REBS_NONCE_LINK |
                     usbdiag.SOURCE_STATIC_AUDIT |
                     usbdiag.SOURCE_DXE_CALLBACK_BOUNDARY),
        enabled=True,
    )
    raw = bytes.fromhex(usb["record"]["hex"])
    return make_bundle(usb=raw)


def different_bundle(payload: bytes) -> bytes:
    changed = bytearray(payload)
    timer = struct.unpack_from("<Q", changed, 48)[0]
    struct.pack_into("<Q", changed, 48, (timer + 1) & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<I", changed, bundle.CRC_OFFSET,
                     zlib.crc32(changed[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
    return bytes(changed)


def cleanup(*paths: Path) -> None:
    for path in paths:
        path.unlink(missing_ok=True)


class R298BundleTransportParserTests(unittest.TestCase):
    def parse_rows(self, rows, *, raw_override: bytes | None = None):
        jsonl, raw = write_capture(rows)
        try:
            if raw_override is not None:
                raw.write_bytes(raw_override)
            return bundle.parse_jsonl(jsonl, raw)
        finally:
            cleanup(jsonl, raw)

    def test_first_two_frames_lost_still_recovers_one_bundle(self):
        payload = make_non_synthetic_bundle()
        rows = [row_for(payload, sequence=3),
                row_for(payload, sequence=4),
                row_for(b"HB=1\n", frame_type=3, sequence=5)]
        result = self.parse_rows(rows)
        self.assertTrue(result["raw_verified"])
        self.assertEqual(result["first_sequence"], 3)
        self.assertTrue(result["window_contiguous"])
        self.assertFalse(result["full_boot_capture_from_sequence_1"])
        self.assertEqual(result["bundle_count"], 2)
        self.assertEqual(result["unique_bundle_count"], 1)
        self.assertTrue(result["diagnostic_complete"], result["blockers"])
        self.assertTrue(result["transport_accept"])
        self.assertEqual(result["bundle_copy_sequences"], [3, 4])

    def test_late_open_and_reconnect_can_recover_same_bundle(self):
        payload = make_non_synthetic_bundle()
        late = [row_for(b"HB=1\n", frame_type=3, sequence=10),
                row_for(payload, sequence=11),
                row_for(b"HB=2\n", frame_type=3, sequence=12)]
        result = self.parse_rows(late)
        self.assertTrue(result["transport_accept"])
        self.assertFalse(result["full_boot_capture_from_sequence_1"])

        reconnect = [row_for(b"HB=10\n", frame_type=3, sequence=100),
                     row_for(payload, sequence=101),
                     row_for(b"HB=20\n", frame_type=3, sequence=200),
                     row_for(payload, sequence=201),
                     row_for(b"HB=21\n", frame_type=3, sequence=202)]
        result = self.parse_rows(reconnect)
        self.assertTrue(result["raw_verified"])
        self.assertTrue(result["arrival_monotonic"])
        self.assertFalse(result["window_contiguous"])
        self.assertFalse(result["raw_capture_lossless"])
        self.assertEqual(len(result["sequence_gaps"]), 1)
        self.assertEqual(result["unique_bundle_count"], 1)
        self.assertTrue(result["diagnostic_complete"], result["blockers"])
        self.assertTrue(result["transport_accept"])

    def test_duplicates_are_deduped_and_conflicts_rejected(self):
        payload = make_non_synthetic_bundle()
        duplicate_rows = [row_for(payload, sequence=1),
                          row_for(payload, sequence=1),
                          row_for(b"HB=2\n", frame_type=3, sequence=2)]
        result = self.parse_rows(duplicate_rows)
        self.assertTrue(result["raw_verified"])
        self.assertEqual(len(result["duplicate_identical"]), 1)
        self.assertTrue(result["window_contiguous"])
        self.assertEqual(result["unique_bundle_count"], 1)
        self.assertTrue(result["transport_accept"])

        conflict_rows = [row_for(payload, sequence=1),
                         row_for(different_bundle(payload), sequence=1)]
        result = self.parse_rows(conflict_rows)
        self.assertFalse(result["diagnostic_complete"])
        self.assertFalse(result["transport_accept"])
        self.assertEqual(len(result["conflicting_duplicates"]), 1)
        self.assertIn("conflicting_duplicate_sequence", result["blockers"])

        out_of_order_rows = [row_for(payload, sequence=2),
                             row_for(payload, sequence=1)]
        result = self.parse_rows(out_of_order_rows)
        self.assertFalse(result["arrival_monotonic"])
        self.assertFalse(result["transport_accept"])
        self.assertEqual(len(result["out_of_order"]), 1)

    def test_raw_crc_and_inner_bundle_rejection(self):
        payload = make_non_synthetic_bundle()
        jsonl, raw = write_capture([row_for(payload, sequence=1)])
        try:
            damaged = bytearray(raw.read_bytes())
            damaged[-1] ^= 0x01
            raw.write_bytes(bytes(damaged))
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertFalse(result["raw_verified"])
            self.assertFalse(result["diagnostic_complete"])
            self.assertFalse(result["transport_accept"])
            self.assertTrue(any(b.startswith("raw_") for b in result["blockers"]))
        finally:
            cleanup(jsonl, raw)

        bad_payload = bytearray(payload)
        bad_payload[bundle.CRC_OFFSET] ^= 0x01
        result = self.parse_rows([row_for(bytes(bad_payload), sequence=1)])
        self.assertFalse(result["diagnostic_complete"])
        self.assertFalse(result["transport_accept"])
        self.assertEqual(result["unique_bundle_count"], 1)

    def test_trailing_partial_raw_separates_diagnostic_from_transport_accept(self):
        payload = make_non_synthetic_bundle()
        jsonl, raw = write_capture([row_for(payload, sequence=1)])
        try:
            full = raw.read_bytes()
            extra = uxlog.pack_usb_frame({
                "type": uxlog.FRAME_TYPE_STATUS, "flags": uxlog.FLAG_INCREMENTAL,
                "boot_id": BOOT_ID, "sequence": 2, "dropped_bytes": 0,
                "payload": b"X" * 100})
            raw.write_bytes(full + extra[:80])
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertTrue(result["raw"]["matches_jsonl"])
            self.assertFalse(result["raw_verified"])
            self.assertTrue(result["diagnostic_complete"])
            self.assertFalse(result["transport_accept"])
            self.assertIn("raw_invalid_or_truncated_frame", result["blockers"])
        finally:
            cleanup(jsonl, raw)
    def test_mixed_boot_is_rejected(self):
        payload = make_non_synthetic_bundle()
        rows = [row_for(payload, boot_id=BOOT_ID, sequence=1),
                row_for(payload, boot_id=BOOT_ID + 1, sequence=2)]
        result = self.parse_rows(rows)
        self.assertEqual(len(result["boot_ids"]), 2)
        self.assertFalse(result["diagnostic_complete"])
        self.assertFalse(result["transport_accept"])
        self.assertIn("cross_boot_or_zero_boot_id", result["blockers"])

    def test_normal_non_diagnostic_stream_is_preserved(self):
        rows = [row_for(b"HB=1\n", frame_type=3, sequence=1),
                row_for(b"marker\n", frame_type=2, sequence=2),
                row_for(b"log\n", frame_type=1, sequence=3)]
        result = self.parse_rows(rows)
        self.assertFalse(result["diagnostic_complete"])
        self.assertFalse(result["transport_accept"])
        self.assertIn("bundle_missing", result["blockers"])
        self.assertTrue(result["raw_verified"])
        self.assertTrue(result["window_contiguous"])
        self.assertTrue(result["raw_capture_lossless"])
        self.assertTrue(result["full_boot_capture_from_sequence_1"])

    def test_cli_requires_raw_and_non_synthetic_bundle(self):
        payload = make_non_synthetic_bundle()
        jsonl, raw = write_capture([row_for(payload, sequence=1)])
        try:
            with_raw = subprocess.run(
                [sys.executable, str(SCRIPT), "--jsonl", str(jsonl),
                 "--raw", str(raw)], capture_output=True, text=True, timeout=60)
            self.assertEqual(with_raw.returncode, 0, with_raw.stdout + with_raw.stderr)
            self.assertIn('"transport_accept": true', with_raw.stdout)
            without_raw = subprocess.run(
                [sys.executable, str(SCRIPT), "--jsonl", str(jsonl)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(without_raw.returncode, 0)
            self.assertIn('"raw_verified": false', without_raw.stdout)
        finally:
            cleanup(jsonl, raw)

    def test_native_transport_wiring_has_bounded_schedule_and_fallback(self):
        usb_log = (ROOT / "drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp").read_text()
        core = (ROOT / "drivers/CheeseburgerUsb/CheeseburgerUsbRpmBundle.h").read_text()
        self.assertIn("CheeseburgerUsbRpmBundleRecordFailure", usb_log)
        self.assertIn("CheeseburgerUsbRpmBundleOnNormalStatusComplete", usb_log)
        self.assertIn("CheeseburgerUsbRpmBundleOnTransferComplete", usb_log)
        self.assertIn("appendRpmBundleDiag", usb_log)
        self.assertIn("rpmb=st", usb_log)
        self.assertIn("CHEESEBURGER_RPM_BUNDLE_MAX_SENDS", core)
        start = usb_log.rindex("CheeseburgerUsbRpmBundleRecordFailure",
                              0, usb_log.index("++pollCount"))
        tail = usb_log[start:usb_log.index("const uint8_t *rpmTailPayload", start)]
        self.assertNotIn("return 0;", tail)
        self.assertIn("CheeseburgerUsbRpmTailSelect", usb_log)
        self.assertIn("CheeseburgerUsbRpmTailCommit", usb_log)
        self.assertIn("UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG", usb_log)
        self.assertIn("CheeseburgerUsbRpmTailOnNormalStatusComplete", usb_log)
        self.assertIn("CheeseburgerUsbRpmTailOnTransferComplete", usb_log)
        self.assertIn("RpmTraceBundleValidationCode", core)

    @unittest.skipUnless(
        Path(r"E:\WindowsData\Project\ios16\img\ab-runs\r297-ondevice-20270102\com.raw").is_file(),
        "local R2.97 raw replay is unavailable",
    )
    def test_r297_actual_raw_replay_distinguishes_window_and_full_boot(self):
        root = Path(r"E:\WindowsData\Project\ios16\img\ab-runs\r297-ondevice-20270102")
        result = bundle.parse_jsonl(root / "com.txt.jsonl", root / "com.raw")
        self.assertTrue(result["raw_verified"])
        self.assertTrue(result["raw"]["exact_consumption"])
        self.assertEqual(result["first_sequence"], 3)
        self.assertTrue(result["window_contiguous"])
        self.assertTrue(result["raw_capture_lossless"])
        self.assertFalse(result["full_boot_capture_from_sequence_1"])
        self.assertEqual(result["bundle_count"], 0)
        self.assertFalse(result["diagnostic_complete"])
        self.assertFalse(result["transport_accept"])


if __name__ == "__main__":
    unittest.main()