from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))
import cheeseburger_rpm_r293_usb_diag as usbdiag  # noqa: E402
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
import log as uxlog  # noqa: E402

NONCE = 0xA491D394A83FE25D
BOOT_ID = 0x0245A1F1


def make_usb(nonce: int = NONCE) -> bytes:
    result = usbdiag.build_record(
        pre_map=usbdiag._observed_phase_defaults(),
        post_ebs=usbdiag._observed_phase_defaults(post=True, map_valid=True),
        callback=usbdiag._callback_defaults(returned=True),
        boot_nonce=nonce,
        source_mask=usbdiag.SOURCE_HOST_MODEL | usbdiag.SOURCE_SYNTHETIC,
        enabled=True,
    )
    return bytes.fromhex(result["record"]["hex"])


def make_bundle(**overrides) -> bytes:
    nonce = overrides.get("nonce", NONCE)
    ebs_nonce = overrides.get("ebs_nonce", nonce)
    common_nonce = nonce if nonce == ebs_nonce else 0
    boot_id = overrides.get("boot_id", BOOT_ID)
    usb = overrides.get("usb", make_usb(nonce))
    event_count = overrides.get("event_count", 4)
    ebs_status = overrides.get("ebs_status", bundle.PART_VALID)
    radar_status = overrides.get("radar_status", bundle.PART_VALID)
    flags = overrides.get("flags", (
        bundle.FLAG_USB_PRESENT | bundle.FLAG_USB_VALID |
        bundle.FLAG_USB_CALLBACK | bundle.FLAG_EBS_PRESENT |
        bundle.FLAG_EBS_VALID | bundle.FLAG_EBS_ORDER |
        bundle.FLAG_RAD_POSTEBS | bundle.FLAG_RAD_FIRST |
        bundle.FLAG_RAD_PRELOCAL | bundle.FLAG_NONCE_MATCH |
        bundle.FLAG_DIAG_COMPLETE | bundle.FLAG_NO_FW_ACTIONS))
    failure = overrides.get("failure", 0)
    events = []
    for i in range(8):
        stage = i + 2 if i < 4 else 0
        events.append(struct.pack(
            bundle.EVENT_FMT, i + 1, 1, stage,
            1 if i < 4 else 0, 0, 0, 0, 0, 100 + i, 0x40000 + i))
    event_blob = b"".join(events)
    npa_flags = (bundle.NPA_PRE_VALID | bundle.NPA_POST_VALID |
                 bundle.NPA_CONTEXT_STABLE | bundle.NPA_ALLOC_VERIFIED |
                 bundle.NPA_QUEUES_EMPTY | bundle.NPA_COUNTS_COMPARABLE)
    ebs = struct.pack(
        bundle.EBS_FMT,
        ebs_status, 0, 0, 0, 13, 2, 0xF, event_count,
        min(event_count, 8), overrides.get("attempts_used", 1),
        overrides.get("success_attempt", 1),
        overrides.get("order", bundle.EBS_ORDER_NPA_FIRST),
        0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 12, 0, npa_flags,
        0x10, 0, ebs_nonce)
    aps = []
    for i in range(3):
        aps.append(struct.pack(
            bundle.AP_FMT,
            i + 1, bundle.AP_VALID, 0, 1, 0, i, 0, 8,
            0x200, 0x6F8, 0x900, 0x6F8,
            0, 0x18, 0, 0, 0, 0x18, 0, 0,
            0x1F, 0, nonce))
    header = struct.pack(
        bundle.HEADER_FMT, bundle.MAGIC, bundle.VERSION,
        bundle.HEADER_SIZE, bundle.SIZE, flags, failure, boot_id,
        overrides.get("usb_status", bundle.PART_VALID), ebs_status,
        radar_status, 0, overrides.get("header_nonce", common_nonce),
        0x12345678, 0)
    raw = bytearray(header + usb + ebs + event_blob + b"".join(aps) +
                    struct.pack("<15II", *([0] * 15), 0))
    order_diag = overrides.get("order_diag")
    if order_diag is not None:
        order_diag = bytes(order_diag)
        if len(order_diag) != 60:
            raise ValueError("order_diag must be 60 bytes")
        raw[bundle.CRC_OFFSET - 60:bundle.CRC_OFFSET] = order_diag
    struct.pack_into("<I", raw, bundle.CRC_OFFSET,
                     zlib.crc32(raw[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
    return bytes(raw)


def row_for(payload: bytes, *, boot_id: int = BOOT_ID, sequence: int = 1,
            dropped: int = 0, frame_type: int = 5) -> dict:
    return {
        "boot_id": boot_id, "sequence": sequence, "dropped_bytes": dropped,
        "flags": uxlog.FLAG_INCREMENTAL, "type": frame_type,
        "payload_b64": base64.b64encode(payload).decode("ascii"),
        "source": "synthetic-test",
    }


def write_rows(rows: list[dict]) -> Path:
    handle = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False,
                                         encoding="utf-8")
    for row in rows:
        handle.write(json.dumps(row) + "\n")
    handle.close()
    return Path(handle.name)


def write_capture(rows: list[dict]) -> tuple[Path, Path]:
    jsonl = write_rows(rows)
    raw = tempfile.NamedTemporaryFile("wb", suffix=".raw", delete=False)
    for row in rows:
        wire = dict(row)
        wire["payload"] = base64.b64decode(row["payload_b64"])
        raw.write(uxlog.pack_usb_frame(wire))
    raw.close()
    return jsonl, Path(raw.name)


class RpmBundleTests(unittest.TestCase):
    def test_valid_bundle_is_complete_but_diagnostic_only(self):
        payload = make_bundle()
        parsed = bundle.parse_bundle(payload, row_for(payload))
        self.assertTrue(parsed["valid"], parsed["contradictions"])
        self.assertTrue(parsed["synthetic"])
        self.assertTrue(parsed["diagnostic_complete"], parsed["blockers"])
        self.assertTrue(parsed["synthetic"])
        self.assertEqual(parsed["header"]["failure_mask"], 0)

    def test_payload_text_is_bounded_summary(self):
        payload = make_bundle()
        text = uxlog.payload_text({
            "type": uxlog.FRAME_TYPE_RPM_BUNDLE, "payload": payload,
            "boot_id": BOOT_ID, "sequence": 1}).decode("ascii")
        self.assertIn("CB-RPMB", text)
        self.assertIn("valid=1", text)
        self.assertNotIn("hex=", text)

    def test_crc_and_contradiction_rejected(self):
        payload = bytearray(make_bundle())
        payload[0] ^= 1
        parsed = bundle.parse_bundle(bytes(payload), row_for(bytes(payload)))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertIn("envelope", parsed["blockers"])

        payload = bytearray(make_bundle())
        flags = struct.unpack_from("<I", payload, 12)[0]
        struct.pack_into("<I", payload, 12, flags & ~bundle.FLAG_DIAG_COMPLETE)
        struct.pack_into("<I", payload, bundle.CRC_OFFSET,
                         zlib.crc32(payload[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
        parsed = bundle.parse_bundle(bytes(payload), row_for(bytes(payload)))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertIn("diag_complete_flag", parsed["contradictions"])

    def test_bad_embedded_usb_crc_is_not_upgraded(self):
        payload = bytearray(make_bundle())
        payload[64 + usbdiag.CRC_OFFSET] ^= 1
        struct.pack_into("<I", payload, bundle.CRC_OFFSET,
                         zlib.crc32(payload[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
        parsed = bundle.parse_bundle(bytes(payload), row_for(bytes(payload)))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertFalse(parsed["usb"]["structure_ok"])

    def test_usb_hard_required_flags_are_enforced(self):
        usb = bytearray(make_usb())
        flags = struct.unpack_from("<I", usb, 12)[0]
        struct.pack_into("<I", usb, 12, flags & ~usbdiag.FLAG_READ_ONLY)
        struct.pack_into("<I", usb, usbdiag.CRC_OFFSET,
                         usbdiag.crc32(usb[:usbdiag.CRC_OFFSET]) & 0xFFFFFFFF)
        payload = make_bundle(usb=bytes(usb))
        parsed = bundle.parse_bundle(payload, row_for(payload))
        self.assertFalse(parsed["usb"]["required_flags_ok"])
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertIn("usb_valid_flag_mismatch", parsed["contradictions"])
    def test_event_truncation_and_missing_ap_fail(self):
        payload = make_bundle(event_count=9, flags=(
            bundle.FLAG_USB_PRESENT | bundle.FLAG_USB_VALID |
            bundle.FLAG_USB_CALLBACK | bundle.FLAG_EBS_PRESENT |
            bundle.FLAG_EBS_VALID | bundle.FLAG_EBS_ORDER |
            bundle.FLAG_RAD_POSTEBS | bundle.FLAG_RAD_FIRST |
            bundle.FLAG_RAD_PRELOCAL | bundle.FLAG_NONCE_MATCH |
            bundle.FLAG_NO_FW_ACTIONS), failure=bundle.FAIL_EVENT_TRUNCATED)
        parsed = bundle.parse_bundle(payload, row_for(payload))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertNotIn("contradiction", parsed["blockers"])

        payload = bytearray(make_bundle())
        payload[1208 + 96:1208 + 192] = bytes(96)
        struct.pack_into("<I", payload, bundle.CRC_OFFSET,
                         zlib.crc32(payload[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
        parsed = bundle.parse_bundle(bytes(payload), row_for(bytes(payload)))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertTrue(parsed["contradictions"])

    def test_nonce_and_boot_id_are_bound(self):
        payload = make_bundle(nonce=NONCE)
        wrong = row_for(payload, boot_id=BOOT_ID + 1)
        parsed = bundle.parse_bundle(payload, wrong)
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertIn("outer_boot_id", parsed["blockers"])

        bad_nonce = make_bundle(ebs_nonce=NONCE + 1, flags=(
            bundle.FLAG_USB_PRESENT | bundle.FLAG_USB_VALID |
            bundle.FLAG_USB_CALLBACK | bundle.FLAG_EBS_PRESENT |
            bundle.FLAG_EBS_VALID | bundle.FLAG_EBS_ORDER |
            bundle.FLAG_RAD_POSTEBS | bundle.FLAG_RAD_FIRST |
            bundle.FLAG_RAD_PRELOCAL | bundle.FLAG_NO_FW_ACTIONS),
            failure=bundle.FAIL_NONCE_MISMATCH)
        parsed = bundle.parse_bundle(bad_nonce, row_for(bad_nonce))
        self.assertFalse(parsed["diagnostic_complete"])
        self.assertTrue(parsed["valid"], parsed["contradictions"])
        self.assertTrue(parsed["synthetic"])
        self.assertIn("failure_mask_nonzero", parsed["blockers"])

    def test_missing_bundle_keeps_raw_capture_metrics(self):
        rows = [row_for(b"marker", frame_type=3, sequence=3, dropped=0),
                row_for(b"status", frame_type=3, sequence=4, dropped=0)]
        jsonl, raw = write_capture(rows)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertFalse(result["diagnostic_complete"])
            self.assertIn("bundle_missing", result["blockers"])
            self.assertEqual(result["bundle_count"], 0)
            self.assertTrue(result["raw_verified"])
            self.assertTrue(result["raw_capture_lossless"])
            self.assertFalse(result["full_boot_capture_from_sequence_1"])
            self.assertEqual(result["sequence_gaps"], [])
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

    def test_jsonl_single_boot_and_lossless_separation(self):
        payload = make_bundle()
        rows = [row_for(payload, sequence=1, dropped=0)]
        jsonl, raw = write_capture(rows)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertTrue(result["diagnostic_complete"], result["blockers"])
            self.assertTrue(result["raw_verified"])
            self.assertTrue(result["raw_capture_lossless"])
            self.assertTrue(result["full_boot_capture_from_sequence_1"])
            self.assertFalse(result["transport_accept"])  # synthetic fixture
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

        rows = [row_for(payload, sequence=1, dropped=5),
                row_for(payload, sequence=3, dropped=9)]
        jsonl, raw = write_capture(rows)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertTrue(result["diagnostic_complete"])
            self.assertFalse(result["raw_capture_lossless"])
            self.assertFalse(result["full_boot_capture_from_sequence_1"])
            self.assertEqual(len(result["sequence_gaps"]), 1)
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

        cross = [row_for(payload, boot_id=BOOT_ID, sequence=1),
                 row_for(payload, boot_id=BOOT_ID + 1, sequence=2)]
        jsonl, raw = write_capture(cross)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertFalse(result["diagnostic_complete"])
            self.assertIn("cross_boot_or_zero_boot_id", result["blockers"])
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

        conflict = [row_for(payload, sequence=1),
                    row_for(make_bundle(boot_id=BOOT_ID + 2), sequence=2)]
        jsonl, raw = write_capture(conflict)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertFalse(result["diagnostic_complete"])
            self.assertIn("multiple_conflicting_bundles", result["blockers"])
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

    def test_glink_first_order_is_accepted_without_claiming_remote_reset(self):
        payload = make_bundle(order=bundle.EBS_ORDER_GLINK_FIRST)
        parsed = bundle.parse_bundle(payload, row_for(payload))
        self.assertTrue(parsed["diagnostic_complete"], parsed["blockers"])
        self.assertEqual(parsed["ebs"]["order"], bundle.EBS_ORDER_GLINK_FIRST)
        self.assertFalse(any("remote" in key for key in parsed))

    def test_native_wiring_is_default_off_and_bounded(self):
        usb_log = (ROOT / "drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp").read_text()
        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text()
        glue = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmTraceBundleXnu.h").read_text()
        usb_core = (ROOT / "drivers/CheeseburgerUsb/CheeseburgerUsbRpmBundle.h").read_text()
        self.assertIn("UNIXNU_LOG_USB_TYPE_RPM_BUNDLE", usb_log)
        self.assertLess(usb_log.index("CheeseburgerUsbRpmBundleSelect"),
                        usb_log.index("buildStatusFrame(nowUs,now)"))
        self.assertIn("CheeseburgerUsbRpmBundleCommit", usb_log)
        self.assertIn("CheeseburgerUsbRpmBundleRecordFailure", usb_log)
        self.assertIn("CheeseburgerUsbRpmBundleOnNormalStatusComplete", usb_log)
        self.assertIn("CheeseburgerUsbRpmBundleOnTransferComplete", usb_log)
        self.assertIn("appendRpmBundleDiag", usb_log)
        self.assertIn("inFlightSession=consoleSession()", usb_log)
        self.assertIn("cheeseburger_usb_console_tx_ready", usb_log)
        self.assertIn("static inline int\nCheeseburgerUsbRpmBundleSelect", usb_core)
        self.assertIn("CHEESEBURGER_RPM_BUNDLE_MAX_SENDS", usb_core)
        self.assertIn("CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES", usb_core)
        self.assertIn("__atomic_compare_exchange_n(&core->state", usb_core)
        self.assertIn("unixnu_log_boot_id", glue)
        self.assertIn("cb-rpm-bundle", glue)
        self.assertIn("RpmTraceBundleImportUsb", glue)
        self.assertIn("RpmTraceBundleImportEbs", glue)
        self.assertIn("RpmTraceBundleFinalize", glue)
        self.assertIn("cheeseburger_rpm_trace_bundle_io::begin()", native)
        self.assertIn("cheeseburger_rpm_trace_bundle_io::offer()", native)
        self.assertGreaterEqual(native.count("recordApPhase("), 3)
if __name__ == "__main__":
    unittest.main()