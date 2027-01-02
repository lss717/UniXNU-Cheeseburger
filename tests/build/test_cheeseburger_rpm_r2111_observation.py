from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_rpm_r2111_observation as observation  # noqa: E402

BOOT = 0x03124904


def make_hb(number: int, *, err: int = 0, ldrop: int = 0,
            omit: str | None = None) -> bytes:
    fields = {
        "stage": 18, "err": err, "rdrop": 0, "mdrop": 0,
        "ldrop": ldrop, "dtotal": ldrop,
    }
    if omit:
        fields.pop(omit)
    body = " ".join(f"{key}={value}" for key, value in fields.items())
    return f"HB={number} {body} t=123\n".encode("ascii")


def row(sequence: int, host_ms: int, payload: bytes, *,
        frame_type: int = 3, boot_id: int = BOOT, source: str = "usb") -> dict:
    return {
        "boot_id": boot_id,
        "sequence": sequence,
        "flags": 1,
        "type": frame_type,
        "dropped_bytes": 0,
        "source": source,
        "host_ms": host_ms,
        "_payload": payload,
    }


def positive_rows() -> list[dict]:
    return [
        row(1, 60_000, b"BOOT stage=11\n", frame_type=1),
        row(2, 65_000, make_hb(1)),
        row(3, 180_000, make_hb(2)),
        row(4, 300_000, make_hb(3)),
        row(5, 370_000, make_hb(4)),
    ]


class R2111ObservationTests(unittest.TestCase):
    def test_same_boot_both_spans_at_least_300s(self):
        result = observation.analyze_rows(positive_rows())
        self.assertEqual(result["status"], "observed_ge_300s", result)
        self.assertTrue(result["health_window_300s_ready"])
        self.assertTrue(result["same_boot"])
        self.assertEqual(result["valid_frame_span_seconds"], 310.0)
        self.assertEqual(result["hb_span_seconds"], 305.0)
        self.assertTrue(result["valid_frame_span_ge_300s"])
        self.assertTrue(result["hb_span_ge_300s"])
        self.assertEqual(result["first_valid_frame"]["capture_offset_seconds"], 60.0)

    def test_frame_span_and_hb_span_are_checked_independently(self):
        rows = [
            row(1, 60_000, make_hb(1)),
            row(2, 359_999, make_hb(2)),
            row(3, 360_000, b"END stage=18\n", frame_type=1),
        ]
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "insufficient_span", result)
        self.assertTrue(result["valid_frame_span_ge_300s"])
        self.assertFalse(result["hb_span_ge_300s"])
        self.assertFalse(result["health_window_300s_ready"])
        self.assertIn("hb_span_below_300s", result["blockers"])

    def test_missing_timing_boot_hb_or_source_is_unknown(self):
        rows = positive_rows()
        del rows[2]["host_ms"]
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertFalse(result["health_window_300s_ready"])
        self.assertTrue(any(item.startswith("host_ms_missing_or_invalid")
                            for item in result["blockers"]))

        rows = positive_rows()
        rows[1]["boot_id"] = BOOT + 1
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertIn("multiple_boot_ids", result["blockers"])

        rows = [row(1, 60_000, b"BOOT\n", frame_type=1),
                row(2, 370_000, b"END\n", frame_type=1)]
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertIn("hb_frames_missing_or_unparsed", result["blockers"])

        rows = positive_rows()
        rows[1]["source"] = "unknown"
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertIn("source_rows_not_uniform_usb", result["blockers"])

    def test_unhealthy_hb_is_not_ready(self):
        rows = positive_rows()
        rows[3] = row(4, 300_000, make_hb(3, ldrop=68))
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unhealthy", result)
        self.assertFalse(result["hb_all_clean"])
        self.assertIn("hb_unhealthy_entries", result["blockers"])
        self.assertFalse(result["health_window_300s_ready"])

    def test_malformed_and_nonmonotonic_become_unknown(self):
        rows = positive_rows()
        rows[2] = row(3, 180_000, make_hb(2, omit="dtotal"))
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertIn("hb_frame_timing_or_fields_invalid", result["blockers"])

        rows = positive_rows()
        rows[2]["host_ms"] = 50_000
        result = observation.analyze_rows(rows)
        self.assertEqual(result["status"], "unknown", result)
        self.assertIn("host_ms_non_monotonic", result["blockers"])

    def test_jsonl_reader_uses_supplied_host_times(self):
        with tempfile.TemporaryDirectory(prefix="r2111-obs-") as tmp:
            path = Path(tmp) / "com.txt.jsonl"
            lines = []
            for item in positive_rows():
                out = {key: value for key, value in item.items() if key != "_payload"}
                out["payload_b64"] = base64.b64encode(item["_payload"]).decode("ascii")
                lines.append(json.dumps(out))
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = observation.analyze_jsonl(path)
            self.assertEqual(result["status"], "observed_ge_300s", result)

    def test_actual_r2107_capture_reports_short_observation(self):
        path = ROOT.parent / "img/ab-runs/r2106-ondevice-20270102/com.txt.jsonl"
        if not path.is_file():
            self.skipTest("R2.107 real capture is unavailable")
        result = observation.analyze_jsonl(path)
        self.assertEqual(result["status"], "insufficient_span", result)
        self.assertFalse(result["health_window_300s_ready"])
        self.assertTrue(result["same_boot"])
        self.assertEqual(result["boot_id"], BOOT)
        self.assertEqual(result["row_count"], 1608)
        self.assertEqual(result["hb_count"], 1431)
        self.assertEqual(result["first_valid_frame"]["host_ms"], 63719.0)
        self.assertEqual(result["last_valid_frame"]["host_ms"], 149688.0)
        self.assertAlmostEqual(result["valid_frame_span_seconds"], 85.969, places=3)
        self.assertAlmostEqual(result["hb_span_seconds"], 85.969, places=3)


if __name__ == "__main__":
    unittest.main()
