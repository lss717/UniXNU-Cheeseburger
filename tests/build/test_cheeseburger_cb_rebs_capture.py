from __future__ import annotations

import base64
import contextlib
import copy
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
from unixnu import log as uxlog  # noqa: E402

CAPTURE_PATH = ROOT / "scripts/cheeseburger_cb_rebs_capture.py"
CB_PATH = ROOT / "scripts/cheeseburger_cb_rebs_interpret.py"
SPEC = importlib.util.spec_from_file_location("cb_rebs_capture", CAPTURE_PATH)
capture = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = capture
SPEC.loader.exec_module(capture)
CB_SPEC = importlib.util.spec_from_file_location("cb_rebs_interpret_for_r250", CB_PATH)
cb = importlib.util.module_from_spec(CB_SPEC)
sys.modules[CB_SPEC.name] = cb
CB_SPEC.loader.exec_module(cb)

REAL_JSONL = WORKSPACE / "img/com-reboot-77f0645f-delayed.log.jsonl"
REAL_EVENTS = WORKSPACE / "img/com-reboot-77f0645f-delayed.log.events.jsonl"
R249_RUNS = [
    WORKSPACE / "img/ab-runs/r249-reader-pipeline-20261231/r249-pipeline.txt",
    Path("/Users/lss/ios16/r249-reader-pipeline-20261231/r249-pipeline.txt"),
]


def r249_pipeline() -> Path | None:
    return next((path for path in R249_RUNS if path.is_file()), None)


def scenario_body(text: str, name: str) -> str:
    match = re.search(rf"^R249-SCENARIO name={re.escape(name)}\n(.*?)^R249-END name={name}$",
                      text, re.M | re.S)
    if match is None:
        raise AssertionError(f"scenario {name} not found")
    return match.group(1)


def build_frames(text: str, *, boot_id: int, start_sequence: int = 1,
                 dropped_bytes: int = 0, chunk_size: int = 200,
                 interleave_nonlog: bool = False) -> list[dict]:
    data = text.encode("utf-8")
    chunks = [data[start:start + chunk_size] for start in range(0, len(data), chunk_size)]
    frames: list[dict] = []
    sequence = start_sequence & 0xFFFFFFFF
    for index, chunk in enumerate(chunks):
        prefix = f"tx={1000000 + index * 100}\n".encode("ascii")
        payload = prefix + chunk
        assert len(payload) <= uxlog.USB_MAX_PAYLOAD
        frames.append({"type": 1, "flags": 1, "boot_id": boot_id,
                       "sequence": sequence, "dropped_bytes": dropped_bytes,
                       "payload": payload, "source": "usb"})
        sequence = (sequence + 1) & 0xFFFFFFFF
        if interleave_nonlog and index + 1 < len(chunks):
            frames.append({"type": 3, "flags": 1, "boot_id": boot_id,
                           "sequence": sequence, "dropped_bytes": dropped_bytes,
                           "payload": f"HB={index + 1} t={2000000 + index} data\n".encode("ascii"),
                           "source": "usb"})
            sequence = (sequence + 1) & 0xFFFFFFFF
            frames.append({"type": 2, "flags": 1, "boot_id": boot_id,
                           "sequence": sequence, "dropped_bytes": dropped_bytes,
                           "payload": f"t={3000000 + index} MARKER frame={index + 1}\n".encode("ascii"),
                           "source": "usb"})
            sequence = (sequence + 1) & 0xFFFFFFFF
    return frames




STRICT_EVENTS = [
    {"event": "capture-start", "time": 900.0, "port": "COM1", "identity": None, "serial": None},
    {"event": "open", "time": 950.0, "port": "COM1"},
]

def write_jsonl(path: Path, frames: list[dict]) -> None:
    rows = []
    for frame in frames:
        row = uxlog.json_row(frame, received_at=1000.0, host_ms=1234)
        rows.append(json.dumps(row, sort_keys=True) + "\n")
    path.write_text("".join(rows), encoding="utf-8")


def write_raw(path: Path, frames: list[dict]) -> None:
    path.write_bytes(b"".join(uxlog.pack_usb_frame(frame) for frame in frames))


def run_frames(frames: list[dict], *, with_raw: bool = False,
               events: list[dict] | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="r250-capture-") as temporary:
        root = Path(temporary)
        jsonl = root / "capture.log.jsonl"
        write_jsonl(jsonl, frames)
        raw = None
        if with_raw:
            raw = root / "capture.raw"
            write_raw(raw, frames)
        if events is not None:
            (root / "capture.log.events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        return capture.interpret_capture_file(jsonl, raw_path=raw)

class R250SourceContractTests(unittest.TestCase):
    def test_unixnu_log_constants_match_kernel_header(self):
        header = (ROOT / "kits/UniXNULog/UniXNULogFormat.h").read_text(encoding="utf-8")
        self.assertIn("UNIXNU_LOG_FLAG_INCREMENTAL = 1u << 0", header)
        self.assertIn("UNIXNU_LOG_FLAG_FULL = 1u << 1", header)
        self.assertIn("UNIXNU_LOG_FLAG_PANIC = 1u << 2", header)
        self.assertIn("UNIXNU_LOG_FLAG_GAP = 1u << 3", header)
        self.assertIn("UNIXNU_LOG_USB_TYPE_LOG = 1", header)
        self.assertIn("UNIXNU_LOG_USB_TYPE_MARKER = 2", header)
        self.assertIn("UNIXNU_LOG_USB_TYPE_STATUS = 3", header)
        self.assertEqual(uxlog.FLAG_INCREMENTAL, 1)
        self.assertEqual(uxlog.FLAG_FULL, 2)
        self.assertEqual(uxlog.FLAG_PANIC, 4)
        self.assertEqual(uxlog.FLAG_GAP, 8)
        self.assertEqual((uxlog.FRAME_TYPE_LOG, uxlog.FRAME_TYPE_MARKER, uxlog.FRAME_TYPE_STATUS), (1, 2, 3))

    @unittest.skipUnless(r249_pipeline() is not None, "R2.49 pipeline artifact unavailable")
    def test_plain_text_mode_is_explicitly_semantic_only(self):
        text = r249_pipeline().read_text(encoding="utf-8")
        body = scenario_body(text, "npa_first").encode("utf-8")
        report = cb.interpret_bytes(body, source_name="plain-text-r249")
        self.assertEqual(report["input_mode"], "text_semantic_only")
        self.assertFalse(report["source_consistency_checked"])
        self.assertEqual(report["acceptance_ready_block_count"], 1)
        self.assertEqual(report["single_capture_ready_block_count"], 0)
        block = report["blocks"][0]
        self.assertTrue(block["acceptance_ready"])
        self.assertFalse(block["single_capture_ready"])
        provenance = block["source_consistency"]
        self.assertFalse(provenance["checked"])
        self.assertIsNone(provenance["source_consistent"])
        self.assertEqual(provenance["single_capture_ready"], False)

@unittest.skipUnless(REAL_JSONL.is_file(), "real 77f0645f JSONL capture unavailable")
class R250RealCaptureReplayTests(unittest.TestCase):
    def test_77f_jsonl_reassembles_fail20_with_frame_provenance(self):
        report = capture.interpret_capture_file(REAL_JSONL)
        self.assertEqual(report["input_mode"], "uxnl1_jsonl_single_capture")
        self.assertTrue(report["source_consistency_checked"])
        self.assertEqual(report["block_count"], 1)
        self.assertEqual(report["acceptance_ready_block_count"], 0)
        self.assertEqual(report["source_consistent_block_count"], 1)
        self.assertEqual(report["single_capture_ready_block_count"], 0)
        block = report["blocks"][0]
        self.assertFalse(block["capture_valid"])
        self.assertFalse(block["acceptance_ready"])
        self.assertEqual(block["status"]["stage"], 6)
        self.assertEqual(block["status"]["first_failure"], 20)
        self.assertIsNone(block["status"]["final_failure"])
        self.assertFalse(block["status"]["final_failure_known"])
        provenance = block["source_consistency"]
        self.assertTrue(provenance["source_consistent"])
        self.assertEqual(provenance["frame_jsonl_line_start"], 55)
        self.assertEqual(provenance["frame_jsonl_line_end"], 56)
        self.assertEqual(provenance["contributing_jsonl_lines"], [55, 56])
        self.assertEqual((provenance["sequence_start"], provenance["sequence_end"]), (57, 58))
        self.assertEqual(provenance["boot_ids"], [33790347])
        self.assertEqual(provenance["dropped_bytes_values"], [0])
        self.assertFalse(block["single_capture_ready"])

        cap = report["capture_integrity"]
        self.assertEqual(cap["jsonl_rows"], 2550)
        self.assertEqual(cap["valid_frames"], 2550)
        self.assertTrue(cap["schema_ok"])
        self.assertEqual(cap["boot_ids"], [33790347])
        self.assertTrue(cap["single_boot"])
        self.assertEqual((cap["first_sequence"], cap["last_sequence"]), (3, 2552))
        self.assertTrue(cap["capture_started_midstream"])
        self.assertTrue(cap["capture_sequence_ok"])
        self.assertTrue(cap["capture_session_ok"])
        self.assertFalse(cap["capture_lossless_during_capture"])
        self.assertEqual(cap["frame_type_counts"], {"log": 498, "marker": 41, "status": 2011})
        self.assertEqual(len(cap["dropped_bytes_changes"]), 1)
        self.assertEqual(cap["dropped_bytes_changes"][0]["sequence"], 802)
        self.assertEqual(cap["dropped_bytes_changes"][0]["dropped_bytes"], 84)
        self.assertEqual(cap["raw_frames"].get("verified"), None)
        if REAL_EVENTS.is_file():
            self.assertTrue(cap["events_sidecar"]["provided"])
            self.assertFalse(cap["events_sidecar"]["reconnect_observed"])

    def test_77f_cli_is_analysis_success_but_not_single_capture_ready(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(capture.main([str(REAL_JSONL), "--json"]), 0)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(capture.main([
                str(REAL_JSONL), "--json", "--require-single-capture"]), 2)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(capture.main([
                str(REAL_JSONL), "--json", "--require-valid"]), 2)

@unittest.skipUnless(r249_pipeline() is not None, "R2.49 pipeline artifact unavailable")
class R250SyntheticFrameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = r249_pipeline().read_text(encoding="utf-8")
        cls.npa_body = scenario_body(cls.pipeline, "npa_first")
        cls.glink_body = scenario_body(cls.pipeline, "glink_first")

    def positive_frames(self, body: str | None = None, **kwargs) -> list[dict]:
        return build_frames(body or self.npa_body, boot_id=kwargs.pop("boot_id", 0x12345678),
                            start_sequence=kwargs.pop("start_sequence", 100),
                            chunk_size=kwargs.pop("chunk_size", 200),
                            interleave_nonlog=kwargs.pop("interleave_nonlog", True), **kwargs)

    def test_two_orders_become_single_capture_ready_with_raw_frames(self):
        expectations = [("npa_first", self.npa_body, "npa_before_glink"),
                        ("glink_first", self.glink_body, "glink_before_npa")]
        for name, body, order in expectations:
            with self.subTest(name=name):
                frames = self.positive_frames(body, boot_id=0x10 + len(name))
                report = run_frames(frames, with_raw=True)
                self.assertEqual(report["acceptance_ready_block_count"], 1)
                self.assertEqual(report["source_consistent_block_count"], 1)
                self.assertEqual(report["single_capture_ready_block_count"], 1)
                block = report["blocks"][0]
                self.assertEqual(block["callback_order"], order)
                self.assertTrue(block["acceptance_ready"])
                self.assertTrue(block["single_capture_ready"])
                provenance = block["source_consistency"]
                self.assertTrue(provenance["source_consistent"])
                self.assertGreaterEqual(provenance["frame_jsonl_line_end"] - provenance["frame_jsonl_line_start"] + 1, 3)
                self.assertTrue(provenance["sequence_ok"])
                self.assertGreaterEqual(len(provenance["frames"]), 3)
                cap = report["capture_integrity"]
                self.assertTrue(cap["raw_frames"]["verified"])
                self.assertTrue(cap["raw_frames"]["exact_consumption"])
                self.assertTrue(cap["raw_frames"]["matches_jsonl"])
                self.assertEqual(cap["sequence_scope"], "global_all_frame_types")
                self.assertGreater(cap["frame_type_counts"]["marker"], 0)
                self.assertGreater(cap["frame_type_counts"]["status"], 0)
                self.assertTrue(cap["capture_started_midstream"])
                self.assertTrue(cap["capture_sequence_ok"])
                self.assertTrue(cap["capture_lossless_during_capture"])
                self.assertTrue(cap["capture_source_ok"])

    def test_sequence_wrap_and_midstream_attach_are_not_false_gaps(self):
        frames = self.positive_frames(start_sequence=0xFFFFFFFD, chunk_size=400,
                                      boot_id=0xABCDEF01)
        self.assertTrue(any(f["sequence"] == 0 for f in frames))
        report = run_frames(frames)
        self.assertEqual(report["single_capture_ready_block_count"], 1)
        cap = report["capture_integrity"]
        self.assertTrue(cap["capture_started_midstream"])
        self.assertTrue(cap["capture_sequence_ok"])
        self.assertEqual(cap["sequence_gaps"], [])
        self.assertEqual(cap["reset_or_reorder"], [])

    def test_exact_retransmission_is_deduplicated_and_still_source_consistent(self):
        frames = self.positive_frames()
        first_log_index = next(i for i, frame in enumerate(frames) if frame["type"] == 1)
        frames.insert(first_log_index + 1, copy.deepcopy(frames[first_log_index]))
        report = run_frames(frames, with_raw=True)
        self.assertEqual(report["single_capture_ready_block_count"], 1)
        self.assertEqual(len(report["capture_integrity"]["exact_duplicate_replays"]), 1)
        self.assertEqual(report["capture_integrity"]["duplicate_conflicts"], [])
        self.assertTrue(report["blocks"][0]["source_consistency"]["source_consistent"])

    def test_missing_non_log_frame_is_block_gap_even_when_text_is_complete(self):
        frames = self.positive_frames(chunk_size=200)
        first_log = next(i for i, frame in enumerate(frames) if frame["type"] == 1)
        remove_index = first_log + 1
        self.assertNotEqual(frames[remove_index]["type"], 1)
        del frames[remove_index]
        report = run_frames(frames)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])
        self.assertFalse(report["capture_integrity"]["capture_sequence_ok"])
        self.assertGreaterEqual(len(report["capture_integrity"]["sequence_gaps"]), 1)

    def test_dropped_bytes_change_inside_block_is_rejected(self):
        frames = self.positive_frames(chunk_size=200)
        first_log = next(i for i, frame in enumerate(frames) if frame["type"] == 1)
        for frame in frames[first_log + 1:]:
            frame["dropped_bytes"] = 84
        report = run_frames(frames)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        provenance = report["blocks"][0]["source_consistency"]
        self.assertFalse(provenance["source_consistent"])
        self.assertEqual(provenance["dropped_bytes_values"], [0, 84])
        self.assertIn("dropped_bytes_changed_inside_block", provenance["issues"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])

    def test_conflicting_duplicate_sequence_is_source_failure_but_semantics_survive(self):
        frames = self.positive_frames(chunk_size=200)
        first_log = next(i for i, frame in enumerate(frames) if frame["type"] == 1)
        original_index = first_log + 1
        duplicate = copy.deepcopy(frames[original_index])
        duplicate["payload"] = b"t=999999 CONFLICT\n"
        frames.insert(original_index + 1, duplicate)
        report = run_frames(frames)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertFalse(report["capture_integrity"]["capture_sequence_ok"])
        self.assertEqual(len(report["capture_integrity"]["duplicate_conflicts"]), 1)
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])

    def test_non_log_out_of_order_frames_are_detected_without_corrupting_text(self):
        frames = self.positive_frames(chunk_size=200)
        first_log = next(i for i, frame in enumerate(frames) if frame["type"] == 1)
        a, b = first_log + 1, first_log + 2
        self.assertNotEqual(frames[a]["type"], 1)
        self.assertNotEqual(frames[b]["type"], 1)
        frames[a], frames[b] = frames[b], frames[a]
        report = run_frames(frames)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertFalse(report["capture_integrity"]["capture_sequence_ok"])
        self.assertGreaterEqual(len(report["capture_integrity"]["reset_or_reorder"]), 1)
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])

    def test_cross_boot_slot_status_mix_is_semantic_ready_but_not_single_capture(self):
        npa_lines = self.npa_body.splitlines()
        glink_lines = self.glink_body.splitlines()
        first_part = "\n".join(npa_lines[:1]) + "\n"
        second_part = "\n".join(glink_lines[1:]) + "\n"
        frames = build_frames(first_part, boot_id=0xAAAA0001, start_sequence=10,
                              chunk_size=200, interleave_nonlog=False)
        frames += build_frames(second_part, boot_id=0xBBBB0002, start_sequence=20,
                               chunk_size=200, interleave_nonlog=False)
        report = run_frames(frames)
        self.assertEqual(report["block_count"], 1)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertFalse(report["capture_integrity"]["single_boot"])
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])
        self.assertEqual(report["blocks"][0]["source_consistency"]["boot_ids"],
                         [0xAAAA0001, 0xBBBB0002])

    def test_dropped_bytes_outside_block_keeps_block_provenance_but_blocks_single_capture(self):
        frames = self.positive_frames(chunk_size=200)
        last_sequence = frames[-1]["sequence"]
        frames.append({"type": 3, "flags": 1, "boot_id": frames[0]["boot_id"],
                       "sequence": (last_sequence + 1) & 0xFFFFFFFF,
                       "dropped_bytes": 84, "payload": b"HB=end t=999999 data\n",
                       "source": "usb"})
        report = run_frames(frames)
        block = report["blocks"][0]
        self.assertTrue(block["acceptance_ready"])
        self.assertTrue(block["source_consistency"]["source_consistent"])
        self.assertFalse(block["single_capture_ready"])
        self.assertFalse(report["capture_integrity"]["capture_lossless_during_capture"])
        self.assertEqual(len(report["capture_integrity"]["dropped_bytes_changes"]), 1)

    def test_raw_stream_mismatch_blocks_single_capture(self):
        frames = self.positive_frames(chunk_size=200)
        with tempfile.TemporaryDirectory(prefix="r250-raw-") as temporary:
            root = Path(temporary)
            jsonl = root / "capture.log.jsonl"
            raw = root / "capture.raw"
            write_jsonl(jsonl, frames)
            write_raw(raw, frames)
            data = bytearray(raw.read_bytes())
            data[-1] ^= 0xFF
            raw.write_bytes(bytes(data))
            report = capture.interpret_capture_file(jsonl, raw_path=raw)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertFalse(report["capture_integrity"]["raw_frames"]["verified"])
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])

    def test_reconnect_event_sidecar_blocks_single_capture(self):
        frames = self.positive_frames(chunk_size=200)
        events = [
            {"event": "capture-start", "port": "COM1"},
            {"event": "open", "port": "COM1"},
            {"event": "disconnect", "port": "COM1"},
            {"event": "open", "port": "COM1"},
        ]
        report = run_frames(frames, events=events)
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertTrue(report["capture_integrity"]["events_sidecar"]["reconnect_observed"])
        self.assertFalse(report["blocks"][0]["source_consistency"]["source_consistent"])
        self.assertFalse(report["blocks"][0]["single_capture_ready"])

    def test_missing_required_frame_field_is_schema_failure(self):
        frames = self.positive_frames(chunk_size=300)
        with tempfile.TemporaryDirectory(prefix="r250-schema-") as temporary:
            root = Path(temporary)
            jsonl = root / "capture.log.jsonl"
            rows = [uxlog.json_row(frame, received_at=1.0, host_ms=1) for frame in frames]
            del rows[1]["dropped_bytes"]
            jsonl.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
                             encoding="utf-8")
            report = capture.interpret_capture_file(jsonl)
        self.assertFalse(report["capture_integrity"]["schema_ok"])
        self.assertFalse(report["capture_integrity"]["capture_session_ok"])
        self.assertEqual(report["single_capture_ready_block_count"], 0)

@unittest.skipUnless(r249_pipeline() is not None, "R2.49 pipeline artifact unavailable")
class R250StrictAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body = scenario_body(r249_pipeline().read_text(encoding="utf-8"), "npa_first")
        cls.glink_body = scenario_body(r249_pipeline().read_text(encoding="utf-8"), "glink_first")

    def frames(self, *, body: str | None = None, boot_id: int = 0x7777) -> list[dict]:
        return build_frames(body or self.body, boot_id=boot_id, start_sequence=700,
                            chunk_size=200, interleave_nonlog=True)

    def test_strict_positive_requires_raw_valid_events_and_unique_ready_block(self):
        report = run_frames(self.frames(), with_raw=True, events=STRICT_EVENTS)
        self.assertTrue(report["strict_acceptance"]["ready"])
        self.assertEqual(report["strict_acceptance_ready_block_count"], 1)
        self.assertEqual(report["strict_acceptance"]["reasons"], [])
        self.assertTrue(report["blocks"][0]["strict_acceptance_ready"])
        self.assertTrue(report["blocks"][0]["acceptance_ready"])
        self.assertTrue(report["capture_integrity"]["raw_frames"]["verified"])
        self.assertTrue(report["capture_integrity"]["strict_events"]["ok"])
        self.assertFalse(report["capture_integrity"]["events_sidecar"]["reconnect_observed"])

    def test_missing_raw_or_events_keeps_jsonl_diagnostic_but_fails_strict(self):
        frames = self.frames()
        no_events = run_frames(frames, with_raw=True)
        self.assertEqual(no_events["single_capture_ready_block_count"], 1)
        self.assertFalse(no_events["strict_acceptance"]["ready"])
        self.assertIn("events_sidecar_missing", no_events["strict_acceptance"]["reasons"])

        no_raw = run_frames(frames, with_raw=False, events=STRICT_EVENTS)
        self.assertEqual(no_raw["single_capture_ready_block_count"], 1)
        self.assertFalse(no_raw["strict_acceptance"]["ready"])
        self.assertIn("raw_frames_required", no_raw["strict_acceptance"]["reasons"])

    def test_empty_invalid_or_reconnected_events_are_rejected(self):
        frames = self.frames()
        empty = run_frames(frames, with_raw=True, events=[])
        self.assertFalse(empty["strict_acceptance"]["ready"])
        self.assertIn("events_sidecar_empty_or_invalid", empty["strict_acceptance"]["reasons"])
        self.assertEqual(empty["single_capture_ready_block_count"], 0)

        malformed = run_frames(frames, with_raw=True, events=[
            {"event": "capture-start", "time": 900.0, "port": "COM1"},
            {"event": "open", "port": "COM1"},
        ])
        self.assertFalse(malformed["strict_acceptance"]["ready"])
        self.assertIn("events_time_or_port_invalid", malformed["strict_acceptance"]["reasons"])

        reconnected = run_frames(frames, with_raw=True, events=[
            {"event": "capture-start", "time": 900.0, "port": "COM1"},
            {"event": "open", "time": 950.0, "port": "COM1"},
            {"event": "disconnect", "time": 960.0, "port": "COM1"},
            {"event": "open", "time": 970.0, "port": "COM1"},
        ])
        self.assertFalse(reconnected["strict_acceptance"]["ready"])
        self.assertIn("events_not_exact_capture_start_open", reconnected["strict_acceptance"]["reasons"])
        self.assertIn("capture_reconnect_observed", reconnected["strict_acceptance"]["reasons"])

    def test_events_must_precede_first_frame(self):
        frames = self.frames()
        report = run_frames(frames, with_raw=True, events=[
            {"event": "capture-start", "time": 1200.0, "port": "COM1"},
            {"event": "open", "time": 1300.0, "port": "COM1"},
        ])
        self.assertFalse(report["strict_acceptance"]["ready"])
        self.assertIn("first_frame_precedes_open_event", report["strict_acceptance"]["reasons"])

    def test_strict_rejects_multiple_reports_or_an_extra_failed_block(self):
        good_and_extra = self.body + "R250-NOT-A-CB-REBS-LINE\n" + self.glink_body
        two_good = run_frames(self.frames(body=good_and_extra), with_raw=True, events=STRICT_EVENTS)
        self.assertEqual(two_good["block_count"], 2)
        self.assertTrue(two_good["blocks"][0]["acceptance_ready"])
        self.assertTrue(two_good["blocks"][1]["acceptance_ready"])
        self.assertFalse(two_good["strict_acceptance"]["ready"])
        self.assertEqual(two_good["strict_acceptance_ready_block_count"], 0)
        self.assertIn("multiple_cb_rebs_reports", two_good["strict_acceptance"]["reasons"])

        broken_block = "CB-REBS slot present=1 len=4608 magic=00000000 zero=1 state=0 events=0 hdr=0 assess=0 crc=00000000/00000000\n"
        good_and_failed = run_frames(self.frames(body=self.body + "R250-BREAK\n" + broken_block),
                                     with_raw=True, events=STRICT_EVENTS)
        self.assertEqual(good_and_failed["block_count"], 2)
        self.assertTrue(good_and_failed["blocks"][0]["acceptance_ready"])
        self.assertFalse(good_and_failed["blocks"][1]["acceptance_ready"])
        self.assertFalse(good_and_failed["strict_acceptance"]["ready"])
        self.assertEqual(good_and_failed["strict_acceptance_ready_block_count"], 0)

    def test_strict_cli_requires_all_evidence_and_explains_failure(self):
        frames = self.frames()
        with tempfile.TemporaryDirectory(prefix="r250-strict-cli-") as temporary:
            root = Path(temporary)
            jsonl = root / "capture.log.jsonl"
            raw = root / "capture.raw"
            events = root / "capture.log.events.jsonl"
            write_jsonl(jsonl, frames)
            write_raw(raw, frames)
            events.write_text("\n".join(json.dumps(event) for event in STRICT_EVENTS) + "\n",
                              encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(capture.main([
                    str(jsonl), "--raw-frames", str(raw), "--events-jsonl", str(events),
                    "--json", "--require-strict-acceptance"]), 0)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = capture.main([
                    str(jsonl), "--raw-frames", str(raw), "--events-jsonl", str(root / "missing.events.jsonl"),
                    "--json", "--require-strict-acceptance"])
            self.assertEqual(rc, 2)
            self.assertIn("strict acceptance failed:", stderr.getvalue())
            self.assertIn("events_sidecar_missing", stderr.getvalue())


@unittest.skipUnless(r249_pipeline() is not None, "R2.49 pipeline artifact unavailable")
class R250CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body = scenario_body(r249_pipeline().read_text(encoding="utf-8"), "npa_first")

    def test_require_single_capture_exit_codes(self):
        frames = build_frames(self.body, boot_id=0x51515151, start_sequence=50,
                              chunk_size=200, interleave_nonlog=True)
        with tempfile.TemporaryDirectory(prefix="r250-cli-") as temporary:
            root = Path(temporary)
            positive = root / "positive.log.jsonl"
            write_jsonl(positive, frames)
            for args, expected in (
                ([str(positive), "--json", "--require-single-capture"], 0),
                ([str(positive), "--json", "--require-valid"], 0),
            ):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = capture.main(args)
                self.assertEqual(rc, expected)

            degraded = copy.deepcopy(frames)
            degraded.append({"type": 3, "flags": 1, "boot_id": frames[0]["boot_id"],
                             "sequence": (frames[-1]["sequence"] + 1) & 0xFFFFFFFF,
                             "dropped_bytes": 32, "payload": b"HB=end t=9 data\n", "source": "usb"})
            degraded_path = root / "degraded.log.jsonl"
            write_jsonl(degraded_path, degraded)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(capture.main([str(degraded_path), "--json", "--require-valid"]), 0)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(capture.main([
                    str(degraded_path), "--json", "--require-single-capture"]), 2)

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(capture.main([str(root / "missing.jsonl"), "--json"]), 2)

    def test_entrypoint_help_and_single_capture_flag_exist(self):
        parser_text = CAPTURE_PATH.read_text(encoding="utf-8")
        self.assertIn("--require-single-capture", parser_text)
        self.assertIn("--raw-frames", parser_text)
        self.assertIn("--events-jsonl", parser_text)


if __name__ == "__main__":
    unittest.main()
