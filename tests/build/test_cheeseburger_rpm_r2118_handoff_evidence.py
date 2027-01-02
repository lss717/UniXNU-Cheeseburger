from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import re
import struct
import sys
import tomllib
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2118_handoff_evidence as ev  # noqa: E402


def make_record(**overrides) -> bytes:
    raw = bytearray(ev.SIZE)
    values = {
        "flags": (ev.READY_FLAGS | ev.FLAG_MULTI_HANDLE_SAME_IFACE |
                  ev.FLAG_TOC_UNAVAILABLE | ev.FLAG_LOCAL_QUEUE_UNOBSERVED),
        "failure": 0,
        "stage": ev.STAGE_POST_EBS_SUCCESS,
        "boot_nonce": 0x4DF5836C9681E819,
        "attempt": 2,
        "protocol_handle_count": 3,
        "unique_interface_count": 1,
        "glink_image_size": ev.GLINK_IMAGE_SIZE,
        "pre_ebs_tick": 0x123456789,
        "rebs_protocol_state": 3,
        "rebs_protocol_stage": 11,
        "image_pin_sha256": ev.EXPECTED_IMAGE_PIN_SHA256,
        "instance_sha256": bytes(range(1, 33)),
        "interface_sha256": bytes(range(65, 97)),
        "toc_sha256": bytes(32),
        "toc_status": 0,
        "toc_read_count": 0,
        "local_queue_status": 0,
        "enumeration_flags": (ev.FLAG_PROTOCOL_HANDLES |
                              ev.FLAG_UNIQUE_INTERFACE |
                              ev.FLAG_MULTI_HANDLE_SAME_IFACE),
        "pre_ebs_marker": ev.PRE_EBS_MARKER,
        "post_ebs_marker": ev.POST_EBS_MARKER,
        "ebs_return_status": 0,
        "ebs_attempts_used": 2,
        "post_ebs_sampled": 1,
        "source_mask": 0x1F,
        "unknown_mask": ev.UNKNOWN_ALL,
    }
    values.update(overrides)
    struct.pack_into("<I", raw, ev.OFF_MAGIC, ev.MAGIC)
    struct.pack_into("<H", raw, ev.OFF_VERSION, ev.VERSION)
    struct.pack_into("<H", raw, ev.OFF_HEADER_SIZE, ev.HEADER_SIZE)
    struct.pack_into("<I", raw, ev.OFF_TOTAL_SIZE, ev.SIZE)
    struct.pack_into("<I", raw, ev.OFF_FLAGS, values["flags"])
    struct.pack_into("<I", raw, ev.OFF_FAILURE, values["failure"])
    struct.pack_into("<I", raw, ev.OFF_STAGE, values["stage"])
    struct.pack_into("<Q", raw, ev.OFF_BOOT_NONCE, values["boot_nonce"])
    struct.pack_into("<I", raw, ev.OFF_ATTEMPT, values["attempt"])
    struct.pack_into("<I", raw, ev.OFF_PROTOCOL_HANDLE_COUNT,
                     values["protocol_handle_count"])
    struct.pack_into("<I", raw, ev.OFF_UNIQUE_INTERFACE_COUNT,
                     values["unique_interface_count"])
    struct.pack_into("<I", raw, ev.OFF_GLINK_IMAGE_SIZE,
                     values["glink_image_size"])
    struct.pack_into("<Q", raw, ev.OFF_PRE_EBS_TICK, values["pre_ebs_tick"])
    struct.pack_into("<I", raw, ev.OFF_REBS_PROTOCOL_STATE,
                     values["rebs_protocol_state"])
    struct.pack_into("<I", raw, ev.OFF_REBS_PROTOCOL_STAGE,
                     values["rebs_protocol_stage"])
    raw[ev.OFF_IMAGE_PIN_SHA256:ev.OFF_IMAGE_PIN_SHA256 + 32] = values["image_pin_sha256"]
    raw[ev.OFF_INSTANCE_SHA256:ev.OFF_INSTANCE_SHA256 + 32] = values["instance_sha256"]
    raw[ev.OFF_INTERFACE_SHA256:ev.OFF_INTERFACE_SHA256 + 32] = values["interface_sha256"]
    raw[ev.OFF_TOC_SHA256:ev.OFF_TOC_SHA256 + 32] = values["toc_sha256"]
    struct.pack_into("<I", raw, ev.OFF_TOC_STATUS, values["toc_status"])
    struct.pack_into("<I", raw, ev.OFF_TOC_READ_COUNT, values["toc_read_count"])
    struct.pack_into("<I", raw, ev.OFF_LOCAL_QUEUE_STATUS,
                     values["local_queue_status"])
    struct.pack_into("<I", raw, ev.OFF_ENUMERATION_FLAGS,
                     values["enumeration_flags"])
    struct.pack_into("<I", raw, ev.OFF_PRE_EBS_MARKER,
                     values["pre_ebs_marker"])
    struct.pack_into("<I", raw, ev.OFF_POST_EBS_MARKER,
                     values["post_ebs_marker"])
    struct.pack_into("<I", raw, ev.OFF_EBS_RETURN_STATUS,
                     values["ebs_return_status"])
    struct.pack_into("<I", raw, ev.OFF_EBS_ATTEMPTS_USED,
                     values["ebs_attempts_used"])
    struct.pack_into("<I", raw, ev.OFF_POST_EBS_SAMPLED,
                     values["post_ebs_sampled"])
    struct.pack_into("<I", raw, ev.OFF_SOURCE_MASK, values["source_mask"])
    struct.pack_into("<I", raw, ev.OFF_UNKNOWN_MASK, values["unknown_mask"])
    struct.pack_into("<I", raw, ev.OFF_CRC32,
                     zlib.crc32(bytes(raw[:ev.CRC_OFFSET])) & 0xFFFFFFFF)
    return bytes(raw)


class R2118HandoffEvidenceTests(unittest.TestCase):
    def test_positive_multiple_handles_same_interface(self) -> None:
        parsed = ev.parse_record(make_record())
        assessment = ev.assess_record(parsed)
        self.assertTrue(parsed["format_valid"], parsed["issues"])
        self.assertTrue(assessment["protocol_instance_evidence_ready"],
                        assessment["issues"])
        self.assertTrue(assessment["multiple_handles_same_interface"])
        self.assertTrue(assessment["pre_ebs_to_post_ebs_ordered"])
        self.assertTrue(assessment["ebs_call_success"])
        self.assertEqual(assessment["producer_stopped"], "unknown")
        self.assertEqual(assessment["local_fence_at_cold_finish"], "unknown")
        self.assertEqual(assessment["unique_successor_writer"], "unknown")
        self.assertEqual(assessment["rx_initial_prefix"], "unknown")
        self.assertEqual(assessment["next_message_id"], "unknown")
        self.assertEqual(assessment["full_toc_digest"], "unknown")
        self.assertFalse(assessment["hardware_handoff_ready"])
        self.assertFalse(assessment["version_only_review_ready"])
        self.assertFalse(assessment["r3_authorized"])

    def test_single_handle_without_multi_flag_is_valid(self) -> None:
        record = make_record(
            protocol_handle_count=1,
            flags=ev.READY_FLAGS | ev.FLAG_TOC_UNAVAILABLE |
                  ev.FLAG_LOCAL_QUEUE_UNOBSERVED,
            enumeration_flags=(ev.FLAG_PROTOCOL_HANDLES |
                               ev.FLAG_UNIQUE_INTERFACE))
        parsed = ev.parse_record(record)
        assessment = ev.assess_record(parsed)
        self.assertTrue(assessment["protocol_instance_evidence_ready"],
                        assessment["issues"])
        self.assertFalse(assessment["multiple_handles_same_interface"])

    def test_distinct_interfaces_and_inconsistent_attempt_rejected(self) -> None:
        two = make_record(unique_interface_count=2, failure=11)
        assessment = ev.assess_record(ev.parse_record(two))
        self.assertFalse(assessment["protocol_instance_evidence_ready"])
        self.assertIn("producer_failure:multiple-interfaces", assessment["issues"])
        self.assertIn("unique_interface_count_not_one", assessment["issues"])

        retry = make_record(attempt=2, ebs_attempts_used=1)
        assessment = ev.assess_record(ev.parse_record(retry))
        self.assertFalse(assessment["protocol_instance_evidence_ready"])
        self.assertIn("attempts_used_mismatch", assessment["issues"])

    def test_crc_size_magic_and_pin_failures_are_rejected(self) -> None:
        base = make_record()
        bad_crc = bytearray(base)
        bad_crc[ev.OFF_CRC32] ^= 1
        parsed = ev.parse_record(bytes(bad_crc))
        self.assertFalse(parsed["format_valid"])
        self.assertIn("crc32", parsed["issues"])
        self.assertFalse(ev.assess_record(parsed)["protocol_instance_evidence_ready"])

        short = ev.parse_record(base[:-1])
        self.assertFalse(short["format_valid"])
        self.assertIn("size_not_256", short["issues"])

        bad_pin = make_record(image_pin_sha256=bytes(32))
        assessment = ev.assess_record(ev.parse_record(bad_pin))
        self.assertIn("image_pin_digest_mismatch", assessment["issues"])

        bad_unknown = make_record(unknown_mask=ev.UNKNOWN_ALL & ~ev.UNKNOWN_PRODUCER_STOP)
        assessment = ev.assess_record(ev.parse_record(bad_unknown))
        self.assertIn("unknown_mask_not_explicit_all", assessment["issues"])

        wrong_ebs = make_record(ebs_return_status=0x8000000E)
        assessment = ev.assess_record(ev.parse_record(wrong_ebs))
        self.assertIn("ebs_return_status_not_success", assessment["issues"])

        missing_source = make_record(source_mask=0x0F)
        assessment = ev.assess_record(ev.parse_record(missing_source))
        self.assertIn("source_mask_not_complete", assessment["issues"])

        wrong_status_source = make_record(source_mask=0x1E)
        assessment = ev.assess_record(ev.parse_record(wrong_status_source))
        self.assertIn("source_mask_not_complete", assessment["issues"])

        bad_enum = make_record(enumeration_flags=ev.FLAG_PROTOCOL_HANDLES)
        assessment = ev.assess_record(ev.parse_record(bad_enum))
        self.assertIn("enumeration_flags_disagree_with_flags", assessment["issues"])

        unknown_flag = make_record(flags=(
            ev.REQUIRED_RECORD_FLAGS | ev.FLAG_MULTI_HANDLE_SAME_IFACE | (1 << 20)))
        assessment = ev.assess_record(ev.parse_record(unknown_flag))
        self.assertIn("unknown_flags_set:0x100000", assessment["issues"])

        reserved = bytearray(make_record())
        struct.pack_into("<I", reserved, ev.OFF_RESERVED0, 1)
        parsed = ev.parse_record(bytes(reserved))
        self.assertFalse(parsed["format_valid"])
        self.assertIn("reserved_nonzero", parsed["issues"])

    def test_console_chunks_reassemble_and_reject_gaps_or_conflicts(self) -> None:
        record = make_record()
        lines = []
        parsed_record = ev.parse_record(record)
        lines.append(
            "CB-HEV hdr chosen=1 present=1 len=256 zero=0 valid=1 fail=0 "
            "stage=2 nonce={:016x} attempt=2 handles=3 unique=1 imgsize=49152 "
            "flags={:08x} enum={:08x} source=0000001f unknown=0000007f "
            "toc=0/0 queue=0 pre=31524550 post=31534550 ebsret=0 used=2 "
            "sampled=1 crc={:08x}/{:08x}".format(
                parsed_record["boot_nonce"], parsed_record["flags"],
                parsed_record["enumeration_flags"],
                parsed_record["stored_crc32"], parsed_record["actual_crc32"]))
        for off in (0, 64, 128, 192):
            chunk = record[off:off + 64]
            line = f"CB-HEV chunk off={off} len=64 hex={chunk.hex()}"
            if off == 64:
                line = line[:40] + "tx=123456789\n" + line[40:]
            lines.append(line)
        lines.append("CB-HEV end admission=0 r3=0 note=protocol-instance-evidence-only")
        report = ev.parse_cb_lines("\n".join(lines))
        self.assertTrue(report["complete"], report)
        self.assertEqual(report["record_sha256"], ev.sha256(record))
        self.assertTrue(report["assessment"]["protocol_instance_evidence_ready"])

        missing = ev.parse_cb_lines("\n".join(lines[:3] + lines[4:]))
        self.assertFalse(missing["complete"])
        self.assertFalse(missing["record_complete"])
        self.assertEqual(missing["bytes"], 128)

        conflict_line = f"CB-HEV chunk off=0 len=64 hex={(bytes([1]) + record[1:64]).hex()}"
        conflict = ev.parse_cb_lines("\n".join([lines[0], conflict_line] + lines[1:]))
        self.assertFalse(conflict["complete"])
        self.assertIn(0, conflict["conflicts"])

        bad_header = list(lines)
        bad_header[0] = bad_header[0].replace("nonce=", "nonce=0", 1)
        report = ev.parse_cb_lines("\n".join(bad_header))
        self.assertFalse(report["complete"])
        self.assertIn("header_fields_mismatch", report["console_issues"])

        missing_end = ev.parse_cb_lines("\n".join(lines[:-1]))
        self.assertFalse(missing_end["complete"])
        self.assertIn("end_missing", missing_end["console_issues"])

    def test_uxnl1_capture_to_cb_hev_parser_closed_loop(self) -> None:
        from scripts.unixnu import log as uxlog

        record = make_record()
        text_lines = []
        parsed_record = ev.parse_record(record)
        text_lines.append(
            "CB-HEV hdr chosen=1 present=1 len=256 zero=0 valid=1 fail=0 "
            "stage=2 nonce={:016x} attempt=2 handles=3 unique=1 imgsize=49152 "
            "flags={:08x} enum={:08x} source=0000001f unknown=0000007f "
            "toc=0/0 queue=0 pre=31524550 post=31534550 ebsret=0 used=2 "
            "sampled=1 crc={:08x}/{:08x}\n".format(
                parsed_record["boot_nonce"], parsed_record["flags"],
                parsed_record["enumeration_flags"],
                parsed_record["stored_crc32"], parsed_record["actual_crc32"]))
        for off in (0, 64, 128, 192):
            chunk = record[off:off + 64]
            text_lines.append(
                f"CB-HEV chunk off={off} len=64 hex={chunk.hex()}\n")
        text_lines.append(
            "CB-HEV end admission=0 r3=0 note=protocol-instance-evidence-only\n")
        text = "".join(text_lines).encode("ascii")
        split = len(text) // 2 + 17
        first = uxlog.pack_usb_frame({
            "type": uxlog.FRAME_TYPE_LOG, "flags": uxlog.FLAG_INCREMENTAL,
            "boot_id": 0x03124904, "sequence": 1, "dropped_bytes": 0,
            "payload": text[:split],
        })
        second = uxlog.pack_usb_frame({
            "type": uxlog.FRAME_TYPE_LOG, "flags": uxlog.FLAG_INCREMENTAL,
            "boot_id": 0x03124904, "sequence": 2, "dropped_bytes": 0,
            "payload": text[split:],
        })
        records = []
        for frame in (first, second):
            parsed, end = uxlog.parse_usb_frame(frame)
            self.assertEqual(end, len(frame))
            records.append(parsed)
        decoded = uxlog.decode_records(records, boot_id=0x03124904).decode("ascii")
        report = ev.parse_cb_lines(decoded)
        self.assertTrue(report["complete"], report)
        self.assertTrue(report["assessment"]["protocol_instance_evidence_ready"],
                        report["assessment"]["issues"])
        self.assertEqual(report["record_sha256"], ev.sha256(record))

    def test_board_placeholder_and_firmware_wiring_contract(self) -> None:
        board = tomllib.loads((ROOT / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))
        placeholder = board["adt"]["chosen"]["bytes"][ev.PROPERTY]
        self.assertEqual(len(placeholder), 512)
        self.assertFalse(any(bytes.fromhex(placeholder)))

        boot = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").read_text(encoding="utf-8")
        prepare = boot.index("RpmHandoffEvidencePrepare (")
        loop = boot.index("for (Attempt = 0; Attempt < 3; Attempt++)", prepare)
        begin = boot.index("RpmHandoffEvidenceBeginAttempt (", loop)
        exit_call = boot.index("Status = gBS->ExitBootServices (mImage, Key);")
        finalize = boot.index("RpmHandoffEvidenceFinalizePostEbs (", exit_call)
        self.assertLess(prepare, loop)
        self.assertGreater(begin, loop)
        self.assertLess(begin, exit_call)
        self.assertGreater(finalize, exit_call)
        self.assertIn("RPM_HANDOFF_EV_FAIL_DESTINATION_INVALID", boot)

        dxe = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidenceDxe.h").read_text(encoding="utf-8")
        self.assertIn("RpmHandoffEvidenceMapCoversTrustedRam", dxe)
        self.assertIn("RpmHandoffEvidenceValidateImagePin", dxe)
        self.assertIn("EFI_BUFFER_TOO_SMALL", dxe)
        self.assertIn("GlinkProtocolGuid", dxe)
        self.assertIn("RPM_HANDOFF_EV_GLINK_INTERFACE_RVA", dxe)

    def test_c_header_pin_tables_match_python_digest(self) -> None:
        dxe = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidenceDxe.h").read_text(encoding="utf-8")
        interface_part = dxe[dxe.index("RpmHandoffEvidenceInterfacePins ("):
                             dxe.index("RpmHandoffEvidenceCodePins (")]
        code_part = dxe[dxe.index("RpmHandoffEvidenceCodePins ("):
                        dxe.index("RpmHandoffEvidenceHashInstances (")]
        pair_re = re.compile(r"\{\s*0x([0-9a-fA-F]+)u,\s*0x([0-9a-fA-F]+)u\s*\}")
        interface = [(int(a, 16), int(b, 16)) for a, b in pair_re.findall(interface_part)]
        code = [(int(a, 16), int(b, 16)) for a, b in pair_re.findall(code_part)]
        self.assertEqual(len(interface), 13)
        self.assertEqual(len(code), 11)
        canonical = bytearray(b"UXRHGLINKPIN1\0\0\0")
        canonical += struct.pack("<II", 0xC000, 0x9090)
        for pair in interface + code:
            canonical += struct.pack("<II", *pair)
        digest = hashlib.sha256(canonical).digest()
        self.assertEqual(digest, ev.EXPECTED_IMAGE_PIN_SHA256)
        header = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidence.h").read_text(encoding="utf-8")
        start = header.index("#define RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256")
        macro = header[start:header.index("typedef struct", start)]
        macro_bytes = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", macro))
        self.assertEqual(macro_bytes, digest)


if __name__ == "__main__":
    unittest.main()
