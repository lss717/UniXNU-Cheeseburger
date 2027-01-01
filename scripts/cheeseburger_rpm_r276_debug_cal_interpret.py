#!/usr/bin/env python3
"""R2.76 host decoder for the independent non-RPM debug-calibration record.

Two inputs are supported:
  --record FILE  decode the exact 472-byte DarwinBoot/XNU ADT envelope and recompute
                 both CRCs;
  --text FILE    interpret CB-DCAL console lines emitted by CheeseburgerRpmDebugCal.h.

Console text is semantic evidence only: the CRC fields are reported but cannot be
recomputed from text.  Missing, contradictory, partial, no-hit or restore-failed
records are never reported as calibration_ready.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import sys
import zlib

RECORD_MAGIC = 0x36373252
RECORD_VERSION = 2
ENVELOPE_MAGIC = 0x314C4143444E5555
ENVELOPE_VERSION = 1
ENVELOPE_SIZE = 472
RECORD_SIZE = 416
STATE_UNINIT = 0
STATE_PRODUCED = 1
STATE_COPIED = 2
STATE_FAILED = 3
DARWIN_NOT_RUN = 0
DARWIN_COPIED = 1
DARWIN_FAILED = 2
OVERALL_PASS = 1
RESULT_PASS = 1
RESULT_UNKNOWN_NO_HIT = 2
EXEC_BCR_CONFIG = 0x1E3
WATCH_WCR_CONFIG = 0x1FF3
WRITE_VALUE = 0x1122334455667788
ESR_EC_BREAKPOINT = 0x31
ESR_EC_WATCHPOINT = 0x35


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def decode_record(raw: bytes) -> tuple[dict, dict]:
    u32 = struct.unpack_from("<23I", raw, 0)
    vals = struct.unpack_from("<40Q", raw, 96)
    rec = {
        "magic": u32[0], "ver": u32[1], "completed": u32[2],
        "overall": u32[3], "stage": u32[4], "fail": u32[5],
        "el": u32[6], "dv": u32[7], "brp": u32[8], "wrp": u32[9],
        "h": [u32[10], u32[11]],
        "exec": [u32[14], vals[9], vals[10], vals[11]],
        "write": [u32[15], vals[18], vals[19], vals[20]],
        "restore": u32[16],
        "bp": u32[17], "wp": u32[18], "md": u32[19], "da": u32[20],
        "osl": u32[21], "un": u32[22],
        "ea": vals[8], "wa": vals[17],
    }
    regs = {
        "dfr": vals[2], "auth": vals[7],
        "mdscr": [vals[3], vals[4]],
        "daif": [vals[0], vals[1]],
        "oslsr": [vals[5], vals[6]],
        "exc": [vals[28], vals[30], vals[31], vals[29]],
        "ex": [vals[13], vals[15], vals[16], vals[14]],
        "wr": [vals[24], vals[26], vals[27], vals[25]],
        "bcr": [vals[32], vals[36]],
        "wcr": [vals[34], vals[38]],
        "val": [vals[21], vals[22]],
        "ctl": [vals[12], vals[23]],
    }
    return rec, regs


def decode_binary(data: bytes) -> dict:
    report = {"source": "binary_record", "binary_crc_verified": False,
              "blocks": [], "calibration_ready": False,
              "single_block": False, "errors": []}
    if len(data) != ENVELOPE_SIZE:
        report["errors"].append(f"envelope_size_{len(data)}_not_{ENVELOPE_SIZE}")
        return report
    outer_expected = struct.unpack_from("<Q", data, 464)[0]
    outer_actual = crc32(data[:464])
    record_raw = data[48:464]
    inner_expected = struct.unpack_from("<Q", data, 40)[0]
    inner_actual = crc32(record_raw)
    magic, version, size = struct.unpack_from("<QII", data, 0)
    nonce = struct.unpack_from("<Q", data, 16)[0]
    state, pfail, dres, dfail = struct.unpack_from("<4I", data, 24)
    rec, regs = decode_record(record_raw)
    rec["rc"] = int(magic == ENVELOPE_MAGIC and version == ENVELOPE_VERSION and
                    size == ENVELOPE_SIZE and inner_expected == inner_actual and
                    rec["magic"] == RECORD_MAGIC and rec["ver"] == RECORD_VERSION and
                    rec["completed"] == 1)
    block = {
        "kind": "record",
        "hdr": {"present": 1, "len": len(data), "zero": int(all(b == 0 for b in data)),
                "valid": int(outer_expected == outer_actual and inner_expected == inner_actual
                             and magic == ENVELOPE_MAGIC and version == ENVELOPE_VERSION
                             and size == ENVELOPE_SIZE),
                "magic": magic, "ver": version, "size": size, "nonce": nonce,
                "state": state, "dres": dres, "dfail": dfail, "pfail": pfail,
                "rcrc": inner_expected, "ecrc": outer_expected},
        "record_crc_verified": inner_expected == inner_actual,
        "envelope_crc_verified": outer_expected == outer_actual,
        "rec": rec, "regs": regs, "text_mode": False, "contradictions": [],
    }
    report["binary_crc_verified"] = block["record_crc_verified"] and block["envelope_crc_verified"]
    report["blocks"].append(assess_block(block))
    report["single_block"] = True
    report["calibration_ready"] = report["blocks"][0]["calibration_ready"]
    report["status"] = report["blocks"][0]["status"]
    return report


def parse_int(value: str, base: int) -> int:
    try:
        return int(value, base)
    except ValueError:
        # Hex values in IOLog do not carry a 0x prefix.
        return int(value, 16)


def parse_pair_list(value: str, base: int) -> list[int]:
    out = []
    for item in value.split("/"):
        out.append(parse_int(item, base))
    return out


def parse_text_block(lines: list[str]) -> dict:
    block = {"hdr": None, "rec": None, "regs": None, "absent": False,
             "raw_lines": list(lines), "contradictions": [], "parse_errors": []}
    for line in lines:
        body = line.split("CB-DCAL ", 1)[1].strip()
        parts = body.split(None, 1)
        if not parts:
            continue
        kind = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if kind == "absent" or kind == "hdr":
            block["hdr"] = {}
            for token in rest.split():
                if "=" not in token:
                    block["parse_errors"].append(f"bad_token_{kind}_{token}")
                    continue
                key, value = token.split("=", 1)
                if key in {"magic", "rcrc", "ecrc"}:
                    block["hdr"][key] = parse_int(value, 16)
                else:
                    block["hdr"][key] = parse_int(value, 10)
            if kind == "absent":
                block["absent"] = True
                block["hdr"].update({"present": 0, "zero": 1, "valid": 0})
        elif kind == "rec":
            rec = {}
            for token in rest.split():
                if "=" not in token:
                    block["parse_errors"].append(f"bad_token_rec_{token}")
                    continue
                key, value = token.split("=", 1)
                if key in {"magic", "stage", "bp", "wp", "ea", "wa"}:
                    base = 16
                else:
                    base = 10
                if key in {"exec", "write", "h"}:
                    rec[key] = parse_pair_list(value, 10)
                else:
                    rec[key] = parse_int(value, base)
            block["rec"] = rec
        elif kind == "regs":
            regs = {}
            for token in rest.split():
                if "=" not in token:
                    block["parse_errors"].append(f"bad_token_regs_{token}")
                    continue
                key, value = token.split("=", 1)
                try:
                    regs[key] = parse_pair_list(value, 16)
                except ValueError:
                    block["parse_errors"].append(f"bad_hex_regs_{key}")
            block["regs"] = regs
        else:
            block["parse_errors"].append(f"unknown_line_{kind}")
    return block


def assess_block(block: dict) -> dict:
    contradictions = list(block.get("contradictions", []))
    parse_errors = list(block.get("parse_errors", []))
    hdr = block.get("hdr") or {}
    rec = block.get("rec")
    regs = block.get("regs")
    reasons: list[str] = []
    checks: dict[str, bool] = {}
    status = "unknown"

    if block.get("absent") or hdr.get("present", 0) == 0:
        status = "absent"
        reasons.append("record_absent")
        return finish(block, status, False, reasons, contradictions, parse_errors, checks)

    if parse_errors:
        reasons.extend(parse_errors)
    checks["length"] = hdr.get("len") == ENVELOPE_SIZE
    if not checks["length"]:
        reasons.append("envelope_length_invalid")
    zero = bool(hdr.get("zero", 0))
    valid = bool(hdr.get("valid", 0))
    checks["nonzero"] = not zero
    checks["envelope_valid"] = valid
    if zero:
        reasons.append("slot_zero")
    if not valid:
        reasons.append("envelope_invalid")

    if valid and hdr.get("magic") == ENVELOPE_MAGIC:
        checks["envelope_magic"] = True
    elif valid:
        checks["envelope_magic"] = False
        contradictions.append("valid_but_wrong_envelope_magic")

    # Contradictions visible in text or binary fields.
    if zero and valid:
        contradictions.append("zero_slot_marked_valid")
    if not zero and valid and hdr.get("magic") == 0 and hdr.get("size") == 0:
        contradictions.append("nonzero_slot_with_zero_header")
    if hdr.get("state") == STATE_COPIED:
        checks["darwin_copy"] = hdr.get("dres") == DARWIN_COPIED and hdr.get("dfail") == 0
        if not checks["darwin_copy"]:
            contradictions.append("copied_state_with_failed_darwin_result")
    if hdr.get("state") in (STATE_PRODUCED, STATE_COPIED) and hdr.get("nonce", 0) == 0:
        contradictions.append("produced_record_with_zero_nonce")

    if not valid:
        status = "slot_zero" if zero else "invalid"
        return finish(block, status, False, reasons, contradictions, parse_errors, checks)

    state = hdr.get("state")
    if state == STATE_FAILED:
        status = "darwin_failed"
        reasons.append(f"darwin_handoff_failure_{hdr.get('dfail', 0)}")
        return finish(block, status, False, reasons, contradictions, parse_errors, checks)

    if state != STATE_COPIED:
        status = "not_copied"
        reasons.append(f"unexpected_handoff_state_{state}")
        return finish(block, status, False, reasons, contradictions, parse_errors, checks)

    if not rec:
        status = "record_missing"
        reasons.append("record_fields_missing")
        return finish(block, status, False, reasons, contradictions, parse_errors, checks)
    if not regs:
        contradictions.append("register_fields_missing")

    # Identity and completion.
    checks["record_identity"] = (rec.get("magic") == RECORD_MAGIC and
                                 rec.get("ver") == RECORD_VERSION and rec.get("rc") == 1)
    if not checks["record_identity"]:
        contradictions.append("record_identity_invalid_or_unreported")
    if rec.get("completed") != 1:
        reasons.append("record_not_completed")
    if rec.get("el") != 4:
        contradictions.append("probe_not_at_el1")
    if rec.get("dv", 0) < 6:
        contradictions.append("debug_architecture_version_too_low")
    if not (1 <= rec.get("brp", 0) <= 16 and 1 <= rec.get("wrp", 0) <= 16):
        contradictions.append("debug_slot_count_invalid")
    if rec.get("h") != [1, 1]:
        contradictions.append("handler_not_installed_and_removed_once")

    overall = rec.get("overall")
    if overall == 2:
        status = "partial"
        reasons.append("only_one_probe_hit")
    elif overall == 3:
        status = "unknown_no_hit"
        reasons.append("no_probe_hit")
    elif overall == 4:
        status = "failed"
        reasons.append("producer_reported_failure")
    elif overall == 5:
        status = "restore_failed"
        reasons.append("producer_reported_restore_failure")
    elif overall != OVERALL_PASS:
        status = "unknown"
        reasons.append(f"overall_not_pass_{overall}")

    exec_result = rec.get("exec", [0, 0, 0, 0])[0]
    write_result = rec.get("write", [0, 0, 0, 0])[0]
    if rec.get("fail", 0) == 0:
        expected_overall = None
        if exec_result == RESULT_PASS and write_result == RESULT_PASS:
            expected_overall = 1
        elif exec_result == RESULT_UNKNOWN_NO_HIT and write_result == RESULT_UNKNOWN_NO_HIT:
            expected_overall = 3
        elif ((exec_result == RESULT_PASS and write_result == RESULT_UNKNOWN_NO_HIT) or
              (exec_result == RESULT_UNKNOWN_NO_HIT and write_result == RESULT_PASS)):
            expected_overall = 2
        if expected_overall is not None and overall != expected_overall:
            contradictions.append("overall_inconsistent_with_probe_results")
    if rec.get("fail", 0) != 0 and overall not in (4, 5):
        contradictions.append("failure_code_nonzero_for_pass")
    if rec.get("restore") != RESULT_PASS and overall != 5:
        contradictions.append("restore_not_pass")
    if rec.get("bp") != 0 or rec.get("wp") != 0 or rec.get("md") != 0 or rec.get("da") != 0:
        contradictions.append("restore_mismatch_nonzero")
    if rec.get("osl") != 0:
        contradictions.append("os_lock_observed_after_restore")
    if rec.get("un") != 0:
        contradictions.append("unexpected_exception_observed")

    exec_values = rec.get("exec", [0, 0, 0, 0])
    write_values = rec.get("write", [0, 0, 0, 0])
    exec_hit = exec_values[3] if len(exec_values) == 4 else 0
    write_hit = write_values[3] if len(write_values) == 4 else 0
    if len(exec_values) != 4 or exec_values[1] != 1 or exec_values[2] != 1:
        contradictions.append("exec_baseline_or_armed_count_not_one")
    if len(write_values) != 4 or write_values[1] != 1 or write_values[2] != 1:
        contradictions.append("write_baseline_or_armed_count_not_one")
    if exec_hit not in (0, 1):
        contradictions.append("exec_hit_count_not_zero_or_one")
    if write_hit not in (0, 1):
        contradictions.append("write_hit_count_not_zero_or_one")
    if exec_hit == 1 and exec_values[0] != RESULT_PASS:
        contradictions.append("exec_result_inconsistent_with_hit_count")
    if exec_hit == 0 and exec_values[0] != RESULT_UNKNOWN_NO_HIT:
        contradictions.append("exec_no_hit_result_not_unknown")
    if write_hit == 1 and write_values[0] != RESULT_PASS:
        contradictions.append("write_result_inconsistent_with_hit_count")
    if write_hit == 0 and write_values[0] != RESULT_UNKNOWN_NO_HIT:
        contradictions.append("write_no_hit_result_not_unknown")

    ea = rec.get("ea", 0)
    wa = rec.get("wa", 0)
    if ea == 0 or (ea & 3) != 0:
        contradictions.append("exec_address_invalid")
    if wa == 0 or (wa & 7) != 0:
        contradictions.append("write_address_invalid")

    if regs:
        exc = regs.get("exc", [0, 0, 0, 0])
        if rec.get("un") == 0 and any(exc):
            contradictions.append("unexpected_fields_set_with_zero_count")
        ex = regs.get("ex", [0, 0, 0, 0])
        wr = regs.get("wr", [0, 0, 0, 0])
        if exec_hit == 1:
            if ex[0] != ea:
                contradictions.append("exec_hit_elr_does_not_match_exec_address")
            if ((ex[1] >> 26) & 0x3F) != ESR_EC_BREAKPOINT:
                contradictions.append("exec_esr_not_breakpoint")
        elif any(ex):
            contradictions.append("exec_hit_fields_present_without_hit")
        if write_hit == 1:
            if wr[0] == 0:
                contradictions.append("write_hit_elr_missing")
            if ((wr[1] >> 26) & 0x3F) != ESR_EC_WATCHPOINT:
                contradictions.append("write_esr_not_watchpoint")
            if (wr[1] & (1 << 6)) == 0:
                contradictions.append("write_esr_not_store")
            if not (wa <= wr[2] < wa + 8):
                contradictions.append("write_hit_far_outside_slot")
        elif any(wr):
            contradictions.append("write_hit_fields_present_without_hit")
        if regs.get("val") != [WRITE_VALUE, WRITE_VALUE]:
            contradictions.append("ordinary_ram_value_not_written_exactly")

        # BCR/WCR can hold non-zero disabled defaults.  Equality and E=0 prove
        # restoration without falsely requiring an all-zero register.
        bcr = regs.get("bcr", [0, 0])
        wcr = regs.get("wcr", [0, 0])
        if len(bcr) != 2 or bcr[0] != bcr[1] or (bcr[0] & 1) != 0 or (bcr[1] & 1) != 0:
            contradictions.append("breakpoint_control_not_restored")
        if len(wcr) != 2 or wcr[0] != wcr[1] or (wcr[0] & 1) != 0 or (wcr[1] & 1) != 0:
            contradictions.append("watchpoint_control_not_restored")
        if regs.get("mdscr", [0, 0])[0] != regs.get("mdscr", [0, 1])[1]:
            contradictions.append("mdscr_not_restored")
        if regs.get("daif", [0, 0])[0] != regs.get("daif", [0, 1])[1]:
            contradictions.append("daif_not_restored")

        # The producer samples Exec/WriteControlAfterProbe after the probe but
        # before its explicit clearing stores.  On a hit the handler has
        # already cleared the slot; on no-hit the enabled configuration is
        # expected here (not evidence of a leaked post-return control).
        ctl = regs.get("ctl", [0, 0])
        if exec_hit == 1 and ctl[0] != 0:
            contradictions.append("breakpoint_control_not_cleared_after_hit")
        if exec_hit == 0 and ctl[0] != EXEC_BCR_CONFIG:
            contradictions.append("breakpoint_control_not_armed_before_clear")
        if write_hit == 1 and ctl[1] != 0:
            contradictions.append("watchpoint_control_not_cleared_after_hit")
        if write_hit == 0 and ctl[1] != WATCH_WCR_CONFIG:
            contradictions.append("watchpoint_control_not_armed_before_clear")

    if not block.get("text_mode", False):
        checks["record_crc"] = bool(block.get("record_crc_verified"))
        checks["envelope_crc"] = bool(block.get("envelope_crc_verified"))
        if not checks["record_crc"]:
            contradictions.append("record_crc_mismatch")
        if not checks["envelope_crc"]:
            contradictions.append("envelope_crc_mismatch")

    if not contradictions and not parse_errors and overall == OVERALL_PASS and status == "unknown":
        status = "pass"
    elif contradictions and overall == OVERALL_PASS and status == "unknown":
        status = "contradiction"
    ready = (valid and not zero and state == STATE_COPIED and status == "pass"
             and not contradictions and not parse_errors and
             all(checks.get(k, True) for k in
                 ("length", "nonzero", "envelope_valid", "darwin_copy",
                  "record_identity")))
    result = finish(block, status, ready, reasons, contradictions, parse_errors, checks)
    if regs:
        bcr = regs.get("bcr", [0, 0])
        wcr = regs.get("wcr", [0, 0])
        ctl = regs.get("ctl", [0, 0])
        result["control_state"] = {
            "exec_after_probe_before_clear": ctl[0],
            "write_after_probe_before_clear": ctl[1],
            "breakpoint_restored": (len(bcr) == 2 and bcr[0] == bcr[1] and
                                    (bcr[0] & 1) == 0 and (bcr[1] & 1) == 0),
            "watchpoint_restored": (len(wcr) == 2 and wcr[0] == wcr[1] and
                                    (wcr[0] & 1) == 0 and (wcr[1] & 1) == 0),
        }
    return result


def finish(block: dict, status: str, ready: bool, reasons: list[str],
           contradictions: list[str], parse_errors: list[str], checks: dict) -> dict:
    return {
        "kind": block.get("kind", "console"),
        "status": status,
        "calibration_ready": bool(ready),
        "reasons": sorted(set(reasons)),
        "contradictions": sorted(set(contradictions)),
        "parse_errors": parse_errors,
        "checks": checks,
        "hdr": block.get("hdr") or {},
        "rec": block.get("rec"),
        "regs": block.get("regs"),
        "text_mode": bool(block.get("text_mode", True)),
        "record_crc_verified": block.get("record_crc_verified"),
        "envelope_crc_verified": block.get("envelope_crc_verified"),
    }


def interpret_text(text: str) -> dict:
    lines = text.splitlines()
    blocks: list[dict] = []
    current: list[str] = []
    for line in lines:
        if "CB-DCAL " not in line:
            continue
        line = line[line.index("CB-DCAL "):].strip()
        if line.startswith("CB-DCAL hdr ") or line.startswith("CB-DCAL absent "):
            if current:
                blocks.append(parse_text_block(current))
            current = [line]
        elif current and (line.startswith("CB-DCAL rec ") or line.startswith("CB-DCAL regs ")):
            current.append(line)
        # A stray rec/regs line without hdr is ignored as cross-block damage.
    if current:
        blocks.append(parse_text_block(current))
    assessed = []
    for b in blocks:
        b["text_mode"] = True
        assessed.append(assess_block(b))
    return {
        "source": "console_text",
        "binary_crc_verified": False,
        "block_count": len(assessed),
        "single_block": len(assessed) == 1,
        "blocks": assessed,
        "calibration_ready": len(assessed) == 1 and assessed[0]["calibration_ready"],
        "status": assessed[0]["status"] if len(assessed) == 1 else
                  ("no_record" if not assessed else "multiple_records"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", type=Path,
                       help="console/COM text containing CB-DCAL lines")
    group.add_argument("--record", type=Path,
                       help="exact 472-byte ADT envelope binary")
    ap.add_argument("--require-ready", action="store_true",
                    help="return non-zero unless exactly one block is calibration_ready")
    args = ap.parse_args(argv)
    if args.text is not None:
        report = interpret_text(args.text.read_text(encoding="utf-8", errors="replace"))
    else:
        report = decode_binary(args.record.read_bytes())
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.require_ready and not report.get("calibration_ready"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
