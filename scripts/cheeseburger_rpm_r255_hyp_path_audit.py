#!/usr/bin/env python3
"""R2.55 offline audit of the HYP RPM-online / mapping candidate path.

The HYP image contains a coherent static path that:
  * obtains the TZ memory-dump permission ID (0x02000310);
  * requests TZ RPM-online ID (0x0200030f);
  * sets up code/data/RPM-MSG mapping descriptors and errors out with explicit
    "Halt and XPU unlock RPM Regions" and VMMap messages.

This tool only validates static structure and instruction/dataflow evidence in
the local 200908 HYP candidate.  It never executes firmware, accesses hardware,
or proves that the path ran in a boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = REPO_ROOT.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import cheeseburger_rpm_r254_owner_audit as r254  # noqa: E402

DEFAULT_ARTIFACTS = Path("img/a7-boot-handoff-20261228/extracted-boot")
DEFAULT_HEADER = Path("img/a7-boot-handoff-20261228/scm_sip_interface.h")
DEFAULT_OUTPUT = REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r255-hyp-rpm-path-audit-20261231.json"
EXPECTED_HYP_SHA256 = "2d5705b96c76e928f830796497f346a4a1605b6384d03b5b1cf256fff242f936"

HYP_IFACE_HELPER = 0x85816788
HYP_MAP_HELPER = 0x85818E84
HYP_RPM_ONLINE_FN = 0x85814E04
HYP_PROTECT_FN = 0x85814F80
HYP_TABLE_RANGE_PTR = 0x85842C70
HYP_TABLE_START_EXPECTED = 0x85840200
HYP_TABLE_END_EXPECTED = 0x85840458
HYP_TABLE_STRIDE = 0x18

TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID = 0x02000310
TZ_DUMP_RPM_ONLINE_ID = 0x0200030F
HYP_XPU_PROTECT_ID = 0x32000105
RPM_MSG_REGION_BASE = 0x00778000
RPM_MSG_DESCRIPTOR_SIZE = 0x00006000

STRING_RPM_UNLOCK_FAIL = "Syscall into TZ to Halt and XPU unlock RPM Regions failed!"
STRING_UNMAP_FAIL = "Failed to unmap apps_region buf from HLOS"
STRING_PROTECT_FAIL = "Failed syscall to XPU protect app_region"
STRING_MAP_CODE_FAIL = "Failed to map RPM Code Region to HLOS using VMMap "
STRING_MAP_DATA_FAIL = "Failed to map RPM Data Region to HLOS using VMMap "
STRING_MAP_MSG_FAIL = "Failed to map RPM Msg Region to HLOS using VMMap "


def hx(value: int) -> str:
    return f"0x{value:x}"


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _decode_addsub_imm(word: int) -> dict[str, Any] | None:
    if (word & 0x1F800000) != 0x11000000:
        return None
    sf = (word >> 31) & 1
    sub = (word >> 30) & 1
    shift = (word >> 22) & 1
    imm12 = (word >> 10) & 0xFFF
    return {"mnemonic": "sub_imm" if sub else "add_imm", "sf": sf,
            "rd": word & 31, "rn": (word >> 5) & 31,
            "imm": imm12 << (12 if shift else 0), "shift12": shift}


def _decode_mov_wide_64(word: int) -> dict[str, Any] | None:
    if (word & 0xFF800000) == 0xD2800000:
        mnemonic = "movz64"
    elif (word & 0xFF800000) == 0xF2800000:
        mnemonic = "movk64"
    elif (word & 0xFF800000) == 0x92800000:
        mnemonic = "movn64"
    else:
        return None
    hw = (word >> 21) & 3
    imm16 = (word >> 5) & 0xFFFF
    return {"mnemonic": mnemonic, "rd": word & 31, "hw": hw,
            "imm16": imm16, "imm": imm16 << (16 * hw)}


def _decode_movk32_exact(word: int) -> dict[str, Any] | None:
    if (word & 0xFF800000) != 0x72800000:
        return None
    hw = (word >> 21) & 3
    imm16 = (word >> 5) & 0xFFFF
    return {"mnemonic": "movk32", "rd": word & 31, "hw": hw,
            "imm16": imm16, "imm": imm16 << (16 * hw)}


def _ror(value: int, rotate: int, width: int) -> int:
    rotate %= width
    mask = (1 << width) - 1
    if rotate == 0:
        return value & mask
    return ((value >> rotate) | (value << (width - rotate))) & mask


def _bitmask_32(n: int, immr: int, imms: int) -> int | None:
    combined = (n << 6) | ((~imms) & 0x3F)
    length = combined.bit_length() - 1
    if length < 1:
        return None
    levels = (1 << length) - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    esize = 1 << length
    if esize > 32:
        return None
    element = (1 << (s + 1)) - 1
    element = _ror(element, r, esize)
    result = 0
    for shift in range(0, 32, esize):
        result |= element << shift
    return result & 0xFFFFFFFF


def _decode_orr_imm32(word: int) -> dict[str, Any] | None:
    if (word & 0x7F800000) != 0x32000000:
        return None
    n = (word >> 22) & 1
    immr = (word >> 16) & 0x3F
    imms = (word >> 10) & 0x3F
    value = _bitmask_32(n, immr, imms)
    if value is None:
        return None
    return {"mnemonic": "orr_imm32", "rd": word & 31, "rn": (word >> 5) & 31,
            "imm": value}


def _decode_stp64_offset(word: int) -> dict[str, Any] | None:
    if (word & 0xFFC00000) != 0xA9000000:
        return None
    imm7 = sign_extend((word >> 15) & 0x7F, 7) * 8
    return {"mnemonic": "stp64_offset", "rt": word & 31,
            "rn": (word >> 5) & 31, "rt2": (word >> 10) & 31, "imm": imm7}


def _decode_str64_uimm(word: int) -> dict[str, Any] | None:
    if (word & 0xFFC00000) != 0xF9000000:
        return None
    return {"mnemonic": "str64_uimm", "rt": word & 31,
            "rn": (word >> 5) & 31,
            "imm": ((word >> 10) & 0xFFF) << 3}


def decode_instruction(word: int, pc: int) -> dict[str, Any] | None:
    # 64-bit wide moves must be checked before r254's 32-bit decoder.
    dec = _decode_mov_wide_64(word)
    if dec:
        return dec
    dec = _decode_addsub_imm(word)
    if dec:
        return dec
    dec = _decode_orr_imm32(word)
    if dec:
        return dec
    dec = _decode_stp64_offset(word)
    if dec:
        return dec
    dec = _decode_str64_uimm(word)
    if dec:
        return dec
    dec = _decode_movk32_exact(word)
    if dec:
        return dec
    return r254.decode_instruction(word, pc)


def decode_at(image: r254.ELFImage, address: int, count: int) -> list[dict[str, Any]]:
    result = []
    for index in range(count):
        pc = address + index * 4
        word = image.u32(pc)
        result.append({"va": hx(pc), "word": hx(word), "decoded": decode_instruction(word, pc)})
    return result


def _apply_movs(words: list[int], width: int) -> int | None:
    value = 0
    seen = False
    for word in words:
        dec = decode_instruction(word, 0)
        if not dec:
            return None
        if width == 32:
            if dec["mnemonic"] == "movz32":
                value = dec["imm"] & 0xFFFFFFFF
                seen = True
            elif dec["mnemonic"] == "movk32":
                shift = 16 * dec["hw"]
                value = (value & ~(0xFFFF << shift)) | dec["imm"]
            else:
                return None
        else:
            if dec["mnemonic"] == "movz64":
                value = dec["imm"]
                seen = True
            elif dec["mnemonic"] == "movk64":
                shift = 16 * dec["hw"]
                value = (value & ~(0xFFFF << shift)) | dec["imm"]
            elif dec["mnemonic"] == "movn64":
                value = (~dec["imm"]) & ((1 << 64) - 1)
                seen = True
            else:
                return None
    return value if seen else None


def _resolve_adrp_add(image: r254.ELFImage, pc: int) -> int | None:
    first = decode_instruction(image.u32(pc), pc)
    second = decode_instruction(image.u32(pc + 4), pc + 4)
    if not first or not second or first["mnemonic"] != "adrp" or second["mnemonic"] != "add_imm":
        return None
    if second["sf"] != 1 or second["rd"] != first["rd"] or second["rn"] != first["rd"]:
        return None
    return first["page"] + second["imm"]


def _branch_target(image: r254.ELFImage, pc: int) -> tuple[str, int] | None:
    dec = decode_instruction(image.u32(pc), pc)
    if dec and dec["mnemonic"] in ("b", "bl"):
        return dec["mnemonic"], dec["target"]
    return None


def parse_header_ids(header_path: Path) -> dict[str, Any]:
    text = header_path.read_text(encoding="utf-8", errors="replace")
    def number(name: str) -> int | None:
        match = re.search(rf"^#define\s+{re.escape(name)}\s+(\d+)\b", text, re.M)
        return int(match.group(1)) if match else None

    owner = number("TZ_OWNER_SIP")
    service = number("TZ_SVC_DUMP")
    def macro_id(name: str) -> int | None:
        match = re.search(
            rf"^#define\s+{re.escape(name)}\s*\\\s*\n\s*"
            r"TZ_SYSCALL_CREATE_SMC_ID\(\s*TZ_OWNER_SIP\s*,\s*TZ_SVC_DUMP\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)",
            text, re.M)
        if not match or owner is None or service is None:
            return None
        fn = int(match.group(1), 0)
        return ((owner & 0x3F) << 24) | ((service & 0xFF) << 8) | (fn & 0xFF)

    rpm_id = macro_id("TZ_DUMP_RPM_ONLINE_ID")
    security_id = macro_id("TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID")
    return {
        "path": str(header_path),
        "sha256": hashlib.sha256(header_path.read_bytes()).hexdigest(),
        "tz_owner_sip": owner,
        "tz_svc_dump": service,
        "evaluated": {
            "TZ_DUMP_RPM_ONLINE_ID": hx(rpm_id) if rpm_id is not None else None,
            "TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID": hx(security_id) if security_id is not None else None,
        },
        "checks": {
            "rpm_online_macro": rpm_id == TZ_DUMP_RPM_ONLINE_ID,
            "security_mem_dump_macro": security_id == TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID,
        },
    }


def _parse_table(image: r254.ELFImage) -> dict[str, Any]:
    start = image.u64(HYP_TABLE_RANGE_PTR)
    end = image.u64(HYP_TABLE_RANGE_PTR + 8)
    entries: list[dict[str, Any]] = []
    valid = False
    if end > start and (end - start) % HYP_TABLE_STRIDE == 0:
        for va in range(start, end, HYP_TABLE_STRIDE):
            reserved, sid, value, handler = struct.unpack("<IIQQ", image.read(va, 24))
            entries.append({
                "va": hx(va), "reserved": hx(reserved), "smc_id": hx(sid),
                "value": hx(value), "handler": hx(handler),
                "handler_in_exec": any(seg.p_vaddr <= handler < seg.va_end
                                       for seg in image.loaded_segments(executable_only=True)),
            })
        valid = bool(entries) and all(e["reserved"] == "0x0" and e["handler_in_exec"] for e in entries)
    return {
        "pointer_pair_va": hx(HYP_TABLE_RANGE_PTR),
        "range_start": hx(start),
        "range_end": hx(end),
        "range_size": end - start,
        "stride_bytes": HYP_TABLE_STRIDE,
        "entry_count": len(entries),
        "entries": entries,
        "checks": {
            "range_boundary_matches_expected": start == HYP_TABLE_START_EXPECTED and end == HYP_TABLE_END_EXPECTED,
            "exact_25_entries": (end - start) == 25 * HYP_TABLE_STRIDE,
            "all_records_well_formed": valid,
        },
    }


def audit_workspace(root: Path, artifacts_rel: Path | str = DEFAULT_ARTIFACTS,
                    header_rel: Path | str = DEFAULT_HEADER) -> dict[str, Any]:
    root = root.resolve()
    apath = Path(artifacts_rel)
    artifacts_dir = apath if apath.is_absolute() else root / apath
    hpath = Path(header_rel)
    header_path = hpath if hpath.is_absolute() else root / hpath
    hyp_path = artifacts_dir / "hyp.mbn"
    if not hyp_path.is_file():
        raise FileNotFoundError(f"missing {hyp_path}")
    if not header_path.is_file():
        raise FileNotFoundError(f"missing {header_path}")
    raw = hyp_path.read_bytes()
    image = r254.ELFImage(raw, "hyp.mbn", EXPECTED_HYP_SHA256)
    header = parse_header_ids(header_path)
    table = _parse_table(image)

    ids = {int(entry["smc_id"], 16): entry for entry in table["entries"]}
    rpm_record = ids.get(TZ_DUMP_RPM_ONLINE_ID)
    protect_record = ids.get(HYP_XPU_PROTECT_ID)

    # Constants and call-site checks in HYP_RPM_ONLINE_FN.
    w21 = _apply_movs([image.u32(0x85814E1C), image.u32(0x85814E20)], 32)
    add_first_call = decode_instruction(image.u32(0x85814E2C), 0x85814E2C)
    first_call = _branch_target(image, 0x85814E48)
    mov_second_w0 = decode_instruction(image.u32(0x85814E68), 0x85814E68)
    second_call = _branch_target(image, 0x85814E70)
    first_result_cbz = decode_instruction(image.u32(0x85814E78), 0x85814E78)
    unlock_string_va = _resolve_adrp_add(image, 0x85814E7C)
    unlock_string = image.cstring(unlock_string_va) if unlock_string_va is not None else None

    map_calls = []
    for call_pc, string_pc, expected in [
        (0x85814EBC, 0x85814EC8, STRING_MAP_CODE_FAIL),
        (0x85814EE8, 0x85814EF4, STRING_MAP_DATA_FAIL),
        (0x85814F18, 0x85814F24, STRING_MAP_MSG_FAIL),
    ]:
        target = _branch_target(image, call_pc)
        fail_va = _resolve_adrp_add(image, string_pc)
        fail_text = image.cstring(fail_va) if fail_va is not None else None
        map_calls.append({
            "call_va": hx(call_pc),
            "call_target": hx(target[1]) if target else None,
            "fail_string_va": hx(fail_va) if fail_va is not None else None,
            "fail_string": fail_text,
            "expected_string_match": fail_text == expected,
        })

    # The message descriptor is built from w19=0x290000, w10=0x6000 and
    # x11 = x19 + (0x4e8 << 12) = 0x778000; subsequent stack stores place
    # [0x6000, 0x778000, 0x778000] in three qwords at sp+8..sp+0x20.
    x19 = _apply_movs([image.u32(0x85814EB4)], 32)
    w10_dec = decode_instruction(image.u32(0x85814F00), 0x85814F00)
    add_addr_dec = decode_instruction(image.u32(0x85814F04), 0x85814F04)
    x11 = (x19 + add_addr_dec["imm"]) if (x19 is not None and add_addr_dec and
                                         add_addr_dec["mnemonic"] == "add_imm") else None
    stp_dec = decode_instruction(image.u32(0x85814F10), 0x85814F10)
    str_dec = decode_instruction(image.u32(0x85814F14), 0x85814F14)
    msg_descriptor = None
    if (w10_dec and w10_dec["mnemonic"] == "orr_imm32" and x11 is not None and
            stp_dec and stp_dec["mnemonic"] == "stp64_offset" and
            str_dec and str_dec["mnemonic"] == "str64_uimm"):
        msg_descriptor = {
            "w10_size": hx(w10_dec["imm"]),
            "x19_base_constant": hx(x19),
            "x11_computed": hx(x11),
            "stp_imm": hx(stp_dec["imm"]),
            "str_imm": hx(str_dec["imm"]),
            "slots_qwords": [hx(w10_dec["imm"]), hx(x11), hx(x11)],
        }

    # Companion protection/unmap path: same candidate table record 0x32000105
    # points to HYP_PROTECT_FN; the function builds that ID and calls the same
    # interface helper.
    protect_id = _apply_movs([image.u32(0x85815028), image.u32(0x8581502C)], 32)
    protect_call = _branch_target(image, 0x85815044)
    unmap_string_va = _resolve_adrp_add(image, 0x85815000)
    protect_string_va = _resolve_adrp_add(image, 0x85815050)
    unmap_string = image.cstring(unmap_string_va) if unmap_string_va is not None else None
    protect_string = image.cstring(protect_string_va) if protect_string_va is not None else None

    callers_online = image.direct_branch_callers(HYP_RPM_ONLINE_FN)
    callers_protect = image.direct_branch_callers(HYP_PROTECT_FN)
    pointer_slots = image.word_hits(HYP_TABLE_START_EXPECTED, 8)

    checks = {
        "artifact_hash_ok": image.hash_ok,
        "header_service_ids_match": all(header["checks"].values()),
        "table_boundary_and_records": all(table["checks"].values()),
        "table_has_rpm_online_id_to_online_handler": bool(
            rpm_record and rpm_record["handler"] == hx(HYP_RPM_ONLINE_FN)),
        "table_has_xpu_protect_id_to_protect_handler": bool(
            protect_record and protect_record["handler"] == hx(HYP_PROTECT_FN)),
        "first_call_id_is_0x02000310": bool(w21 == TZ_DUMP_RPM_ONLINE_ID and add_first_call and
            add_first_call["mnemonic"] == "add_imm" and add_first_call["rd"] == 0 and
            add_first_call["rn"] == 21 and add_first_call["imm"] == 1 and
            first_call == ("bl", HYP_IFACE_HELPER)),
        "second_call_id_is_0x0200030f": bool(w21 == TZ_DUMP_RPM_ONLINE_ID and mov_second_w0 and
            mov_second_w0["mnemonic"] == "orr32" and mov_second_w0["rd"] == 0 and
            mov_second_w0["rn"] == 31 and mov_second_w0["rm"] == 21 and
            mov_second_w0["imm6"] == 0 and second_call == ("bl", HYP_IFACE_HELPER)),
        "first_call_nonzero_branches_to_rpm_unlock_error": bool(
            first_result_cbz and first_result_cbz["mnemonic"] == "cbz" and
            first_result_cbz["rt"] == 20 and first_result_cbz["target"] == 0x85814E88 and
            unlock_string == STRING_RPM_UNLOCK_FAIL),
        "three_map_calls_and_messages_present": all(
            item["call_target"] == hx(HYP_MAP_HELPER) and item["expected_string_match"]
            for item in map_calls),
        "message_descriptor_is_0x6000_at_0x778000": bool(
            msg_descriptor and msg_descriptor["slots_qwords"] ==
            [hx(RPM_MSG_DESCRIPTOR_SIZE), hx(RPM_MSG_REGION_BASE), hx(RPM_MSG_REGION_BASE)]),
        "protect_path_uses_0x32000105": protect_id == HYP_XPU_PROTECT_ID and
            protect_call == ("bl", HYP_IFACE_HELPER),
        "protect_path_error_strings_match": bool(
            unmap_string == STRING_UNMAP_FAIL and protect_string == STRING_PROTECT_FAIL),
        "direct_branch_to_online_handler_absent": len(callers_online) == 0,
        "direct_branch_to_protect_handler_absent": len(callers_protect) == 0,
        "table_start_has_data_pointer_slot": len(pointer_slots) == 1,
    }

    return {
        "schema": "cheeseburger-rpm-r255-hyp-rpm-path-audit-v1",
        "scope": "offline_static_firmware_only",
        "artifact": {"name": "hyp.mbn", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": EXPECTED_HYP_SHA256},
        "header": header,
        "candidate_dispatch_table": table,
        "rpm_online_handler": {
            "function_va": hx(HYP_RPM_ONLINE_FN),
            "constants": {
                "w21_composed": hx(w21) if w21 is not None else None,
                "first_smc_id_w0": hx(w21 + 1) if w21 is not None else None,
                "second_smc_id_w0": hx(w21) if w21 is not None else None,
            },
            "first_call_va": "0x85814e48",
            "second_call_va": "0x85814e70",
            "interface_helper_va": hx(HYP_IFACE_HELPER),
            "rpm_unlock_error_string": unlock_string,
            "map_calls": map_calls,
            "message_descriptor": msg_descriptor,
            "direct_branch_callers": callers_online,
            "runtime_execution_proven": False,
        },
        "protection_handler": {
            "function_va": hx(HYP_PROTECT_FN),
            "composed_id": hx(protect_id) if protect_id is not None else None,
            "interface_call_va": "0x85815044",
            "unmap_error": unmap_string,
            "protect_error": protect_string,
            "direct_branch_callers": callers_protect,
            "runtime_execution_proven": False,
        },
        "table_pointer_slots": [{"va": hx(hit["va"]), "file_offset": hx(hit["file_offset"])}
                                for hit in pointer_slots],
        "checks": checks,
        "verdict": {
            "hyp_online_rpm_handler_statically_present": bool(
                checks["table_has_rpm_online_id_to_online_handler"] and
                checks["first_call_id_is_0x02000310"] and
                checks["second_call_id_is_0x0200030f"]),
            "hyp_maps_msg_region_as_0x6000_at_0x778000": checks["message_descriptor_is_0x6000_at_0x778000"],
            "hyp_protect_companion_path_statically_present": bool(
                checks["table_has_xpu_protect_id_to_protect_handler"] and
                checks["protect_path_uses_0x32000105"]),
            "direct_call_reachability_proven": False,
            "runtime_execution_proven": False,
            "xnu_handoff_proven": False,
            "predecessor_exit_proven": False,
            "ap_fifo_global_exclusion_proven": False,
            "same_boot_evidence_generated": False,
            "r3_authorized": False,
            "production_enabled": False,
            "scope_note": "HYP contains a structured candidate path tied to TZ RPM-online and XPU mapping IDs, but no direct call edge or runtime execution is proven. The 0x0200030f/0x85814e04 record is an indirect-table association only; it does not establish that the path ran before XNU or that XNU owns the AP FIFO.",
        },
        "next_external_input": [
            "A same-boot HYP/TZ trace or authenticated boot log showing whether the 0x0200030f/0x85814e04 path executed and when it returned.",
            "A reviewed platform contract or access trace covering the RPM MSG region and AP FIFO indices after this HYP/TZ path exits.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--artifacts", type=Path, default=DEFAULT_ARTIFACTS)
    parser.add_argument("--header", type=Path, default=DEFAULT_HEADER)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = audit_workspace(args.root, args.artifacts, args.header)
    except Exception as exc:
        print(f"R2.55 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    out = args.output if args.output.is_absolute() else REPO_ROOT / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2 if args.pretty else None, sort_keys=True)
    if args.pretty:
        text += "\n"
    out.write_bytes(text.encode("utf-8"))
    ok = all(report["checks"].values())
    print(json.dumps({"ok": ok, "output": str(out), "verdict": report["verdict"]}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
