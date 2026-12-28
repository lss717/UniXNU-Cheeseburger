#!/usr/bin/env python3
"""Audit the CPR4/QFPROM fuse read path without touching hardware.

This tool is deliberately conservative.  A working QFPROM read on another
Qualcomm SoC and a source-code mention of 0x00784000 do not prove that the
MSM8998 XNU environment may read the fuse page.  The report therefore keeps
``hardware_read_allowed`` false until target-specific mapping, XPU/TZ
permission and single-owner evidence exist.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

PINNED_HAKIOS_COMMIT = "63fc2b4633bac3af8e57dadab9f5a8d4cb940438"
PINNED_HAKIOS_ADRENO_SHA256 = (
    "bc7a4c255364dbf0efa23ecdf933c6a2ddbd973c9339b2646afd9e2dbc730645"
)
PINNED_LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
PINNED_CPR3_MMSS_SHA256 = (
    "c799cd7cf4cc8c6af50a16e775a1d2ccd5bd85f004a43689fb566f3b99095294"
)
PINNED_CPR3_UTIL_SHA256 = (
    "8c2be0494cb5e23af8744b9b113d45b6302345f0ebf3973c671e792a95ef5c69"
)
EXPECTED_CHIP_ID = 0x05040001
EXPECTED_FUSE_BASE = 0x00784000
EXPECTED_FUSE_SIZE = 0x1000


class AuditError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise AuditError(message)


def parse_int(value, what: str) -> int:
    if isinstance(value, bool):
        raise AuditError(f"{what}: boolean is not an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise AuditError(f"{what}: invalid integer {value!r}") from exc
    raise AuditError(f"{what}: invalid integer type")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_token(text: str, token: str) -> dict:
    offset = text.find(token)
    if offset < 0:
        return {"present": False}
    return {"present": True, "line": text[:offset].count("\n") + 1}


def overlap(left_start: int, left_size: int, right_start: int, right_size: int) -> bool:
    return left_start < right_start + right_size and right_start < left_start + left_size


def audit_dtb_region_users(dtb_path: Path) -> dict:
    """List DTB nodes whose reg ranges overlap the CPR4 fuse page."""
    import board_inventory as board

    raw = dtb_path.read_bytes()
    fdt = board.parse_container(raw)[3]

    def cells_for(path: str, prop: str, default: int) -> int:
        node = fdt.nodes.get(path)
        if node is None or prop not in node:
            return default
        values = board.u32_values(node[prop], f"{path} {prop}")
        require(len(values) == 1 and values[0] <= 4,
                f"{path}: invalid {prop}")
        return values[0]

    users = []
    for path, node in fdt.nodes.items():
        if "reg" not in node:
            continue
        parent = path.rsplit("/", 1)[0] or "/"
        address_cells = cells_for(parent, "#address-cells", 2)
        size_cells = cells_for(parent, "#size-cells", 1)
        if size_cells == 0:
            continue
        stride = address_cells + size_cells
        values = board.u32_values(node["reg"], f"{path} reg")
        if stride == 0 or len(values) % stride != 0:
            continue
        names = []
        if "reg-names" in node:
            names = [part.decode("utf-8", errors="strict")
                     for part in node["reg-names"].split(b"\0") if part]
        for index in range(0, len(values), stride):
            address_words = values[index:index + address_cells]
            size_words = values[index + address_cells:index + stride]
            base = 0
            for word in address_words:
                base = (base << 32) | word
            size = 0
            for word in size_words:
                size = (size << 32) | word
            if size == 0 or not (base < EXPECTED_FUSE_BASE + EXPECTED_FUSE_SIZE and
                                 EXPECTED_FUSE_BASE < base + size):
                continue
            region = index // stride
            region_name = names[region] if region < len(names) else f"reg{region}"
            users.append({
                "path": path,
                "region": region_name,
                "base": f"0x{base:08x}",
                "size": size,
                "covers_entire_fuse_page": (
                    base <= EXPECTED_FUSE_BASE and
                    base + size >= EXPECTED_FUSE_BASE + EXPECTED_FUSE_SIZE),
                "within_fuse_page": (
                    base >= EXPECTED_FUSE_BASE and
                    base + size <= EXPECTED_FUSE_BASE + EXPECTED_FUSE_SIZE),
                "named_as_fuse_or_qfprom": (
                    "fuse" in region_name.lower() or
                    "qfprom" in region_name.lower() or
                    "cpr" in path.lower()),
                "compatible": [
                    part.decode("utf-8", errors="replace")
                    for part in node.get("compatible", b"").split(b"\0") if part
                ],
            })
    users.sort(key=lambda item: (item["path"], item["region"]))
    return {
        "selected_fdt_index": 3,
        "fuse_page": f"0x{EXPECTED_FUSE_BASE:08x}..0x{EXPECTED_FUSE_BASE + EXPECTED_FUSE_SIZE - 1:08x}",
        "overlapping_nodes": users,
        "shared_by_multiple_linux_subsystems": len(users) > 1,
        "named_fuse_or_qfprom_consumers": sum(
            1 for item in users if item["named_as_fuse_or_qfprom"]),
        "note": (
            "Multiple Linux DT consumers map the QFPROM fuse page.  Named "
            "fuse/qfprom consumers read fuse fields on the target; this is "
            "not a write owner or XNU runtime authorization."
        ),
    }


def audit_board(board_report: dict) -> dict:
    board = board_report.get("board", {})
    chip_id = parse_int(board.get("chip_id"), "board.chip_id")
    require(chip_id == EXPECTED_CHIP_ID, "board chip id is not 0x05040001")
    gfx_power = board.get("gfx_power", {})
    cpr4 = gfx_power.get("cpr4", {})
    fuse = cpr4.get("fuse_base", {})
    base = parse_int(fuse.get("base"), "cpr4.fuse_base.base")
    size = parse_int(fuse.get("size"), "cpr4.fuse_base.size")
    require(base == EXPECTED_FUSE_BASE, "cpr4 fuse base is not 0x00784000")
    require(size == EXPECTED_FUSE_SIZE, "cpr4 fuse size is not 0x1000")
    require(fuse.get("name") == "fuse_base", "cpr4 fuse region name is not fuse_base")

    conflicts = []
    for region in board.get("reserved_memory", []):
        start = parse_int(region.get("base"), "reserved_memory.base")
        length = parse_int(region.get("size"), "reserved_memory.size")
        if overlap(base, size, start, length):
            conflicts.append({
                "path": region.get("path"),
                "base": f"0x{start:x}",
                "size": length,
                "no_map": bool(region.get("no_map")),
            })
    require(not conflicts, "CPR4 fuse region overlaps a reserved-memory entry")
    return {
        "chip_id": f"0x{chip_id:08x}",
        "fuse_base": f"0x{base:08x}",
        "fuse_size": size,
        "fuse_end_exclusive": f"0x{base + size:08x}",
        "holder_path": cpr4.get("holder_path"),
        "reserved_memory_overlap": conflicts,
    }


def audit_lineage(mmss_text: str, util_text: str | None) -> dict:
    tokens = {
        "fusing_revision": "msm8998_cpr_fusing_rev_param",
        "limitation": "msm8998_cpr_limitation_param",
        "init_voltage": "msm8998_mmss_init_voltage_param",
        "offset_voltage": "msm8998_mmss_offset_voltage_param",
        "aging_init_quot_diff": "msm8998_mmss_aging_init_quot_diff_param",
        "force_highest": "msm8998_cpr_force_highest_corner_param",
        "offset_row65_56_59": "{65, 56, 59}",
        "offset_row65_52_55": "{65, 52, 55}",
        "offset_row65_48_51": "{65, 48, 51}",
        "offset_row65_44_47": "{65, 44, 47}",
        "aging_segment_65_60_63": "{65, 60, 63}",
        "aging_segment_66_0_3": "{66, 0, 3}",
    }
    found = {name: find_token(mmss_text, token) for name, token in tokens.items()}
    util_found = {}
    if util_text is not None:
        for name, token in {
            "map_fuse_base": "cpr3_map_fuse_base",
            "devm_ioremap": "devm_ioremap",
            "readq_relaxed": "readq_relaxed",
            "read_fuse_param": "cpr3_read_fuse_param",
        }.items():
            util_found[name] = find_token(util_text, token)
    mmss_sha = sha256_bytes(mmss_text.encode("utf-8"))
    util_sha = sha256_bytes(util_text.encode("utf-8")) if util_text is not None else None
    return {
        "commit": PINNED_LINEAGE_COMMIT,
        "cpr3_mmss_sha256": mmss_sha,
        "cpr3_util_sha256": util_sha,
        "expected_cpr3_mmss_sha256": PINNED_CPR3_MMSS_SHA256,
        "expected_cpr3_util_sha256": PINNED_CPR3_UTIL_SHA256,
        "mmss_hash_matches_pin": mmss_sha == PINNED_CPR3_MMSS_SHA256,
        "util_hash_matches_pin": (
            util_sha is None or util_sha == PINNED_CPR3_UTIL_SHA256
        ),
        "fields": found,
        "reader": util_found,
        "fields_verified": all(item["present"] for item in found.values()),
        "reader_verified": (
            bool(util_found) and all(item["present"] for item in util_found.values())
        ),
    }


def audit_hakios(text: str) -> dict:
    tokens = {
        "ml_io_map": "extern vm_offset_t ml_io_map(",
        "qfprom_block": 'static struct block qfprom = { "qfprom", 0x00780000, 0x7000 };',
        "corrected_offset": "#define QFPROM_CORRECTED        0x4000",
        "corrected_read": "QFPROM_CORRECTED + QFPROM_GPU_SPEED_BIN",
        "raw_read": "QFPROM_GPU_SPEED_BIN",
    }
    found = {name: find_token(text, token) for name, token in tokens.items()}
    return {
        "commit": PINNED_HAKIOS_COMMIT,
        "file": "drivers/gpu/hakios.adreno.c",
        "sha256": sha256_bytes(text.encode("utf-8")),
        "expected_sha256": PINNED_HAKIOS_ADRENO_SHA256,
        "hash_matches_pin": sha256_bytes(text.encode("utf-8")) == PINNED_HAKIOS_ADRENO_SHA256,
        "tokens": found,
        "tokens_verified": all(item["present"] for item in found.values()),
        "corrected_fuse_base": "0x00784000",
        "scope": "sibling sc7280/Adreno-642L working implementation under its hypervisor",
        "msm8998_permission_proof": False,
        "note": (
            "This is a useful mapping/read pattern, not 20G81 XPU/TZ or ownership proof."
        ),
    }


def audit_android_log(text: str | None) -> dict:
    if text is None:
        return {
            "present": False,
            "nonzero_gfx_offset_lines": None,
            "classification": "not-supplied",
            "accepted_as_hardware_value": False,
        }
    sequence = bool(
        re.search(r"cpr3_msm8996_mmss_read_fuse_data: gfx_corner: CPR fusing revision", text)
        and re.search(r"cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner:", text)
    )
    nonzero = len(re.findall(
        r"cpr3_msm8996_mmss_adjust_target_quotients: gfx_corner: "
        r"fuse_corner\[\d+\] offset=", text))
    if nonzero:
        classification = "nonzero-offset-log-lines-present"
    elif sequence:
        classification = "candidate-zero-from-log-absence"
    else:
        classification = "no-gfx-cpr-sequence"
    return {
        "present": True,
        "gfx_cpr_sequence_present": sequence,
        "nonzero_gfx_offset_lines": nonzero,
        "classification": classification,
        "accepted_as_hardware_value": False,
        "note": (
            "The driver logs offset lines only for nonzero values; absence is a "
            "candidate-zero cross-check, not a fuse read or permission proof."
        ),
    }


def build_report(board_report: dict, lineage_mmss_text: str | None = None,
                 lineage_util_text: str | None = None,
                 hakios_text: str | None = None,
                 android_text: str | None = None,
                 dtb_path: Path | None = None) -> dict:
    board_facts = audit_board(board_report)
    lineage_facts = None
    if lineage_mmss_text is not None:
        lineage_facts = audit_lineage(lineage_mmss_text, lineage_util_text)
        require(lineage_facts["mmss_hash_matches_pin"],
                "Lineage cpr3-mmss-regulator.c does not match the pinned commit")
        require(lineage_facts["fields_verified"], "Lineage CPR4 field layout not fully matched")
        if lineage_util_text is not None:
            require(lineage_facts["util_hash_matches_pin"],
                    "Lineage cpr3-util.c does not match the pinned commit")
            require(lineage_facts["reader_verified"], "Lineage CPR4 reader path not fully matched")
    hakios_facts = None
    if hakios_text is not None:
        hakios_facts = audit_hakios(hakios_text)
        require(hakios_facts["hash_matches_pin"],
                "Hakios adreno source does not match the pinned file hash")
        require(hakios_facts["tokens_verified"], "Hakios QFPROM reference tokens not fully matched")
    android_facts = audit_android_log(android_text)
    dtb_users = audit_dtb_region_users(dtb_path) if dtb_path is not None else None
    blockers = [
        "msm8998-xnu-qfprom-mapping-attributes-unverified",
        "msm8998-el1-xpu-tz-read-permission-unverified",
        "msm8998-single-owner-and-race-freedom-unverified",
        "no-masked-five-row-capture-from-20g81-hardware",
    ]
    return {
        "schema": 1,
        "board": board_facts,
        "dtb_region_users": dtb_users,
        "lineage_reference": lineage_facts,
        "hakios_reference": hakios_facts,
        "android_log_cross_check": android_facts,
        "qualification": {
            "hardware_read_allowed": False,
            "blockers": blockers,
            "required_before_a_probe": [
                "prove exact 0x00784000..0x00784fff mapping attributes for XNU",
                "prove EL1/XPU/TZ read permission and no read side effect",
                "prove one exclusive owner and no concurrent reader for the named rows",
                "capture only rows 39, 41, 65, 66 and 100 through cpr4_fuse_capture.py; never dump raw rows into git",
            ],
            "default_off_probe_implemented": True,
            "probe_execution_authorized": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-evidence", required=True, type=Path)
    parser.add_argument("--lineage-dir", type=Path)
    parser.add_argument("--hakios-adreno", type=Path)
    parser.add_argument("--android-log", type=Path)
    parser.add_argument("--dtb", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    board_report = json.loads(args.board_evidence.read_text(encoding="utf-8"))
    mmss = util = hakios = android = None
    if args.lineage_dir:
        root = args.lineage_dir / "drivers" / "regulator"
        mmss = (root / "cpr3-mmss-regulator.c").read_text(encoding="utf-8")
        util = (root / "cpr3-util.c").read_text(encoding="utf-8")
    if args.hakios_adreno:
        hakios = args.hakios_adreno.read_text(encoding="utf-8")
    if args.android_log:
        android = args.android_log.read_text(encoding="utf-8", errors="replace")
    report = build_report(board_report, mmss, util, hakios, android, args.dtb)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        "PASS: audit only; hardware_read_allowed=false blockers="
        f"{len(report['qualification']['blockers'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
