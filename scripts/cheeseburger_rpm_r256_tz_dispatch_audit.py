#!/usr/bin/env python3
"""R2.56 offline audit of TZ dispatch entries for the HYP RPM-online IDs.

The HYP candidate path from R2.55 calls SCM IDs 0x02000310 and 0x0200030f.
This tool locates the corresponding TZ dispatch-table records and records the
exact handler addresses and first instructions.  It is static evidence only;
it does not prove SMC delivery, execution, or RPM-ownership transfer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = REPO_ROOT.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import cheeseburger_rpm_r254_owner_audit as r254  # noqa: E402
import cheeseburger_rpm_r255_hyp_path_audit as r255  # noqa: E402

DEFAULT_ARTIFACTS = Path("img/a7-boot-handoff-20261228/extracted-boot")
DEFAULT_HEADER = Path("img/a7-boot-handoff-20261228/scm_sip_interface.h")
DEFAULT_OUTPUT = REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r256-tz-dispatch-audit-20261231.json"
EXPECTED_TZ_SHA256 = "66fdf707d973621c6710b9e6b7e579dbfca4e8f966c4cc334ceff4f92c827335"

TZ_DISPATCH_START = 0x1C0F8260
TZ_DISPATCH_END = 0x1C0F8E30
TZ_DISPATCH_STRIDE = 0x18
TZ_DISPATCH_COUNT = 126

TZ_DUMP_RPM_ONLINE_ID = 0x0200030F
TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID = 0x02000310
HYP_XPU_PROTECT_ID = 0x32000105


def hx(value: int) -> str:
    return f"0x{value:x}"


def _table_pointer_copies(image: r254.ELFImage) -> list[dict[str, Any]]:
    pattern = struct.pack("<QQ", TZ_DISPATCH_START, TZ_DISPATCH_END)
    return [
        {"va": hx(hit["va"]), "file_offset": hx(hit["file_offset"])}
        for hit in image.find_pattern(pattern, alignment=8)
    ]


def _decode_table(image: r254.ELFImage) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    executable = list(image.loaded_segments(executable_only=True))
    for index in range(TZ_DISPATCH_COUNT):
        va = TZ_DISPATCH_START + index * TZ_DISPATCH_STRIDE
        words = struct.unpack("<6I", image.read(va, TZ_DISPATCH_STRIDE))
        reserved, smc_id, param_word, flags_word, handler_lo, handler_hi = words
        handler = handler_lo | (handler_hi << 32)
        in_exec = any(seg.p_vaddr <= handler < seg.va_end for seg in executable)
        entries.append({
            "index": index,
            "va": hx(va),
            "reserved_or_tag": hx(reserved),
            "smc_id": hx(smc_id),
            "param_word": hx(param_word),
            "flags_word": hx(flags_word),
            "handler": hx(handler),
            "handler_hi": hx(handler_hi),
            "handler_in_executable": in_exec,
        })
    by_id: dict[int, list[dict[str, Any]]] = {}
    for entry in entries:
        by_id.setdefault(int(entry["smc_id"], 16), []).append(entry)
    return {"entries": entries, "by_id": by_id}


def _handler_info(image: r254.ELFImage, entry: dict[str, Any], count: int = 12) -> dict[str, Any]:
    handler = int(entry["handler"], 16)
    try:
        words = [image.u32(handler + i * 4) for i in range(count)]
        decoded = [r255.decode_instruction(word, handler + i * 4)
                   for i, word in enumerate(words)]
    except ValueError:
        return {"handler": hx(handler), "readable": False}
    single_ret = bool(words and words[0] == 0xD65F03C0)
    # A handler is considered non-trivial here only when the first instruction
    # is not a bare RET.  Some valid pre-index STP encodings are intentionally
    # left to the raw word list rather than the minimal decoder.
    non_trivial_entry = bool(words and words[0] != 0xD65F03C0)
    shown = 1 if single_ret else len(words)
    return {
        "handler": hx(handler),
        "readable": True,
        "first_instructions": [
            {"va": hx(handler + i * 4), "word": hx(word), "decoded": dec}
            for i, (word, dec) in enumerate(zip(words[:shown], decoded[:shown]))
        ],
        "entry_is_single_ret": single_ret,
        "entry_is_non_trivial": non_trivial_entry,
    }


def audit_workspace(root: Path, artifacts_rel: Path | str = DEFAULT_ARTIFACTS,
                    header_rel: Path | str = DEFAULT_HEADER) -> dict[str, Any]:
    root = root.resolve()
    apath = Path(artifacts_rel)
    artifacts_dir = apath if apath.is_absolute() else root / apath
    hpath = Path(header_rel)
    header_path = hpath if hpath.is_absolute() else root / hpath
    tz_path = artifacts_dir / "tz.mbn"
    if not tz_path.is_file():
        raise FileNotFoundError(f"missing {tz_path}")
    if not header_path.is_file():
        raise FileNotFoundError(f"missing {header_path}")
    raw = tz_path.read_bytes()
    image = r254.ELFImage(raw, "tz.mbn", EXPECTED_TZ_SHA256)
    header = r255.parse_header_ids(header_path)
    table = _decode_table(image)
    point_copies = _table_pointer_copies(image)

    target_entries = {}
    for name, smc_id in (
        ("TZ_DUMP_RPM_ONLINE_ID", TZ_DUMP_RPM_ONLINE_ID),
        ("TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID", TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID),
        ("HYP_XPU_PROTECT_ID", HYP_XPU_PROTECT_ID),
    ):
        matches = table["by_id"].get(smc_id, [])
        target_entries[name] = matches[0] if len(matches) == 1 else None

    rpm_handler = _handler_info(image, target_entries["TZ_DUMP_RPM_ONLINE_ID"]) if target_entries["TZ_DUMP_RPM_ONLINE_ID"] else None
    sec_handler = _handler_info(image, target_entries["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"]) if target_entries["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"] else None
    xpu_handler = _handler_info(image, target_entries["HYP_XPU_PROTECT_ID"]) if target_entries["HYP_XPU_PROTECT_ID"] else None

    checks = {
        "artifact_hash_ok": image.hash_ok,
        "header_ids_match": all(header["checks"].values()),
        "pointer_pair_copies_present": len(point_copies) >= 2,
        "table_count_exact": (TZ_DISPATCH_END - TZ_DISPATCH_START) % TZ_DISPATCH_STRIDE == 0 and
            (TZ_DISPATCH_END - TZ_DISPATCH_START) // TZ_DISPATCH_STRIDE == TZ_DISPATCH_COUNT,
        "all_handlers_in_executable_segments": all(e["handler_in_executable"] for e in table["entries"]),
        "rpm_online_record_unique": target_entries["TZ_DUMP_RPM_ONLINE_ID"] is not None,
        "security_dump_record_unique": target_entries["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"] is not None,
        "xpu_protect_record_unique": target_entries["HYP_XPU_PROTECT_ID"] is not None,
        "rpm_online_handler_is_single_ret": bool(rpm_handler and rpm_handler.get("entry_is_single_ret")),
        "security_dump_handler_is_non_trivial": bool(sec_handler and sec_handler.get("entry_is_non_trivial")),
        "xpu_protect_handler_is_non_trivial": bool(xpu_handler and xpu_handler.get("entry_is_non_trivial")),
    }

    return {
        "schema": "cheeseburger-rpm-r256-tz-dispatch-audit-v1",
        "scope": "offline_static_firmware_only",
        "artifact": {"name": "tz.mbn", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": EXPECTED_TZ_SHA256},
        "header": header,
        "dispatch_table": {
            "start_va": hx(TZ_DISPATCH_START),
            "end_va": hx(TZ_DISPATCH_END),
            "size_bytes": TZ_DISPATCH_END - TZ_DISPATCH_START,
            "stride_bytes": TZ_DISPATCH_STRIDE,
            "entry_count": TZ_DISPATCH_COUNT,
            "pointer_pair_copies": point_copies,
            "target_records": target_entries,
        },
        "handlers": {
            "TZ_DUMP_RPM_ONLINE_ID": rpm_handler,
            "TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID": sec_handler,
            "HYP_XPU_PROTECT_ID": xpu_handler,
        },
        "checks": checks,
        "verdict": {
            "tz_dispatch_table_maps_0x0200030f": target_entries["TZ_DUMP_RPM_ONLINE_ID"] is not None,
            "tz_dispatch_table_maps_0x02000310": target_entries["TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID"] is not None,
            "tz_dispatch_table_maps_0x32000105": target_entries["HYP_XPU_PROTECT_ID"] is not None,
            "rpm_online_handler_is_single_ret": bool(rpm_handler and rpm_handler.get("entry_is_single_ret")),
            "rpm_online_handler_effect_proven": False,
            "runtime_execution_proven": False,
            "xnu_handoff_proven": False,
            "predecessor_exit_proven": False,
            "ap_fifo_global_exclusion_proven": False,
            "same_boot_evidence_generated": False,
            "r3_authorized": False,
            "production_enabled": False,
            "scope_note": "TZ has a dispatch record for 0x0200030f, but its handler address is a single RET in this image. The security-permission and XPU-protect IDs map to non-trivial handlers. The dispatcher ABI and whether the RET means success/no-op, an intentional stub, or anything else are not proven; no runtime sequence is implied.",
        },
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
        print(f"R2.56 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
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
