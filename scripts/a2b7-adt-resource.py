#!/usr/bin/env python3
"""Derive, inject and verify the minimal A2b.7 QFPROM ADT resource node.

The normal payload ADT intentionally contains no hardware DTS nodes.  This
helper derives one small /chosen/unixnu-gpu-qfprom-a2b7 description from the
pinned PVT1 vendor DTB, validates board/compatible/base/size, and can inject it
into a temporary board.toml for an experimental payload build.  The injected
node has no compatible/device_type property and cannot trigger driver matching.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tools" / "a540"))

from unixnu.a2b7_adt import (  # noqa: E402
    BOARD_ID,
    FUSE_BASE,
    FUSE_ROWS,
    FUSE_ROW_OFFSETS,
    FUSE_SIZE,
    RESOURCE_NODE_NAME,
    SOURCE_COMPATIBLE,
    SOURCE_PATH,
    VENDOR_DTB_SHA256,
    GateError,
    validate_resource_spec,
    verify_adt_gate,
)

TARGET_MANIFEST = ROOT / "tools" / "a540" / "target_20g81.json"
BEGIN_MARKER = "# BEGIN A2B7 TEMP ADT RESOURCE"
END_MARKER = "# END A2B7 TEMP ADT RESOURCE"


def require(ok: bool, message: str) -> None:
    if not ok:
        raise GateError(message)


def derive_from_dtb(dtb_path: Path) -> dict:
    import board_inventory as board

    raw = dtb_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == VENDOR_DTB_SHA256,
            f"vendor DTB SHA-256 mismatch: {digest}")
    target = json.loads(TARGET_MANIFEST.read_text(encoding="utf-8"))
    expected_board = target["board"]["dtb"]["board_id"]
    fdts = board.parse_container(raw, int(target["board"]["dtb"]["fdt_count"]))
    selected = board.select_board(fdts, expected_board)
    require(selected.offset == int(target["board"]["dtb"]["pvt1_offset"]) and
            selected.total == int(target["board"]["dtb"]["pvt1_bytes"]),
            "selected board FDT is not the pinned PVT1 image")

    kgsl = selected.nodes.get("/soc/qcom,kgsl-3d0@5000000")
    require(kgsl is not None, "PVT1 kgsl-3d0 node is missing")
    chip = board.u32_values(kgsl.get("qcom,chipid"), "kgsl qcom,chipid")
    require(chip == [int(target["board"]["expected"]["chip_id"], 16)],
            "PVT1 chip id is not 0x05040001")

    cpr_nodes = [(path, node) for path, node in selected.nodes.items()
                 if path == SOURCE_PATH]
    require(len(cpr_nodes) == 1, "PVT1 CPR4 node is missing or ambiguous")
    cpr_path, cpr = cpr_nodes[0]
    compatibles = board._text_list(cpr.get("compatible"), f"{cpr_path} compatible")
    require(compatibles == [SOURCE_COMPATIBLE],
            f"unexpected CPR4 compatible list: {compatibles}")
    ctrl = board._text_list(cpr.get("qcom,cpr-ctrl-name"),
                            f"{cpr_path} qcom,cpr-ctrl-name")
    require(ctrl == ["gfx"], f"unexpected CPR4 ctrl name: {ctrl}")

    regions = board._regions(cpr, cpr_path)
    fuse_regions = [item for item in regions if item["name"] == "fuse_base"]
    require(len(fuse_regions) == 1, "CPR4 fuse_base region is missing or ambiguous")
    fuse = fuse_regions[0]
    require(int(fuse["base"], 0) == FUSE_BASE,
            f"CPR4 fuse_base differs: {fuse['base']}")
    require(fuse["size"] == FUSE_SIZE,
            f"CPR4 fuse_base size differs: {fuse['size']}")

    spec = {
        "schema": 1,
        "node_name": RESOURCE_NODE_NAME,
        "board_id": BOARD_ID,
        "source_path": SOURCE_PATH,
        "source_compatible": SOURCE_COMPATIBLE,
        "fuse_base": FUSE_BASE,
        "fuse_size": FUSE_SIZE,
        "rows": list(FUSE_ROWS),
        "row_offsets": list(FUSE_ROW_OFFSETS),
        "dtb_sha256": digest,
        "vendor_board_id": expected_board,
        "chip_id": f"0x{chip[0]:08x}",
    }
    return validate_resource_spec(spec)


def render_toml(spec: dict) -> str:
    validate_resource_spec(spec)
    rows_hex = b"".join(
        int(row).to_bytes(4, "little") for row in spec["rows"]
    ).hex()
    return f"""
{BEGIN_MARKER}
[adt.chosen.{RESOURCE_NODE_NAME}.u32]
"unixnu,schema" = 1
"unixnu,fuse-base" = 0x{spec["fuse_base"]:08x}
"unixnu,fuse-size" = 0x{spec["fuse_size"]:08x}

[adt.chosen.{RESOURCE_NODE_NAME}.string]
"unixnu,board-id" = "{spec["board_id"]}"
"unixnu,source-path" = "{spec["source_path"]}"
"unixnu,source-compatible" = "{spec["source_compatible"]}"

[adt.chosen.{RESOURCE_NODE_NAME}.bytes]
"unixnu,fuse-rows" = "{rows_hex}"
"unixnu,dtb-sha256" = "{spec["dtb_sha256"]}"
{END_MARKER}
"""


def inject_into_board(board_path: Path, spec: dict) -> None:
    text = board_path.read_text(encoding="utf-8")
    require(BEGIN_MARKER not in text,
            "board.toml already contains an A2b.7 resource injection")
    text = text.rstrip("\n") + "\n" + render_toml(spec)
    board_path.write_text(text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    derive = sub.add_parser("derive")
    derive.add_argument("--dtb", required=True, type=Path)
    derive.add_argument("--output", required=True, type=Path)

    inject = sub.add_parser("inject")
    inject.add_argument("--resource", required=True, type=Path)
    inject.add_argument("--board-toml", required=True, type=Path)

    verify = sub.add_parser("verify-adt")
    verify.add_argument("--adt", required=True, type=Path)
    verify.add_argument("--resource", required=True, type=Path)
    verify.add_argument("--output", type=Path)

    args = parser.parse_args()
    if args.command == "derive":
        spec = derive_from_dtb(args.dtb)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print(f"PASS: derived {RESOURCE_NODE_NAME} from {args.dtb.name}")
        return 0
    if args.command == "inject":
        spec = json.loads(args.resource.read_text(encoding="utf-8"))
        inject_into_board(args.board_toml, spec)
        print(f"PASS: injected temporary {RESOURCE_NODE_NAME} into board.toml")
        return 0
    if args.command == "verify-adt":
        spec = json.loads(args.resource.read_text(encoding="utf-8"))
        result = verify_adt_gate(args.adt.read_bytes(), spec)
        text = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        print(text, end="")
        return 0 if result["ok"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
