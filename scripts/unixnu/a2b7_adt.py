"""Strict replay of the GPU-A2b.7 ADT and boot-argument gate.

The normal payload ADT contains no hardware DTS nodes.  A2b.7 therefore needs
one non-driver-matching /chosen resource node derived and validated from the
pinned PVT1 vendor DTB.  This module verifies that description and replays the
same checks the kernel adapter performs before it may map the fuse page.
"""
from __future__ import annotations

import struct

RESOURCE_NODE_NAME = "unixnu-gpu-qfprom-a2b7"
RESOURCE_NODE_PATH = "chosen/" + RESOURCE_NODE_NAME
BOARD_ID = "oneplus,cheeseburger"
SOC_COMPATIBLE = "qcom,msm8998"
SOURCE_PATH = "/soc/cpr4-ctrl@5061000"
SOURCE_COMPATIBLE = "qcom,cpr4-msm8998-v2-mmss-regulator"
FUSE_BASE = 0x00784000
FUSE_SIZE = 0x00001000
FUSE_ROWS = (39, 41, 65, 66, 100)
FUSE_ROW_OFFSETS = tuple(row * 8 for row in FUSE_ROWS)
VENDOR_DTB_SHA256 = "29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1"

REQUIRED_NODE_PROPERTIES = (
    "unixnu,schema",
    "unixnu,board-id",
    "unixnu,source-path",
    "unixnu,source-compatible",
    "unixnu,fuse-base",
    "unixnu,fuse-size",
    "unixnu,fuse-rows",
    "unixnu,dtb-sha256",
)
FORBIDDEN_DRIVER_PROPERTIES = ("compatible", "device_type")
REQUIRED_ARGS = (
    "cufsroot=1",
    "offline-scaler-cpu=1",
    "cb-gpu-a2b7=1",
    "sheng-data-persist=2",
)
FORBIDDEN_PROBE_TOKENS = (
    "cb-gpu-a1=1",
    "cb-gpu-a2a=1",
    "cb-gpu-a2a1=1",
    "cb-gpu-a2a2=1",
    "cb-gpu-a2a3=1",
    "cb-gpu-a2b=1",
    "cb-gpu-a2b3=1",
    "cb-gpu-a2b4=1",
)


class GateError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise GateError(message)


def validate_resource_spec(spec: dict) -> dict:
    require(isinstance(spec, dict), "resource specification must be an object")
    require(spec.get("schema") == 1, "resource schema must be 1")
    require(spec.get("node_name") == RESOURCE_NODE_NAME, "resource node name mismatch")
    require(spec.get("board_id") == BOARD_ID, "resource board id mismatch")
    require(spec.get("source_path") == SOURCE_PATH, "resource source path mismatch")
    require(spec.get("source_compatible") == SOURCE_COMPATIBLE,
            "resource source compatible mismatch")
    require(spec.get("fuse_base") == FUSE_BASE, "resource fuse base mismatch")
    require(spec.get("fuse_size") == FUSE_SIZE, "resource fuse size mismatch")
    require(spec.get("rows") == list(FUSE_ROWS), "resource rows mismatch")
    require(spec.get("row_offsets") == list(FUSE_ROW_OFFSETS),
            "resource row offsets mismatch")
    require(spec.get("dtb_sha256") == VENDOR_DTB_SHA256,
            "resource vendor DTB SHA-256 mismatch")
    return spec


def _parse_node(data: bytes, at: int = 0) -> tuple[dict, int]:
    if at + 8 > len(data):
        raise GateError("truncated ADT node")
    property_count, child_count = struct.unpack_from("<II", data, at)
    at += 8
    properties = {}
    for _ in range(property_count):
        if at + 36 > len(data):
            raise GateError("truncated ADT property")
        raw_name, size = struct.unpack_from("<32sI", data, at)
        at += 36
        name = raw_name.split(b"\0", 1)[0].decode("ascii")
        if not name or name in properties:
            raise GateError(f"invalid or duplicate ADT property {name!r}")
        if at + size > len(data):
            raise GateError(f"truncated ADT property {name}")
        properties[name] = data[at:at + size]
        at += (size + 3) & ~3
    children = {}
    for _ in range(child_count):
        child, at = _parse_node(data, at)
        raw_name = child["properties"].get("name")
        if raw_name is None or not raw_name.endswith(b"\0"):
            raise GateError("ADT child has no NUL-terminated name")
        child_name = raw_name[:-1].decode("ascii")
        if not child_name or child_name in children:
            raise GateError(f"duplicate or invalid ADT child {child_name!r}")
        children[child_name] = child
    return {"properties": properties, "children": children}, at


def parse_adt_strict(data: bytes) -> dict:
    try:
        root, end = _parse_node(data, 0)
    except (UnicodeDecodeError, struct.error) as exc:
        raise GateError(f"invalid ADT: {exc}") from exc
    if end != len(data):
        raise GateError(f"ADT has {len(data) - end} trailing bytes")
    return root


def _cstring(raw: bytes, expected: str) -> bool:
    return raw == expected.encode("ascii") + b"\0"


def _nul_list_has(raw: bytes, expected: str) -> bool:
    if not raw:
        return False
    parts = raw.split(b"\0")
    if parts[-1] != b"":
        return False
    return expected.encode("ascii") in parts[:-1]


def _u32(raw: bytes | None) -> int | None:
    if raw is None or len(raw) != 4:
        return None
    return struct.unpack("<I", raw)[0]


def _log_policy_ok(root: dict) -> bool:
    chosen = root.get("children", {}).get("chosen", {})
    node = chosen.get("children", {}).get("unixnu-log")
    if node is None:
        return False
    props = node.get("properties", {})
    return (_u32(props.get("debug")) == 1 and
            _u32(props.get("sinks")) == 2 and
            _u32(props.get("serial")) == 1)


def verify_adt_gate(adt: bytes, resource_spec: dict) -> dict:
    spec = validate_resource_spec(resource_spec)
    blockers = []
    try:
        root = parse_adt_strict(adt)
    except GateError as exc:
        return {"ok": False, "blockers": [str(exc)], "node_present": False}

    if not _cstring(root["properties"].get("unixnu,board-id", b""), BOARD_ID):
        blockers.append("root-board-id-mismatch")
    compatible = root["properties"].get("compatible", b"")
    if not (_nul_list_has(compatible, BOARD_ID) and
            _nul_list_has(compatible, SOC_COMPATIBLE)):
        blockers.append("root-compatible-mismatch")
    if not _log_policy_ok(root):
        blockers.append("log-policy-mismatch")

    chosen = root.get("children", {}).get("chosen", {})
    node = chosen.get("children", {}).get(RESOURCE_NODE_NAME)
    if node is None:
        blockers.append("missing-resource-node")
        return {
            "ok": False,
            "blockers": blockers,
            "node_present": False,
            "node_path": "/chosen/" + RESOURCE_NODE_NAME,
        }

    props = node.get("properties", {})
    if not _cstring(props.get("name", b""), RESOURCE_NODE_NAME):
        blockers.append("resource-node-name-mismatch")
    for forbidden in FORBIDDEN_DRIVER_PROPERTIES:
        if forbidden in props:
            blockers.append(f"driver-match-property-{forbidden}")
    missing = [name for name in REQUIRED_NODE_PROPERTIES if name not in props]
    if missing:
        blockers.append("missing-resource-properties:" + ",".join(missing))

    if _u32(props.get("unixnu,schema")) != 1:
        blockers.append("resource-schema-mismatch")
    if not _cstring(props.get("unixnu,board-id", b""), spec["board_id"]):
        blockers.append("resource-board-id-mismatch")
    if not _cstring(props.get("unixnu,source-path", b""), spec["source_path"]):
        blockers.append("resource-source-path-mismatch")
    if not _cstring(props.get("unixnu,source-compatible", b""),
                    spec["source_compatible"]):
        blockers.append("resource-source-compatible-mismatch")
    if _u32(props.get("unixnu,fuse-base")) != spec["fuse_base"]:
        blockers.append("resource-fuse-base-mismatch")
    if _u32(props.get("unixnu,fuse-size")) != spec["fuse_size"]:
        blockers.append("resource-fuse-size-mismatch")
    expected_rows = b"".join(struct.pack("<I", row) for row in FUSE_ROWS)
    if props.get("unixnu,fuse-rows") != expected_rows:
        blockers.append("resource-rows-mismatch")
    if props.get("unixnu,dtb-sha256") != bytes.fromhex(VENDOR_DTB_SHA256):
        blockers.append("resource-dtb-digest-mismatch")

    return {
        "ok": not blockers,
        "blockers": blockers,
        "node_present": True,
        "node_path": "/chosen/" + RESOURCE_NODE_NAME,
        "driver_match_properties_present": [
            name for name in FORBIDDEN_DRIVER_PROPERTIES if name in props
        ],
        "log_policy_ok": _log_policy_ok(root),
    }


def verify_command_line(config: dict) -> dict:
    blockers = []
    entries = [item for item in config.get("entry", [])
               if isinstance(item, dict) and item.get("id") == "xnu"]
    if len(entries) != 1:
        blockers.append(f"xnu-entry-count-{len(entries)}")
        args = []
    else:
        args = entries[0].get("args", "").split()
    for token in REQUIRED_ARGS:
        if args.count(token) != 1:
            blockers.append(f"required-arg-{token}")
    if any(token == "w1" or token.startswith("w1=") for token in args):
        blockers.append("w1-present")
    for token in FORBIDDEN_PROBE_TOKENS:
        if token in args:
            blockers.append(f"conflicting-probe-{token}")
    if args.count("cb-gpu-a2b7=1") != 1:
        blockers.append("a2b7-arg-count")
    return {
        "ok": not blockers,
        "blockers": blockers,
        "arg_count": len(args),
        "a2b7_arg_count": args.count("cb-gpu-a2b7=1"),
        "has_cufsroot": "cufsroot=1" in args,
        "has_cpu_scaler": "offline-scaler-cpu=1" in args,
        "has_persistent_data": "sheng-data-persist=2" in args,
    }
