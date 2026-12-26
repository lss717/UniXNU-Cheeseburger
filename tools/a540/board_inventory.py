#!/usr/bin/env python3
"""Static inventory of the OnePlus 5 PVT1 GPU resources.

Reads the pinned vendor DTB container only.  It does not access MMIO, RPM,
SMMU, firmware or the device.  The report is an input to later bring-up, not a
permission to touch hardware.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "tools/a540/target_20g81.json"
FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE, FDT_END_NODE, FDT_PROP, FDT_NOP, FDT_END = 1, 2, 3, 4, 9


class BoardInventoryError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BoardInventoryError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Fdt:
    index: int
    offset: int
    total: int
    nodes: dict[str, dict[str, bytes]]


def _c_string(blob: bytes, offset: int, what: str) -> tuple[str, int]:
    require(0 <= offset < len(blob), f"{what}: string offset outside block")
    end = blob.find(b"\0", offset)
    require(end >= 0, f"{what}: unterminated string")
    try:
        return blob[offset:end].decode("utf-8"), end + 1
    except UnicodeDecodeError as error:
        raise BoardInventoryError(f"{what}: invalid UTF-8 node name") from error


def parse_fdt(raw: bytes, start: int, index: int) -> Fdt:
    require(start >= 0 and start + 40 <= len(raw), f"FDT #{index}: truncated header")
    header = struct.unpack_from(">10I", raw, start)
    magic, total, off_struct, off_strings, off_rsvmap, version, last_version, _, size_strings, size_struct = header
    require(magic == FDT_MAGIC, f"FDT #{index}: bad magic at 0x{start:x}")
    require(version >= 16 and last_version <= 17, f"FDT #{index}: unsupported FDT version {version}/{last_version}")
    require(total >= 40 and start + total <= len(raw), f"FDT #{index}: total size 0x{total:x} is outside input")
    require(off_struct >= 40 and size_struct > 0 and off_struct + size_struct <= total,
            f"FDT #{index}: structure block outside FDT")
    require(off_strings >= 40 and size_strings > 0 and off_strings + size_strings <= total,
            f"FDT #{index}: strings block outside FDT")
    require(off_rsvmap >= 40 and off_rsvmap < total, f"FDT #{index}: memory reserve map outside FDT")
    struct_block = raw[start + off_struct:start + off_struct + size_struct]
    strings = raw[start + off_strings:start + off_strings + size_strings]
    nodes: dict[str, dict[str, bytes]] = {}
    stack: list[str] = []
    cursor = 0
    while cursor < len(struct_block):
        require(cursor + 4 <= len(struct_block), f"FDT #{index}: truncated structure token")
        token, = struct.unpack_from(">I", struct_block, cursor)
        cursor += 4
        if token == FDT_BEGIN_NODE:
            name, after = _c_string(struct_block, cursor, f"FDT #{index} node")
            cursor = (after + 3) & ~3
            require(cursor <= len(struct_block), f"FDT #{index}: node name padding outside block")
            stack.append(name)
            path = "/" + "/".join(part for part in stack if part)
            require(path not in nodes, f"FDT #{index}: duplicate node path {path}")
            nodes[path] = {}
        elif token == FDT_END_NODE:
            require(stack, f"FDT #{index}: END_NODE without open node")
            stack.pop()
        elif token == FDT_PROP:
            require(stack, f"FDT #{index}: property outside node")
            require(cursor + 8 <= len(struct_block), f"FDT #{index}: truncated property header")
            length, name_offset = struct.unpack_from(">II", struct_block, cursor)
            cursor += 8
            require(cursor + length <= len(struct_block), f"FDT #{index}: property value crosses block")
            name, _ = _c_string(strings, name_offset, f"FDT #{index} property name")
            path = "/" + "/".join(part for part in stack if part)
            require(name not in nodes[path], f"FDT #{index}: duplicate property {path}:{name}")
            nodes[path][name] = struct_block[cursor:cursor + length]
            cursor = (cursor + length + 3) & ~3
            require(cursor <= len(struct_block), f"FDT #{index}: property padding outside block")
        elif token == FDT_NOP:
            continue
        elif token == FDT_END:
            require(not stack, f"FDT #{index}: FDT_END before all nodes closed")
            break
        else:
            raise BoardInventoryError(f"FDT #{index}: unknown token 0x{token:x}")
    require(not stack, f"FDT #{index}: unclosed node at end")
    require("/" in nodes, f"FDT #{index}: missing root node")
    return Fdt(index, start, total, nodes)


def parse_container(raw: bytes, expected_count: int = 20) -> list[Fdt]:
    fdts: list[Fdt] = []
    cursor = 0
    while cursor < len(raw):
        require(cursor + 4 <= len(raw) and struct.unpack_from(">I", raw, cursor)[0] == FDT_MAGIC,
                f"container: missing FDT magic at offset 0x{cursor:x}")
        fdt = parse_fdt(raw, cursor, len(fdts))
        fdts.append(fdt)
        cursor += fdt.total
    require(cursor == len(raw), "container: trailing bytes after last FDT")
    require(len(fdts) == expected_count, f"container: found {len(fdts)} FDTs, expected {expected_count}")
    return fdts


def u32_values(blob: bytes | None, what: str) -> list[int]:
    require(blob is not None and len(blob) % 4 == 0, f"{what}: expected big-endian u32 cells")
    return list(struct.unpack(">" + "I" * (len(blob) // 4), blob))


def u64_pairs(blob: bytes | None, what: str) -> list[tuple[int, int]]:
    require(blob is not None and len(blob) % 16 == 0, f"{what}: expected big-endian address/size pairs")
    values = struct.unpack(">" + "Q" * (len(blob) // 8), blob)
    return list(zip(values[0::2], values[1::2]))


def strings(blob: bytes | None, what: str) -> list[str]:
    require(blob is not None and len(blob) % 1 == 0, f"{what}: missing string list")
    values = [part.decode("utf-8", "strict") for part in blob.rstrip(b"\0").split(b"\0") if part]
    require(bool(values), f"{what}: empty string list")
    return values


def hex_value(value: int) -> str:
    return f"0x{value:x}"


def select_board(fdts: Iterable[Fdt], expected: list[int]) -> Fdt:
    matches: list[Fdt] = []
    for fdt in fdts:
        raw = fdt.nodes["/"].get("qcom,board-id")
        if raw is not None:
            try:
                values = u32_values(raw, f"FDT #{fdt.index} qcom,board-id")
            except BoardInventoryError:
                continue
            if values == expected:
                matches.append(fdt)
    require(len(matches) == 1, f"board selector: expected one FDT with qcom,board-id {expected}, found {len(matches)}")
    return matches[0]


def _node(fdt: Fdt, suffix: str) -> tuple[str, dict[str, bytes]]:
    matches = [(path, props) for path, props in fdt.nodes.items() if path == suffix or path.endswith(suffix)]
    require(len(matches) == 1, f"board selector: expected one node ending {suffix!r}, found {len(matches)}")
    return matches[0]


def _regions(props: dict[str, bytes], path: str, *, cells: int = 1) -> list[dict[str, Any]]:
    raw = props.get("reg")
    if raw is None:
        return []
    names = strings(props.get("reg-names"), path + " reg-names") if "reg-names" in props else []
    if cells == 1:
        regs = u32_values(raw, path + " reg")
        require(len(regs) % 2 == 0, f"{path}: reg is not 1-cell address/size pairs")
        pairs = list(zip(regs[0::2], regs[1::2]))
    else:
        pairs = u64_pairs(raw, path + " reg")
    result = []
    for index, (base, size) in enumerate(pairs):
        result.append({"name": names[index] if index < len(names) else f"reg{index}", "base": hex_value(base), "size": size})
    return result


def _phandles(fdt: Fdt) -> dict[int, tuple[str, dict[str, bytes]]]:
    result: dict[int, tuple[str, dict[str, bytes]]] = {}
    for path, props in fdt.nodes.items():
        raw = props.get("phandle", props.get("linux,phandle"))
        if raw is None:
            continue
        values = u32_values(raw, path + " phandle")
        require(len(values) == 1, f"{path}: phandle must be one cell")
        if values[0] in result:
            raise BoardInventoryError(f"duplicate phandle 0x{values[0]:x}: {result[values[0]][0]} and {path}")
        result[values[0]] = (path, props)
    return result


def _supply(fdt: Fdt, props: dict[str, bytes], name: str, phandles: dict[int, tuple[str, dict[str, bytes]]]) -> dict[str, Any] | None:
    key = name + "-supply"
    if key not in props:
        return None
    values = u32_values(props[key], key)
    require(len(values) == 1, f"{fdt.nodes.get('/') and key}: supplier must be one phandle")
    phandle = values[0]
    target = phandles.get(phandle)
    if target is None:
        return {"property": key, "phandle": hex_value(phandle), "resolved": False}
    path, target_props = target
    label = target_props.get("regulator-name", b"").rstrip(b"\0").decode("utf-8", "replace") or path.rsplit("/", 1)[-1]
    return {"property": key, "phandle": hex_value(phandle), "path": path, "label": label}


def _decode(text: bytes | None) -> str:
    return "" if text is None else text.rstrip(b"\0").decode("utf-8", "replace")


def _text_list(blob: bytes | None, what: str) -> list[str]:
    return strings(blob, what) if blob is not None else []


def _interrupt_parent(fdt: Fdt, path: str,
                      phandles: dict[int, tuple[str, dict[str, bytes]]]) -> dict[str, Any]:
    current = path
    while True:
        props = fdt.nodes.get(current)
        if props is not None and "interrupt-parent" in props:
            values = u32_values(props["interrupt-parent"], current + " interrupt-parent")
            require(len(values) == 1, f"{current}: interrupt-parent must be one phandle cell")
            target = phandles.get(values[0])
            require(target is not None, f"{current}: unresolved interrupt-parent phandle 0x{values[0]:x}")
            controller_path, controller = target
            require("interrupt-controller" in controller,
                    f"{controller_path}: interrupt-parent target is not an interrupt controller")
            cells = u32_values(controller.get("#interrupt-cells"), controller_path + " #interrupt-cells")
            require(len(cells) == 1 and 1 <= cells[0] <= 4,
                    f"{controller_path}: invalid #interrupt-cells")
            return {"phandle": hex_value(values[0]), "inherited_from": current,
                    "controller_path": controller_path, "controller_cells": cells[0],
                    "controller_compatible": _text_list(controller.get("compatible"), controller_path + " compatible")}
        if current == "/":
            break
        current = current.rsplit("/", 1)[0] or "/"
    raise BoardInventoryError(f"{path}: no interrupt-parent found on node or ancestors")


def _parse_interrupts(fdt: Fdt, path: str, props: dict[str, bytes],
                      phandles: dict[int, tuple[str, dict[str, bytes]]]) -> dict[str, Any]:
    parent = _interrupt_parent(fdt, path, phandles)
    raw = props.get("interrupts")
    require(raw is not None, f"{path}: missing interrupts property")
    values = u32_values(raw, path + " interrupts")
    cells = parent["controller_cells"]
    require(len(values) > 0 and len(values) % cells == 0,
            f"{path}: truncated/unaligned interrupts: {len(values)} cells for #{cells}")
    flags_names = {0: "none", 1: "edge-rising", 2: "edge-falling", 3: "edge-both",
                   4: "level-high", 8: "level-low"}
    entries = []
    for index in range(0, len(values), cells):
        chunk = values[index:index + cells]
        if cells == 3 and "arm,gic" in " ".join(parent["controller_compatible"]):
            kind, number, flags = chunk
            entries.append({"index": index // cells,
                            "gic_type": {0: "SPI", 1: "PPI"}.get(kind, hex_value(kind)),
                            "number": number, "flags": flags,
                            "trigger": flags_names.get(flags, hex_value(flags))})
        else:
            entries.append({"index": index // cells, "cells": chunk})
    return {**parent, "raw_cells": values, "count": len(entries), "entries": entries}


def _resolve_iommu_request(fdt: Fdt, path: str, props: dict[str, bytes],
                           phandles: dict[int, tuple[str, dict[str, bytes]]]) -> list[dict[str, Any]]:
    raw = props.get("iommus")
    require(raw is not None, f"{path}: missing iommus property")
    values = u32_values(raw, path + " iommus")
    require(len(values) >= 2, f"{path}: truncated iommus")
    records = []
    cursor = 0
    while cursor < len(values):
        phandle = values[cursor]
        target = phandles.get(phandle)
        require(target is not None, f"{path}: iommus references missing phandle 0x{phandle:x}")
        provider_path, provider = target
        require("#iommu-cells" in provider, f"{provider_path}: missing #iommu-cells")
        cell_values = u32_values(provider["#iommu-cells"], provider_path + " #iommu-cells")
        require(len(cell_values) == 1 and cell_values[0] <= 8, f"{provider_path}: invalid #iommu-cells")
        cells = cell_values[0]
        require(cursor + 1 + cells <= len(values),
                f"{path}: iommus has {len(values) - cursor - 1} argument cell(s), provider requires {cells}")
        args = values[cursor + 1:cursor + 1 + cells]
        records.append({"provider_path": provider_path, "provider_phandle": hex_value(phandle),
                        "provider_compatible": _text_list(provider.get("compatible"), provider_path + " compatible"),
                        "iommu_cells": cells, "arg_cells": args,
                        "lineage_interpretation": (
                            "arm_smmu_parse_iommus_properties stores args[0] as a stream ID when #iommu-cells=1; "
                            "it is not a context-bank index") if cells == 1 else "opaque multi-cell iommu specifier"})
        cursor += 1 + cells
    require(cursor == len(values), f"{path}: trailing/truncated iommu specifier cells")
    return records



LINEAGE_MARKERS = {
    "drivers/iommu/arm-smmu.c": [
        "#global-interrupts", "smmu->num_context_irqs++;",
        'of_parse_phandle_with_args(master, "iommus",',
        "entry->streamids[entry->num_sids - 1]", "iommu_spec.args[0]",
        "cfg->irptndx = cfg->cbndx;", "arm_smmu_alloc_context_idx",
        "DOMAIN_ATTR_CONTEXT_BANK", '"qcom,skip-init"', '"qcom,register-save"', '"qcom,dynamic"',
    ],
    "drivers/gpu/msm/kgsl_iommu.c": [
        "gfx3d_user", "gfx3d_secure", "ctx->cb_num = -1;", "DOMAIN_ATTR_DYNAMIC",
        "DOMAIN_ATTR_CONTEXT_BANK", 'of_find_property(node, "iommus", NULL)', "qcom,gpu-offset",
    ],
    "drivers/gpu/msm/adreno_a5xx.c": [
        "subsystem_get(adreno_dev->gpucore->zap_name)", "desc.args[1] = 13;",
        "SCM_SVC_BOOT, 0xA", "ADRENO_CPZ_RETENTION",
    ],
    "drivers/gpu/msm/adreno-gpulist.h": [
        '.zap_name = "a540_zap"', '.gpmufw_name = "a540_gpmu.fw2"',
        '.pm4fw_name = "a530_pm4.fw"', '.pfpfw_name = "a530_pfp.fw"',
    ],
    "arch/arm/boot/dts/qcom/msm8998-gpu.dtsi": [
        "qcom,pas-id = <13>;", 'qcom,firmware-name = "a540_zap";',
        "iommus = <&kgsl_smmu 0>;", "iommus = <&kgsl_smmu 2>;",
        'compatible = "qcom,kgsl-smmu-v2";',
    ],
    "arch/arm/boot/dts/qcom/msm8998.dtsi": [
        "pil_ipa_gpu_region@95200000", "reg = <0 0x95200000 0 0x100000>;",
    ],
}


def review_lineage(directory: Path | None, spec: dict[str, Any]) -> dict[str, Any]:
    reference = spec["lineage_reference"]
    report: dict[str, Any] = {"repository": reference["repository"], "commit": reference["commit"],
                              "files_verified": False, "files": [], "findings": reference["findings"]}
    if directory is None:
        return report
    for relative, expected in reference["files"].items():
        path = directory / relative
        require(path.is_file(), f"lineage reference file missing: {relative}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"lineage reference SHA-256 differs: {relative}")
        text = path.read_text(encoding="utf-8", errors="replace")
        missing = [marker for marker in LINEAGE_MARKERS.get(relative, []) if marker not in text]
        require(not missing, f"lineage reference markers missing in {relative}: {missing[:3]}")
        report["files"].append({"path": relative, "sha256": actual})
    report["files_verified"] = True
    return report

def _gpu_registers(fdt: Fdt, phandles: dict[int, tuple[str, dict[str, bytes]]]) -> dict[str, Any]:
    kgsl_path, kgsl = _node(fdt, "/qcom,kgsl-3d0@5000000")
    wrapper_path, wrapper = _node(fdt, "/qcom,kgsl-iommu")
    gpucc_path, gpucc = _node(fdt, "/qcom,gpucc@5065000")
    gfxcc_path, gfxcc = _node(fdt, "/qcom,gfxcc@5065000")
    cx_path, cx = _node(fdt, "/qcom,gdsc@5066004")
    gx_path, gx = _node(fdt, "/qcom,gdsc@5066094")
    user_path, user = _node(fdt, "/gfx3d_user")
    secure_path, secure = _node(fdt, "/gfx3d_secure")
    reserved_path, reserved = _node(fdt, "/pil_ipa_gpu_region@95200000")
    rpm_path, rpm = _node(fdt, "/qcom,rpm-smd")

    chip_id = u32_values(kgsl.get("qcom,chipid"), "kgsl qcom,chipid")
    require(len(chip_id) == 1, "kgsl qcom,chipid must be one cell")
    initial = u32_values(kgsl.get("qcom,initial-pwrlevel"), "kgsl initial-pwrlevel")
    pwrlevels = []
    for path, props in sorted(fdt.nodes.items()):
        if "/qcom,gpu-pwrlevels/qcom,gpu-pwrlevel@" not in path or "qcom,gpu-freq" not in props:
            continue
        index = int(path.rsplit("@", 1)[1])
        frequency = u32_values(props["qcom,gpu-freq"], path + " qcom,gpu-freq")[0]
        bus_freq = u32_values(props.get("qcom,bus-freq", b"\0" * 4), path + " bus")[0]
        pwrlevels.append({"index": index, "frequency_hz": frequency, "bus_freq_index": bus_freq})
    pwrlevels.sort(key=lambda item: item["index"])

    kgsl_interrupts = _parse_interrupts(fdt, kgsl_path, kgsl, phandles)

    user_requests = _resolve_iommu_request(fdt, user_path, user, phandles)
    secure_requests = _resolve_iommu_request(fdt, secure_path, secure, phandles)
    require(len(user_requests) == 1 and len(secure_requests) == 1,
            "expected exactly one iommu specifier per KGSL context request")
    user_req, secure_req = user_requests[0], secure_requests[0]
    require(user_req["provider_path"] == secure_req["provider_path"],
            "gfx3d_user and gfx3d_secure resolve to different SMMU providers")
    require(user_req["iommu_cells"] == 1 and secure_req["iommu_cells"] == 1,
            "KGSL SMMU provider must have #iommu-cells=1")
    provider_path, provider = phandles[int(user_req["provider_phandle"], 16)]
    require(provider_path.startswith("/soc/arm,smmu-kgsl@"),
            f"unexpected KGSL SMMU provider path {provider_path}")
    provider_compat = _text_list(provider.get("compatible"), provider_path + " compatible")
    require("qcom,smmu-v2" in provider_compat, "KGSL SMMU provider is not qcom,smmu-v2")

    wrapper_mmio = _regions({k: v for k, v in wrapper.items() if k != "qcom,protect"}, wrapper_path)
    provider_mmio = _regions(provider, provider_path)
    require(wrapper_mmio == provider_mmio,
            "KGSL SMMU wrapper and provider MMIO ranges differ")

    global_values = u32_values(provider.get("#global-interrupts"), provider_path + " #global-interrupts")
    require(len(global_values) == 1, "KGSL SMMU provider #global-interrupts must be one cell")
    global_count = global_values[0]
    provider_interrupts = _parse_interrupts(fdt, provider_path, provider, phandles)
    require(global_count <= provider_interrupts["count"],
            f"{provider_path}: #global-interrupts={global_count} exceeds {provider_interrupts['count']} IRQ entries")
    require(provider_interrupts["count"] - global_count > 0,
            f"{provider_path}: no context IRQ candidates after #global-interrupts={global_count}")
    candidates = []
    for irq_index in range(global_count, provider_interrupts["count"]):
        entry = provider_interrupts["entries"][irq_index]
        candidates.append({"provider_irq_index": irq_index,
                           "context_irq_index": irq_index - global_count,
                           **entry,
                           "candidate_cbndx_if_v2_irptndx_equals_cbndx": irq_index - global_count,
                           "verified": False})

    wrapper_compat = _text_list(wrapper.get("compatible"), wrapper_path + " compatible")
    require("qcom,kgsl-smmu-v2" in wrapper_compat, "KGSL wrapper is not qcom,kgsl-smmu-v2")
    kgsl_options = {
        "skip_init": "qcom,skip-init" in provider,
        "dynamic": "qcom,dynamic" in provider,
        "register_save": "qcom,register-save" in provider,
        "semantics": {
            "skip_init": "arm_smmu_device_reset does not clear SMR/S2CR or context-bank SCTLR/FSR",
            "dynamic": "enables dynamic domains and DOMAIN_ATTR_CONTEXT_BANK before attach",
            "register_save": "attach skips the extra regulator vote when retaining register state",
        },
    }

    points: list[dict[str, Any]] = []
    for name, props in ((kgsl_path, kgsl), (gpucc_path, gpucc), (gfxcc_path, gfxcc),
                        (cx_path, cx), (gx_path, gx), (wrapper_path, wrapper),
                        (provider_path, provider)):
        for region in _regions(props, name):
            points.append({"owner": name, **region})
    for prop, label in (("qcom,gpu-qtimer", "gpu-qtimer"), ("qcom,gpu-qdss-stm", "gpu-qdss-stm")):
        if prop in kgsl:
            values = u32_values(kgsl[prop], "kgsl " + prop)
            require(len(values) % 2 == 0, f"kgsl {prop}: expected address/size pairs")
            for base, size in zip(values[0::2], values[1::2]):
                points.append({"owner": kgsl_path, "name": label, "base": hex_value(base), "size": size})

    unique_ranges: dict[tuple[int, int], list[str]] = {}
    for region in points:
        key = (int(region["base"], 16), region["size"])
        unique_ranges.setdefault(key, []).append(region["owner"] + ":" + region["name"])
    mmio_overlaps = []
    ordered = sorted(unique_ranges.items())
    for left_index, ((left_base, left_size), left_names) in enumerate(ordered):
        for (right_base, right_size), right_names in ordered[left_index + 1:]:
            if left_base < right_base + right_size and right_base < left_base + left_size:
                joined = " ".join(left_names + right_names)
                controller_alias = (("gpucc" in joined or "gfxcc" in joined) and "/soc/qcom,gdsc@506" in joined)
                mmio_overlaps.append({"left": left_names, "right": right_names,
                                      "disposition": "shared-controller-register-map" if controller_alias else "unexpected"})
    mmio_conflicts = [item for item in mmio_overlaps if item["disposition"] == "unexpected"]

    all_reserved = []
    for path, props in sorted(fdt.nodes.items()):
        if path.startswith("/reserved-memory/") and "reg" in props:
            for base, size in u64_pairs(props["reg"], path + " reg"):
                all_reserved.append({"path": path, "base": hex_value(base), "size": size, "no_map": "no-map" in props})
    reserved_overlaps = []
    for index, left in enumerate(all_reserved):
        left_base = int(left["base"], 16)
        for right in all_reserved[index + 1:]:
            right_base = int(right["base"], 16)
            if left_base < right_base + right["size"] and right_base < left_base + left["size"]:
                reserved_overlaps.append({"left": left["path"], "right": right["path"]})

    contexts = []
    for role, path, props, request in (("user", user_path, user, user_req),
                                       ("secure", secure_path, secure, secure_req)):
        contexts.append({"role": role, "path": path,
                         "compatible": _text_list(props.get("compatible"), path + " compatible"),
                         "gpu_offset": hex_value(u32_values(props["qcom,gpu-offset"], "gpu-offset")[0])
                         if "qcom,gpu-offset" in props else None,
                         "iommu_request": request,
                         "stream_id_argument": request["arg_cells"][0],
                         "context_bank_number_from_dt": None,
                         "context_bank_note": "not inferred from stream ID; assigned at arm-smmu attach time"})

    reserved_gpu = _regions(reserved, reserved_path, cells=2)
    pil_candidates = []
    for path, props in fdt.nodes.items():
        if "qcom,pas-id" in props and u32_values(props["qcom,pas-id"], path + " pas-id") == [13]:
            pil_candidates.append((path, props))
    require(len(pil_candidates) == 1, f"expected one PAS 13 loader node, found {len(pil_candidates)}")
    pil_path, pil = pil_candidates[0]
    require("qcom,pil-tz-generic" in _text_list(pil.get("compatible"), pil_path + " compatible"),
            "PAS 13 node is not qcom,pil-tz-generic")
    pil_firmware = _decode(pil.get("qcom,firmware-name"))
    require(pil_firmware == _decode(kgsl.get("qcom,zap-shader")),
            "PAS 13 firmware name differs from kgsl qcom,zap-shader")

    rpm_props = {"compatible": _decode(rpm.get("compatible")),
                 "channel": _decode(rpm.get("rpm-channel-name")),
                 "edge": _decode(rpm.get("qcom,glink-edge"))}
    gpmu_version = u32_values(kgsl.get("qcom,gpmu-version"), "gpmu version") if "qcom,gpmu-version" in kgsl else []
    blockers = [
        "provider IRQ routing is runtime-initialized: #global-interrupts=0 yields three context candidates, "
        "but stream IDs 0/2 are not verified context-bank numbers or verified IRQ mappings",
        "qcom,skip-init and qcom,register-save require preserving existing SMMU state; do not reset or reprogram without ownership",
        "PAS 13 / a540_zap load and SCM resume boundary belong to TrustZone/PIL; no loader or ownership path is qualified",
        "vendor DTB has no memory-region link from qcom,kgsl-hyp to the 0x95600000 reserved GPU region",
    ]
    return {
        "chip_id": f"0x{chip_id[0]:08x}",
        "kgsl": {"path": kgsl_path, "mmio": _regions(kgsl, kgsl_path), "interrupts": kgsl_interrupts,
                 "highest_bank_bit": u32_values(kgsl.get("qcom,highest-bank-bit"), "highest-bank-bit")[0],
                 "initial_pwrlevel": initial[0] if initial else None,
                 "lmloadkill_disable": "qcom,gpu-quirk-lmloadkill-disable" in kgsl,
                 "gpmu_firmware": _decode(kgsl.get("qcom,gpmu-firmware")),
                 "gpmu_version_cells": gpmu_version, "zap_shader": _decode(kgsl.get("qcom,zap-shader")),
                 "clock_names": _text_list(kgsl.get("clock-names"), "kgsl clock-names"),
                 "bus_cases": u32_values(kgsl.get("qcom,msm-bus,num-cases"), "bus cases")[0]
                 if "qcom,msm-bus,num-cases" in kgsl else None,
                 "pwrlevels": pwrlevels},
        "clock_controllers": {
            "gpucc": {"path": gpucc_path, "mmio": _regions(gpucc, gpucc_path), "vdd_dig": _supply(fdt, gpucc, "vdd_dig", phandles)},
            "gfxcc": {"path": gfxcc_path, "mmio": _regions(gfxcc, gfxcc_path),
                      "vdd_gpucc": _supply(fdt, gfxcc, "vdd_gpucc", phandles),
                      "vdd_mx": _supply(fdt, gfxcc, "vdd_mx", phandles),
                      "vdd_gpu_mx": _supply(fdt, gfxcc, "vdd_gpu_mx", phandles),
                      "retains_vdd_mx_alias": gfxcc.get("vdd_mx-supply") == gfxcc.get("vdd_gpu_mx-supply")},
        },
        "power_domains": {
            "gpu_cx": {"path": cx_path, "mmio": _regions(cx, cx_path), "supplier": _supply(fdt, kgsl, "vddcx", phandles)},
            "gpu_gx": {"path": gx_path, "mmio": _regions(gx, gx_path), "supplier": _supply(fdt, kgsl, "vdd", phandles),
                       "parent": _supply(fdt, gx, "parent", phandles),
                       "retain_periph": "qcom,retain-periph" in gx, "reset_aon_logic": "qcom,reset-aon-logic" in gx,
                       "force_enable_root_clk": "qcom,force-enable-root-clk" in gx},
        },
        "smmu": {
            "mmio": provider_mmio,
            "wrapper": {"path": wrapper_path, "compatible": wrapper_compat, "mmio": wrapper_mmio,
                        "protect": [hex_value(value) for value in u32_values(wrapper.get("qcom,protect"), "qcom,protect")]
                        if "qcom,protect" in wrapper else [],
                        "micro_mmu_control": hex_value(u32_values(wrapper.get("qcom,micro-mmu-control"), "micro-mmu-control")[0])
                        if "qcom,micro-mmu-control" in wrapper else None,
                        "secure_align_mask": hex_value(u32_values(wrapper.get("qcom,secure_align_mask"), "secure-align-mask")[0])
                        if "qcom,secure_align_mask" in wrapper else None,
                        "retention": "qcom,retention" in wrapper, "hyp_secure_alloc": "qcom,hyp_secure_alloc" in wrapper,
                        "clock_names": _text_list(wrapper.get("clock-names"), "wrapper clock-names")},
            "provider": {"path": provider_path, "phandle": user_req["provider_phandle"],
                         "compatible": provider_compat, "mmio": provider_mmio,
                         "iommu_cells": user_req["iommu_cells"], "global_interrupt_count": global_count,
                         "interrupts": {**provider_interrupts, "global_count": global_count,
                                        "context_irq_candidates": candidates},
                         "options": kgsl_options, "qcom_tz_device_id": _decode(provider.get("qcom-tz-device-id")),
                         "vdd": _supply(fdt, provider, "vdd", phandles),
                         "clock_names": _text_list(provider.get("clock-names"), provider_path + " clock-names"),
                         "attach_impl_defs": {"bytes": len(provider.get("attach-impl-defs", b"")),
                                              "sha256": sha256_bytes(provider.get("attach-impl-defs", b""))}},
            "context_requests": contexts,
            "context_bank_allocation": {
                "verified_cbndx": None,
                "stream_ids_from_dt": {"user": user_req["arg_cells"][0], "secure": secure_req["arg_cells"][0]},
                "note": "LineageOS arm-smmu parses the one-cell iommus argument as a stream ID; context banks are allocated at attach time unless a static-cb table supplies a mapping.",
            },
            "irq_mapping": {"global_irq_count": global_count,
                            "context_irq_candidate_count": len(candidates),
                            "verified_context_bank_to_irq": False,
                            "note": "arm-smmu takes the three provider IRQs after the zero global interrupts as context IRQ slots; SMMU v2 sets irptndx=cbndx, but the actual cbndx allocation is not known from DT."},
        },
        "reserved_gpu": {"path": reserved_path, "regions": reserved_gpu, "no_map": "no-map" in reserved},
        "zap_pas": {"loader": {"path": pil_path, "compatible": _text_list(pil.get("compatible"), pil_path + " compatible"),
                               "pas_id": 13, "firmware_name": pil_firmware,
                               "memory_region_property": hex_value(u32_values(pil["memory-region"], "memory-region")[0])
                               if "memory-region" in pil else None},
                    "kgsl_zap_shader": _decode(kgsl.get("qcom,zap-shader")),
                    "lineage_flow": ["subsystem_get(\"a540_zap\")", "SCM_SVC_BOOT 0xA resume with args {0, 13}",
                                     "A540 gpulist has ADRENO_CONTENT_PROTECTION and no ADRENO_CPZ_RETENTION"],
                    "hardware_access_allowed": False},
        "reserved_memory": all_reserved,
        "rpm": {"path": rpm_path, **rpm_props, "ownership": "shared with Wi-Fi; GPU must not open or drive a second transport"},
        "validation": {"mmio_overlaps": mmio_overlaps, "unexpected_mmio_overlaps": mmio_conflicts,
                       "reserved_overlaps": reserved_overlaps,
                       "shared_mmio_aliases": [names for names in unique_ranges.values() if len(names) > 1],
                       "gpu_reserved_overlaps_mmio": [
                           {"reserved": item["path"], "mmio": region}
                           for item in [dict(r, base=int(r["base"], 16)) for r in reserved_gpu]
                           for region in points
                           if int(region["base"], 16) < item["base"] + item["size"]
                           and item["base"] < int(region["base"], 16) + region["size"]
                       ],
                       "hardware_access_allowed": False, "blockers": blockers},
    }

def build_report(raw: bytes, spec: dict[str, Any], lineage_dir: Path | None = None) -> dict[str, Any]:
    board = spec["board"]
    file_spec = board["dtb"]
    require(len(raw) == file_spec["bytes"], f"DTB container size {len(raw)} != {file_spec['bytes']}")
    digest = sha256_bytes(raw)
    require(digest == file_spec["sha256"], "DTB container SHA-256 differs from the pinned input")
    fdts = parse_container(raw, file_spec["fdt_count"])
    selected = select_board(fdts, file_spec["board_id"])
    require(selected.offset == file_spec["pvt1_offset"] and selected.total == file_spec["pvt1_bytes"],
            "selected PVT1 FDT offset/extent differs from the pinned input")
    phandles = _phandles(selected)
    registers = _gpu_registers(selected, phandles)
    require(int(registers["chip_id"], 16) == int(board["expected"]["chip_id"], 16), "kgsl chip id differs from the target")
    require(not registers["validation"]["unexpected_mmio_overlaps"], "GPU MMIO regions have an unexpected overlap")
    require(not registers["validation"]["reserved_overlaps"], "reserved memory regions overlap")
    require(not registers["validation"]["gpu_reserved_overlaps_mmio"], "GPU reserved memory overlaps MMIO")
    report = {
        "schema": 1,
        "qualification": {"static_dtb_inventory": True, "hardware_access": False, "firmware_loaded": False,
                          "rpm_accessed": False, "power_sequence_qualified": False},
        "input": {"filename": board["dtb_filename"], "bytes": len(raw), "sha256": digest,
                  "fdt_count": len(fdts), "pvt1_index": selected.index, "pvt1_offset": selected.offset,
                  "pvt1_bytes": selected.total, "board_id": file_spec["board_id"]},
        "board": registers,
        "lineage_reference": review_lineage(lineage_dir, spec),
        "policies": {"proprietary_content_in_report": False, "hardware_access": False,
                     "rpm_transport_must_be_shared": True, "allow_a740_parameters": False},
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dtb", type=Path, required=True)
    parser.add_argument("--lineage-dir", type=Path, default=None,
                        help="optional checkout of the pinned LineageOS commit for source verification")
    parser.add_argument("--output", type=Path, default=ROOT / "build/a540/board-inventory.json")
    args = parser.parse_args(argv)
    spec = json.loads(args.manifest.read_text())
    try:
        report = build_report(args.dtb.read_bytes(), spec, args.lineage_dir)
    except (BoardInventoryError, OSError, KeyError, ValueError) as error:
        parser.exit(2, f"FAIL: {error}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    gpu = report["board"]
    print(f"PASS: PVT1 FDT #{report['input']['pvt1_index']} chip {gpu['chip_id']} "
          f"MMIO {len(gpu['kgsl']['mmio'])} kgsl regions, {len(gpu['kgsl']['pwrlevels'])} power levels")
    print(f"PASS: SMMU {gpu['smmu']['mmio'][0]['base']} reserved {gpu['reserved_gpu']['regions'][0]['base']} "
          f"no-map={gpu['reserved_gpu']['no_map']}")
    for blocker in gpu["validation"]["blockers"]:
        print("BLOCKER:", blocker)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
