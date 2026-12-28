# SPDX-License-Identifier: MIT
"""V3.3 controlled-buffer layout and typed PM4 relocation model.

This module keeps the V3.2 fixed stream unchanged and relocates only the
audited address fields of the canonical V3.1/V3.2 stream.  Addresses are never
supplied as patch values: a relocation names a typed site and resolves it via
a controlled buffer table containing handle/generation/offset, page-aligned
mapping length and guard pages.  The result is still a host-only model.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import struct
from typing import Any, Mapping, Sequence

import a5xx_host as host
import a5xx_offscreen as off
import a5xx_v31 as v31

PAGE_SIZE = 0x1000
U32_MASK = 0xFFFF_FFFF
U64_MASK = 0xFFFF_FFFF_FFFF_FFFF
U64_LIMIT = U64_MASK + 1

BUFFER_KINDS = ("target", "vertex", "index", "marker", "vs_code", "fs_code")
EXPECTED_OWNER = {
    "target": "target",
    "vertex": "vertices",
    "index": "indices",
    "marker": "fence",
    "vs_code": "vs-shader",
    "fs_code": "fs-shader",
}
EXPECTED_VALID_LENGTH = {
    "target": 11840,
    "vertex": 36,
    "index": 6,
    "marker": 16,
    "vs_code": 128,
    "fs_code": 128,
}
EXPECTED_DATA_ALIGNMENT = {
    "target": 64,
    "vertex": 64,
    "index": 64,
    "marker": 64,
    "vs_code": 128,
    "fs_code": 128,
}


class V33Error(ValueError):
    """Raised when a controlled layout or relocation plan is invalid."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise V33Error(message)


@dataclass(frozen=True)
class ControlledBuffer:
    kind: str
    handle: int
    generation: int
    owner: str
    mapping_iova: int
    mapping_size: int
    data_offset: int
    valid_length: int
    guard_before: int
    guard_after: int
    readable: bool
    writable: bool
    active: bool = True


@dataclass(frozen=True)
class BufferTable:
    buffers: tuple[ControlledBuffer, ...]

    def by_kind(self) -> dict[str, ControlledBuffer]:
        return {buffer.kind: buffer for buffer in self.buffers}


@dataclass(frozen=True)
class ResolvedBuffer:
    kind: str
    handle: int
    generation: int
    owner: str
    mapping_iova: int
    mapping_size: int
    data_offset: int
    valid_length: int
    iova: int
    block_first: int
    block_end: int
    guard_before: int
    guard_after: int
    readable: bool
    writable: bool


@dataclass(frozen=True)
class ResolvedLayout:
    buffers: tuple[ResolvedBuffer, ...]

    def by_kind(self) -> dict[str, ResolvedBuffer]:
        return {buffer.kind: buffer for buffer in self.buffers}


@dataclass(frozen=True)
class RelocSiteSpec:
    site: str
    kind: str
    packet_index: int
    packet_offset: int
    packet_type: int
    packet_identifier: int
    payload_words: int
    payload_offset: int
    dword_index: int
    addend: int
    access_size: int
    write: bool
    required_valid_length: int


@dataclass(frozen=True)
class Relocation:
    site: str
    kind: str
    handle: int
    generation: int
    word_index: int
    addend: int
    access_size: int
    write: bool


@dataclass(frozen=True)
class RelocationPlan:
    relocations: tuple[Relocation, ...]


@dataclass(frozen=True)
class RelocationResult:
    words: tuple[int, ...]
    plan: RelocationPlan
    resolved: ResolvedLayout
    decoded: Mapping[str, Any]
    changed_dword_indices: tuple[int, ...]


RELOCATION_SITES: tuple[RelocSiteSpec, ...] = (
    RelocSiteSpec("target", "target", 38, 96, 4,
                  v31.REG_RB_MRT_BUF_INFO0, 5, 3, 100, 0, 11840, True, 11840),
    RelocSiteSpec("vs_object", "vs_code", 54, 151, 4,
                  v31.REG_SP_VS_OBJ_START_LO, 6, 0, 152, 0, 128, False, 128),
    RelocSiteSpec("fs_object", "fs_code", 55, 158, 4,
                  v31.REG_SP_FS_OBJ_START_LO, 6, 0, 159, 0, 128, False, 128),
    RelocSiteSpec("vertex_fetch0", "vertex", 75, 301, 4,
                  v31.REG_VFD_FETCH, 4, 0, 302, 0, 36, False, 36),
    RelocSiteSpec("vertex_fetch1", "vertex", 78, 311, 4,
                  v31.REG_VFD_FETCH + 4, 4, 0, 312, 8, 28, False, 36),
    RelocSiteSpec("index", "index", 86, 331, 7,
                  off.CP_DRAW_INDX_OFFSET, 7, 4, 336, 0, 6, False, 6),
    RelocSiteSpec("fence", "marker", 87, 339, 7,
                  host.CP_EVENT_WRITE, 4, 1, 341, 0, 4, True, 16),
)

RELOCATION_BY_SITE = {item.site: item for item in RELOCATION_SITES}


def _u32_field(value: int, name: str) -> None:
    require(isinstance(value, int) and 0 <= value <= U32_MASK,
            f"{name} must fit unsigned 32-bit")


def _u64_field(value: int, name: str) -> None:
    require(isinstance(value, int) and 0 <= value <= U64_MASK,
            f"{name} must fit unsigned 64-bit")


def _add_u64(a: int, b: int, name: str) -> int:
    _u64_field(a, f"{name} base")
    _u64_field(b, f"{name} addend")
    value = a + b
    require(value <= U64_MASK, f"{name} overflows 64-bit address space")
    return value


def _page_multiple(value: int, name: str, *, allow_zero: bool = False) -> None:
    require(isinstance(value, int) and value >= 0,
            f"{name} must be nonnegative")
    if value == 0:
        require(allow_zero, f"{name} must be nonzero")
        return
    require(value % PAGE_SIZE == 0, f"{name} is not page aligned/multiple")
    _u64_field(value, name)


def validate_layout(table: BufferTable) -> None:
    """Validate six controlled buffers, page maps, guards and non-alias."""
    require(isinstance(table, BufferTable), "buffer table has wrong type")
    require(len(table.buffers) == len(BUFFER_KINDS),
            "buffer table must contain exactly six buffers")
    kinds = [buffer.kind for buffer in table.buffers]
    duplicates = sorted({kind for kind in kinds if kinds.count(kind) > 1})
    require(not duplicates, f"duplicate buffer kind: {duplicates[0] if duplicates else ''}")
    require(set(kinds) == set(BUFFER_KINDS),
            "buffer table has missing or unknown kinds")

    handles: set[int] = set()
    for buffer in table.buffers:
        require(buffer.kind in EXPECTED_OWNER, f"unknown buffer kind: {buffer.kind}")
        require(buffer.active, f"{buffer.kind} buffer is inactive")
        _u32_field(buffer.handle, f"{buffer.kind} handle")
        _u32_field(buffer.generation, f"{buffer.kind} generation")
        require(buffer.handle != 0, f"{buffer.kind} handle must be nonzero")
        require(buffer.generation != 0, f"{buffer.kind} generation must be nonzero")
        require(buffer.handle not in handles,
                f"duplicate buffer handle for {buffer.kind}")
        handles.add(buffer.handle)
        require(buffer.owner == EXPECTED_OWNER[buffer.kind],
                f"{buffer.kind} owner mismatch: {buffer.owner}")
        require(buffer.valid_length == EXPECTED_VALID_LENGTH[buffer.kind],
                f"{buffer.kind} valid length mismatch")
        require(buffer.data_offset % EXPECTED_DATA_ALIGNMENT[buffer.kind] == 0,
                f"{buffer.kind} data offset alignment mismatch")
        _u64_field(buffer.mapping_iova, f"{buffer.kind} mapping IOVA")
        _u64_field(buffer.mapping_size, f"{buffer.kind} mapping size")
        _u64_field(buffer.data_offset, f"{buffer.kind} data offset")
        _u64_field(buffer.valid_length, f"{buffer.kind} valid length")
        require(buffer.mapping_iova % PAGE_SIZE == 0,
                f"{buffer.kind} mapping IOVA is not page aligned")
        _page_multiple(buffer.mapping_size, f"{buffer.kind} mapping size")
        _page_multiple(buffer.guard_before, f"{buffer.kind} guard before")
        _page_multiple(buffer.guard_after, f"{buffer.kind} guard after")
        require(buffer.guard_before >= PAGE_SIZE and
                buffer.guard_after >= PAGE_SIZE,
                f"{buffer.kind} guard pages are missing")
        data_end_in_mapping = _add_u64(
            buffer.data_offset, buffer.valid_length,
            f"{buffer.kind} data range")
        require(data_end_in_mapping <= buffer.mapping_size,
                f"{buffer.kind} valid data crosses mapping end")
        mapping_end = _add_u64(
            buffer.mapping_iova, buffer.mapping_size,
            f"{buffer.kind} mapping span")
        _add_u64(mapping_end, buffer.guard_after,
                 f"{buffer.kind} ownership block")
        require(buffer.mapping_iova >= buffer.guard_before,
                f"{buffer.kind} guard before underflows 64-bit IOVA space")
        require(buffer.mapping_iova - buffer.guard_before >= 0,
                f"{buffer.kind} ownership block before address zero")

    resolved = resolve_layout_unchecked(table)
    for index, left in enumerate(resolved.buffers):
        for right in resolved.buffers[index + 1:]:
            require(left.block_end <= right.block_first or
                    right.block_end <= left.block_first,
                    f"controlled ownership spaces alias: {left.kind}/{right.kind}")


def _resolve_one(buffer: ControlledBuffer) -> ResolvedBuffer:
    mapping_end = _add_u64(buffer.mapping_iova, buffer.mapping_size,
                           f"{buffer.kind} mapping span")
    _add_u64(mapping_end, buffer.guard_after,
             f"{buffer.kind} ownership block")
    iova = _add_u64(buffer.mapping_iova, buffer.data_offset,
                    f"{buffer.kind} data IOVA")
    _add_u64(iova, buffer.valid_length, f"{buffer.kind} valid range")
    block_first = buffer.mapping_iova - buffer.guard_before
    block_end = mapping_end + buffer.guard_after
    return ResolvedBuffer(
        kind=buffer.kind, handle=buffer.handle, generation=buffer.generation,
        owner=buffer.owner, mapping_iova=buffer.mapping_iova,
        mapping_size=buffer.mapping_size, data_offset=buffer.data_offset,
        valid_length=buffer.valid_length, iova=iova,
        block_first=block_first, block_end=block_end,
        guard_before=buffer.guard_before, guard_after=buffer.guard_after,
        readable=buffer.readable, writable=buffer.writable)


def resolve_layout_unchecked(table: BufferTable) -> ResolvedLayout:
    return ResolvedLayout(tuple(_resolve_one(buffer) for buffer in table.buffers))


def resolve_layout(table: BufferTable) -> ResolvedLayout:
    validate_layout(table)
    return resolve_layout_unchecked(table)


def _buffer_by_kind(table: BufferTable) -> dict[str, ControlledBuffer]:
    return table.by_kind()


def _resolve_relocation(table: BufferTable, resolved: ResolvedLayout,
                        rel: Relocation) -> int:
    buffers = _buffer_by_kind(table)
    require(rel.kind in buffers, f"missing controlled buffer for {rel.kind}")
    buffer = buffers[rel.kind]
    require(buffer.kind == rel.kind, f"{rel.site} wrong buffer kind")
    require(buffer.handle == rel.handle,
            f"{rel.site} handle mismatch for {rel.kind}")
    require(buffer.generation == rel.generation,
            f"{rel.site} stale generation for {rel.kind}")
    require(buffer.active, f"{rel.site} references inactive {rel.kind}")
    if rel.write:
        require(buffer.writable, f"{rel.site} write to read-only {rel.kind}")
    else:
        require(buffer.readable, f"{rel.site} read from inaccessible {rel.kind}")
    require(rel.addend >= 0 and rel.access_size > 0,
            f"{rel.site} addend/access size is invalid")
    end_in_data = _add_u64(rel.addend, rel.access_size,
                           f"{rel.site} data access")
    require(end_in_data <= buffer.valid_length,
            f"{rel.site} access leaves valid {rel.kind} length")
    end_in_mapping = _add_u64(buffer.data_offset, end_in_data,
                              f"{rel.site} mapping access")
    require(end_in_mapping <= buffer.mapping_size,
            f"{rel.site} access crosses mapping end")
    resolved_buffer = resolved.by_kind()[rel.kind]
    address = _add_u64(resolved_buffer.iova, rel.addend,
                       f"{rel.site} resolved address")
    _add_u64(address, rel.access_size, f"{rel.site} resolved access")
    return address


def _validate_fixed_template(words: Sequence[int], pair: v31.ProgramPair
                             ) -> tuple[list[int], Mapping[str, Any], list[tuple[int, int]]]:
    template = [host.u32(word) for word in words]
    require(len(template) == 344, "V3.3 template must be 344 dwords")
    decoded = v31.decode_v31_stream(template)
    v31.validate_v31_decoded(decoded, pair)
    fences = [event for event in decoded["events"]
              if event["event"] == host.CACHE_FLUSH_TS]
    require(len(fences) == 1, "V3.3 template must contain one completion fence")
    sequence = int(fences[0]["value"])
    require(template == v31.build_v31_triangle_words(pair, sequence),
            "V3.3 template differs from the canonical fixed V3.2 stream")
    packets = decoded["packets"]
    require(len(packets) == 88, "V3.3 template packet count changed")
    for spec in RELOCATION_SITES:
        require(spec.packet_index < len(packets),
                f"missing {spec.site} packet in template")
        packet = packets[spec.packet_index]
        require(packet.offset == spec.packet_offset and
                packet.packet_type == spec.packet_type and
                packet.identifier == spec.packet_identifier and
                len(packet.payload) == spec.payload_words,
                f"template {spec.site} packet shape mismatch")
        require(packet.offset + 1 + spec.payload_offset == spec.dword_index,
                f"template {spec.site} relocation index mismatch")
    code_spans: list[tuple[int, int]] = []
    for load in decoded["shader_loads"]:
        packet = packets[load["packet_index"]]
        require(load["state_src"] == v31.SS4_DIRECT and
                load["state_type"] == v31.ST4_SHADER,
                "template shader load is not direct inline code")
        start = packet.offset + 4
        end = start + len(load["code_words"])
        require(end <= len(template), "inline shader code span is truncated")
        code_spans.append((start, end))
    require(len(code_spans) == 2, "template must contain two inline shader spans")
    code_spans.sort()
    for spec in RELOCATION_SITES:
        for start, end in code_spans:
            require(not (spec.dword_index < end and start < spec.dword_index + 2),
                    f"typed site {spec.site} overlaps inline shader bytes")
    return template, decoded, code_spans


def _canonical_plan(table: BufferTable) -> RelocationPlan:
    buffers = table.by_kind()
    relocs = []
    for spec in RELOCATION_SITES:
        buffer = buffers[spec.kind]
        relocs.append(Relocation(
            site=spec.site, kind=spec.kind, handle=buffer.handle,
            generation=buffer.generation, word_index=spec.dword_index,
            addend=spec.addend, access_size=spec.access_size,
            write=spec.write))
    return RelocationPlan(tuple(relocs))


def _validate_plan_internal(table: BufferTable, plan: RelocationPlan,
                            code_spans: Sequence[tuple[int, int]]) -> ResolvedLayout:
    require(isinstance(plan, RelocationPlan), "relocation plan has wrong type")
    require(len(plan.relocations) == len(RELOCATION_SITES),
            "relocation plan must contain exactly seven typed sites")
    resolved = resolve_layout_unchecked(table)
    seen_sites: set[str] = set()
    seen_ranges: list[tuple[int, int, str]] = []
    for rel in plan.relocations:
        require(rel.site in RELOCATION_BY_SITE,
                f"unknown relocation site: {rel.site}")
        require(rel.site not in seen_sites,
                f"duplicate relocation site: {rel.site}")
        seen_sites.add(rel.site)
        spec = RELOCATION_BY_SITE[rel.site]
        start = rel.word_index
        end = start + 2
        require(start >= 0 and end <= 344,
                f"{rel.site} relocation range is truncated/misplaced")
        for code_start, code_end in code_spans:
            require(not (start < code_end and code_start < end),
                    f"{rel.site} relocation overlaps immutable inline shader bytes")
        for other_start, other_end, other_site in seen_ranges:
            require(not (start < other_end and other_start < end),
                    f"{rel.site} relocation aliases {other_site}")
        seen_ranges.append((start, end, rel.site))
        require(rel.kind == spec.kind,
                f"{rel.site} wrong typed relocation kind")
        require(rel.word_index == spec.dword_index,
                f"{rel.site} misplaced relocation dword index")
        require(rel.addend == spec.addend and
                rel.access_size == spec.access_size and
                rel.write == spec.write,
                f"{rel.site} typed relocation semantics mismatch")
        buffer = table.by_kind().get(spec.kind)
        require(buffer is not None, f"missing buffer for relocation {rel.site}")
        require(buffer.handle == rel.handle,
                f"{rel.site} wrong handle for {spec.kind}")
        require(buffer.generation == rel.generation,
                f"{rel.site} stale generation for {spec.kind}")
        require(spec.required_valid_length == buffer.valid_length,
                f"{rel.site} required valid length mismatch")
        _resolve_relocation(table, resolved, rel)
    require(seen_sites == set(RELOCATION_BY_SITE),
            "relocation plan has missing typed sites")
    return resolved


def _validate_plan(table: BufferTable, plan: RelocationPlan,
                   code_spans: Sequence[tuple[int, int]]) -> ResolvedLayout:
    validate_layout(table)
    return _validate_plan_internal(table, plan, code_spans)


def build_relocation_plan(words: Sequence[int], pair: v31.ProgramPair,
                           table: BufferTable) -> RelocationPlan:
    template, _decoded, code_spans = _validate_fixed_template(words, pair)
    require(len(template) == 344, "template changed while building plan")
    validate_layout(table)
    plan = _canonical_plan(table)
    _validate_plan_internal(table, plan, code_spans)
    return plan


def validate_relocation_plan(words: Sequence[int], pair: v31.ProgramPair,
                             table: BufferTable, plan: RelocationPlan) -> None:
    _template, _decoded, code_spans = _validate_fixed_template(words, pair)
    _validate_plan(table, plan, code_spans)


def _relocated_addresses(decoded: Mapping[str, Any]) -> dict[str, int]:
    regs = decoded["registers"]
    target = (int(regs[v31.REG_RB_MRT_BASE_LO0]) |
              (int(regs[v31.REG_RB_MRT_BASE_HI0]) << 32))
    vfd0 = (int(regs[v31.REG_VFD_FETCH]) |
            (int(regs[v31.REG_VFD_FETCH + 1]) << 32))
    vfd1 = (int(regs[v31.REG_VFD_FETCH + 4]) |
            (int(regs[v31.REG_VFD_FETCH + 5]) << 32))
    vs_obj = (int(regs[v31.REG_SP_VS_OBJ_START_LO]) |
              (int(regs[v31.REG_SP_VS_OBJ_START_LO + 1]) << 32))
    fs_obj = (int(regs[v31.REG_SP_FS_OBJ_START_LO]) |
              (int(regs[v31.REG_SP_FS_OBJ_START_LO + 1]) << 32))
    draws = decoded["draws"]
    require(len(draws) == 1, "V3.3 decoded stream must contain one draw")
    fences = [event for event in decoded["events"]
              if event["event"] == host.CACHE_FLUSH_TS]
    require(len(fences) == 1, "V3.3 decoded stream must contain one fence")
    return {"target": target, "vertex_fetch0": vfd0,
            "vertex_fetch1": vfd1, "vs_object": vs_obj,
            "fs_object": fs_obj, "index": int(draws[0]["index_iova"]),
            "fence": int(fences[0]["address"])}


def _resolved_site_values(resolved: ResolvedLayout) -> dict[str, int]:
    by_kind = resolved.by_kind()
    addr = {kind: by_kind[kind].iova for kind in BUFFER_KINDS}
    return {"target": addr["target"],
            "vertex_fetch0": addr["vertex"],
            "vertex_fetch1": addr["vertex"] + 8,
            "vs_object": addr["vs_code"],
            "fs_object": addr["fs_code"],
            "index": addr["index"],
            "fence": addr["marker"]}


def _compare_relocated_decoded(original: Mapping[str, Any],
                               relocated: Mapping[str, Any],
                               resolved: ResolvedLayout) -> None:
    orig_regs = original["registers"]
    new_regs = relocated["registers"]
    allowed_regs = {
        v31.REG_RB_MRT_BASE_LO0,
        v31.REG_RB_MRT_BASE_HI0,
        v31.REG_SP_VS_OBJ_START_LO,
        v31.REG_SP_VS_OBJ_START_LO + 1,
        v31.REG_SP_FS_OBJ_START_LO,
        v31.REG_SP_FS_OBJ_START_LO + 1,
        v31.REG_VFD_FETCH,
        v31.REG_VFD_FETCH + 1,
        v31.REG_VFD_FETCH + 4,
        v31.REG_VFD_FETCH + 5,
    }
    require(set(orig_regs) == set(new_regs),
            "relocation changed the decoded register set")
    for reg in orig_regs:
        if reg not in allowed_regs:
            require(orig_regs[reg] == new_regs[reg],
                    f"relocation changed a non-address register {reg:#x}")
    addresses = _relocated_addresses(relocated)
    expected = _resolved_site_values(resolved)
    for site, expected_value in expected.items():
        require(addresses[site] == expected_value,
                f"relocated decode mismatch for {site}")
    require(relocated["shader_loads"] == original["shader_loads"],
            "relocation changed inline shader payload/state")
    require(len(relocated["draws"]) == len(original["draws"]) == 1,
            "relocation changed draw count")
    original_draw = dict(original["draws"][0])
    relocated_draw = dict(relocated["draws"][0])
    original_draw.pop("index_iova", None)
    relocated_draw.pop("index_iova", None)
    require(original_draw == relocated_draw,
            "relocation changed non-address draw fields")
    require(len(relocated["events"]) == len(original["events"]),
            "relocation changed event count")
    for orig_event, new_event in zip(original["events"], relocated["events"]):
        orig_cmp = dict(orig_event)
        new_cmp = dict(new_event)
        orig_cmp.pop("address", None)
        new_cmp.pop("address", None)
        require(orig_cmp == new_cmp,
                "relocation changed non-address event fields")


def apply_relocations(words: Sequence[int], pair: v31.ProgramPair,
                      table: BufferTable,
                      plan: RelocationPlan | None = None) -> RelocationResult:
    """Preflight all relocations and atomically return a patched copy.

    The input sequence and table are never modified.  No output stream is
    returned if any buffer, site, access, range or 64-bit arithmetic check
    fails.
    """
    template, original_decoded, code_spans = _validate_fixed_template(words, pair)
    validate_layout(table)
    resolved = resolve_layout_unchecked(table)
    if plan is None:
        plan = _canonical_plan(table)
    resolved = _validate_plan(table, plan, code_spans)
    patches: list[tuple[int, int, int]] = []
    for rel in plan.relocations:
        address = _resolve_relocation(table, resolved, rel)
        patches.append((rel.word_index, address & U32_MASK,
                        (address >> 32) & U32_MASK))
    relocated = list(template)
    for index, lo, hi in patches:
        relocated[index] = host.u32(lo)
        relocated[index + 1] = host.u32(hi)
    decoded = v31.decode_v31_stream(relocated)
    _compare_relocated_decoded(original_decoded, decoded, resolved)
    changed: list[int] = []
    for index, (before, after) in enumerate(zip(template, relocated)):
        if before != after:
            changed.append(index)
    permitted = sorted(index for rel in plan.relocations
                       for index in (rel.word_index, rel.word_index + 1))
    require(set(changed).issubset(set(permitted)),
            "relocation changed an unpermitted dword")
    return RelocationResult(tuple(relocated), plan, resolved, decoded,
                            tuple(changed))


def verify_relocated_decoded(decoded: Mapping[str, Any],
                             pair: v31.ProgramPair,
                             table: BufferTable) -> ResolvedLayout:
    resolved = resolve_layout(table)
    addresses = _relocated_addresses(decoded)
    expected = _resolved_site_values(resolved)
    for site, value in expected.items():
        require(addresses[site] == value,
                f"decoded relocated address mismatch for {site}")
    require(decoded["shader_loads"] and len(decoded["shader_loads"]) == 2,
            "decoded stream does not load VS/FS")
    loads = {int(item["state_block"]): item for item in decoded["shader_loads"]}
    for block, variant in ((v31.SB4_VS_SHADER, pair.vs),
                           (v31.SB4_FS_SHADER, pair.fs)):
        load = loads.get(block)
        require(load is not None, f"missing shader block {block}")
        require(load["state_src"] == v31.SS4_DIRECT and
                load["state_type"] == v31.ST4_SHADER and
                load["num_unit"] == variant.instrlen,
                f"shader block {block} state mismatch")
        require(len(load["code_words"]) * 4 == variant.binary_bytes and
                load["code_words"] == variant.binary_words and
                load["code_sha256"] == variant.binary_sha256,
                f"shader block {block} binary mismatch")
    spec = v31._target_spec(decoded)
    require(spec == v31.FIXED_SPEC,
            "relocated stream changed the fixed target geometry/format")
    draw = decoded["draws"][0]
    require(draw["prim_type"] == off.DI_PT_TRILIST and
            draw["source_select"] == off.DI_SRC_SEL_DMA and
            draw["index_size"] == off.INDEX4_SIZE_16_BIT and
            draw["count"] == 3 and draw["instances"] == 1 and
            draw["first_index"] == 0 and draw["max_indices"] == 3,
            "relocated draw shape changed")
    fences = [event for event in decoded["events"]
              if event["event"] == host.CACHE_FLUSH_TS]
    require(len(fences) == 1 and fences[0]["irq"],
            "relocated stream must contain one IRQ completion fence")
    require(draw["packet_index"] < fences[0]["packet_index"],
            "relocated draw must precede completion fence")
    # Required access policies for the typed resources.
    by_kind = resolved.by_kind()
    require(by_kind["target"].writable, "target controlled buffer is read-only")
    require(by_kind["vertex"].readable, "vertex controlled buffer is unreadable")
    require(by_kind["index"].readable, "index controlled buffer is unreadable")
    require(by_kind["marker"].writable, "marker controlled buffer is read-only")
    require(by_kind["vs_code"].readable and by_kind["fs_code"].readable,
            "shader code controlled buffers are unreadable")
    return resolved


def execute_v33_decoded(decoded: Mapping[str, Any], pair: v31.ProgramPair,
                        table: BufferTable
                        ) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    """Execute the relocated decoded stream through VFD/VPC/FS semantics.

    This is a host semantic mirror of the audited shaders, not an IR3 CPU or a
    hardware execution claim.  The independent CPU reference remains
    ``v31.cpu_reference_v31``.
    """
    resolved = verify_relocated_decoded(decoded, pair, table)
    vertex = resolved.by_kind()["vertex"]
    vertex_mapping = host.IovaMapping(
        address=vertex.iova, size=vertex.valid_length, owner=vertex.owner,
        generation=vertex.generation, readable=vertex.readable,
        writable=vertex.writable, guard_before=vertex.guard_before,
        guard_after=vertex.guard_after, active=True)
    regs = decoded["registers"]
    indices = list(struct.unpack("<3H", v31.INDEX_BYTES))
    clip_vertices = []
    vertex_colors = []
    for vertex_index in indices:
        xy = v31.decode_vfd_attribute(
            regs, 0, vertex_index, vertex_mapping, v31.VERTEX_BYTES)
        color = v31.decode_vfd_attribute(
            regs, 1, vertex_index, vertex_mapping, v31.VERTEX_BYTES)
        require(len(xy) == 2 and len(color) == 4,
                "V3.3 VFD attributes have unexpected arity")
        clip_vertices.append((xy[0], xy[1], 0.0, 1.0))
        vertex_colors.append(tuple(color))
    return v31._rasterize_decoded_pixels(
        v31._target_spec(decoded), clip_vertices, vertex_colors, indices,
        v31._viewport_from_registers(regs), v31.FIXED_SENTINEL)


def _buffer(kind: str, handle: int, generation: int, owner: str,
            mapping_iova: int, mapping_size: int, data_offset: int,
            valid_length: int, guard_before: int, guard_after: int,
            *, writable: bool) -> ControlledBuffer:
    return ControlledBuffer(
        kind=kind, handle=handle, generation=generation, owner=owner,
        mapping_iova=mapping_iova, mapping_size=mapping_size,
        data_offset=data_offset, valid_length=valid_length,
        guard_before=guard_before, guard_after=guard_after,
        readable=True, writable=writable, active=True)


def layout_a() -> BufferTable:
    """First deterministic non-fixed V3.3 layout (distinct high/low words)."""
    return BufferTable((
        _buffer("target", 0x1101, 11, "target", 0x00000012_34566000,
                0x4000, 0x80, 11840, 0x1000, 0x2000, writable=True),
        _buffer("vertex", 0x2201, 21, "vertices", 0x00000034_56789000,
                0x1000, 0x40, 36, 0x1000, 0x1000, writable=False),
        _buffer("index", 0x3301, 31, "indices", 0x00000056_789AB000,
                0x1000, 0x00, 6, 0x1000, 0x1000, writable=False),
        _buffer("marker", 0x4401, 41, "fence", 0x00000078_9ABC0000,
                0x1000, 0x40, 16, 0x1000, 0x1000, writable=True),
        _buffer("vs_code", 0x5501, 51, "vs-shader", 0x00000123_45678000,
                0x1000, 0x80, 128, 0x1000, 0x1000, writable=False),
        _buffer("fs_code", 0x6601, 61, "fs-shader", 0x00000456_789AB000,
                0x1000, 0x100, 128, 0x1000, 0x1000, writable=False),
    ))


def layout_b() -> BufferTable:
    """Second deterministic layout; VS code crosses a 32-bit carry boundary."""
    return BufferTable((
        _buffer("target", 0x1102, 12, "target", 0x00000010_80000000,
                0x3000, 0xC0, 11840, 0x2000, 0x1000, writable=True),
        _buffer("vertex", 0x2202, 22, "vertices", 0x00000021_23450000,
                0x2000, 0x3C0, 36, 0x1000, 0x1000, writable=False),
        _buffer("index", 0x3302, 32, "indices", 0x00000032_ABCD0000,
                0x1000, 0x00, 6, 0x1000, 0x1000, writable=False),
        _buffer("marker", 0x4402, 42, "fence", 0x00000043_DEAD0000,
                0x1000, 0x80, 16, 0x1000, 0x1000, writable=True),
        _buffer("vs_code", 0x5502, 52, "vs-shader", 0x000000A0_FFFFF000,
                0x2000, 0x1000, 128, 0x1000, 0x1000, writable=False),
        _buffer("fs_code", 0x6602, 62, "fs-shader", 0x000000B5_12345000,
                0x1000, 0x80, 128, 0x1000, 0x1000, writable=False),
    ))
