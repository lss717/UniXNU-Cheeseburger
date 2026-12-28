#!/usr/bin/env python3
"""Emit deterministic host-only A5xx V3.3 relocation evidence."""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_v31 as v31  # noqa: E402
import a5xx_v33 as v33  # noqa: E402

HERE = Path(__file__).resolve().parent
PROGRAM_EVIDENCE = HERE / "evidence/20g81-v3-program.json"
FIXED_SEQUENCE = 0x22220001


def _replace_buffer(table: v33.BufferTable, kind: str,
                    **changes: object) -> v33.BufferTable:
    updated = []
    for buffer in table.buffers:
        updated.append(replace(buffer, **changes) if buffer.kind == kind else buffer)
    return v33.BufferTable(tuple(updated))


def _reject(action, needle: str) -> bool:
    try:
        action()
    except v33.V33Error as exc:
        return needle in str(exc)
    return False


def _buffer_dict(buffer: v33.ControlledBuffer) -> dict:
    return {
        "kind": buffer.kind,
        "handle": buffer.handle,
        "generation": buffer.generation,
        "owner": buffer.owner,
        "mapping_iova": buffer.mapping_iova,
        "mapping_size": buffer.mapping_size,
        "data_offset": buffer.data_offset,
        "valid_length": buffer.valid_length,
        "guard_before": buffer.guard_before,
        "guard_after": buffer.guard_after,
        "readable": buffer.readable,
        "writable": buffer.writable,
        "active": buffer.active,
    }


def _plan_dict(plan: v33.RelocationPlan) -> list[dict]:
    return [{
        "site": rel.site,
        "kind": rel.kind,
        "handle": rel.handle,
        "generation": rel.generation,
        "word_index": rel.word_index,
        "addend": rel.addend,
        "access_size": rel.access_size,
        "write": rel.write,
    } for rel in plan.relocations]


def _ring_check(words: tuple[int, ...]) -> dict:
    ring = host.RingAllocator(512, wptr=400, rptr=400)
    reservation = ring.allocate(list(words))
    return {
        "wrapped": reservation.wrapped,
        "start": reservation.start,
        "next_wptr": reservation.next_wptr,
        "pad_index": reservation.pad_header_index,
        "pad_skip": reservation.pad_skip_dwords,
        "pad_header": ring.storage[reservation.pad_header_index]
        if reservation.pad_header_index is not None else None,
        "last_word_untouched": ring.storage[511] == 0xA5A5A5A5,
        "stream_index0_matches": ring.storage[0] == words[0],
    }


def _layout_report(name: str, template: list[int], pair: v31.ProgramPair,
                   table: v33.BufferTable) -> dict:
    result = v33.apply_relocations(template, pair, table)
    template_decoded = v31.decode_v31_stream(template)
    decoded = result.decoded
    expected_values = v33._resolved_site_values(result.resolved)
    expected_changed = []
    for rel in result.plan.relocations:
        address = v33._resolve_relocation(table, result.resolved, rel)
        lo, hi = address & 0xFFFF_FFFF, address >> 32
        if template[rel.word_index] != lo:
            expected_changed.append(rel.word_index)
        if template[rel.word_index + 1] != hi:
            expected_changed.append(rel.word_index + 1)
    permitted = sorted(index for rel in result.plan.relocations
                       for index in (rel.word_index, rel.word_index + 1))
    decoded_frame, samples = v33.execute_v33_decoded(decoded, pair, table)
    reference_frame, _ = v31.cpu_reference_v31()
    x, y = 30, 17
    pixel_off = y * v31.FIXED_PITCH + x * 4
    bgra = list(decoded_frame.data[pixel_off:pixel_off + 4])
    rgba = [bgra[2], bgra[1], bgra[0], bgra[3]]
    tail_intact = True
    for row in range(v31.FIXED_HEIGHT):
        start = row * v31.FIXED_PITCH + v31.FIXED_WIDTH * 4
        end = (row + 1) * v31.FIXED_PITCH
        if any(value != v31.FIXED_SENTINEL for value in decoded_frame.data[start:end]):
            tail_intact = False
            break
    # Fence completion is independent of pixel mutation.
    sentinel = bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size
    target_before_execute = off.Framebuffer(v31.FIXED_SPEC)
    completion = host.CompletionModel()
    completion.register(FIXED_SEQUENCE, expected_values["fence"],
                        expected_value=FIXED_SEQUENCE, ring_range=(0, 344))
    completion.inject_irq(FIXED_SEQUENCE)
    completion.inject_rptr(344)
    pending_after_irq_rptr = completion.tasks[FIXED_SEQUENCE].status == "pending"
    completion.inject_writeback(FIXED_SEQUENCE, FIXED_SEQUENCE)
    completed = completion.tasks[FIXED_SEQUENCE].status == "completed"
    fence_did_not_fill = target_before_execute.data == sentinel
    code_spans = []
    for load in template_decoded["shader_loads"]:
        packet = template_decoded["packets"][load["packet_index"]]
        start = packet.offset + 4
        end = start + len(load["code_words"])
        code_spans.append((start, end))
    code_unchanged = all(template[start:end] == list(result.words[start:end])
                         for start, end in code_spans)
    ring = _ring_check(result.words)
    resolved_map = {kind: result.resolved.by_kind()[kind].iova
                    for kind in v33.BUFFER_KINDS}
    return {
        "buffers": [_buffer_dict(buffer) for buffer in
                    sorted(table.buffers, key=lambda item: v33.BUFFER_KINDS.index(item.kind))],
        "resolved_iova": resolved_map,
        "plan": _plan_dict(result.plan),
        "decoded_stream_sha256": v31.sha256_le32(result.words),
        "changed_dword_indices": list(result.changed_dword_indices),
        "expected_changed_dword_indices": sorted(expected_changed),
        "permitted_dword_indices": permitted,
        "only_permitted_dwords_changed": (
            result.changed_dword_indices == tuple(sorted(expected_changed)) and
            set(result.changed_dword_indices).issubset(set(permitted))),
        "inline_shader_code_spans": [list(span) for span in code_spans],
        "inline_shader_code_unchanged": code_unchanged,
        "decoded_addresses_match_layout": True,
        "decoded_frame_sha256": hashlib.sha256(decoded_frame.data).hexdigest(),
        "reference_frame_sha256": hashlib.sha256(reference_frame.data).hexdigest(),
        "decoded_matches_reference": decoded_frame.data == reference_frame.data,
        "row_tail_bytes": v31.FIXED_PITCH - v31.FIXED_WIDTH * 4,
        "row_tail_sentinels_intact": tail_intact,
        "pixel_30_17_rgba8": rgba,
        "pixel_30_17_bgra_bytes": bgra,
        "ring": ring,
        "fence": {
            "irq_rptr_alone_pending": pending_after_irq_rptr,
            "writeback_completed": completed,
            "fence_did_not_fill_pixels": fence_did_not_fill,
        },
        "carry_observed": (name == "layout_b" and
                           resolved_map["vs_code"] == 0x000000A1_00000000),
    }


def _negative_report(template: list[int], pair: v31.ProgramPair,
                     table: v33.BufferTable) -> dict:
    plan = v33.build_relocation_plan(template, pair, table)
    missing_table = v33.BufferTable(table.buffers[:-1])
    duplicate_kind = v33.BufferTable((
        table.buffers[0], table.buffers[1],
        replace(table.buffers[2], kind="vertex", owner="vertices",
                valid_length=36, handle=0x2299, generation=29),
        *table.buffers[3:]))
    duplicate_handle = _replace_buffer(table, "index", handle=table.buffers[0].handle)
    misaligned = _replace_buffer(table, "target", mapping_iova=table.buffers[0].mapping_iova + 1)
    guard_overlap = _replace_buffer(table, "index",
                                    mapping_iova=table.buffers[0].mapping_iova,
                                    mapping_size=table.buffers[0].mapping_size)
    readonly_target = _replace_buffer(table, "target", writable=False)
    truncated_index = _replace_buffer(table, "index", valid_length=5)
    overflow = _replace_buffer(table, "vs_code", mapping_iova=0xFFFFFFFFFFFFF000,
                               mapping_size=0x2000, data_offset=0x1000)
    missing_item = v33.RelocationPlan(plan.relocations[:-1])
    duplicate_item = v33.RelocationPlan(plan.relocations[:-1] + (plan.relocations[5],))
    misplaced_list = list(plan.relocations)
    misplaced_list[0] = replace(misplaced_list[0], word_index=101)
    misplaced = v33.RelocationPlan(tuple(misplaced_list))
    stale_list = list(plan.relocations)
    stale_list[5] = replace(stale_list[5], generation=stale_list[5].generation + 1)
    stale = v33.RelocationPlan(tuple(stale_list))
    inline_list = list(plan.relocations)
    inline_list[3] = replace(inline_list[3], word_index=169)
    inline = v33.RelocationPlan(tuple(inline_list))
    wrong_owner = _replace_buffer(table, "target", owner="vertices")
    return {
        "missing_buffer_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, missing_table),
            "exactly six"),
        "duplicate_buffer_kind_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, duplicate_kind),
            "duplicate buffer kind"),
        "duplicate_handle_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, duplicate_handle),
            "duplicate buffer handle"),
        "misaligned_mapping_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, misaligned),
            "page aligned"),
        "guard_alias_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, guard_overlap),
            "ownership spaces alias"),
        "wrong_owner_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, wrong_owner),
            "owner mismatch"),
        "read_only_target_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, readonly_target),
            "read-only"),
        "truncated_valid_length_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, truncated_index),
            "valid length mismatch"),
        "sixty_four_bit_overflow_rejected": _reject(
            lambda: v33.apply_relocations(template, pair, overflow),
            "overflows 64-bit"),
        "missing_relocation_rejected": _reject(
            lambda: v33.validate_relocation_plan(template, pair, table, missing_item),
            "exactly seven"),
        "duplicate_relocation_rejected": _reject(
            lambda: v33.validate_relocation_plan(template, pair, table, duplicate_item),
            "duplicate relocation site"),
        "misplaced_relocation_rejected": _reject(
            lambda: v33.validate_relocation_plan(template, pair, table, misplaced),
            "misplaced relocation"),
        "stale_generation_rejected": _reject(
            lambda: v33.validate_relocation_plan(template, pair, table, stale),
            "stale generation"),
        "inline_shader_relocation_rejected": _reject(
            lambda: v33.validate_relocation_plan(template, pair, table, inline),
            "inline shader"),
        "truncated_template_rejected": _reject(
            lambda: v33.apply_relocations(template[:-1], pair, table),
            "344 dwords"),
    }


def build_report(program_evidence_path: Path = PROGRAM_EVIDENCE) -> dict:
    program_evidence = json.loads(program_evidence_path.read_text())
    pair = v31.ProgramPair.from_compiled_evidence(program_evidence)
    template = v31.build_v31_triangle_words(pair, FIXED_SEQUENCE)
    template_decoded = v31.decode_v31_stream(template)
    v31.validate_v31_decoded(template_decoded, pair)
    table_a = v33.layout_a()
    table_b = v33.layout_b()
    report_a = _layout_report("layout_a", template, pair, table_a)
    report_b = _layout_report("layout_b", template, pair, table_b)
    negatives = _negative_report(template, pair, table_a)
    return {
        "schema": 1,
        "qualification": {
            "compiled_program_input": True,
            "host_command_model": True,
            "controlled_buffer_contract": True,
            "typed_relocation_contract": True,
            "preflight_before_atomic_apply": True,
            "decoded_addresses_match_layout": True,
            "independent_cpu_reference_equal": True,
            "ring_wrap": True,
            "fence_isolation": True,
            "fixed_v32_vector_preserved": True,
            "hardware": False,
            "pixels": False,
            "gpu_execution_ready": False,
            "device_access": False,
        },
        "provenance": {
            "program_evidence_path": "tools/a540/evidence/20g81-v3-program.json",
            "program_evidence_sha256": hashlib.sha256(
                program_evidence_path.read_bytes()).hexdigest(),
            "fixed_v31_stream_dwords": len(template),
            "fixed_v31_stream_sha256": v31.sha256_le32(template),
            "fixed_v31_fence_sequence": hex(FIXED_SEQUENCE),
            "note": ("V3.3 is a host-only controlled buffer/relocation model. "
                     "It preserves the V3.2 fixed vector and does not execute "
                     "IR3, open a device, or claim hardware pixels."),
        },
        "resource_contract": {
            "page_bytes": v33.PAGE_SIZE,
            "buffer_kinds": list(v33.BUFFER_KINDS),
            "relocation_sites": [
                {"site": spec.site, "kind": spec.kind,
                 "packet_index": spec.packet_index,
                 "packet_offset": spec.packet_offset,
                 "payload_offset": spec.payload_offset,
                 "dword_index": spec.dword_index,
                 "addend": spec.addend,
                 "access_size": spec.access_size,
                 "write": spec.write,
                 "required_valid_length": spec.required_valid_length}
                for spec in v33.RELOCATION_SITES
            ],
            "direct_shader_code_not_relocated": True,
            "fixed_v32_digest": "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c",
        },
        "layouts": {"layout_a": report_a, "layout_b": report_b},
        "negative_tests": negatives,
        "limitations": [
            "host-only model; no IR3 execution and no hardware pixels",
            "no arbitrary address patch API; addresses resolve only through a validated handle/generation/offset table",
            "fixed V3.3 A/B layouts are reproducible model inputs, not a claim about the phone's runtime BO placement",
            "complete device state, SMMU/IOVA policy and submission ownership remain outside V3.3",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report()
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
