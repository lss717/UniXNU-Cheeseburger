#!/usr/bin/env python3
"""Emit deterministic host-only A5xx V3.4 fixed sysmem-style evidence."""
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
import a5xx_v34 as v34  # noqa: E402

HERE = Path(__file__).resolve().parent
PROGRAM_EVIDENCE = HERE / "evidence/20g81-v3-program.json"
FIXED_SEQUENCE = 0x22220001


def _reject(action, needle: str) -> bool:
    try:
        action()
    except (v34.V34Error, v33.V33Error) as exc:
        return needle in str(exc)
    return False


def _sha_words(words) -> str:
    return hashlib.sha256(
        bytes.fromhex("") if not words else
        __import__("struct").pack("<%dI" % len(words), *words)
    ).hexdigest()


def _frame_pixel(frame, x: int = 30, y: int = 17) -> list[int]:
    off_ = y * v31.FIXED_PITCH + x * 4
    bgra = list(frame.data[off_:off_ + 4])
    return [bgra[2], bgra[1], bgra[0], bgra[3]]


def _tail_ok(frame) -> bool:
    for y in range(v31.FIXED_HEIGHT):
        start = y * v31.FIXED_PITCH + v31.FIXED_WIDTH * 4
        end = (y + 1) * v31.FIXED_PITCH
        if any(value != v31.FIXED_SENTINEL for value in frame.data[start:end]):
            return False
    return True


def _run_layout(name: str, template: v34.V34Template,
                pair: v31.ProgramPair, table: v33.BufferTable) -> dict:
    result = v34.apply_v34_template(template, pair, table)
    frame, _ = v34.execute_v34_decoded(result.decoded, pair, table)
    reference, _ = v31.cpu_reference_v31()
    return {
        "command_words_sha256": _sha_words(result.words),
        "word_count": len(result.words),
        "changed_dword_indices": list(result.changed_dword_indices),
        "slot_word_indices": [slot.word_index for slot in template.slots],
        "resolved_iova": {kind: result.resolved.by_kind()[kind].iova
                          for kind in v33.BUFFER_KINDS},
        "decoded_frame_sha256": hashlib.sha256(frame.data).hexdigest(),
        "reference_frame_sha256": hashlib.sha256(reference.data).hexdigest(),
        "decoded_matches_reference": frame.data == reference.data,
        "row_tail_sentinels_intact": _tail_ok(frame),
        "pixel_30_17_rgba": _frame_pixel(frame),
    }


def _negative_report(template: v34.V34Template,
                     pair: v31.ProgramPair,
                     table: v33.BufferTable) -> dict:
    base_plan = v34.bind_v34_plan(template, table)
    # Stale/offset slot and inline-shader slot.
    stale_slot = replace(template, slots=(
        replace(template.slots[0], word_index=template.slots[0].word_index + 1),
        *template.slots[1:]))
    inline_slot = replace(template, slots=(
        replace(template.slots[0], word_index=template.code_spans[0][0]),
        *template.slots[1:]))

    # Missing state: remove the required HLSQ_UPDATE_CNTL packet.
    packets = host.decode_stream(template.words)
    missing_words = list(template.words)
    removed = False
    for packet in packets:
        if (packet.packet_type == 4 and
                packet.identifier == v34.REG_HLSQ_UPDATE_CNTL and
                len(packet.payload) == 1 and packet.payload[0] == 0xFFFFF):
            del missing_words[packet.offset:packet.offset + packet.total_dwords]
            removed = True
            break
    if not removed:
        raise RuntimeError("required HLSQ_UPDATE_CNTL packet missing in template")
    missing_template = replace(template, words=tuple(missing_words))

    # Wrong order: swap the first two packets (both six dwords in this stream).
    reordered_words = list(template.words)
    first, second = packets[0], packets[1]
    if first.total_dwords != 6 or second.total_dwords != 6:
        raise RuntimeError("unexpected first-packet sizes for reorder negative")
    reordered_words[0:6], reordered_words[6:12] = (
        reordered_words[6:12], reordered_words[0:6])
    reordered_template = replace(template, words=tuple(reordered_words))

    prefix5 = v34.build_v34_template(
        pair, FIXED_SEQUENCE, extra_leading_nops=5)
    stale_plan_out = list(template.words)
    stale_plan_words = tuple(stale_plan_out)
    stale_plan_rejected = _reject(
        lambda: v34.apply_v34_template(
            prefix5, pair, table, base_plan),
        "stale/misplaced relocation slot")
    stale_plan_atomic = tuple(stale_plan_out) == stale_plan_words

    readonly_table = v33.BufferTable(tuple(
        replace(buffer, writable=False)
        if buffer.kind == "target" else buffer
        for buffer in table.buffers))
    readonly_rejected = _reject(
        lambda: v34.apply_v34_template(template, pair, readonly_table),
        "read-only target")
    stale_generation = v34.V34Plan(tuple(
        replace(bound, generation=bound.generation + 1) if i == 0 else bound
        for i, bound in enumerate(base_plan.relocations)))
    stale_generation_rejected = _reject(
        lambda: v34.validate_v34_plan(template, pair, table, stale_generation),
        "stale generation")

    # Ring wrap/atomic behavior uses the same fixed capacity as the C++ core.
    result = v34.apply_v34_template(template, pair, table)
    ring = host.RingAllocator(1024, wptr=900, rptr=800)
    reservation = ring.allocate(list(result.words))
    ring_wrap = (reservation.wrapped and reservation.start == 0 and
                 reservation.next_wptr == 549 and
                 reservation.pad_header_index == 900 and
                 reservation.pad_skip_dwords == 123 and
                 ring.storage[1023] == 0xA5A5A5A5)
    full = host.RingAllocator(1024)
    full.allocate(list(result.words))
    full_before = list(full.storage)
    try:
        full.allocate(list(result.words))
        full_rejected = False
    except host.RingFull:
        full_rejected = full.storage == full_before
    return {
        "stale_start_offset_rejected": _reject(
            lambda: v34.validate_v34_template(stale_slot, pair),
            "stale/misplaced relocation slot"),
        "inline_shader_slot_rejected": _reject(
            lambda: v34.validate_v34_template(inline_slot, pair),
            "stale/misplaced relocation slot"),
        "missing_state_rejected": _reject(
            lambda: v34.validate_v34_template(missing_template, pair),
            "packet mismatch"),
        "reordered_state_rejected": _reject(
            lambda: v34.validate_v34_template(reordered_template, pair),
            "packet mismatch"),
        "stale_plan_rejected": stale_plan_rejected,
        "stale_plan_atomic": stale_plan_atomic,
        "read_only_target_rejected": readonly_rejected,
        "stale_generation_rejected": stale_generation_rejected,
        "ring_wrap_ok": ring_wrap,
        "ring_full_rejected": full_rejected,
    }


def _disabled_features(decoded: v34.V34Decoded) -> dict:
    regs = decoded.registers
    direct_loads = 0
    indirect_loads = 0
    bypass_render_mode = False
    event_names: list[int] = []
    for packet in decoded.packets:
        if packet.packet_type == 7 and packet.identifier == v31.CP_LOAD_STATE4:
            src = (packet.payload[0] >> 16) & 0x3
            if src == v31.SS4_DIRECT:
                direct_loads += 1
            elif src == v31.SS4_INDIRECT:
                indirect_loads += 1
        if (packet.packet_type == 7 and
                packet.identifier == v34.CP_SET_RENDER_MODE and
                len(packet.payload) == 5 and
                packet.payload[0] == 1):
            bypass_render_mode = True
        if packet.packet_type == 7 and packet.identifier == v34.CP_EVENT_WRITE:
            event_names.append(packet.payload[0] & 0xFF)
    mrt_unused_zero = all(
        regs.get(v34.REG_RB_MRT_BUF_INFO + 7 * i, 0) == 0
        for i in range(1, 8))
    texture_counts_zero = (
        all(regs.get(0xE700 + i, 0) == 0 for i in range(4)) and
        all(regs.get(0xE750 + i, 0) == 0 for i in range(2)))
    return {
        "single_target": regs.get(v31.REG_RB_RENDER_COMPONENTS) == 0xF,
        "inactive_mrt_descriptors_zero": mrt_unused_zero,
        "single_sample": (
            regs.get(v34.REG_TPL1_TP_RAS_MSAA_CNTL) == 0 and
            regs.get(v34.REG_TPL1_TP_RAS_MSAA_CNTL + 1) == 4 and
            regs.get(v34.REG_RB_RAS_MSAA_CNTL) == 0 and
            regs.get(v34.REG_RB_RAS_MSAA_CNTL + 1) == 4 and
            regs.get(v34.REG_GRAS_SC_RAS_MSAA_CNTL) == 0 and
            regs.get(v34.REG_GRAS_SC_RAS_MSAA_CNTL + 1) == 4),
        "depth_disabled": regs.get(v31.REG_RB_DEPTH_CNTL) == 0x1C and
                           regs.get(v34.REG_RB_DEPTH_BUFFER_INFO) == 0,
        "blend_disabled": (
            regs.get(v31.REG_SP_BLEND_CNTL) == 0x100 and
            regs.get(v31.REG_RB_BLEND_CNTL) == 0xFFFF0000 and
            regs.get(v31.REG_RB_MRT_BLEND_CONTROL0) == 0),
        "texture_counts_zero": texture_counts_zero,
        "render_mode_bypass": bypass_render_mode,
        "direct_shader_loads": direct_loads,
        "indirect_shader_loads": indirect_loads,
        "event_ids": event_names,
        "gpu_execution_claimed": False,
        "ir3_execution_claimed": False,
    }


def build_report() -> dict:
    program_evidence = json.loads(PROGRAM_EVIDENCE.read_text())
    pair = v31.ProgramPair.from_compiled_evidence(program_evidence)
    template = v34.build_v34_template(pair, FIXED_SEQUENCE)
    table_a = v33.layout_a()
    table_b = v33.layout_b()
    result_a = v34.apply_v34_template(template, pair, table_a)
    decoded_clean = result_a.decoded
    frame_a, _ = v34.execute_v34_decoded(decoded_clean, pair, table_a)
    report_a = _run_layout("layout_a", template, pair, table_a)
    report_b = _run_layout("layout_b", template, pair, table_b)
    prefixes = {}
    for n in (1, 5):
        prefix = v34.build_v34_template(
            pair, FIXED_SEQUENCE, extra_leading_nops=n)
        rr = v34.apply_v34_template(prefix, pair, table_b)
        frame, _ = v34.execute_v34_decoded(rr.decoded, pair, table_b)
        reference, _ = v31.cpu_reference_v31()
        prefixes[str(n)] = {
            "word_count": len(rr.words),
            "slot_word_indices": [slot.word_index for slot in prefix.slots],
            "changed_dword_indices": list(rr.changed_dword_indices),
            "stream_sha256": _sha_words(rr.words),
            "decoded_matches_reference": frame.data == reference.data,
            "row_tail_sentinels_intact": _tail_ok(frame),
        }
    polluted_template = v34.build_v34_template(
        pair, FIXED_SEQUENCE, prior_pollution=True)
    polluted_result = v34.apply_v34_template(
        polluted_template, pair, table_a)
    polluted_frame, _ = v34.execute_v34_decoded(
        polluted_result.decoded, pair, table_a)
    reference, _ = v31.cpu_reference_v31()
    critical = v34.critical_final_state()
    replay = v34.replay_register_state(
        decoded_clean.packets, v34.polluted_state_sample())
    critical_recovered = all(
        polluted_result.decoded.registers.get(reg) == value
        for reg, value in critical.items()) and all(
        replay.get(reg) == value for reg, value in critical.items())
    polluted = {
        "word_count": len(polluted_result.words),
        "slot_word_indices": [slot.word_index
                              for slot in polluted_template.slots],
        "critical_registers_recovered": critical_recovered,
        "decoded_matches_reference": polluted_frame.data == reference.data,
        "row_tail_sentinels_intact": _tail_ok(polluted_frame),
        "stream_sha256": _sha_words(polluted_result.words),
    }
    return {
        "schema": 1,
        "kind": "a5xx-v34-fixed-sysmem-triangle-host",
        "qualification": {
            "compiled_program_input": True,
            "host_command_model": True,
            "ordered_state_template": True,
            "encoder_generated_relocation_table": True,
            "independent_packet_decode": True,
            "single_target_single_sample_no_depth_no_texture_no_blend": True,
            "fixed_v33_vector_preserved": True,
            "hardware": False,
            "pixels": False,
            "gpu_execution_ready": False,
            "device_access": False,
            "ir3_execution_claimed": False,
        },
        "provenance": {
            "program_evidence_path": "tools/a540/evidence/20g81-v3-program.json",
            "program_evidence_sha256": hashlib.sha256(
                PROGRAM_EVIDENCE.read_bytes()).hexdigest(),
            "fixed_v32_stream_sha256": v31.sha256_le32(
                v31.build_v31_triangle_words(pair, FIXED_SEQUENCE)),
            "fixed_sequence": hex(FIXED_SEQUENCE),
            "note": ("V3.4 is a host-only fixed-state sysmem-style model. "
                     "It uses pinned Mesa 25.0.7 ordering/values for a qualified "
                     "subset, not a full fd5_emit_state implementation or IR3 execution."),
        },
        "template": {
            "word_count": len(template.words),
            "stream_sha256": _sha_words(template.words),
            "slot_sites": [slot.site for slot in template.slots],
            "slot_word_indices": [slot.word_index for slot in template.slots],
            "state_spans": [
                {"name": span.name, "first_word": span.first_word,
                 "end_word": span.end_word}
                for span in template.state_spans
            ],
            "code_spans": [list(span) for span in template.code_spans],
        },
        "layouts": {"layout_a": report_a, "layout_b": report_b},
        "prefix_tests": prefixes,
        "pollution_recovery": polluted,
        "disabled_features": _disabled_features(decoded_clean),
        "negative_tests": _negative_report(template, pair, table_a),
        "limitations": [
            "host-only model; no IR3 CPU or GPU pixel execution",
            "qualified fixed scenario subset, not full fd5_emit_state/restore",
            "no GMEM tiling, no indirect draw, no textures/depth/blend/MSAA",
            "no real SMMU/IOVA, power, clock, firmware or submission ownership",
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
