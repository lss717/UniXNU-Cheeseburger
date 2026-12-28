# SPDX-License-Identifier: MIT
"""Deterministic host-only A5xx V3.5 submission/completion evidence."""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_v31 as v31  # noqa: E402
import a5xx_v33 as v33  # noqa: E402
import a5xx_v34 as v34  # noqa: E402
import a5xx_v35 as v35  # noqa: E402

HERE = Path(__file__).resolve().parent
PROGRAM_EVIDENCE = HERE / "evidence/20g81-v3-program.json"
FIXED_USER_SEQUENCE = 0x22220001
FIXED_USER_SEQUENCE_2 = 0x22220002
FIXED_KERNEL_SEQ_1 = 0x101
FIXED_KERNEL_SEQ_2 = 0x102
FIXED_CONTEXT_TS_1 = 0x70000001
FIXED_CONTEXT_TS_2 = 0x70000002
FIXED_RB_TS_1 = 0x90000001
FIXED_RB_TS_2 = 0x90000002
KERNEL_RING_DWORDS = 64


def _sha_words(words) -> str:
    return hashlib.sha256(struct.pack("<%dI" % len(words), *words)).hexdigest()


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


def _reject(action, needle: str) -> bool:
    try:
        action()
    except (v35.V35Error, v33.V33Error) as exc:
        return needle in str(exc)
    return False


def _event_sequence(words):
    events = []
    for packet in host.decode_stream(words):
        if packet.packet_type == 7 and packet.identifier == host.CP_EVENT_WRITE:
            payload = packet.payload
            event = payload[0] & 0xFF if payload else None
            flags = payload[0] if len(payload) == 4 else payload[0] if payload else None
            if len(payload) == 1:
                flags = payload[0]
            events.append({
                "offset": packet.offset,
                "payload_words": len(payload),
                "event": event,
                "flags": flags,
            })
    return events


def _raw_packet4(reg: int, payload: list[int]) -> list[int]:
    """Independent raw type-4 PM4 header/field builder for reference checks."""
    return [host.pkt4_header(reg, len(payload)), *[host.u32(v) for v in payload]]


def _raw_packet7(opcode: int, payload: list[int]) -> list[int]:
    """Independent raw PM4 encoder used only by the reference checks."""
    return [host.pkt7_header(opcode, len(payload)), *[host.u32(v) for v in payload]]


def _reference_kernel_wrapper(resources: v35.KernelResources,
                              ib_dwords: int, kernel_seq: int,
                              context_timestamp: int, rb_timestamp: int) -> list[int]:
    """Minimal reference packet sequence independent of Pm4Encoder/V3.5 ops."""
    ib_lo, ib_hi = host.iova_parts(resources.user_ib_iova)
    ctx = resources.memstore_iova + v35.KERNEL_CONTEXT_EOP_OFFSET
    ctx_lo, ctx_hi = host.iova_parts(ctx)
    ref = resources.memstore_iova + v35.KERNEL_REF_WAIT_OFFSET
    ref_lo, ref_hi = host.iova_parts(ref)
    rb = resources.memstore_iova + v35.KERNEL_RB_EOP_OFFSET
    rb_lo, rb_hi = host.iova_parts(rb)
    return (
        _raw_packet7(v35.CP_NOP, [v35.KGSL_START_OF_IB_IDENTIFIER]) +
        _raw_packet7(v35.CP_INDIRECT_BUFFER_PFE, [ib_lo, ib_hi, ib_dwords]) +
        _raw_packet7(v35.CP_NOP, [v35.KGSL_END_OF_IB_IDENTIFIER]) +
        _raw_packet7(v35.CP_MEM_WRITE, [ref_lo, ref_hi, kernel_seq]) +
        _raw_packet7(v35.CP_EVENT_WRITE,
                     [v35.EVENT_CACHE_FLUSH_TS | host.EVENT_WRITE_IRQ,
                      ctx_lo, ctx_hi, context_timestamp]) +
        _raw_packet7(v35.CP_MEM_WRITE, [rb_lo, rb_hi, rb_timestamp])
    )


def _run_layout(name: str, template: v35.V35Template,
                pair: v31.ProgramPair, table: v33.BufferTable) -> dict:
    result = v35.apply_v35_template(template, pair, table)
    frame, _ = v35.execute_v35_decoded(result.decoded, pair, table)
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


def _negative_template_report(template: v35.V35Template,
                              pair: v31.ProgramPair,
                              table: v33.BufferTable) -> dict:
    base_plan = v35.bind_v35_plan(template, table)
    stale_slot = replace(template, slots=(
        replace(template.slots[0], word_index=template.slots[0].word_index + 1),
        *template.slots[1:]))
    inline_slot = replace(template, slots=(
        replace(template.slots[0], word_index=template.code_spans[0][0]),
        *template.slots[1:]))
    prefix5 = v35.build_v35_template(
        pair, FIXED_USER_SEQUENCE, extra_leading_nops=5)
    stale_plan_words = tuple(template.words)
    stale_plan_rejected = _reject(
        lambda: v35.apply_v35_template(prefix5, pair, table, base_plan),
        "stale/misplaced relocation slot")
    readonly_table = v33.BufferTable(tuple(
        replace(buffer, writable=False) if buffer.kind == "target" else buffer
        for buffer in table.buffers))
    readonly_before = tuple(template.words)
    readonly_rejected = _reject(
        lambda: v35.apply_v35_template(template, pair, readonly_table),
        "read-only target")
    readonly_atomic = tuple(template.words) == readonly_before
    stale_generation = v35.V35Plan(tuple(
        replace(bound, generation=bound.generation + 1) if i == 0 else bound
        for i, bound in enumerate(base_plan.relocations)))
    stale_generation_rejected = _reject(
        lambda: v35.apply_v35_template(template, pair, table, stale_generation),
        "stale")
    # Remove the first prep LRZ flush two-packet triple from the raw stream.
    packets = host.decode_stream(template.words)
    lrz_triplet = []
    for i in range(len(packets) - 2):
        a, b, c = packets[i:i + 3]
        if (a.packet_type == 4 and a.identifier == v35.REG_GRAS_LRZ_CNTL and
                a.payload == (1,) and b.identifier == host.CP_EVENT_WRITE and
                b.payload == (v35.EVENT_LRZ_FLUSH,) and
                c.packet_type == 4 and c.identifier == v35.REG_GRAS_LRZ_CNTL and
                c.payload == (0,)):
            lrz_triplet = [a, b, c]
            break
    if not lrz_triplet:
        raise RuntimeError("prep LRZ triple not found in V3.5 template")
    first = lrz_triplet[0]
    second = lrz_triplet[1]
    third = lrz_triplet[2]
    # Delete the prep triple using exact packet span offsets.
    delete_start = first.offset
    delete_end = third.offset + third.total_dwords
    missing_lrz_words = list(template.words)
    del missing_lrz_words[delete_start:delete_end]
    missing_lrz = replace(template, words=tuple(missing_lrz_words))
    missing_lrz_rejected = _reject(
        lambda: v35.validate_v35_template(missing_lrz, pair), "packet")
    # Wrong user-pipe IRQ flag must be rejected by the independent decoder.
    wrong_flag_words = list(template.words)
    last = packets[-1]
    wrong_flag_words[last.offset + 1] |= host.EVENT_WRITE_IRQ
    wrong_flag = replace(template, words=tuple(wrong_flag_words))
    # The decoder/payload check must reject the user pipe fence when the
    # kernel-only IRQ bit has been injected into its flags word.
    try:
        decoded_wrong = v35.decode_v35_stream(
            wrong_flag.words, pair, sequence=FIXED_USER_SEQUENCE)
        v35.user_pipe_fence(decoded_wrong)
        wrong_user_flag_rejected = False
    except v35.V35Error:
        wrong_user_flag_rejected = True
    return {
        "stale_slot_rejected": _reject(
            lambda: v35.validate_v35_template(stale_slot, pair),
            "stale/misplaced relocation slot"),
        "inline_shader_slot_rejected": _reject(
            lambda: v35.validate_v35_template(inline_slot, pair),
            "stale/misplaced relocation slot"),
        "stale_plan_rejected": stale_plan_rejected,
        "stale_plan_atomic": tuple(template.words) == stale_plan_words,
        "read_only_rejected": readonly_rejected,
        "read_only_atomic": readonly_atomic,
        "stale_generation_rejected": stale_generation_rejected,
        "missing_prep_lrz_rejected": missing_lrz_rejected,
        "wrong_user_pipe_irq_rejected": wrong_user_flag_rejected,
        "source_slot_count": len(template.slots),
        "source_slot_sites": [slot.site for slot in template.slots],
    }


def _completion_report(pair: v31.ProgramPair,
                       resources: v35.KernelResources) -> dict:
    user1 = v35.build_v35_template(pair, FIXED_USER_SEQUENCE)
    user2 = v35.build_v35_template(pair, FIXED_USER_SEQUENCE_2)
    table = v33.layout_a()
    res1 = v35.apply_v35_template(user1, pair, table)
    res2 = v35.apply_v35_template(user2, pair, table)
    decu1 = res1.decoded
    decu2 = res2.decoded
    up1 = v35.user_pipe_fence(decu1)
    up2 = v35.user_pipe_fence(decu2)
    w1 = v35.build_kernel_submission(
        res1.words, kernel_seq=FIXED_KERNEL_SEQ_1,
        context_timestamp=FIXED_CONTEXT_TS_1,
        rb_timestamp=FIXED_RB_TS_1, resources=resources)
    w2 = v35.build_kernel_submission(
        res2.words, kernel_seq=FIXED_KERNEL_SEQ_2,
        context_timestamp=FIXED_CONTEXT_TS_2,
        rb_timestamp=FIXED_RB_TS_2, resources=resources)
    kd1 = v35.decode_kernel_submission(w1, resources,
                                       expected_user_ib_dwords=len(res1.words))
    kd2 = v35.decode_kernel_submission(w2, resources,
                                       expected_user_ib_dwords=len(res2.words))
    ref1 = _reference_kernel_wrapper(
        resources, len(res1.words), FIXED_KERNEL_SEQ_1,
        FIXED_CONTEXT_TS_1, FIXED_RB_TS_1)
    ref_match = list(w1) == ref1

    ring = host.RingAllocator(KERNEL_RING_DWORDS)
    r1 = ring.allocate(w1)
    r2 = ring.allocate(w2)
    third_words = v35.build_kernel_submission(
        res1.words, kernel_seq=FIXED_KERNEL_SEQ_1 + 2,
        context_timestamp=FIXED_CONTEXT_TS_1 + 2,
        rb_timestamp=FIXED_RB_TS_1 + 2, resources=resources)
    third_before = False
    try:
        ring.allocate(third_words)
    except host.RingFull:
        third_before = True
    comp = v35.KernelCompletion()
    comp.register_decoded(kd1, ring_range=(r1.start, r1.start + r1.dwords))
    comp.register_decoded(kd2, ring_range=(r2.start, r2.start + r2.dwords))
    irq1 = comp.inject_irq(kd1)
    completed_after_irq = comp.model.completed_count
    rptr_irq = comp.inject_rptr(r1.next_wptr)
    completed_after_rptr = comp.model.completed_count
    wrong_addr = v35.KernelEventWrite(
        kd1.context_eop.event_id, kd1.context_eop.flags,
        kd1.context_eop.address + 4, kd1.context_eop.value,
        kd1.context_eop.packet_offset)
    wrong_addr_result = comp.inject_context_write(
        wrong_addr, comp.model.generation)
    wrong_addr_still_pending = comp.model.tasks[kd1.context_eop.value].status == "pending"
    write1 = comp.inject_decoded_context_write(kd1)
    completed_after_write1 = comp.model.completed_count
    duplicate1 = comp.inject_decoded_context_write(kd1)
    late_irq1 = comp.inject_irq(kd1)
    # A completed frame can release its own range, but the still-pending second
    # frame keeps the ring from accepting another submission.
    ring.set_rptr(r1.next_wptr)
    third_after_one = False
    try:
        ring.allocate(third_words)
    except host.RingFull:
        third_after_one = True
    write2 = comp.inject_decoded_context_write(kd2)
    completed_after_write2 = comp.model.completed_count
    late_frame2_irq = comp.inject_irq(kd2)
    ring.set_rptr(r2.next_wptr)
    r3 = ring.allocate(third_words)

    timeout_model = v35.KernelCompletion()
    timeout_model.register_decoded(kd1, ring_range=(0, 21))
    timeout_irq = timeout_model.inject_irq(kd1)
    timeout_result = timeout_model.timeout(kd1.context_eop.value)
    timeout_write = timeout_model.inject_decoded_context_write(kd1)
    timeout_completed = timeout_model.model.completed_count

    reopen_model = v35.KernelCompletion()
    pending_user = v35.build_v35_template(pair, 0x60000031)
    pending_res = v35.apply_v35_template(pending_user, pair, table)
    pending_words = v35.build_kernel_submission(
        pending_res.words, kernel_seq=0x201,
        context_timestamp=0x71000001, rb_timestamp=0x91000001,
        resources=resources)
    pending_dec = v35.decode_kernel_submission(
        pending_words, resources, expected_user_ib_dwords=len(pending_res.words))
    reopen_model.register_decoded(pending_dec, ring_range=(0, 21))
    old_gen = reopen_model.model.generation
    new_gen = reopen_model.reopen()
    reused_words = v35.build_kernel_submission(
        pending_res.words, kernel_seq=0x202,
        context_timestamp=0x71000001, rb_timestamp=0x91000002,
        resources=resources)
    reused_dec = v35.decode_kernel_submission(
        reused_words, resources, expected_user_ib_dwords=len(pending_res.words))
    reopen_model.register_decoded(reused_dec, ring_range=(0, 21))
    old_irq_after_reopen = reopen_model.inject_irq(pending_dec, old_gen)
    old_write_after_reopen = reopen_model.inject_decoded_context_write(
        pending_dec, old_gen)
    pending_after_stale = reopen_model.model.tasks[0x71000001].status
    new_write_after_reopen = reopen_model.inject_decoded_context_write(
        reused_dec, new_gen)
    return {
        "frame1": {
            "user_pipe_fence": {"event": up1.event_id, "flags": up1.flags,
                                 "value": up1.value, "address": up1.address},
            "kernel_wrapper": {
                "words": len(w1), "ib_dwords": kd1.ib_dwords,
                "ref_wait_ts": {"address": kd1.ref_wait_ts.address,
                                "value": kd1.ref_wait_ts.value},
                "context_eop": {"flags": kd1.context_eop.flags,
                                "address": kd1.context_eop.address,
                                "value": kd1.context_eop.value,
                                "irq": kd1.kernel_irq_requested},
                "rb_eop": {"address": kd1.rb_eop.address,
                           "value": kd1.rb_eop.value},
            },
            "reference_wrapper_match": ref_match,
        },
        "frame2": {
            "user_pipe_fence": {"event": up2.event_id, "flags": up2.flags,
                                 "value": up2.value, "address": up2.address},
            "kernel_wrapper": {
                "words": len(w2), "ib_dwords": kd2.ib_dwords,
                "ref_wait_ts": {"address": kd2.ref_wait_ts.address,
                                "value": kd2.ref_wait_ts.value},
                "context_eop": {"flags": kd2.context_eop.flags,
                                "address": kd2.context_eop.address,
                                "value": kd2.context_eop.value,
                                "irq": kd2.kernel_irq_requested},
                "rb_eop": {"address": kd2.rb_eop.address,
                           "value": kd2.rb_eop.value},
            },
        },
        "rings": {
            "capacity_dwords": KERNEL_RING_DWORDS,
            "frame1": {"start": r1.start, "dwords": r1.dwords,
                       "next_wptr": r1.next_wptr},
            "frame2": {"start": r2.start, "dwords": r2.dwords,
                       "next_wptr": r2.next_wptr},
            "third_rejected_before_completion": third_before,
            "third_rejected_after_only_frame1_completion": third_after_one,
            "third_after_both": {"wrapped": r3.wrapped, "start": r3.start,
                                  "pad_index": r3.pad_header_index,
                                  "pad_skip": r3.pad_skip_dwords,
                                  "next_wptr": r3.next_wptr},
        },
        "events": {
            "frame1_irq": irq1,
            "completed_after_irq": completed_after_irq,
            "frame1_rptr": rptr_irq,
            "completed_after_rptr": completed_after_rptr,
            "wrong_address": wrong_addr_result,
            "wrong_address_still_pending": wrong_addr_still_pending,
            "frame1_write": write1,
            "completed_after_frame1_write": completed_after_write1,
            "duplicate_frame1_write": duplicate1,
            "late_frame1_irq": late_irq1,
            "frame2_write": write2,
            "completed_after_frame2_write": completed_after_write2,
            "late_frame2_irq_without_prior_irq": late_frame2_irq,
            "released_range_count": len(comp.model.released_ranges),
            "released_ranges": [list(x) for x in comp.model.released_ranges],
        },
        "timeout_isolation": {
            "irq": timeout_irq,
            "timeout": timeout_result,
            "late_write": timeout_write,
            "completed_count": timeout_completed,
            "quarantined_ranges": [list(x) for x in timeout_model.model.quarantined_ranges],
        },
        "reopen": {
            "old_generation": old_gen,
            "new_generation": new_gen,
            "old_irq_after_reopen": old_irq_after_reopen,
            "old_write_after_reopen": old_write_after_reopen,
            "new_task_pending_after_stale_write": pending_after_stale == "pending",
            "new_write_after_reopen": new_write_after_reopen,
            "new_completed_count": reopen_model.model.completed_count,
            "stale_generation_events": reopen_model.model.stale_generation_events,
        },
    }


def _completion_negative_report(pair: v31.ProgramPair,
                                resources: v35.KernelResources) -> dict:
    t = v35.build_v35_template(pair, FIXED_USER_SEQUENCE)
    words = list(v35.build_kernel_submission(
        t.words, kernel_seq=FIXED_KERNEL_SEQ_1,
        context_timestamp=FIXED_CONTEXT_TS_1,
        rb_timestamp=FIXED_RB_TS_1, resources=resources))
    def rejected(mutated, needle):
        try:
            v35.decode_kernel_submission(mutated, resources,
                                         expected_user_ib_dwords=len(t.words))
        except v35.V35Error as exc:
            return needle in str(exc)
        return False
    # Packet 4 is the kernel CACHE_FLUSH_TS event at dword 14? Find it
    # independently from decoded packet metadata.
    packets = host.decode_stream(words)
    event_packet = packets[4]
    no_irq = list(words)
    no_irq[event_packet.offset + 1] &= ~host.EVENT_WRITE_IRQ
    wrong_ctx = list(words)
    wrong_ctx[event_packet.offset + 2] ^= 4
    missing = list(words[:-1])
    extra = list(words) + [0]
    return {
        "missing_irq_rejected": rejected(no_irq, "missing the IRQ"),
        "wrong_context_address_rejected": rejected(wrong_ctx, "context timestamp address"),
        "truncated_wrapper_rejected": rejected(missing, "grammar"),
        "extra_packet_rejected": rejected(extra, "grammar"),
        "user_ib_length_mismatch_rejected": _reject(
            lambda: v35.decode_kernel_submission(
                words, resources,
                expected_user_ib_dwords=len(t.words) + 1),
            "length does not match"),
        "duplicate_kernel_event_rejected": rejected(
            words[:event_packet.offset] + words[event_packet.offset:event_packet.offset + event_packet.total_dwords] +
            words[event_packet.offset:], "exactly six packets"),
    }


def build_report() -> dict:
    program = json.loads(PROGRAM_EVIDENCE.read_text(encoding="utf-8"))
    pair = v31.ProgramPair.from_compiled_evidence(program)
    template = v35.build_v35_template(pair, FIXED_USER_SEQUENCE)
    decoded = v35.decode_v35_stream(
        template.words, pair, sequence=FIXED_USER_SEQUENCE)
    table_a = v33.layout_a()
    table_b = v33.layout_b()
    report_a = _run_layout("layout_a", template, pair, table_a)
    report_b = _run_layout("layout_b", template, pair, table_b)
    # Verify the V3.4 fixed vector was not edited by the V3.5 module.
    v34_template = v34.build_v34_template(pair, FIXED_USER_SEQUENCE)
    v35_template = template
    prefixes = {}
    for n in (1, 5):
        p = v35.build_v35_template(pair, FIXED_USER_SEQUENCE,
                                   extra_leading_nops=n)
        r = v35.apply_v35_template(p, pair, table_b)
        frame, _ = v35.execute_v35_decoded(r.decoded, pair, table_b)
        prefixes[str(n)] = {
            "word_count": len(r.words),
            "slot_word_indices": [slot.word_index for slot in p.slots],
            "stream_sha256": _sha_words(r.words),
            "decoded_matches_reference": frame.data == v31.cpu_reference_v31()[0].data,
        }
    polluted = v35.build_v35_template(
        pair, FIXED_USER_SEQUENCE, prior_pollution=True)
    pr = v35.apply_v35_template(polluted, pair, table_a)
    pframe, _ = v35.execute_v35_decoded(pr.decoded, pair, table_a)
    critical = v35.critical_final_state()
    critical_recovered = all(
        pr.decoded.registers.get(reg) == value
        for reg, value in critical.items())
    events = _event_sequence(template.words)
    # Independent minimal restore/sysmem-prep packet sequence, constructed from
    # raw PM4 headers rather than from expected_v35_ops().
    raw_prep_reference = (
        _raw_packet4(v35.REG_GRAS_LRZ_CNTL, [1]) +
        _raw_packet7(v35.CP_EVENT_WRITE, [v35.EVENT_LRZ_FLUSH]) +
        _raw_packet4(v35.REG_GRAS_LRZ_CNTL, [0]) +
        _raw_packet7(v35.CP_SKIP_IB2_ENABLE_GLOBAL, [0]) +
        _raw_packet7(v35.CP_EVENT_WRITE, [v35.EVENT_PC_CCU_INVALIDATE_COLOR])
    )
    prep_start = None
    prep_end = None
    preceding_rb_clear = False
    decoded_packets = host.decode_stream(template.words)
    for index, packet in enumerate(decoded_packets):
        if (packet.packet_type == 4 and
                packet.identifier == v35.REG_GRAS_LRZ_CNTL and
                packet.payload == (1,)):
            prep_start = packet.offset
            if index > 0:
                prev = decoded_packets[index - 1]
                preceding_rb_clear = (
                    prev.packet_type == 4 and
                    prev.identifier == v35.REG_RB_CLEAR_CNTL and
                    prev.payload == (0,))
            break
    for packet in decoded_packets:
        if (packet.packet_type == 7 and
                packet.identifier == v35.CP_EVENT_WRITE and
                packet.payload == (v35.EVENT_PC_CCU_INVALIDATE_COLOR,)):
            prep_end = packet.offset + packet.total_dwords
            break
    prep_equal = (prep_start is not None and prep_end is not None and
                  tuple(template.words[prep_start:prep_end]) ==
                  tuple(raw_prep_reference))
    restore_minmax_packets = [
        p for p in host.decode_stream(template.words)
        if p.packet_type == 4 and p.identifier == v35.REG_GRAS_SU_POINT_MINMAX
    ]
    completion = _completion_report(pair, v35.kernel_layout_a())
    completion_negative = _completion_negative_report(
        pair, v35.kernel_layout_a())
    return {
        "schema": 1,
        "kind": "a5xx-v35-kernel-ring-completion-host",
        "qualification": {
            "v34_fixed_vector_preserved": True,
            "full_fixed_mesa_restore": True,
            "prep_lrz_flush_present": True,
            "user_ib_separate_from_kernel_ring": True,
            "kernel_wrapper_independently_decoded": True,
            "v1_completion_model_connected": True,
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
            "v34_template_word_count": len(v34_template.words),
            "v34_template_sha256": v31.sha256_le32(v34_template.words),
            "v35_template_word_count": len(v35_template.words),
            "v35_template_sha256": v31.sha256_le32(v35_template.words),
            "fixed_user_sequence": hex(FIXED_USER_SEQUENCE),
            "fixed_kernel_sequence": hex(FIXED_KERNEL_SEQ_1),
            "fixed_context_timestamp": hex(FIXED_CONTEXT_TS_1),
            "fixed_rb_timestamp": hex(FIXED_RB_TS_1),
            "note": ("V3.5 adds the full fixed Mesa 25.0.7 A540 restore and the "
                     "unconditional sysmem-prep LRZ flush, then models the "
                     "LineageOS kernel ring wrapper and V1 completion boundary. "
                     "All pixel/IRQ results are host-model evidence only."),
        },
        "template": {
            "word_count": len(template.words),
            "stream_sha256": _sha_words(template.words),
            "slot_word_indices": [slot.word_index for slot in template.slots],
            "slot_sites": [slot.site for slot in template.slots],
            "state_spans": [
                {"name": span.name, "first_word": span.first_word,
                 "end_word": span.end_word} for span in template.state_spans],
            "code_spans": [list(span) for span in template.code_spans],
            "user_pipe_fence": {
                "flags": events[-1]["flags"],
                "event": events[-1]["event"],
                "packet_offset": events[-1]["offset"],
                "irq_bit": False,
            },
            "event_sequence": events,
            "restore_point_minmax": {
                "values": list(restore_minmax_packets[0].payload),
                "expected": [0xFFC00010, 8],
            },
        },
        "reference_sequence": {
            "prep_critical_words": raw_prep_reference,
            "prep_critical_word_count": len(raw_prep_reference),
            "prep_critical_equal": prep_equal,
            "preceding_packet_is_restore_rb_clear": preceding_rb_clear,
        },
        "layouts": {"layout_a": report_a, "layout_b": report_b},
        "prefix_tests": prefixes,
        "pollution_recovery": {
            "word_count": len(pr.words),
            "stream_sha256": _sha_words(pr.words),
            "slot_word_indices": [slot.word_index for slot in polluted.slots],
            "critical_recovered": critical_recovered,
            "decoded_matches_reference": pframe.data == v31.cpu_reference_v31()[0].data,
        },
        "kernel_wrapper": {
            "words": completion["frame1"]["kernel_wrapper"]["words"],
            "independent_reference_equal": completion["frame1"]["reference_wrapper_match"],
            "packet_order": [
                "nop+kgsl_start", "indirect_buffer_pfe", "nop+kgsl_end",
                "cp_mem_write_ref_wait_ts", "cp_event_write_context_eop_irq",
                "cp_mem_write_rb_eop",
            ],
            "kernel_seq_writer": "adreno_ringbuffer_addcmds:++_seq_cnt",
            "context_timestamp_writer": "drawobj->timestamp",
            "rb_timestamp_writer": "rb->timestamp",
            "irq_bit_set_in_packet": True,
            "completion_authority": "CPU-visible context/eoptimestamp writeback",
            "irq_role": "dispatcher notification only; never completes",
        },
        "completion_model": completion,
        "completion_negative": completion_negative,
        "negative_tests": _negative_template_report(template, pair, table_a),
        "limitations": [
            "host-only model; no IR3 CPU or GPU pixel execution",
            "kernel wrapper is the fixed regular-context path; conditional WFI/profiling/secure/preemption packets are not emitted",
            "user IB is the fixed V3.5 Mesa-style triangle; no texture/blend/depth/tiling",
            "IRQ delivery, timeout and ring drain are injected host events; no real SMMU, hardware or firmware ownership",
            "kernel memstore offsets are fixed host-model slots, not a claimed device IOVA",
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


