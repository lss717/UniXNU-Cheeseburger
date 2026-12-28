#!/usr/bin/env python3
"""Emit deterministic host-only A5xx V3.1 compiled-shader host evidence."""
from __future__ import annotations

import argparse
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_v31 as v31  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROGRAM_EVIDENCE = HERE / "evidence/20g81-v3-program.json"
FD5_PROGRAM_SHA256 = "9c607dcfe6f3d00c3b59c30d5892da480bbaffca1bf329b2ae3baff1f8a5ae25"
FD5_EMIT_SHA256 = "784b61bc4a2a1f1243319570af6ac6eb573e822538256e8d894b862cfab4e062"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_bytes(data: bytes | bytearray) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def allocate_guarded(address: int, size: int, alignment: int, owner: str):
    guard = 0x1000
    allocator = host.IovaAllocator(address - guard, size + 2 * guard)
    mapping = allocator.allocate(size, owner=owner, alignment=alignment,
                                 guard_before=guard, guard_after=guard,
                                 writable=True)
    require(mapping.address == address, f"allocation did not land at {address:#x}")
    return allocator, mapping


def variant_summary(variant: v31.Variant) -> dict:
    return {
        "entry": variant.entry,
        "stage": variant.stage,
        "binary_bytes": variant.binary_bytes,
        "binary_dwords": variant.code_dwords,
        "program_alignment_bytes": 128,
        "instrlen_groups_16instr": variant.instrlen,
        "binary_sha256_le32": variant.binary_sha256,
        "max_reg": variant.max_reg,
        "max_half_reg": variant.max_half_reg,
        "constlen_vec4": variant.constlen,
        "total_in": variant.total_in,
        "varying_in": variant.varying_in,
        "outputs": [dict(item) for item in variant.outputs],
        "inputs": [dict(item) for item in variant.inputs],
        "varyings": [dict(item) for item in variant.varyings],
        "function_constants": [dict(item) for item in variant.function_constants],
        "resources": [dict(item) for item in variant.resources],
        "flags": dict(variant.flags),
    }


def build_report(program_evidence_path: Path = PROGRAM_EVIDENCE) -> dict:
    program_evidence = json.loads(program_evidence_path.read_text())
    pair = v31.ProgramPair.from_compiled_evidence(program_evidence)
    sequence = 0x31310001
    words = v31.build_v31_triangle_words(pair, sequence)
    stream_digest = v31.sha256_le32(words)
    decoded = v31.decode_v31_stream(words)
    v31.validate_v31_decoded(decoded, pair)

    target_alloc, target_map = allocate_guarded(
        v31.TARGET_IOVA, v31.FIXED_SPEC.size, 64, "target")
    vertex_alloc, vertex_map = allocate_guarded(
        v31.VERTEX_IOVA, len(v31.VERTEX_BYTES), 64, "vertex")
    index_alloc, index_map = allocate_guarded(
        v31.INDEX_IOVA, len(v31.INDEX_BYTES), 64, "index")
    target_data = bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size
    target = off.HostResource(target_alloc, target_map, target_data)
    vertex = off.HostResource(vertex_alloc, vertex_map, bytearray(v31.VERTEX_BYTES))
    index = off.HostResource(index_alloc, index_map, bytearray(v31.INDEX_BYTES))

    # A modeled fence is independent from the explicit host execution path.
    events = [event for event in decoded["events"]
              if event["event"] == host.CACHE_FLUSH_TS]
    require(len(events) == 1, "V3.1 stream must contain one CACHE_FLUSH_TS event")
    fence_event = events[0]
    require(fence_event["address"] == v31.MARKER_IOVA and
            fence_event["value"] == sequence and fence_event["irq"],
            "V3.1 fence event fields mismatch")
    completion = host.CompletionModel()
    record = completion.register(sequence, v31.MARKER_IOVA,
                                 expected_value=sequence,
                                 ring_range=(0, len(words)))
    completion.inject_irq(sequence)
    completion.inject_rptr(len(words))
    require(record.status == "pending", "IRQ/RPTR alone completed V3.1 fence")
    require(target_data == bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size,
            "fence completion auto-filled V3.1 target")
    completion.inject_writeback(sequence, sequence)
    require(record.status == "completed", "V3.1 writeback did not complete")
    require(target_data == bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size,
            "writeback auto-filled V3.1 pixels")

    frame, decoded_samples = v31.execute_v31_decoded(
        decoded, pair, target, vertex, index)
    reference, reference_samples = v31.cpu_reference_v31()
    require(frame.data == reference.data,
            "V3.1 decoded execution differs from independent CPU reference")
    require(frame.sentinel_tails_intact(), "V3.1 row-tail sentinels changed")
    require(len(decoded_samples) == len(reference_samples),
            "V3.1 decoded/reference selected sample count differs")
    sample_float_delta = 0.0
    for decoded_sample, reference_sample in zip(decoded_samples, reference_samples):
        require(decoded_sample["x"] == reference_sample["x"] and
                decoded_sample["y"] == reference_sample["y"] and
                decoded_sample["rgba8"] == reference_sample["rgba8"],
                "V3.1 decoded/reference selected pixel differs")
        delta = max(
            max(abs(a - b) for a, b in zip(decoded_sample["barycentric"],
                                           reference_sample["barycentric"])),
            max(abs(a - b) for a, b in zip(decoded_sample["interpolated_float"],
                                           reference_sample["interpolated_float"])))
        sample_float_delta = max(sample_float_delta, delta)
    require(sample_float_delta < 1e-6,
            f"V3.1 selected sample float delta too large: {sample_float_delta}")

    selected = {(sample["x"], sample["y"]): sample for sample in decoded_samples}
    require((30, 17) in selected, "V3.1 expected selected pixel is absent")
    expected_30_17 = (93, 100, 117, 255)
    require(tuple(selected[(30, 17)]["rgba8"]) == expected_30_17,
            f"V3.1 independent pixel value changed: {selected[(30, 17)]['rgba8']}")

    negative: dict[str, object] = {}
    # Channel-order negative: BGRA and RGBA storage dwords cannot be conflated.
    bgra_dword = off.pack_color_dword("BGRA8", expected_30_17)
    rgba_dword = off.pack_color_dword("RGBA8", expected_30_17)
    require(bgra_dword != rgba_dword, "channel swap test is degenerate")
    try:
        v31.validate_v31_decoded(
            v31.decode_v31_stream(v31.build_v31_triangle_words(
                pair, sequence, pixel_format="RGBA8")), pair)
        rgba_rejected = None
    except v31.V31Error as error:
        rgba_rejected = str(error)
    require(rgba_rejected is not None, "RGBA8 channel-swap stream was not rejected")
    negative["channel_swap"] = {
        "rgba8_selected": list(expected_30_17),
        "bgra_storage_dword": bgra_dword,
        "rgba_storage_dword": rgba_dword,
        "dwords_differ": bgra_dword != rgba_dword,
        "rgba_stream_rejected": rgba_rejected,
    }

    # Wrong stride negative: mutate the fetched register and ensure no draw
    # execution can silently reinterpret 12-byte vertices as 16-byte vertices.
    bad_stride_words = v31.mutate_register(
        words, v31.REG_VFD_FETCH + 3, 16)
    try:
        bad_decoded = v31.decode_v31_stream(bad_stride_words)
        v31.execute_v31_decoded(bad_decoded, pair, target, vertex, index)
        wrong_stride_error = None
    except v31.V31Error as error:
        wrong_stride_error = str(error)
    require(wrong_stride_error is not None, "wrong stride was not rejected")
    negative["wrong_stride"] = {"error": wrong_stride_error}

    # Partial mask / missing component negative: alter SP_VS_OUT A mask 0xf->0x7.
    expected_sp_out = v31.derive_program_registers(pair)["sp_vs_out"]
    bad_mask_value = (expected_sp_out & ~0xF00) | (0x7 << 8)
    bad_mask_words = v31.mutate_register(words, v31.REG_SP_VS_OUT, bad_mask_value)
    try:
        v31.validate_v31_decoded(v31.decode_v31_stream(bad_mask_words), pair)
        wrong_mask_error = None
    except v31.V31Error as error:
        wrong_mask_error = str(error)
    require(wrong_mask_error is not None, "partial varying mask was not rejected")
    negative["wrong_mask"] = {"error": wrong_mask_error}

    # Wrong slot negative: move the linked color varying away from slot 32.
    bad_slot_link = copy.deepcopy(dict(pair.link))
    bad_slot_link["vars"][0]["slot"] = 33
    try:
        replace(pair, link=bad_slot_link).validate()
        wrong_slot_error = None
    except v31.V31Error as error:
        wrong_slot_error = str(error)
    require(wrong_slot_error is not None, "wrong varying slot was not rejected")
    negative["wrong_slot"] = {"error": wrong_slot_error}

    # Compiler-eliminated input negative: use the real dead FS variant emitted
    # by the same AIR/NIR/IR3 pipeline.  Its declared varying has compmask 0
    # and no IR3 input; it must never validate as a color pipeline.
    dead_compile = program_evidence["air_full_chain"][
        "negative_compiler_eliminated_fs"]["compile_binary"]
    dead_variant = replace(v31.Variant.from_probe(dead_compile), entry=pair.fs.entry)
    require(dead_variant.total_in == 0 and dead_variant.varying_in == 0,
            "dead FS evidence no longer reports an eliminated varying")
    require(all(int(item["compmask"]) == 0
                for item in dead_variant.inputs if not item.get("sysval")),
            "dead FS evidence unexpectedly retains a used varying mask")
    try:
        replace(pair, fs=dead_variant).validate()
        dead_error = None
    except v31.V31Error as error:
        dead_error = str(error)
    require(dead_error is not None, "compiler-eliminated FS varying was accepted")
    dead_link = program_evidence["air_full_chain"][
        "negative_compiler_eliminated_fs"]
    require(dead_link["link_returncode"] != 0 and
            dead_link["link_json"]["strict_inputs_have_vs_output"] is False and
            "fragment IR3 input is missing" in dead_link["link_json"]["first_error"],
            "Mesa stage-link did not report the eliminated varying")
    negative["compiler_eliminated_unused_input"] = {
        "total_in": dead_variant.total_in,
        "varying_in": dead_variant.varying_in,
        "declared_vs_varying_retained": len(dead_variant.varyings),
        "ir3_input_compmask": 0,
        "host_validation_error": dead_error,
        "mesa_link_error": dead_link["link_json"]["first_error"],
    }

    # Stale/out-of-range resource use is rejected before any mutation.
    try:
        # Use truncated index bytes while retaining the same mapping.
        bad_index_map = replace(index_map, size=len(v31.INDEX_BYTES))
        bad_index = off.HostResource(index_alloc, bad_index_map,
                                     bytearray(v31.INDEX_BYTES[:-2]))
        v31.execute_v31_decoded(decoded, pair, target, vertex, bad_index)
        index_error = None
    except (v31.V31Error, host.HostModelError) as error:
        index_error = str(error)
    negative["truncated_index_resource"] = {"error": index_error}

    p = v31.derive_program_registers(pair)
    vfd = v31.derive_vfd_registers(pair)
    decoded_summary = {
        "target": {
            "iova": v31.TARGET_IOVA,
            "width": v31.FIXED_WIDTH,
            "height": v31.FIXED_HEIGHT,
            "format": v31.FIXED_PIXEL_FORMAT,
            "pitch": v31.FIXED_PITCH,
            "size_bytes": v31.FIXED_SPEC.size,
            "row_tail_bytes": v31.FIXED_SPEC.row_tail_bytes,
            "sentinel": v31.FIXED_SENTINEL,
        },
        "buffers": {
            "vertex_iova": v31.VERTEX_IOVA,
            "vertex_bytes": len(v31.VERTEX_BYTES),
            "stride": v31.FIXED_STRIDE,
            "index_iova": v31.INDEX_IOVA,
            "index_bytes": len(v31.INDEX_BYTES),
            "index_count": 3,
            "vs_code_iova": v31.VS_CODE_IOVA,
            "fs_code_iova": v31.FS_CODE_IOVA,
        },
        "vfd": {key: vfd[key] for key in ("fetch", "decode", "dest",
                                           "control_0", "stride")},
        "program_state": {
            "vs_config": p["vs_config"], "fs_config": p["fs_config"],
            "vs_cntl": p["vs_cntl"], "fs_cntl": p["fs_cntl"],
            "vs_ctrl_reg0": p["vs_ctrl_reg0"],
            "fs_ctrl_reg0": p["fs_ctrl_reg0"],
            "vs_constlen": p["vs_constlen"], "fs_constlen": p["fs_constlen"],
            "vs_instroff": p["vs_instroff"], "fs_instroff": p["fs_instroff"],
            "constant_state": p["constant_state"],
        },
        "vpc": {
            "link_final": p["link_final"],
            "sp_vs_out": p["sp_vs_out"],
            "sp_vs_vpc_dst": p["sp_vs_vpc_dst"],
            "sp_primitive_cntl": p["sp_primitive_cntl"],
            "vpc_cntl_0": p["vpc_cntl_0"],
            "pc_primitive_cntl": p["pc_primitive_cntl"],
            "vpc_pack": p["vpc_pack"],
            "vpc_var_disable": p["vpc_var_disable"],
            "vpc_varying_interp": p["vpc_varying_interp"],
            "vpc_clip_cntl": p["vpc_clip_cntl"],
            "gras_vs_cl_cntl": p["gras_vs_cl_cntl"],
            "interpolation": "smooth perspective-correct, center sampled, full vec4",
        },
        "fs_outputs": {
            "sp_fs_output": p["sp_fs_output"],
            "sp_fs_output_cntl": p["sp_fs_output_cntl"],
            "rb_fs_output_cntl": p["rb_fs_output_cntl"],
            "rb_render_components": p["rb_render_components"],
            "mrt0_format": "RB5_R8G8B8A8_UNORM",
            "mrt0_color_swap": "WXYZ (BGRA8 memory order)",
            "mrt0_compmask": 0xF,
        },
        "rasterization": {
            "viewport": v31._viewport_from_registers(decoded["registers"]),
            "pixel_center": "x+0.5,y+0.5",
            "edge_rule": "inclusive edge functions after orientation",
            "interpolation": "perspective-correct barycentric; VS w=1",
            "quantization": "clamp[0,1], floor(v*255+0.5), host model convention",
            "vertex_colors_rgba8": [list(color) for color in v31.VERTEX_COLORS],
            "selected_pixels": [
                {"x": item["x"], "y": item["y"],
                 "barycentric": item["barycentric"],
                 "interpolated_float": item["interpolated_float"],
                 "rgba8": item["rgba8"]}
                for item in decoded_samples
            ],
        },
    }

    return {
        "schema": 1,
        "qualification": {
            "compiled_program_input": True,
            "air_full_chain_input": True,
            "mesa_stage_link_input": True,
            "host_command_model": True,
            "decoded_matches_independent_cpu_reference": True,
            "hardware": False,
            "pixels": False,
            "gpu_execution_ready": False,
            "device_access": False,
        },
        "provenance": {
            **host.PROVENANCE,
            **off.OFFSCREEN_PROVENANCE,
            "fd5_program_c_sha256": FD5_PROGRAM_SHA256,
            "fd5_emit_c_sha256": FD5_EMIT_SHA256,
            "program_evidence_path": "tools/a540/evidence/20g81-v3-program.json",
            "program_evidence_sha256": sha256_file(program_evidence_path),
            "note": ("V3.1 is a host-only model driven by the real compiled IR3 "
                     "binary/state contract. It does not execute shader "
                     "instructions on the GPU or establish hardware pixels."),
        },
        "programs": {
            "vs": variant_summary(pair.vs),
            "fs": variant_summary(pair.fs),
            "mesa_link": dict(pair.link),
        },
        "stream": {
            "dwords": len(words),
            "sha256_le32": stream_digest,
            "shader_loads": [
                {"state_block": item["state_block"],
                 "state_src": item["state_src"],
                 "dst_off": item["dst_off"],
                 "num_unit": item["num_unit"],
                 "state_type": item["state_type"],
                 "code_dwords": len(item["code_words"]),
                 "code_sha256_le32": item["code_sha256"]}
                for item in decoded["shader_loads"]
            ],
            "draw": decoded["draws"][0],
            "fence": fence_event,
        },
        "decoded": decoded_summary,
        "reference": {
            "independent_constants_only": True,
            "not_based_on_decoded_packets": True,
            "sha256": reference.sha256(),
            "decoded_sha256": frame.sha256(),
            "byte_for_byte_equal": frame.data == reference.data,
            "row_tail_sentinels_intact": frame.sentinel_tails_intact(),
            "pixels_changed_from_sentinel": sum(
                value != v31.FIXED_SENTINEL for value in frame.data),
            "selected_pixel_30_17_rgba8": list(expected_30_17),
            "selected_pixel_30_17_bgra_dword": bgra_dword,
            "samples_decoded": decoded_samples,
            "samples_reference": reference_samples,
            "max_selected_float_delta": sample_float_delta,
        },
        "fence_isolation": {
            "irq_and_rptr_alone_pending": True,
            "writeback_required": True,
            "fence_did_not_mutate_pixels": True,
        },
        "negative_tests": negative,
        "limitations": [
            "The host executor is a semantic mirror of the two compiled shaders, not an IR3 instruction interpreter.",
            "The inclusive edge convention and UNORM rounding are host model rules, not a hardware pixel claim.",
            "Resource/fence behavior is modeled; no XNU, DRM, firmware, SMMU, RPM, GPUCC or GPU hardware path is opened.",
            "Mixed-color vertex evidence is offline only; the existing V3 solid-color baseline is retained unchanged.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--program-evidence", type=Path, default=PROGRAM_EVIDENCE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report(args.program_evidence)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_bytes(text.encode())
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())