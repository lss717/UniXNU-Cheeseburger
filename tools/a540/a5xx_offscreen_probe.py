#!/usr/bin/env python3
"""Emit deterministic host-only A5xx V2 clear and V3 triangle evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256_bytes(data: bytes | bytearray) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def allocate_guarded(base: int, size: int, alignment: int, owner: str):
    guard = 0x1000
    allocator = host.IovaAllocator(base, size + 2 * guard)
    mapping = allocator.allocate(
        size, owner=owner, alignment=alignment,
        guard_before=guard, guard_after=guard, writable=True)
    return allocator, mapping


def run_clear_case(spec: off.FramebufferSpec,
                   clear_rgba: tuple[int, int, int, int],
                   base: int, sequence: int, expected_digest: str) -> dict:
    allocator, mapping = allocate_guarded(base, spec.size, 64, "target")
    blit_iova = base + 0x700000
    marker_iova = base + 0x800000
    words = off.build_v2_clear_words(
        spec, mapping.address, blit_iova, marker_iova, sequence, clear_rgba)
    stream_digest = off.clear_stream_sha256(words)
    require(stream_digest == expected_digest, f"V2 stream digest changed: {stream_digest}")
    decoded = off.decode_clear_or_draw(words)
    require(decoded["target_iova"] == mapping.address, "decoded target base mismatch")
    require(decoded["target_size"] == spec.size and decoded["pitch"] == spec.pitch,
            "decoded geometry mismatch")
    require(decoded["width"] == spec.width and decoded["height"] == spec.height,
            "decoded framebuffer dimensions mismatch")
    require(decoded["pixel_format"] == spec.pixel_format, "decoded pixel format mismatch")
    require(decoded["clear_control"] == 0xF2, "clear control snapshot mismatch")
    require(decoded["clear_control_final"] == 0, "final clear control is not disabled")

    target_data = bytearray([spec.sentinel]) * spec.size
    target_resource = off.HostResource(allocator, mapping, target_data)
    fence = off.decoded_fence(decoded)
    require(fence is not None and fence["address"] == marker_iova and
            fence["value"] == sequence and fence["irq"],
            "V2 completion event mismatch")
    completion = host.CompletionModel()
    record = completion.register(sequence, marker_iova, expected_value=sequence,
                                 ring_range=(0, len(words)))
    completion.inject_irq(sequence)
    completion.inject_rptr(len(words))
    require(record.status == "pending", "IRQ/RPTR alone completed V2 fence")
    require(completion.inject_writeback(sequence, sequence) == "completed",
            "V2 writeback did not complete")
    fence_did_not_fill = target_data == bytearray([spec.sentinel]) * spec.size
    require(fence_did_not_fill, "simulated fence auto-filled V2 pixels")

    decoded_frame = off.apply_decoded_clear(decoded, target_resource, sentinel=spec.sentinel)
    reference = off.cpu_reference_clear(spec, clear_rgba)
    require(decoded_frame.data == reference.data, "V2 decoded clear differs from CPU reference")
    require(decoded_frame.sentinel_tails_intact(), "V2 row-ending sentinel changed")
    return {
        "framebuffer": {
            "width": spec.width, "height": spec.height,
            "format": spec.pixel_format, "pitch": spec.pitch,
            "size_bytes": spec.size, "row_tail_bytes": spec.row_tail_bytes,
            "sentinel_byte": spec.sentinel,
        },
        "clear_rgba": list(clear_rgba),
        "clear_color_dword": decoded["clear_color_dword"],
        "stream_dwords": len(words),
        "stream_sha256_le32": stream_digest,
        "decoded": {
            "target_iova": decoded["target_iova"],
            "target_size": decoded["target_size"],
            "pitch": decoded["pitch"],
            "pixel_format": decoded["pixel_format"],
            "render_control": decoded["render_control"],
            "clear_control_at_blit": decoded["clear_control"],
            "clear_control_final": decoded["clear_control_final"],
            "fence_address": fence["address"],
            "fence_value": fence["value"],
        },
        "cpu_reference_sha256": reference.sha256(),
        "decoded_result_sha256": decoded_frame.sha256(),
        "decoded_matches_cpu_reference": decoded_frame.data == reference.data,
        "row_tail_sentinels_intact": decoded_frame.sentinel_tails_intact(),
        "fence_did_not_fill_pixels": fence_did_not_fill,
    }


def run_triangle_case() -> dict:
    vertices = [(-0.75, -0.55), (0.70, -0.35), (-0.05, 0.65)]
    indices = [0, 1, 2]
    rgba = (0xE1, 0x4A, 0x2C, 0xFF)
    sequence = 0x22220001
    spec = off.FramebufferSpec(63, 37, "BGRA8", 320, sentinel=0xD7)
    target_alloc, target_mapping = allocate_guarded(
        0x00000005_00000000, spec.size, 64, "target")
    color_dword = off.pack_color_dword("BGRA8", rgba)
    vertex_data = bytearray()
    for x, y in vertices:
        vertex_data.extend(struct.pack("<ffI", x, y, color_dword))
    vertex_alloc, vertex_mapping = allocate_guarded(
        0x00000006_00000000, len(vertex_data), 4, "vertices")
    index_data = bytearray(struct.pack("<3H", *indices))
    index_alloc, index_mapping = allocate_guarded(
        0x00000007_00000000, len(index_data), 2, "indices")
    marker_iova = 0x00000008_00000000
    words = off.build_v3_triangle_words(
        spec, target_mapping.address, index_mapping.address,
        marker_iova, sequence, index_count=len(indices))
    stream_digest = off.clear_stream_sha256(words)
    require(stream_digest == "ea4fc6ad92423b03dda5eede5e784df0c73cf926beac09c597b0ce1bf8dcc9ec",
            f"V3 stream digest changed: {stream_digest}")
    decoded = off.decode_clear_or_draw(words)
    require(len(decoded["draws"]) == 1, "V3 did not decode one draw")
    draw = decoded["draws"][0]
    require(draw["prim_type"] == off.DI_PT_TRILIST and
            draw["source_select"] == off.DI_SRC_SEL_DMA and
            draw["index_size"] == off.INDEX4_SIZE_16_BIT and
            draw["count"] == 3 and draw["instances"] == 1,
            "V3 draw fields changed")
    require(draw["index_iova"] == index_mapping.address, "V3 index base mismatch")
    require(decoded["depth_format"] == 0 and decoded["blend_control"] == 0 and
            decoded["render_control"] == 0, "V3 depth/blend/render flags not disabled")

    target_data = bytearray([spec.sentinel]) * spec.size
    target_resource = off.HostResource(target_alloc, target_mapping, target_data)
    vertex_resource = off.HostResource(vertex_alloc, vertex_mapping, vertex_data)
    index_resource = off.HostResource(index_alloc, index_mapping, index_data)

    completion = host.CompletionModel()
    completion.register(sequence, marker_iova, expected_value=sequence)
    require(completion.inject_writeback(sequence, sequence) == "completed",
            "V3 simulated fence did not complete")
    fence_did_not_fill = target_data == bytearray([spec.sentinel]) * spec.size
    require(fence_did_not_fill, "simulated fence auto-filled V3 pixels")

    binding = off.VertexBufferBinding(vertex_resource, stride=12)
    decoded_frame = off.execute_decoded_triangle(
        decoded, target_resource, index_resource, binding, sentinel=spec.sentinel)
    reference = off.cpu_reference_triangle(spec, vertices, indices, rgba)
    require(decoded_frame.data == reference.data,
            "V3 decoded triangle differs from CPU reference")
    require(decoded_frame.sentinel_tails_intact(),
            "V3 row-ending sentinel changed")
    require(decoded_frame.sha256() ==
            "6247a7fc6a844ace77f1599d1e3b66a1242b4fa8db5a34e591a5fb7a789c719c",
            "V3 image digest changed")
    changed = sum(1 for before, after in zip([spec.sentinel] * spec.size,
                                             decoded_frame.data) if before != after)

    bad_index_data = bytearray(struct.pack("<3H", 0, 1, 9))
    bad_index = off.HostResource(index_alloc, index_mapping, bad_index_data)
    bad_target = off.HostResource(target_alloc, target_mapping,
                                  bytearray([spec.sentinel]) * spec.size)
    negative = None
    try:
        off.execute_decoded_triangle(
            decoded, bad_target, bad_index,
            off.VertexBufferBinding(vertex_resource, stride=12),
            sentinel=spec.sentinel)
    except host.HostModelError as error:
        negative = str(error)
    require(negative is not None and "exceeds the bound vertex" in negative,
            "out-of-range 16-bit index was not rejected")

    shader_contract = {
        "vertex": {
            "kind": "host_synthetic_ndc_passthrough",
            "input_layout": "float32 x, float32 y, uint32 color",
            "stride": 12,
            "outputs": ["ndc_xy", "color"],
        },
        "fragment": {
            "kind": "host_solid_color",
            "blend": "disabled",
            "depth": "disabled",
        },
        "gpu_executable": False,
    }
    shader_contract_sha256 = sha256_bytes(json.dumps(
        shader_contract, sort_keys=True, separators=(",", ":")).encode())
    require(shader_contract_sha256 ==
            "cc50c9634b6882965444b1e77cb964bcf8570d36011ce98a2dd8ac7cbd31d9bf",
            "synthetic shader contract digest changed")

    return {
        "framebuffer": {
            "width": spec.width, "height": spec.height,
            "format": spec.pixel_format, "pitch": spec.pitch,
            "size_bytes": spec.size, "row_tail_bytes": spec.row_tail_bytes,
            "sentinel_byte": spec.sentinel,
        },
        "shader_contract": shader_contract,
        "shader_contract_sha256": shader_contract_sha256,
        "vertices_ndc": [list(vertex) for vertex in vertices],
        "vertex_stride": 12,
        "vertex_color_dword": color_dword,
        "indices_u16": indices,
        "index_count": len(indices),
        "stream_dwords": len(words),
        "stream_sha256_le32": stream_digest,
        "decoded": {
            "draw_count": len(decoded["draws"]),
            "prim_type": draw["prim_type"],
            "source_select": draw["source_select"],
            "index_size": draw["index_size"],
            "instances": draw["instances"],
            "count": draw["count"],
            "first_index": draw["first_index"],
            "max_indices": draw["max_indices"],
            "index_iova": draw["index_iova"],
            "viewport": decoded["viewport"],
            "depth_format": decoded["depth_format"],
            "blend_control": decoded["blend_control"],
            "render_control": decoded["render_control"],
        },
        "resource_hashes": {
            "vertices_sha256": sha256_bytes(vertex_data),
            "indices_sha256": sha256_bytes(index_data),
        },
        "cpu_reference_sha256": reference.sha256(),
        "decoded_result_sha256": decoded_frame.sha256(),
        "decoded_matches_cpu_reference": decoded_frame.data == reference.data,
        "pixels_changed_from_sentinel": changed,
        "row_tail_sentinels_intact": decoded_frame.sentinel_tails_intact(),
        "fence_did_not_fill_pixels": fence_did_not_fill,
        "negative_out_of_range_index": negative,
    }


def build_report() -> dict:
    canonical = off.FramebufferSpec(256, 256, "RGBA8", 1024, sentinel=0xA5)
    noncompact = off.FramebufferSpec(63, 37, "BGRA8", 320, sentinel=0xA5)
    return {
        "schema": 1,
        "qualification": {
            "host_command_model": True,
            "decoded_matches_cpu_reference": True,
            "hardware": False,
            "pixels": False,
            "device_access": False,
            "gpu_execution_ready": False,
        },
        "provenance": {
            **host.PROVENANCE,
            **off.OFFSCREEN_PROVENANCE,
            "note": ("The stream is a host-reviewed A5xx clear/draw fragment. "
                     "It does not claim a complete firmware/GPU execution context."),
        },
        "v2": {
            "clear_256x256_rgba8_linear": run_clear_case(
                canonical, (0x10, 0x20, 0x30, 0xFF),
                0x00000002_00000000, 0x11110001,
                "3643faafd26850391ef5a684170d963e4c8ea0aee415c72d82405349a4f4e8fd"),
            "clear_63x37_noncompact_bgra8": run_clear_case(
                noncompact, (0x11, 0x22, 0x33, 0x44),
                0x00000003_00000000, 0x11110002,
                "2932ddad7452eb42f8780745db5d091125b10d7a77ec83660ac8b3a033d61f8b"),
        },
        "v3": {"triangle_63x37_noncompact_bgra8": run_triangle_case()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    text = json.dumps(build_report(), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
