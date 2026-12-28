#!/usr/bin/env python3
"""Compile and differentially verify the reusable A5xx host C++ cores.

The Python ``a5xx_host.py``/``a5xx_offscreen.py`` vectors remain the
independent source.  This script builds the fixed-buffer C++ cores in
kits/AdrenoPM4 and compares V0/V1 and V2 output with those vectors under
ASan/UBSan.  No device or MMIO is touched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host  # noqa: E402
import a5xx_host_probe  # noqa: E402
import a5xx_offscreen  # noqa: E402
import a5xx_offscreen_probe  # noqa: E402
import a5xx_v31  # noqa: E402
import a5xx_v31_probe  # noqa: E402
import a5xx_v33  # noqa: E402
import a5xx_v33_probe  # noqa: E402
import a5xx_v34  # noqa: E402
import a5xx_v34_probe  # noqa: E402
import a5xx_v35  # noqa: E402
import a5xx_v35_probe  # noqa: E402

KIT = ROOT / "kits/AdrenoPM4"
SOURCES = (
    KIT / "AdrenoPM4.c",
    KIT / "AdrenoPM4.h",
    KIT / "AdrenoA5xxHost.cpp",
    KIT / "AdrenoA5xxHost.h",
    KIT / "AdrenoA5xxV2.cpp",
    KIT / "AdrenoA5xxV2.h",
    KIT / "AdrenoA5xxV31Program.h",
    KIT / "AdrenoA5xxV31.cpp",
    KIT / "AdrenoA5xxV31.h",
    KIT / "AdrenoA5xxV33.cpp",
    KIT / "AdrenoA5xxV33.h",
    KIT / "AdrenoA5xxV34.cpp",
    KIT / "AdrenoA5xxV34.h",
    KIT / "AdrenoA5xxV35.cpp",
    KIT / "AdrenoA5xxV35.h",
    KIT / "test_a5xx_host.cpp",
    KIT / "test_a5xx_v2_host.cpp",
    KIT / "test_a5xx_v31_host.cpp",
    KIT / "test_a5xx_v33_host.cpp",
    KIT / "test_a5xx_v34_host.cpp",
    KIT / "test_a5xx_v35_host.cpp",
)

MESA_SOURCE_PINS = {
    "commit": "742a20f48c59e8649533c84c4d49dd95b403f5da",
    "freedreno_pm4_h_sha256": "74f9a3fda2ea27a21535ae310d911df3d30fb06f336eda70a9408be5309d996c",
    "adreno_pm4_xml_sha256": "38910be0ba35799374c66b16a5538b407bd0032406934609c8d8a5fe48af7218",
    "a5xx_xml_sha256": "5d77e21ffdb5a82e8f26b37f00f26404b67be2a70c7f333fd7748c15416f0466",
    "fd5_emit_c_sha256": "784b61bc4a2a1f1243319570af6ac6eb573e822538256e8d894b862cfab4e062",
    "fd5_draw_c_sha256": "0ac09aa5fac5431972bded3f7cb6077e0429f7c2661456a8a7672bb8f63c7e5c",
    "fd5_gmem_c_sha256": "580dbe66d1ddccdcedf1ad5e20af97b752ff9ca203aaf03426e0dc8bb7cbc81f",
    "fd5_format_c_sha256": "65f06be8895f7674cbbcb319ee36e0fec02aa09f9df40a0e0cae840ade8073a9",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str = "differential contract failed") -> None:
    if not condition:
        raise RuntimeError(message)


def compilers() -> tuple[list[str], list[str]]:
    if sys.platform == "darwin" and shutil.which("xcrun"):
        return ["xcrun", "clang"], ["xcrun", "clang++"]
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    if not clang or not clangxx:
        raise RuntimeError("clang/clang++ are required for the A5xx C++ host check")
    return [clang], [clangxx]


def compare_host(python_report: dict, cpp: dict) -> dict:
    require(cpp["v0"]["command_words"] == python_report["v0"]["command_words"],
            "C++ V0 words differ from Python V0")
    require([(p["packet_type"], p["identifier"], p["payload_words"])
             for p in cpp["v0"]["decoded_packets"]] ==
            [(p["packet_type"], p["identifier"], len(p["payload"]))
             for p in python_report["v0"]["decoded_packets"]],
            "C++ V0 decode differs from Python V0")

    py_one = python_report["v0"]["ring_contract"]["one_slot_empty_full"]
    cpp_one = cpp["v0_ring_contract"]["one_slot_empty_full"]
    require(cpp_one["equal_rptr_rejected"] == py_one["equal_rptr_rejected"] and
            cpp_one["one_slot_request_rejected"] == py_one["one_slot_request_rejected"] and
            cpp_one["accepted_start"] == py_one["wptr"] and
            cpp_one["accepted_wptr"] == py_one["accepted_wptr"],
            "ring one-slot differential mismatch")
    for key in ("wrapped", "packet_start", "new_wptr", "pad_header_index",
                "pad_skip_dwords", "pad_header", "fixed_last_word"):
        require(cpp["v0_ring_contract"]["tail_one_dword_wrap"][key] ==
                python_report["v0"]["ring_contract"]["tail_one_dword_wrap"][key],
                f"ring tail mismatch: {key}")
    for key in ("accepted_dwords", "wptr", "next_request_rejected", "fixed_last_word"):
        require(cpp["v0_ring_contract"]["exact_fill_and_atomic_refusal"][key] ==
                python_report["v0"]["ring_contract"]["exact_fill_and_atomic_refusal"][key],
                f"ring fill mismatch: {key}")
    for key in ("rejected", "wptr_after", "storage_unchanged"):
        require(cpp["v0_ring_contract"]["atomic_insufficient_space"][key] ==
                python_report["v0"]["ring_contract"]["atomic_insufficient_space"][key],
                f"ring atomic mismatch: {key}")

    require(cpp["iova"]["mapping"] == python_report["iova"]["mapping"],
            "IOVA mapping differs from Python")
    require(cpp["iova"]["rejected_boundaries"] == python_report["iova"]["rejected_boundaries"],
            "IOVA guard boundaries differ from Python")
    require(cpp["iova"]["top_window"] == python_report["iova"]["top_window"],
            "IOVA top window differs from Python")

    require(cpp["v1"]["command_words"] == python_report["v1"]["command_words"],
            "C++ V1 words differ from Python V1")
    require(cpp["v1"]["wptr_after"] == python_report["v1"]["wptr_after"],
            "C++ V1 WPTR differs from Python")
    require([(p["packet_type"], p["identifier"], p["payload_words"])
             for p in cpp["v1"]["decoded_packets"]] ==
            [(p["packet_type"], p["identifier"], len(p["payload"]))
             for p in python_report["v1"]["decoded_packets"]],
            "C++ V1 decode differs from Python V1")
    require(cpp["v1"]["completion"]["steps"] == python_report["v1"]["completion"]["steps"],
            "C++ V1 completion trace differs from Python")
    require(cpp["v1"]["completion"]["final_status"] ==
            python_report["v1"]["completion"]["final_status"],
            "C++ V1 final status differs")
    require(cpp["v1"]["completion"]["completed_count"] ==
            python_report["v1"]["completion"]["completed_count"],
            "C++ V1 completed count differs")

    py_timeout = python_report["completion_contract"]["timeout_quarantine"]
    cpp_timeout = cpp["completion_contract"]["timeout_quarantine"]
    for key in ("timeout", "late_writeback", "status", "completed_count", "quarantined_ranges"):
        require(cpp_timeout[key] == py_timeout[key], f"timeout mismatch: {key}")
    py_reopen = python_report["completion_contract"]["reopen_stale_generation"]
    cpp_reopen = cpp["completion_contract"]["reopen_stale_generation"]
    for key in ("old_generation", "new_generation", "stale_writeback", "new_writeback", "new_status"):
        require(cpp_reopen[key] == py_reopen[key], f"reopen mismatch: {key}")
    require(cpp["completion_contract"]["sequence_wrap_completed"] == 2 and
            cpp["completion_contract"]["mismatch_then_complete"] is True and
            cpp["completion_contract"]["late_irq_and_duplicate_writeback"] is True,
            "C++ wrap/mismatch/late-IRQ completion regression failed")
    return {
        "python_vs_cpp_v0_equal": True,
        "python_vs_cpp_ring_equal": True,
        "python_vs_cpp_iova_equal": True,
        "python_vs_cpp_v1_equal": True,
        "python_vs_cpp_completion_equal": True,
        "cuda_or_device_access": False,
        "hardware_model_only": True,
    }


def expected_v2_vectors() -> dict:
    cases = {
        "clear_256x256_rgba8_linear": (
            a5xx_offscreen.FramebufferSpec(256, 256, "RGBA8", 1024, sentinel=0xA5),
            0x0000000200000000, 0x11110001, (0x10, 0x20, 0x30, 0xFF), "canonical"),
        "clear_63x37_noncompact_bgra8": (
            a5xx_offscreen.FramebufferSpec(63, 37, "BGRA8", 320, sentinel=0xA5),
            0x0000000300000000, 0x11110002, (0x11, 0x22, 0x33, 0x44), "noncompact"),
    }
    result = {}
    for key, (spec, base, sequence, rgba, prefix) in cases.items():
        result[key] = {
            "spec": spec,
            "prefix": prefix,
            "words": a5xx_offscreen.build_v2_clear_words(
                spec, base + 0x1000, base + 0x700000, base + 0x800000,
                sequence, rgba),
        }
    return result


def compare_v2(python_v2: dict, cpp: dict, frames: Path) -> dict:
    expected = expected_v2_vectors()
    details = {}
    for key, item in expected.items():
        cpp_case = cpp["v2"][key]
        python_case = python_v2[key]
        require(cpp_case["command_words"] == item["words"],
                f"C++ V2 words differ from Python: {key}")
        require(cpp_case["stream_dwords"] == python_case["stream_dwords"] == 54,
                f"C++ V2 stream length differs: {key}")
        stream_digest = a5xx_offscreen.clear_stream_sha256(cpp_case["command_words"])
        require(stream_digest == python_case["stream_sha256_le32"],
                f"C++ V2 stream digest differs: {key}")
        require(cpp_case["decoded"] == python_case["decoded"],
                f"C++ V2 decoded fields differ: {key}")

        reference = (frames / f"{item['prefix']}.reference.bin").read_bytes()
        decoded = (frames / f"{item['prefix']}.decoded.bin").read_bytes()
        size = python_case["framebuffer"]["size_bytes"]
        require(len(reference) == size and len(decoded) == size,
                f"C++ V2 frame size differs: {key}")
        require(reference == decoded, f"C++ V2 decoded frame differs from CPU reference: {key}")
        require(sha_bytes(reference) == python_case["cpu_reference_sha256"],
                f"C++ V2 reference hash differs: {key}")
        require(sha_bytes(decoded) == python_case["decoded_result_sha256"],
                f"C++ V2 decoded hash differs: {key}")

        ring = cpp_case["ring"]
        require(ring["fresh_start"] == 0 and ring["fresh_wptr"] == 54 and
                ring["fresh_last_word"] == a5xx_host.u32(0xA5A5A5A5) and
                ring["wrap_start"] == 0 and ring["wrap_wptr"] == 54 and
                ring["wrap_pad_index"] == 58 and ring["wrap_pad_skip"] == 5 and
                ring["wrap_pad_header"] == a5xx_host.pkt7_header(a5xx_host.CP_NOP, 5) and
                ring["wrap_last_word"] == a5xx_host.u32(0xA5A5A5A5) and
                ring["atomic_rejected"] and ring["atomic_wptr_after"] == 54 and
                ring["atomic_storage_unchanged"],
                f"C++ V2 ring contract failed: {key}")
        resources = cpp_case["resources"]
        require(all(resources[name] for name in (
            "valid", "misaligned_rejected", "readonly_rejected",
            "outside_rejected", "overlap_rejected")),
            f"C++ V2 resource validation failed: {key}")
        frame = cpp_case["frame"]
        require(frame["size_bytes"] == size and
                frame["decoded_matches_cpu_reference"] and
                frame["row_tail_sentinels_intact"] and
                frame["fence_did_not_fill_pixels"],
                f"C++ V2 frame contract failed: {key}")
        details[key] = {
            "stream_dwords": len(cpp_case["command_words"]),
            "stream_sha256": stream_digest,
            "cpu_reference_sha256": sha_bytes(reference),
            "decoded_result_sha256": sha_bytes(decoded),
            "ring_wrap_pad_index": 58,
            "ring_wrap_pad_skip": 5,
            "row_tail_sentinels_intact": True,
            "fence_did_not_fill_pixels": True,
        }

    mesa = cpp["mesa_semantics"]
    require(mesa["cp_event_write_opcode"] == 0x46 and
            mesa["blit_event"] == 30 and mesa["cache_flush_ts_event"] == 4 and
            mesa["launch_four_dword_payload"] is True and
            mesa["host_golden_cache_flush_flags"] == 0x80000004 and
            mesa["mesa_fd5_cache_flush_flags"] == 4 and
            mesa["mesa_fd5_cache_flush_value"] == 0 and
            mesa["host_golden_uses_fence_sequence_as_value"] is True and
            mesa["host_golden_adds_irq_bit"] is True and
            mesa["mesa_fd5_blit_uses_marker5_wrapping"] is True and
            mesa["host_golden_omits_marker5_wrapping"] is True,
            "Mesa semantics audit fields changed")
    return {
        "python_vs_cpp_v2_equal": True,
        "v2_cases": details,
        "mesa_semantics": {
            **mesa,
            "source_pins": MESA_SOURCE_PINS,
            "differences": [
                "Mesa fd5_event_write(CACHE_FLUSH_TS,true) emits event flags 4 and payload value 0; the host golden vector sets IRQ (0x80000004) and stores the fence sequence to exercise the host completion model.",
                "Mesa fd5_emit_blit wraps the BLIT event in emit_marker5 packets; the host golden fragment omits marker5 and keeps the BLIT event plus CACHE_FLUSH_TS event.",
                "Mesa fd5_clear emits broader render/state prologue and marker packets; the host model is a reduced fixed target/clear fragment, not a complete submit stream.",
            ],
            "host_model_only": True,
        },
    }


def compare_v31(cpp_v31: dict, frames: Path) -> dict:
    program_evidence = json.loads(
        (ROOT / "tools/a540/evidence/20g81-v3-program.json").read_text())
    pair = a5xx_v31.ProgramPair.from_compiled_evidence(program_evidence)
    words = a5xx_v31.build_v31_triangle_words(pair, 0x22220001)
    require(cpp_v31["command_words"] == words,
            "C++ V3.1 command words differ from Python")
    stream_digest = a5xx_v31.sha256_le32(words)
    decoded = a5xx_v31.decode_v31_stream(words)
    a5xx_v31.validate_v31_decoded(decoded, pair)
    loads = {item["state_block"]: item for item in decoded["shader_loads"]}
    require(cpp_v31["decoded"]["target_iova"] == a5xx_v31.TARGET_IOVA)
    require(cpp_v31["decoded"]["target_size"] == a5xx_v31.FIXED_SPEC.size)
    require(cpp_v31["decoded"]["pitch"] == a5xx_v31.FIXED_PITCH)
    require(cpp_v31["decoded"]["width"] == a5xx_v31.FIXED_WIDTH)
    require(cpp_v31["decoded"]["height"] == a5xx_v31.FIXED_HEIGHT)
    require(cpp_v31["decoded"]["bgra8"] is True)
    require(cpp_v31["decoded"]["vs_object_iova"] == a5xx_v31.VS_CODE_IOVA)
    require(cpp_v31["decoded"]["fs_object_iova"] == a5xx_v31.FS_CODE_IOVA)
    require(cpp_v31["decoded"]["vs_load_packet_index"] ==
            loads[a5xx_v31.SB4_VS_SHADER]["packet_index"])
    require(cpp_v31["decoded"]["fs_load_packet_index"] ==
            loads[a5xx_v31.SB4_FS_SHADER]["packet_index"])
    require(cpp_v31["decoded"]["draw_packet_index"] ==
            decoded["draws"][0]["packet_index"])
    require(cpp_v31["decoded"]["fence_packet_index"] ==
            decoded["events"][-1]["packet_index"])
    require(cpp_v31["decoded"]["draw_index_iova"] == a5xx_v31.INDEX_IOVA)
    require(cpp_v31["decoded"]["fence_address"] == a5xx_v31.MARKER_IOVA)
    require(cpp_v31["decoded"]["fence_value"] == 0x22220001)
    require(cpp_v31["decoded"]["fence_flags"] == 0x80000004)
    require(cpp_v31["decoded"]["packet_count"] == len(decoded["packets"]))
    require(cpp_v31["decoded"]["register_count"] == len(decoded["registers"]))
    require(cpp_v31["decoded"]["packet_count"] == 88)
    require(cpp_v31["decoded"]["register_count"] == 174)

    def alloc(address, size, owner, writable):
        guard = 0x1000
        allocator = a5xx_host.IovaAllocator(address - guard, size + 2 * guard)
        mapping = allocator.allocate(size, owner=owner, alignment=64,
                                     guard_before=guard, guard_after=guard,
                                     readable=True, writable=writable)
        require(mapping.address == address, f"allocation moved from {address:#x}")
        return allocator, mapping

    ta, tm = alloc(a5xx_v31.TARGET_IOVA, a5xx_v31.FIXED_SPEC.size,
                   "target", True)
    va, vm = alloc(a5xx_v31.VERTEX_IOVA, len(a5xx_v31.VERTEX_BYTES),
                   "vertices", False)
    ia, im = alloc(a5xx_v31.INDEX_IOVA, len(a5xx_v31.INDEX_BYTES),
                   "indices", False)
    target = a5xx_v31.off.HostResource(
        ta, tm, bytearray([a5xx_v31.FIXED_SENTINEL]) * a5xx_v31.FIXED_SPEC.size)
    vertex = a5xx_v31.off.HostResource(
        va, vm, bytearray(a5xx_v31.VERTEX_BYTES))
    index = a5xx_v31.off.HostResource(ia, im, bytearray(a5xx_v31.INDEX_BYTES))
    python_decoded, _ = a5xx_v31.execute_v31_decoded(
        decoded, pair, target, vertex, index)
    python_reference, _ = a5xx_v31.cpu_reference_v31()
    cpp_decoded = (frames / "v31.decoded.bin").read_bytes()
    cpp_reference = (frames / "v31.reference.bin").read_bytes()
    require(len(cpp_decoded) == a5xx_v31.FIXED_SPEC.size and
            len(cpp_reference) == a5xx_v31.FIXED_SPEC.size,
            "C++ V3.1 frame size differs")
    require(cpp_decoded == python_decoded.data,
            "C++ V3.1 decoded frame differs from Python decoded frame")
    require(cpp_reference == python_reference.data,
            "C++ V3.1 reference frame differs from Python reference frame")
    require(cpp_decoded == cpp_reference,
            "C++ V3.1 decoded/reference frames differ")
    require(sha_bytes(cpp_decoded) ==
            "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
            "C++ V3.1 frame SHA-256 changed")
    frame = cpp_v31["frame"]
    require(frame["pixel_30_17_rgba"] == [93, 100, 117, 255] and
            frame["pixel_30_17_bgra_bytes"] == [117, 100, 93, 255] and
            frame["pixel_31_18_rgba"] == [84, 102, 126, 255] and
            frame["pitch"] == 320 and frame["active_row_bytes"] == 252 and
            frame["row_tail_bytes"] == 68 and
            frame["row_tail_sentinels_intact"] and
            frame["decoded_matches_cpu_reference"],
            "C++ V3.1 pixel/padding contract failed")
    shader_negative = cpp_v31["shader_object_negative"]
    require(shader_negative["vs_header_index"] == 151 and
            shader_negative["fs_header_index"] == 158 and
            shader_negative["vs_high_rejected"] and
            shader_negative["fs_high_rejected"] and
            shader_negative["private_mem_rejected"],
            "C++ V3.1 shader object negative failed")
    require(all(cpp_v31["resource_negative"].values()),
            "C++ V3.1 resource negative failed")
    require(all(cpp_v31["stream_negative"].values()),
            "C++ V3.1 stream negative failed")
    ring = cpp_v31["ring"]
    require(ring["fresh_wptr"] == 344 and ring["wrap_wptr"] == 344 and
            ring["wrap_pad_index"] == 400 and ring["wrap_pad_skip"] == 111 and
            ring["wrap_pad_header"] ==
            a5xx_host.pkt7_header(a5xx_host.CP_NOP, 111) and
            ring["last_word"] == a5xx_host.u32(0xA5A5A5A5) and
            ring["second_fit_rejected"] and ring["capacity_343_rejected"] and
            ring["capacity_343_untouched"] and ring["full_append_rejected"] and
            ring["full_storage_unchanged"],
            "C++ V3.1 ring/capacity contract failed")
    require(all(cpp_v31["completion"].values()),
            "C++ V3.1 completion/resource-release contract failed")
    return {
        "python_vs_cpp_v31_equal": True,
        "stream_dwords": len(words),
        "stream_sha256": stream_digest,
        "decoded_frame_sha256": sha_bytes(cpp_decoded),
        "reference_frame_sha256": sha_bytes(cpp_reference),
        "row_tail_bytes": 68,
        "ring_wrap_pad_index": 400,
        "ring_wrap_pad_skip": 111,
        "shader_object_packet_indices": {"vs": 151, "fs": 158},
        "shader_object_high_word_negatives": True,
        "resource_alias_and_ownership_negatives": True,
    }


def compare_v33(cpp_v33: dict, frames: Path) -> dict:
    program_evidence = json.loads(
        (ROOT / "tools/a540/evidence/20g81-v3-program.json").read_text())
    pair = a5xx_v31.ProgramPair.from_compiled_evidence(program_evidence)
    python_report = a5xx_v33_probe.build_report()
    template = a5xx_v31.build_v31_triangle_words(pair, 0x22220001)
    layout_specs = {
        "layout_a": (a5xx_v33.layout_a(), python_report["layouts"]["layout_a"]),
        "layout_b": (a5xx_v33.layout_b(), python_report["layouts"]["layout_b"]),
    }
    summaries = {}
    for name, (table, py_layout) in layout_specs.items():
        moved = a5xx_v33.apply_relocations(template, pair, table)
        cpp_layout = cpp_v33["layouts"][name]
        require(cpp_layout["command_words"] == list(moved.words),
                f"C++ V3.3 command words differ from Python: {name}")
        require(cpp_layout["changed_dword_indices"] ==
                list(moved.changed_dword_indices),
                f"C++ V3.3 changed dword indices differ: {name}")
        require(cpp_layout["only_permitted_dwords_changed"],
                f"C++ V3.3 changed an unpermitted dword: {name}")
        require(cpp_layout["inline_shader_code_unchanged"],
                f"C++ V3.3 changed inline shader bytes: {name}")
        require(cpp_layout["decoded_addresses_match_layout"],
                f"C++ V3.3 decoded address mismatch: {name}")
        require(cpp_layout["decoded_matches_reference"],
                f"C++ V3.3 decoded/reference mismatch: {name}")
        require(cpp_layout["row_tail_sentinels_intact"],
                f"C++ V3.3 row tail sentinel failure: {name}")

        py_resolved = {kind: moved.resolved.by_kind()[kind].iova
                       for kind in a5xx_v33.BUFFER_KINDS}
        require(cpp_layout["resolved_iova"] == py_resolved,
                f"C++ V3.3 resolved IOVA mismatch: {name}")
        py_frame, _samples = a5xx_v33.execute_v33_decoded(
            moved.decoded, pair, table)
        py_reference, _ = a5xx_v31.cpu_reference_v31()
        cpp_decoded = (frames / f"{name}.decoded.bin").read_bytes()
        cpp_reference = (frames / f"{name}.reference.bin").read_bytes()
        require(cpp_decoded == py_frame.data,
                f"C++ V3.3 decoded frame differs from Python: {name}")
        require(cpp_reference == py_reference.data,
                f"C++ V3.3 reference frame differs from Python: {name}")
        require(cpp_decoded == cpp_reference,
                f"C++ V3.3 decoded/reference bytes differ: {name}")
        require(sha_bytes(cpp_decoded) ==
                "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
                f"C++ V3.3 frame hash changed: {name}")
        pixel_off = 17 * a5xx_v31.FIXED_PITCH + 30 * 4
        expected_bgra = [117, 100, 93, 255]
        require(cpp_layout["pixel_30_17_bgra_bytes"] ==
                list(cpp_decoded[pixel_off:pixel_off + 4]) == expected_bgra,
                f"C++ V3.3 pixel bytes differ: {name}")
        require(cpp_layout["pixel_30_17_rgba"] == [93, 100, 117, 255],
                f"C++ V3.3 pixel channels differ: {name}")
        ring = cpp_layout["ring"]
        require(ring["wrapped"] and ring["start"] == 0 and
                ring["next_wptr"] == 344 and ring["pad_index"] == 400 and
                ring["pad_skip"] == 111 and ring["last_word_untouched"] and
                ring["pad_header"] ==
                a5xx_host.pkt7_header(a5xx_host.CP_NOP, 111),
                f"C++ V3.3 ring wrap contract failed: {name}")
        fence = cpp_layout["fence"]
        require(fence["irq_rptr_alone_pending"] and
                fence["writeback_completed"] and
                fence["fence_did_not_fill_pixels"],
                f"C++ V3.3 fence isolation failed: {name}")
        require(cpp_layout["carry_observed"] ==
                bool(py_layout["carry_observed"]),
                f"C++ V3.3 carry observation differs: {name}")
        summaries[name] = {
            "stream_sha256": a5xx_v31.sha256_le32(moved.words),
            "changed_dword_indices": list(moved.changed_dword_indices),
            "decoded_frame_sha256": sha_bytes(cpp_decoded),
            "reference_frame_sha256": sha_bytes(cpp_reference),
            "resolved_iova": py_resolved,
            "carry_observed": bool(py_layout["carry_observed"]),
            "ring_wrap_pad_index": ring["pad_index"],
            "ring_wrap_pad_skip": ring["pad_skip"],
        }

    negatives = cpp_v33["negative_tests"]
    require(all(bool(value) for value in negatives.values()),
            "C++ V3.3 negative contract failed")
    require(set(python_report["negative_tests"]).issubset(negatives),
            "C++ V3.3 negative coverage is incomplete")
    require(all(bool(value) for value in
                python_report["negative_tests"].values()),
            "Python V3.3 negative contract failed")
    return {
        "python_vs_cpp_v33_equal": True,
        "fixed_v32_stream_sha256": a5xx_v31.sha256_le32(template),
        "layouts": summaries,
        "negative_tests": negatives,
    }


def compare_v34(cpp_v34: dict, frames: Path) -> dict:
    program_evidence = json.loads(
        (ROOT / "tools/a540/evidence/20g81-v3-program.json").read_text())
    pair = a5xx_v31.ProgramPair.from_compiled_evidence(program_evidence)
    python_report = a5xx_v34_probe.build_report()
    template = a5xx_v34.build_v34_template(pair, 0x22220001)
    cpp_template = cpp_v34["template"]
    require(cpp_template["word_count"] == len(template.words) ==
            python_report["template"]["word_count"],
            "C++ V3.4 template word count differs")
    require(cpp_template["slot_sites"] == list(range(9)),
            "C++ V3.4 slot site order differs")
    py_slot_indices = [slot.word_index for slot in template.slots]
    require(cpp_template["slot_word_indices"] == py_slot_indices,
            "C++ V3.4 generated slot positions differ")
    require(cpp_template["code_spans"] ==
            [list(span) for span in template.code_spans],
            "C++ V3.4 code spans differ")
    py_spans = [{"stage": span.name, "first": span.first_word,
                 "end": span.end_word} for span in template.state_spans]
    require(cpp_template["state_spans"] == py_spans,
            "C++ V3.4 state span order differs")

    layout_tables = {
        "layout_a": a5xx_v33.layout_a(),
        "layout_b": a5xx_v33.layout_b(),
    }
    layout_summaries = {}
    for name, table in layout_tables.items():
        py_result = a5xx_v34.apply_v34_template(template, pair, table)
        cpp_layout = cpp_v34["layouts"][name]
        require(cpp_layout["command_words"] == list(py_result.words),
                f"C++ V3.4 command words differ from Python: {name}")
        require(cpp_layout["changed_dword_indices"] ==
                list(py_result.changed_dword_indices),
                f"C++ V3.4 changed indices differ: {name}")
        require(cpp_layout["slot_word_indices"] == py_slot_indices,
                f"C++ V3.4 plan slots differ: {name}")
        py_frame, _ = a5xx_v34.execute_v34_decoded(
            py_result.decoded, pair, table)
        py_reference, _ = a5xx_v31.cpu_reference_v31()
        cpp_decoded = (frames / f"{name}.decoded.bin").read_bytes()
        cpp_reference = (frames / f"{name}.reference.bin").read_bytes()
        require(cpp_decoded == py_frame.data,
                f"C++ V3.4 decoded frame differs from Python: {name}")
        require(cpp_reference == py_reference.data,
                f"C++ V3.4 reference frame differs from Python: {name}")
        require(cpp_decoded == cpp_reference,
                f"C++ V3.4 decoded/reference frame differs: {name}")
        require(sha_bytes(cpp_decoded) ==
                python_report["layouts"][name]["decoded_frame_sha256"],
                f"C++ V3.4 frame hash differs: {name}")
        cpp_frame = cpp_layout["frame"]
        require(cpp_frame["decoded_matches_reference"] and
                cpp_frame["row_tail_sentinels_intact"] and
                cpp_frame["pixel_30_17_rgba"] == [93, 100, 117, 255] and
                cpp_frame["pixel_30_17_bgra"] == [117, 100, 93, 255],
                f"C++ V3.4 frame/padding contract failed: {name}")
        layout_summaries[name] = {
            "word_count": len(py_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(py_result.words),
            "changed_dword_indices": list(py_result.changed_dword_indices),
            "decoded_frame_sha256": sha_bytes(cpp_decoded),
            "reference_frame_sha256": sha_bytes(cpp_reference),
        }

    prefix_summaries = {}
    for n in (1, 5):
        prefix = a5xx_v34.build_v34_template(
            pair, 0x22220001, extra_leading_nops=n)
        py_result = a5xx_v34.apply_v34_template(
            prefix, pair, a5xx_v33.layout_b())
        cpp_prefix = cpp_v34["prefix_tests"][str(n)]
        require(cpp_prefix["word_count"] == len(py_result.words),
                f"C++ V3.4 prefix {n} word count differs")
        require(cpp_prefix["command_words"] == list(py_result.words),
                f"C++ V3.4 prefix {n} words differ")
        require(cpp_prefix["slot_word_indices"] ==
                [slot.word_index for slot in prefix.slots],
                f"C++ V3.4 prefix {n} slot positions differ")
        require(cpp_prefix["changed_dword_indices"] ==
                list(py_result.changed_dword_indices),
                f"C++ V3.4 prefix {n} changed indices differ")
        require(cpp_prefix["frame_ok"],
                f"C++ V3.4 prefix {n} frame execution failed")
        prefix_summaries[str(n)] = {
            "word_count": len(py_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(py_result.words),
            "slot_word_indices": [slot.word_index for slot in prefix.slots],
            "changed_dword_indices": list(py_result.changed_dword_indices),
        }

    polluted_template = a5xx_v34.build_v34_template(
        pair, 0x22220001, prior_pollution=True)
    polluted_result = a5xx_v34.apply_v34_template(
        polluted_template, pair, a5xx_v33.layout_a())
    cpp_polluted = cpp_v34["pollution"]
    require(cpp_polluted["word_count"] == len(polluted_result.words),
            "C++ V3.4 pollution word count differs")
    require(cpp_polluted["command_words"] == list(polluted_result.words),
            "C++ V3.4 pollution command words differ")
    require(cpp_polluted["slot_word_indices"] ==
            [slot.word_index for slot in polluted_template.slots],
            "C++ V3.4 pollution slot positions differ")
    require(cpp_polluted["critical_recovered"] and
            cpp_polluted["frame_matches_reference"],
            "C++ V3.4 prior-pollution recovery failed")

    cpp_neg = cpp_v34["negative_tests"]
    require(all(bool(value) for value in cpp_neg.values()),
            "C++ V3.4 negative contract failed")
    require(all(bool(value) for value in
                python_report["negative_tests"].values()),
            "Python V3.4 negative contract failed")
    return {
        "python_vs_cpp_v34_equal": True,
        "fixed_v33_stream_sha256": python_report["provenance"][
            "fixed_v32_stream_sha256"],
        "template": {
            "word_count": len(template.words),
            "stream_sha256": a5xx_v31.sha256_le32(template.words),
            "slot_word_indices": py_slot_indices,
            "state_spans": py_spans,
        },
        "layouts": layout_summaries,
        "prefix_tests": prefix_summaries,
        "pollution_recovery": {
            "word_count": len(polluted_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(polluted_result.words),
            "critical_recovered": True,
            "frame_matches_reference": True,
        },
        "negative_tests": cpp_neg,
        "disabled_features": python_report["disabled_features"],
    }



def compare_v35(cpp_v35: dict, frames: Path) -> dict:
    program_evidence = json.loads(
        (ROOT / "tools/a540/evidence/20g81-v3-program.json").read_text())
    pair = a5xx_v31.ProgramPair.from_compiled_evidence(program_evidence)
    python_report = a5xx_v35_probe.build_report()
    template = a5xx_v35.build_v35_template(pair, 0x22220001)
    cpp_template = cpp_v35["template"]
    require(cpp_template["word_count"] == len(template.words) ==
            python_report["template"]["word_count"],
            "C++ V3.5 template word count differs")
    require(cpp_template["slot_word_indices"] ==
            [slot.word_index for slot in template.slots],
            "C++ V3.5 generated slot positions differ")
    require(cpp_template["code_spans"] ==
            [list(span) for span in template.code_spans],
            "C++ V3.5 code spans differ")
    py_spans = [{"stage": span.name, "first": span.first_word,
                 "end": span.end_word} for span in template.state_spans]
    require(cpp_template["state_spans"] == py_spans,
            "C++ V3.5 state span order differs")

    layout_summaries = {}
    for name, table in (("layout_a", a5xx_v33.layout_a()),
                        ("layout_b", a5xx_v33.layout_b())):
        py_result = a5xx_v35.apply_v35_template(template, pair, table)
        cpp_layout = cpp_v35["layouts"][name]
        require(cpp_layout["command_words"] == list(py_result.words),
                f"C++ V3.5 command words differ from Python: {name}")
        require(cpp_layout["changed_dword_indices"] ==
                list(py_result.changed_dword_indices),
                f"C++ V3.5 changed indices differ: {name}")
        py_frame, _ = a5xx_v35.execute_v35_decoded(py_result.decoded, pair, table)
        cpp_decoded = (frames / f"{name}.decoded.bin").read_bytes()
        cpp_reference = (frames / f"{name}.reference.bin").read_bytes()
        py_reference, _ = a5xx_v31.cpu_reference_v31()
        require(cpp_decoded == py_frame.data,
                f"C++ V3.5 decoded frame differs from Python: {name}")
        require(cpp_reference == py_reference.data,
                f"C++ V3.5 reference frame differs from Python: {name}")
        require(cpp_decoded == cpp_reference,
                f"C++ V3.5 decoded/reference frames differ: {name}")
        require(cpp_layout["frame"]["decoded_matches_reference"] and
                cpp_layout["frame"]["row_tail_sentinels_intact"] and
                cpp_layout["frame"]["pixel_30_17_rgba"] == [93, 100, 117, 255],
                f"C++ V3.5 frame/padding contract failed: {name}")
        layout_summaries[name] = {
            "word_count": len(py_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(py_result.words),
            "changed_dword_indices": list(py_result.changed_dword_indices),
            "decoded_frame_sha256": sha_bytes(cpp_decoded),
        }

    prefix_summaries = {}
    for n in (1, 5):
        prefix = a5xx_v35.build_v35_template(
            pair, 0x22220001, extra_leading_nops=n)
        py_result = a5xx_v35.apply_v35_template(
            prefix, pair, a5xx_v33.layout_b())
        cpp_prefix = cpp_v35["prefix_tests"][str(n)]
        require(cpp_prefix["command_words"] == list(py_result.words),
                f"C++ V3.5 prefix {n} words differ")
        require(cpp_prefix["slot_word_indices"] ==
                [slot.word_index for slot in prefix.slots],
                f"C++ V3.5 prefix {n} slot positions differ")
        require(cpp_prefix["changed_dword_indices"] ==
                list(py_result.changed_dword_indices),
                f"C++ V3.5 prefix {n} changed indices differ")
        require(cpp_prefix["frame_ok"], f"C++ V3.5 prefix {n} frame failed")
        prefix_summaries[str(n)] = {
            "word_count": len(py_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(py_result.words),
            "slot_word_indices": [slot.word_index for slot in prefix.slots],
        }

    polluted = a5xx_v35.build_v35_template(
        pair, 0x22220001, prior_pollution=True)
    polluted_result = a5xx_v35.apply_v35_template(
        polluted, pair, a5xx_v33.layout_a())
    cpp_polluted = cpp_v35["pollution"]
    require(cpp_polluted["command_words"] == list(polluted_result.words),
            "C++ V3.5 pollution words differ")
    require(cpp_polluted["slot_word_indices"] ==
            [slot.word_index for slot in polluted.slots],
            "C++ V3.5 pollution slots differ")
    require(cpp_polluted["critical_recovered"] and
            cpp_polluted["frame_matches_reference"],
            "C++ V3.5 pollution recovery failed")

    # Kernel wrapper and V1 completion boundary.
    py_result1 = a5xx_v35.apply_v35_template(
        template, pair, a5xx_v33.layout_a())
    kr = a5xx_v35.kernel_layout_a()
    py_wrapper1 = list(a5xx_v35.build_kernel_submission(
        py_result1.words, kernel_seq=0x101, context_timestamp=0x70000001,
        rb_timestamp=0x90000001, resources=kr))
    cpp_kernel = cpp_v35["kernel"]
    require(cpp_kernel["wrapper_words"] == py_wrapper1,
            "C++ V3.5 kernel wrapper words differ from Python")
    require(cpp_kernel["wrapper_dwords"] == 21 and
            cpp_kernel["independent_reference_equal"] and
            cpp_kernel["irq_requested"] and
            cpp_kernel["ref_wait_value"] == 0x101 and
            cpp_kernel["context_value"] == 0x70000001 and
            cpp_kernel["rb_value"] == 0x90000001,
            "C++ V3.5 kernel wrapper semantic contract failed")
    comp = cpp_kernel["completion"]
    require(comp["irq_does_not_complete"] and
            comp["rptr_does_not_complete"] and
            comp["wrong_address_mismatch"] and
            comp["wrong_address_pending"] and
            comp["write1_completed"] and comp["duplicate_ignored"] and
            comp["late_irq_after_completion"] and comp["write2_completed"] and
            comp["late_irq_without_prior_irq"] and
            comp["released_range_count"] == 2 and
            comp["completed_count"] == 2,
            "C++ V3.5 V1 completion contract failed")
    ring = cpp_kernel["ring"]
    require(ring["third_rejected_before"] and
            ring["third_rejected_after_one"] and ring["third_wrapped"] and
            ring["third_start"] == 0 and ring["pad_index"] == 42 and
            ring["pad_skip"] == 21 and ring["ring_ok"],
            "C++ V3.5 kernel ring/no-early-reuse contract failed")
    require(cpp_kernel["timeout"]["ok"] and
            cpp_kernel["timeout"]["late_write"] == "writeback_quarantined",
            "C++ V3.5 timeout isolation failed")
    require(cpp_kernel["reopen"]["ok"] and
            cpp_kernel["reopen"]["old_irq"] == "irq_ignored" and
            cpp_kernel["reopen"]["old_write"] == "writeback_ignored" and
            cpp_kernel["reopen"]["new_write"] == "completed",
            "C++ V3.5 reopen/generation isolation failed")
    require(cpp_kernel["wrapper_negative"],
            "C++ V3.5 wrapper negative checks failed")
    require(all(bool(value) for key, value in cpp_v35["negative_tests"].items()
                if isinstance(value, bool)),
            "C++ V3.5 template negative contract failed")
    require(all(bool(value) for key, value in
                python_report["negative_tests"].items()
                if isinstance(value, bool)),
            "Python V3.5 negative contract failed")
    require(all(bool(value) for key, value in
                python_report["completion_negative"].items()
                if isinstance(value, bool)),
            "Python V3.5 completion negative contract failed")
    return {
        "python_vs_cpp_v35_equal": True,
        "fixed_v34_stream_sha256": python_report["provenance"]["v34_template_sha256"],
        "template": {
            "word_count": len(template.words),
            "stream_sha256": a5xx_v31.sha256_le32(template.words),
            "slot_word_indices": [slot.word_index for slot in template.slots],
            "state_spans": py_spans,
        },
        "layouts": layout_summaries,
        "prefix_tests": prefix_summaries,
        "pollution_recovery": {
            "word_count": len(polluted_result.words),
            "stream_sha256": a5xx_v31.sha256_le32(polluted_result.words),
            "critical_recovered": True,
            "frame_matches_reference": True,
        },
        "kernel_wrapper": {
            "wrapper_dwords": 21,
            "independent_reference_equal": True,
            "completion_model_contract": True,
            "ring_no_early_reuse": True,
            "timeout_quarantine": True,
            "reopen_generation_isolation": True,
        },
        "negative_tests": cpp_v35["negative_tests"],
    }

def compile_sources(clang, clangxx, out: Path) -> dict[str, Path]:
    common = ["-O1", "-g", "-Wall", "-Wextra", "-Werror",
              "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    objects = {}
    specs = (
        (KIT / "AdrenoPM4.c", clang, "c11", "AdrenoPM4"),
        (KIT / "AdrenoA5xxHost.cpp", clangxx, "c++17", "AdrenoA5xxHost"),
        (KIT / "AdrenoA5xxV2.cpp", clangxx, "c++17", "AdrenoA5xxV2"),
        (KIT / "AdrenoA5xxV31.cpp", clangxx, "c++17", "AdrenoA5xxV31"),
        (KIT / "AdrenoA5xxV33.cpp", clangxx, "c++17", "AdrenoA5xxV33"),
        (KIT / "AdrenoA5xxV34.cpp", clangxx, "c++17", "AdrenoA5xxV34"),
        (KIT / "AdrenoA5xxV35.cpp", clangxx, "c++17", "AdrenoA5xxV35"),
        (KIT / "test_a5xx_host.cpp", clangxx, "c++17", "test_a5xx_host"),
        (KIT / "test_a5xx_v2_host.cpp", clangxx, "c++17", "test_a5xx_v2_host"),
        (KIT / "test_a5xx_v31_host.cpp", clangxx, "c++17", "test_a5xx_v31_host"),
        (KIT / "test_a5xx_v33_host.cpp", clangxx, "c++17", "test_a5xx_v33_host"),
        (KIT / "test_a5xx_v34_host.cpp", clangxx, "c++17", "test_a5xx_v34_host"),
        (KIT / "test_a5xx_v35_host.cpp", clangxx, "c++17", "test_a5xx_v35_host"),
    )
    for source, compiler, standard, stem in specs:
        obj = out / f"{stem}.o"
        subprocess.run([*compiler, f"-std={standard}", *common, "-I", str(KIT),
                        "-c", str(source), "-o", str(obj)], check=True)
        objects[stem] = obj
    return objects


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    clang, clangxx = compilers()
    out = ROOT / "build/adreno-a5xx-host"
    out.mkdir(parents=True, exist_ok=True)
    objects = compile_sources(clang, clangxx, out)

    host_exe = out / "a5xx_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["test_a5xx_host"]), "-o", str(host_exe)], check=True)
    host_proc = subprocess.run([str(host_exe)], check=True, capture_output=True,
                               text=True, timeout=60,
                               env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    host_lines = host_proc.stdout.strip().splitlines()
    require(len(host_lines) >= 2 and host_lines[-1].startswith("PASS:"),
            "C++ V0/V1 host test did not report PASS")
    cpp_host = json.loads(host_lines[0])

    frames = out / "v2-frames"
    frames.mkdir(parents=True, exist_ok=True)
    v2_exe = out / "a5xx_v2_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["AdrenoA5xxV2"]), str(objects["test_a5xx_v2_host"]),
                    "-o", str(v2_exe)], check=True)
    v2_proc = subprocess.run([str(v2_exe), str(frames)], check=True, capture_output=True,
                             text=True, timeout=180,
                             env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    v2_lines = v2_proc.stdout.strip().splitlines()
    require(len(v2_lines) >= 2 and v2_lines[-1].startswith("PASS:"),
            "C++ V2 host test did not report PASS")
    cpp_v2 = json.loads(v2_lines[0])

    v31_frames = out / "v31-frames"
    v31_frames.mkdir(parents=True, exist_ok=True)
    v31_exe = out / "a5xx_v31_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["AdrenoA5xxV31"]),
                    str(objects["test_a5xx_v31_host"]),
                    "-o", str(v31_exe)], check=True)
    v31_proc = subprocess.run([str(v31_exe), str(v31_frames)], check=True,
                              capture_output=True, text=True, timeout=180,
                              env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    v31_lines = v31_proc.stdout.strip().splitlines()
    require(len(v31_lines) >= 2 and v31_lines[-1].startswith("PASS:"),
            "C++ V3.1 host test did not report PASS")
    cpp_v31 = json.loads(v31_lines[0])["v31"]

    v33_frames = out / "v33-frames"
    v33_frames.mkdir(parents=True, exist_ok=True)
    v33_exe = out / "a5xx_v33_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["AdrenoA5xxV31"]), str(objects["AdrenoA5xxV33"]),
                    str(objects["test_a5xx_v33_host"]),
                    "-o", str(v33_exe)], check=True)
    v33_proc = subprocess.run([str(v33_exe), str(v33_frames)], check=True,
                              capture_output=True, text=True, timeout=180,
                              env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    v33_lines = v33_proc.stdout.strip().splitlines()
    require(len(v33_lines) >= 2 and v33_lines[-1].startswith("PASS:"),
            "C++ V3.3 host test did not report PASS")
    cpp_v33 = json.loads(v33_lines[0])["v33"]

    v34_frames = out / "v34-frames"
    v34_frames.mkdir(parents=True, exist_ok=True)
    v34_exe = out / "a5xx_v34_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["AdrenoA5xxV31"]), str(objects["AdrenoA5xxV33"]),
                    str(objects["AdrenoA5xxV34"]),
                    str(objects["test_a5xx_v34_host"]),
                    "-o", str(v34_exe)], check=True)
    v34_proc = subprocess.run([str(v34_exe), str(v34_frames)], check=True,
                              capture_output=True, text=True, timeout=180,
                              env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    v34_lines = v34_proc.stdout.strip().splitlines()
    require(len(v34_lines) >= 2 and v34_lines[-1].startswith("PASS:"),
            "C++ V3.4 host test did not report PASS")
    cpp_v34 = json.loads(v34_lines[0])["v34"]

    v35_frames = out / "v35-frames"
    v35_frames.mkdir(parents=True, exist_ok=True)
    v35_exe = out / "a5xx_v35_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined",
                    str(objects["AdrenoPM4"]), str(objects["AdrenoA5xxHost"]),
                    str(objects["AdrenoA5xxV31"]), str(objects["AdrenoA5xxV33"]),
                    str(objects["AdrenoA5xxV35"]),
                    str(objects["test_a5xx_v35_host"]),
                    "-o", str(v35_exe)], check=True)
    v35_proc = subprocess.run([str(v35_exe), str(v35_frames)], check=True,
                              capture_output=True, text=True, timeout=180,
                              env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    v35_lines = v35_proc.stdout.strip().splitlines()
    require(len(v35_lines) >= 2 and v35_lines[-1].startswith("PASS:"),
            "C++ V3.5 host test did not report PASS")
    cpp_v35 = json.loads(v35_lines[0])["v35"]

    python_host = a5xx_host_probe.build_report()
    python_v2 = a5xx_offscreen_probe.build_report()["v2"]
    python_v31 = a5xx_v31_probe.build_report()
    python_v33 = a5xx_v33_probe.build_report()
    python_v34 = a5xx_v34_probe.build_report()
    python_v35 = a5xx_v35_probe.build_report()
    comparison = compare_host(python_host, cpp_host)
    v2_result = compare_v2(python_v2, cpp_v2, frames)
    comparison["python_vs_cpp_v2_equal"] = v2_result["python_vs_cpp_v2_equal"]
    v31_result = compare_v31(cpp_v31, v31_frames)
    comparison["python_vs_cpp_v31_equal"] = v31_result["python_vs_cpp_v31_equal"]
    v33_result = compare_v33(cpp_v33, v33_frames)
    comparison["python_vs_cpp_v33_equal"] = v33_result["python_vs_cpp_v33_equal"]
    v34_result = compare_v34(cpp_v34, v34_frames)
    comparison["python_vs_cpp_v34_equal"] = v34_result["python_vs_cpp_v34_equal"]
    v35_result = compare_v35(cpp_v35, v35_frames)
    comparison["python_vs_cpp_v35_equal"] = v35_result["python_vs_cpp_v35_equal"]

    vectors = {"host": python_host, "v2": python_v2,
               "v31": python_v31, "v33": python_v33, "v34": python_v34,
               "v35": python_v35}
    report = {
        "schema": 1,
        "kind": "a5xx-host-cpp-core-differential",
        "status": "host-only-pass",
        "source_sha256": {str(path.relative_to(ROOT)).replace("\\", "/"): sha(path)
                          for path in SOURCES},
        "python_vector_sha256": hashlib.sha256(
            json.dumps(vectors, sort_keys=True).encode()).hexdigest(),
        "cpp_host_output_sha256": hashlib.sha256(
            json.dumps(cpp_host, sort_keys=True).encode()).hexdigest(),
        "cpp_v2_output_sha256": hashlib.sha256(
            json.dumps(cpp_v2, sort_keys=True).encode()).hexdigest(),
        "cpp_v31_output_sha256": hashlib.sha256(
            json.dumps(cpp_v31, sort_keys=True).encode()).hexdigest(),
        "cpp_v33_output_sha256": hashlib.sha256(
            json.dumps(cpp_v33, sort_keys=True).encode()).hexdigest(),
        "cpp_v34_output_sha256": hashlib.sha256(
            json.dumps(cpp_v34, sort_keys=True).encode()).hexdigest(),
        "cpp_v35_output_sha256": hashlib.sha256(
            json.dumps(cpp_v35, sort_keys=True).encode()).hexdigest(),
        "comparison": comparison,
        "v2_differential": v2_result["v2_cases"],
        "v31_differential": v31_result,
        "v33_differential": v33_result,
        "v34_differential": v34_result,
        "v35_differential": v35_result,
        "mesa_semantics": v2_result["mesa_semantics"],
        "model_boundary": {
            "fixed_ring_dwords": 16,
            "fixed_marker_iova": "0x0000000200001000",
            "fixed_fence_sequence": "0x12345678",
            "fixed_v2_ring_dwords": 64,
            "fixed_v2_max_target_bytes": 262144,
            "fixed_v2_blit_iova_format": "<case-base>+0x700000",
            "fixed_v2_marker_iova_format": "<case-base>+0x800000",
            "fixed_v2_cases": [
                "clear_256x256_rgba8_linear",
                "clear_63x37_noncompact_bgra8",
            ],
            "fixed_v31_ring_dwords": 512,
            "fixed_v31_stream_dwords": 344,
            "fixed_v31_target_bytes": 11840,
            "fixed_v31_shader_object_packets": [151, 158],
            "fixed_v31_program_binary_sha256": {
                "vs": "6cd39280f9596b305c0e80311c1b4dc73a05e210a6382c285debb22eeeec9ece",
                "fs": "026c60df5accb7a7a02331adf1f069816608de99d49cf1ac8fc3b63b2c73b040",
            },
            "fixed_v31_compiled_program_not_ir3_execution": True,
            "v33_controlled_buffer_kinds": [
                "target", "vertex", "index", "marker", "vs_code", "fs_code",
            ],
            "v33_typed_relocation_sites": [
                "target", "vs_object", "fs_object", "vertex_fetch0",
                "vertex_fetch1", "index", "fence",
            ],
            "v33_direct_shader_bytes_not_relocated": True,
            "v33_no_arbitrary_address_patch": True,
            "v34_template_words": 549,
            "v34_ring_dwords": 1024,
            "v34_fixed_state_scenario": "single-target/single-sample/no-depth/no-texture/no-blend sysmem-style",
            "v34_encoder_generated_relocations": True,
            "v34_inline_shader_not_relocated": True,
            "v34_inline_shader_not_ir3_execution": True,
            "v35_user_ib_dwords": 631,
            "v35_kernel_wrapper_dwords": 21,
            "v35_kernel_ring_dwords": 64,
            "v35_full_fixed_restore_and_prep_lrz": True,
            "v35_user_pipe_fence_is_not_kernel_completion": True,
            "no_arbitrary_physical_address_api": True,
            "no_user_submission_api": True,
            "no_allocations": True,
            "hardware": False,
            "pixels": False,
            "device_access": False,
        },
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    print("PASS: A5xx host C++ V0/V1/V2/V3.1/V3.3/V3.4/V3.5 cores match Python vectors under ASan/UBSan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())