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

KIT = ROOT / "kits/AdrenoPM4"
SOURCES = (
    KIT / "AdrenoPM4.c",
    KIT / "AdrenoPM4.h",
    KIT / "AdrenoA5xxHost.cpp",
    KIT / "AdrenoA5xxHost.h",
    KIT / "AdrenoA5xxV2.cpp",
    KIT / "AdrenoA5xxV2.h",
    KIT / "test_a5xx_host.cpp",
    KIT / "test_a5xx_v2_host.cpp",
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


def require(condition: bool, message: str) -> None:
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


def compile_sources(clang, clangxx, out: Path) -> dict[str, Path]:
    common = ["-O1", "-g", "-Wall", "-Wextra", "-Werror",
              "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    objects = {}
    specs = (
        (KIT / "AdrenoPM4.c", clang, "c11", "AdrenoPM4"),
        (KIT / "AdrenoA5xxHost.cpp", clangxx, "c++17", "AdrenoA5xxHost"),
        (KIT / "AdrenoA5xxV2.cpp", clangxx, "c++17", "AdrenoA5xxV2"),
        (KIT / "test_a5xx_host.cpp", clangxx, "c++17", "test_a5xx_host"),
        (KIT / "test_a5xx_v2_host.cpp", clangxx, "c++17", "test_a5xx_v2_host"),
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

    python_host = a5xx_host_probe.build_report()
    python_v2 = a5xx_offscreen_probe.build_report()["v2"]
    comparison = compare_host(python_host, cpp_host)
    v2_result = compare_v2(python_v2, cpp_v2, frames)
    comparison["python_vs_cpp_v2_equal"] = v2_result["python_vs_cpp_v2_equal"]

    vectors = {"host": python_host, "v2": python_v2}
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
        "comparison": comparison,
        "v2_differential": v2_result["v2_cases"],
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
    print("PASS: A5xx host C++ V0/V1/V2 cores match Python vectors under ASan/UBSan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())