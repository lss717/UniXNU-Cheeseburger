#!/usr/bin/env python3
"""Compile and differentially verify the reusable A5xx host C++ core.

The Python ``a5xx_host.py`` vectors remain the independent source.  This
script builds the fixed-buffer C++ core in kits/AdrenoPM4 and compares its
output with those vectors under ASan/UBSan.  No device or MMIO is touched.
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
import a5xx_host_probe  # noqa: E402

KIT = ROOT / "kits/AdrenoPM4"
SOURCES = (
    KIT / "AdrenoPM4.c",
    KIT / "AdrenoPM4.h",
    KIT / "AdrenoA5xxHost.cpp",
    KIT / "AdrenoA5xxHost.h",
    KIT / "test_a5xx_host.cpp",
)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def compare(python_report: dict, cpp: dict) -> dict:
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    clang, clangxx = compilers()
    out = ROOT / "build/adreno-a5xx-host"
    out.mkdir(parents=True, exist_ok=True)
    objects = []
    common = ["-O1", "-g", "-Wall", "-Wextra", "-Werror",
              "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    for source, compiler, standard in (
        (KIT / "AdrenoPM4.c", clang, "c11"),
        (KIT / "AdrenoA5xxHost.cpp", clangxx, "c++17"),
        (KIT / "test_a5xx_host.cpp", clangxx, "c++17"),
    ):
        obj = out / (source.stem + ".o")
        subprocess.run([*compiler, f"-std={standard}", *common, "-I", str(KIT),
                        "-c", str(source), "-o", str(obj)], check=True)
        objects.append(obj)
    exe = out / "a5xx_host_test"
    subprocess.run([*clangxx, "-fsanitize=address,undefined", *[str(x) for x in objects],
                    "-o", str(exe)], check=True)
    proc = subprocess.run([str(exe)], check=True, capture_output=True, text=True,
                          timeout=60, env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    lines = proc.stdout.strip().splitlines()
    require(len(lines) >= 2 and lines[-1].startswith("PASS:"),
            "C++ host test did not report PASS")
    cpp = json.loads(lines[0])
    python_report = a5xx_host_probe.build_report()
    comparison = compare(python_report, cpp)
    report = {
        "schema": 1,
        "kind": "a5xx-host-cpp-core-differential",
        "status": "host-only-pass",
        "source_sha256": {str(path.relative_to(ROOT)).replace("\\", "/"): sha(path)
                          for path in SOURCES},
        "python_vector_sha256": hashlib.sha256(
            json.dumps(python_report, sort_keys=True).encode()).hexdigest(),
        "cpp_output_sha256": hashlib.sha256(
            json.dumps(cpp, sort_keys=True).encode()).hexdigest(),
        "comparison": comparison,
        "model_boundary": {
            "fixed_ring_dwords": 16,
            "fixed_marker_iova": "0x0000000200001000",
            "fixed_fence_sequence": "0x12345678",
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
    print("PASS: A5xx host C++ core matches Python V0/V1 vectors under ASan/UBSan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())