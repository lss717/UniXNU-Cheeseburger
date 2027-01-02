#!/usr/bin/env python3
"""R2.74 offline audit: body-summary cross-checks and GlinkDxe source search."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CB = load("cb_rebs_interpret_r274", ROOT / "scripts/cheeseburger_cb_rebs_interpret.py")
TEST = load("r273_reader_pipeline_test_r274",
            ROOT / "tests/build/test_cheeseburger_rpm_r273_reader_pipeline.py")
R273 = json.loads((ROOT / "tools/rpm-trace-probe/uefi-rpm-r273-reader-adapter-audit-20270102.json").read_text(encoding="utf-8"))


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = WORKSPACE / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def block_summary(raw: str) -> dict:
    report = CB.interpret_bytes(raw.encode("utf-8"), source_name="r274-body-crosscheck")
    block = report["blocks"][0]
    g = block.get("glink_handoff") or {}
    return {
        "synthetic_marker": report.get("synthetic_marker"),
        "capture_valid": block.get("capture_valid"),
        "acceptance_ready": block.get("acceptance_ready"),
        "body_coverage": g.get("body_coverage"),
        "body_path_complete": g.get("body_path_complete"),
        "cleanup_coverage": g.get("cleanup_coverage"),
        "wrapper_only": g.get("wrapper_only"),
        "raw_event_fields_complete": g.get("raw_event_fields_complete"),
        "raw_event_order_valid": g.get("raw_event_order_valid"),
        "problems": g.get("problems", []),
        "reasons": block.get("reasons", []),
        "contradictions": block.get("contradictions", []),
        "summary_mismatches": g.get("summary_mismatches", []),
        "derived": g.get("derived"),
    }


def run_cpp_reference() -> dict:
    comp = compiler()
    if comp is None:
        return {"attempted": False, "skipped": True, "reason": "host C++ compiler unavailable"}
    source = ROOT / "tests/macos/cheeseburger_rpm_glink_handoff_record.cpp"
    import tempfile
    with tempfile.TemporaryDirectory(prefix="r274-cpp-") as td:
        exe = Path(td) / "handoff-test"
        cmd = [*comp, "-std=c++17", "-Wall", "-Wextra", "-Werror",
               "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
               str(source), "-o", str(exe)]
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
        if cp.returncode != 0:
            return {"attempted": True, "compiled": False, "stderr": cp.stderr,
                    "cmd": cmd, "ok": False}
        rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True, timeout=60)
        return {"attempted": True, "compiled": True, "exit": rp.returncode,
                "stdout": rp.stdout, "stderr": rp.stderr,
                "ok": rp.returncode == 0 and "PASS: R2.68" in rp.stdout
                and "PASS: R2.69" in rp.stdout}


def main() -> int:
    base = TEST.body_positive_fixture().decode("utf-8")
    cases = {
        "baseline_body_positive": base,
        "summary_tx_zero_mismatch": base.replace("tx=1 zero=1", "tx=0 zero=0"),
        "summary_post_mismatch": base.replace(
            "tx=1 zero=1 post=0", "tx=1 zero=1 post=1"),
        "summary_history_mismatch": base.replace(
            "outcome=2 history=2", "outcome=2 history=0"),
        "event_tick_order_mismatch": base.replace("tick=160", "tick=99"),
        "summary_attempt_mismatch": base.replace(
            "attempt=1 wrapper=0", "attempt=2 wrapper=0"),
        "probe_exit_open_mismatch": base.replace(
            "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,1,0,1",
            "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,2,0,1"),
        "probe_exit_post_mismatch": base.replace(
            "CB-REBS evx seq=9 c2=1,1,0,0", "CB-REBS evx seq=9 c2=1,1,1,0"),
    }
    results = {name: block_summary(raw) for name, raw in cases.items()}
    negatives = {k: v for k, v in results.items() if k != "baseline_body_positive"}
    cpp = run_cpp_reference()

    public_search = {
        "source": "GitHub code search through the authenticated connector, 2027-01-02",
        "exact_queries": [
            {"query": '"QCT8998_WP10_660001_PreCS_PROD"', "top_results": 0},
            {"query": '"QCT8998_WP10_660001"', "top_results": 0},
            {"query": '"Msm8998WP_Core"', "top_results": 0},
            {"query": '"Msm8998WP_Core" "DEBUG_CLANG38LINUX"', "top_results": 0},
            {"query": '"DEBUG_CLANG38LINUX" "GlinkDxe"', "top_results": 0},
            {"query": '"AARCH64/QcomPkg/Drivers/GlinkDxe/GlinkDxe/DEBUG/GlinkDxe.dll"', "top_results": 0},
            {"query": '"PreCS_PROD" "GLinkLib"', "top_results": 0},
            {"query": '"QCT8998" "GLinkLib"', "top_results": 0},
        ],
        "related_only_queries": [
            {
                "query": '"GLinkLib/core/src/glink_api.c"',
                "top_results": 9,
                "examples": [
                    "Rivko/android-firmware-qti-sdm670",
                    "Daniel224455/xbl2nd",
                    "SwedMlite/BOOT.XF.3.3",
                    "buci317/uefi",
                    "mobstyle10-arch/BOOT.MXF.2.5.1",
                ],
                "assessment": "related GLinkLib families only; header revisions and target SoCs differ; no QCT8998_WP10_660001 build identity",
            },
            {
                "query": '"xport_rpm/config/8996/xport_rpm_config.c"',
                "top_results": 2,
                "examples": ["David112x/android-firmware-qti-sdm660", "me-cafebabe-backyard/android-firmware-qti-sdm660"],
                "assessment": "same config path family on sdm660 snapshots; not this MSM8998 WP10 build",
            },
            {
                "query": '"GLinkLib" "8998" "xport_rpm"',
                "top_results": 1,
                "examples": ["mobstyle10-arch/BOOT.MXF.2.5.1 Boot_Common_Shippable_Files.txt"],
                "assessment": "newer boot.xf file manifest only; no exact PE hash, debug output, or QCT8998 build path",
            },
        ],
        "exact_build_id_public_matches": 0,
        "exact_reconstructable_public_source_found": False,
    }

    report = {
        "schema": 1,
        "round": "R2.74",
        "scope": "offline body cross-check hardening and exact GlinkDxe source/debug search; no device or firmware write",
        "baseline": R273["pipeline_artifact"],
        "body_positive_cross_validation": results,
        "negative_checks_all_rejected": all(
            v["capture_valid"] is True and v["acceptance_ready"] is False
            and v["body_coverage"] is False
            for v in negatives.values()
        ),
        "cpp_reference_assessor": cpp,
        "glink_source_new_evidence": R273["glink_source_and_rebuild_evidence"],
        "relative_to_r267": {
            "already_known_in_r267": [
                "exact GlinkDxe PE hash 7937a8bb... matches edk2-msm-binary copy",
                "edk2-msm port references the prebuilt binary and has no GLinkLib source",
                "some other-SoC GLinkLib sources and xport_rpm_config semantics are publicly visible",
            ],
            "new_in_r273_r274": [
                "isolated A-main Msm8998Binaries GlinkDxe.inf is UEFIReader-generated and has no [Sources]",
                "PE contains only .text/.data/.reloc and no debug/PDB payload",
                "embedded path identifies QCT8998_WP10_660001_PreCS_PROD / Msm8998WP_Core / DEBUG_CLANG38LINUX and specific GLinkLib source paths",
                "targeted local exact-source search returned no files",
                "targeted public exact-build-id search returned zero matches; related hits are other SoCs/builds",
            ],
            "rebuildability": "NOT_REBUILDABLE from available exact source or debug artifacts; related source is reference-only and cannot reproduce the measured PE",
        },
        "public_source_search": public_search,
        "route_decision": {
            "exact_source_route": "STOP: no exact locally buildable source/debug artifact; public matches are related other builds only",
            "wrapper_only_image": "do not build or boot; adds no body evidence",
            "alternative_direction": {
                "name": "isolated AArch64 hardware debug breakpoint/watchpoint probe on the exact GlinkDxe PE",
                "approach": "In an isolated diagnostic environment, program debug registers after exact PE identity verification and log PC plus AP FIFO indices, without modifying vendor PE or FIFO contents.",
                "calibration_required": True,
                "watchpoints": [
                    "execution at 0x4cf0: open call returned; inspect return value to distinguish early-return branch",
                    "write watchpoint on the AP-owned TX write index/doorbell path (0x4ec0/0x778204 or later verified equivalent): local publish branch",
                    "execution at 0x4d30/0x5610: wait-predicate branch; snapshot four indices",
                ],
                "distinguishes": [
                    "cleanup open early return versus reaching TX/wait path",
                    "TX publication write occurring versus no TX write",
                    "wait predicate being reached and which four-index value is observed",
                    "wrapper envelope only versus actual body-path execution",
                ],
                "decision_impact": "A calibrated breakpoint/watchpoint hit at 0x4cf0/0x4ec0/0x778204 plus matching local indices supplies real body-path evidence that wrapper-only records cannot; a proven non-hit after calibration can rule out that branch. It still cannot prove remote RPM reset or global AP FIFO exclusivity.",
                "preconditions": [
                    "verify debug architecture/watchpoint availability and EL1 access in isolated UEFI",
                    "prove event delivery with a harmless calibration address before trusting no-hit results",
                    "preserve exception context and avoid FIFO writes/reset",
                ],
                "minimum_external_dependency_if_unavailable": "matching QCT8998_WP10_660001_PreCS_PROD GLinkLib source/debug build or an authorized hardware trace of the AP FIFO path",
            },
        },
        "summary": {
            "body_positive_accepts": results["baseline_body_positive"]["acceptance_ready"] is True,
            "all_required_negatives_rejected": all(
                results[k]["acceptance_ready"] is False and
                results[k]["body_coverage"] is False
                for k in (
                    "summary_tx_zero_mismatch", "summary_post_mismatch",
                    "summary_history_mismatch", "event_tick_order_mismatch",
                    "summary_attempt_mismatch", "probe_exit_open_mismatch",
                    "probe_exit_post_mismatch",
                )
            ),
            "cpp_reference_ok": cpp.get("ok") is True,
            "exact_source_found": False,
            "exact_source_route_stopped": True,
            "wrapper_only_image_authorized": False,
            "production_enabled": False,
            "r3_authorized": False,
            "device_operation": False,
        },
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    repo_out = ROOT / "tools/rpm-trace-probe/uefi-rpm-r274-body-crosscheck-and-source-audit-20270102.json"
    ext_out = WORKSPACE / "img/ab-runs/r274-body-crosscheck-20270102/r274-audit.json"
    repo_out.write_text(text, encoding="utf-8", newline="\n")
    ext_out.parent.mkdir(parents=True, exist_ok=True)
    ext_out.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
