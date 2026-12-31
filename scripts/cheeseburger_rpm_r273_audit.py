#!/usr/bin/env python3
"""R2.73 offline audit: wrapper-only R2.72 record through DarwinBoot/XNU/parser.

Reads only local repository and archived host artifacts.  It also records the
new GlinkDxe prebuilt-module evidence found in the isolated R2.72 build tree;
it never modifies firmware, devices, RPM, SCM or SSR state.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
PIPELINE = ROOT / "tools/rpm-trace-probe/uefi-rpm-r273-host-wrapper-only-pipeline-20270102.txt"
LEGACY = ROOT / "tests/fixtures/rpm_ebs/synthetic_r241_positive.txt"
GLINK = WORKSPACE / "img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/GlinkDxe.efi"
GLINK_INF = WORKSPACE / "img/ab-runs/r273-reader-source-audit-20270102/GlinkDxe.inf"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CB = load_module("cb_rebs_interpret_r273", ROOT / "scripts/cheeseburger_cb_rebs_interpret.py")
TEST_MOD = load_module("r273_reader_pipeline_test", ROOT / "tests/build/test_cheeseburger_rpm_r273_reader_pipeline.py")


def wrapper_scenario(text: str) -> str:
    return TEST_MOD.extract_scenario(text, "wrapper_only_valid_npa")


def parse_block(text: str) -> dict:
    return CB.interpret_bytes(text.encode("utf-8"), source_name="r273-host-pipeline")["blocks"][0]


def interpret_summary(block: dict) -> dict:
    g = block.get("glink_handoff") or {}
    return {
        "capture_valid": block.get("capture_valid"),
        "record_integrity_valid": block.get("record_integrity_valid"),
        "identity_valid": block.get("identity_valid"),
        "capture_complete": block.get("capture_complete"),
        "allocation_verified": block.get("allocation_verified"),
        "acceptance_ready": block.get("acceptance_ready"),
        "reasons": block.get("reasons", []),
        "contradictions": block.get("contradictions", []),
        "warnings": block.get("warnings", []),
        "single_capture_ready": block.get("single_capture_ready"),
        "raw_source_consistency_checked": (block.get("source_consistency") or {}).get("checked"),
        "all_events_visible": (block.get("event_audit") or {}).get("all_events_visible"),
        "event_extensions_consistent": (block.get("event_audit") or {}).get("event_extensions_consistent"),
        "extended_event_field_count": (block.get("event_audit") or {}).get("extended_event_field_count"),
        "glink_present": g.get("present"),
        "glink_summary_present": g.get("summary_present"),
        "wrapper_only": g.get("wrapper_only"),
        "cleanup_coverage": g.get("cleanup_coverage"),
        "body_coverage": g.get("body_coverage"),
        "body_path_complete": g.get("body_path_complete"),
        "evidence_scope": g.get("evidence_scope"),
        "glink_problems": g.get("problems", []),
        "outcome": (g.get("summary") or {}).get("outcome"),
        "history": (g.get("summary") or {}).get("history"),
        "blockers_hex": (g.get("summary") or {}).get("blockers_hex"),
    }


def main() -> int:
    raw = PIPELINE.read_text(encoding="utf-8")
    wrapper = wrapper_scenario(raw)
    block = parse_block(wrapper)
    events = block["events"]
    probe = next(e for e in events if e["stage"] == 0x100)

    promoted = wrapper.replace(
        "CB-REBS glink outcome=6 history=0 coverage=0 local=0 tx=0 zero=0 post=0 blockers=00007180 attempt=1 wrapper=1",
        "CB-REBS glink outcome=2 history=2 coverage=1 local=1 tx=1 zero=1 post=0 blockers=00003000 attempt=1 wrapper=1",
    )
    unsupported = wrapper.replace("stage=256 flags=8020001", "stage=4660 flags=8020001")
    no_summary = "\n".join(line for line in wrapper.splitlines()
                           if not line.startswith("CB-REBS glink ")) + "\n"
    no_evx = "\n".join(line for line in wrapper.splitlines()
                       if not line.startswith("CB-REBS evx ")) + "\n"
    old_xnu_shape = "\n".join(
        line for line in wrapper.splitlines()
        if not line.startswith("CB-REBS evx ")
        and not line.startswith("CB-REBS glink ")
    ) + "\n"

    body_base = TEST_MOD.body_positive_fixture().decode("utf-8")
    body_negative_inputs = {
        "summary_tx_zero_mismatch": body_base.replace(
            "tx=1 zero=1", "tx=0 zero=0"),
        "summary_post_mismatch": body_base.replace(
            "tx=1 zero=1 post=0", "tx=1 zero=1 post=1"),
        "summary_history_mismatch": body_base.replace(
            "outcome=2 history=2", "outcome=2 history=0"),
        "event_tick_order_mismatch": body_base.replace("tick=160", "tick=99"),
        "summary_attempt_mismatch": body_base.replace(
            "attempt=1 wrapper=0", "attempt=2 wrapper=0"),
        "probe_exit_open_mismatch": body_base.replace(
            "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,1,0,1",
            "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,2,0,1"),
        "probe_exit_post_mismatch": body_base.replace(
            "CB-REBS evx seq=9 c2=1,1,0,0",
            "CB-REBS evx seq=9 c2=1,1,1,0"),
    }
    body_negative_results = {
        name: interpret_summary(parse_block(raw))
        for name, raw in body_negative_inputs.items()
    }

    legacy_block = CB.interpret_bytes(LEGACY.read_bytes())["blocks"][0]
    synthetic = CB.interpret_bytes(TEST_MOD.body_positive_fixture())
    synthetic_block = synthetic["blocks"][0]

    glink_bytes = GLINK.read_bytes()
    paths = sorted({
        m.group(0).decode("utf-8", "replace")
        for m in re.finditer(rb"/home/[A-Za-z0-9_./-]+\.(?:c|cpp|dll)", glink_bytes)
    })
    source_names = [
        "glink_api.c", "glink_core_if.c", "glink_ucore_setup.c",
        "glink_os_utils_uefi.c", "xport_rpm.c", "DriverEntryPoint.c",
    ]
    search_roots = [ROOT, WORKSPACE / "img"]
    found_sources: list[str] = []
    for root in search_roots:
        if not root.is_dir():
            continue
        for name in source_names:
            found_sources.extend(str(p) for p in root.rglob(name) if p.is_file())
    inf_text = GLINK_INF.read_text(encoding="utf-8", errors="replace") if GLINK_INF.is_file() else ""

    report = {
        "schema": 1,
        "round": "R2.73",
        "scope": "offline reader adapter and prebuilt GlinkDxe source/observability audit; no device or firmware write",
        "pipeline_artifact": {
            "path": str(PIPELINE),
            "sha256": sha256(PIPELINE.read_bytes()),
            "host_only_not_device_capture": True,
        },
        "actual_r272_wrapper_only": {
            **interpret_summary(block),
            "event_count": len(events),
            "evx_count": len(block.get("event_extensions", [])),
            "probe_enter_flags": probe["flags"],
            "probe_enter_flags_hex": f"0x{probe['flags']:08x}",
            "probe_enter_counts_second": probe["counts_second"],
            "probe_enter_img_minus_cb": probe["image_base"] - probe["callback_address"],
            "probe_enter_tick_present": probe["tick"] is not None,
        },
        "negative_checks": {
            "wrapper_promoted_to_positive_summary": interpret_summary(parse_block(promoted)),
            "unknown_stage": interpret_summary(parse_block(unsupported)),
            "missing_glink_summary": interpret_summary(parse_block(no_summary)),
            "missing_evx_fields": interpret_summary(parse_block(no_evx)),
            "pre_adapter_xnu_shape": interpret_summary(parse_block(old_xnu_shape)),
        },
        "body_positive_cross_validation_negatives": body_negative_results,
        "legacy_compatibility": {
            "fixture": str(LEGACY),
            "capture_valid": legacy_block.get("capture_valid"),
            "acceptance_ready": legacy_block.get("acceptance_ready"),
            "glink_handoff_present": (legacy_block.get("glink_handoff") or {}).get("present"),
            "legacy_compatible": (legacy_block.get("glink_handoff") or {}).get("legacy_compatible"),
            "event_extension_count": len(legacy_block.get("event_extensions", [])),
        },
        "synthetic_body_positive_only": {
            "synthetic_marker": synthetic.get("synthetic_marker"),
            "capture_valid": synthetic_block.get("capture_valid"),
            "acceptance_ready": synthetic_block.get("acceptance_ready"),
            "wrapper_only": (synthetic_block.get("glink_handoff") or {}).get("wrapper_only"),
            "body_coverage": (synthetic_block.get("glink_handoff") or {}).get("body_coverage"),
            "body_path_complete": (synthetic_block.get("glink_handoff") or {}).get("body_path_complete"),
            "evidence_scope": (synthetic_block.get("glink_handoff") or {}).get("evidence_scope"),
        },
        "glink_source_and_rebuild_evidence": {
            "binary_path": str(GLINK),
            "binary_sha256": sha256(glink_bytes),
            "binary_bytes": len(glink_bytes),
            "inf_path": str(GLINK_INF),
            "inf_sha256": sha256(inf_text.encode()) if inf_text else None,
            "inf_is_autogenerated_binary_module": all(token in inf_text for token in (
                "AUTOGENERATED BY UEFIReader", "[Binaries.AARCH64]",
                "PE32|GlinkDxe.efi|*", "ENTRY_POINT    = EfiEntry",
            )) and "[Sources]" not in inf_text,
            "embedded_source_and_build_paths": paths,
            "exact_source_names_checked": source_names,
            "local_exact_source_files_found": found_sources,
            "conclusion": "prebuilt binary module only; no buildable source or debug sections in the isolated A-main tree",
        },
        "summary": {
            "actual_record_base_rebs_valid": block.get("capture_valid") is True,
            "actual_wrapper_only": (block.get("glink_handoff") or {}).get("wrapper_only") is True,
            "actual_body_coverage": (block.get("glink_handoff") or {}).get("body_coverage") is True,
            "actual_acceptance_ready": block.get("acceptance_ready") is True,
            "legacy_r264_compatible": bool(legacy_block.get("acceptance_ready")),
            "synthetic_body_positive_parses": bool(synthetic_block.get("acceptance_ready")),
            "all_body_negative_cross_checks_rejected": all(
                item["acceptance_ready"] is False and
                item["body_coverage"] is False
                for item in body_negative_results.values()
            ),
            "exact_glink_source_found": bool(found_sources),
            "device_ready": False,
        },
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    archived = ROOT / "tools/rpm-trace-probe/uefi-rpm-r273-reader-adapter-audit-20270102.json"
    external = WORKSPACE / "img/ab-runs/r273-reader-source-audit-20270102/r273-audit.json"
    archived.write_text(text, encoding="utf-8", newline="\n")
    external.parent.mkdir(parents=True, exist_ok=True)
    external.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
