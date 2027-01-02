#!/usr/bin/env python3
"""R2.69 offline boot-dependency audit for R2.64 FD and EDK2 inputs.

This script is read-only and host-only.  It verifies the current R2.64 FV
module inventory, known DxeCore dependency evidence, protocol GUID
occurrences in PE bodies and dependency sections, and (when --source-root is
available) the actual cheeseburger DSC/FDF/module INF inputs.  It never opens
a device or changes firmware.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
from cheeseburger_rpm_r238_audit import extract_inner, parse_sections  # noqa: E402

R264_FD = Path("img/ab-runs/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd")
R233_REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r233-audit-20261230.json"
R232A_ROOT = Path("img/ab-runs/r232a-boot-main-a7faf4cb-20261231")
A_RESULT = R232A_ROOT / "on-device-A-20261230-132406/analysis.json"
B_RESULT = R232A_ROOT / "on-device-B-20261230-133808/analysis.json"

GLINK_GUID = "7942A7EB-B7D5-4E2E-B908-831E4DE55B58"
NPA_GUID = "CB29F4D1-7F37-4692-A416-93E82E219711"
UNIXNU_DXE_GUID = "29B950CF-586D-49EA-9D71-F88645CCDAF6"
GLINK_PROTOCOL = "3BFCF64D-00CD-41CB-BEA5-A76C3A243DED"
NPA_PROTOCOL = "79D6C870-725E-489E-A0A1-27E7A5D0CB35"
NPA_SECOND_PROTOCOL = "276732AB-BB39-4DCE-B5D9-2746CDD6D518"
CLOCK_PROTOCOL = "241AFAE6-885F-4F6C-A7EA-C28EAB79C3E5"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def guid_le(guid: str) -> bytes:
    return uuid.UUID(guid).bytes_le


def ffs_guid_text(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw)).upper()


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_module_armor(fd: bytes) -> dict[str, Any]:
    extracted = extract_inner(fd)
    modules: list[dict[str, Any]] = []
    for f in extracted["files"]:
        payload = extracted["inner"][f["raw_offset"] + 24:f["raw_offset"] + f["size"]]
        try:
            sections = parse_sections(payload)
        except Exception:
            sections = []
        pe_sections = [s for s in sections if s["type"] in (0x10, 0x12)]
        dep_sections = [s for s in sections if s["type"] in (0x13, 0x1B)]
        modules.append({
            "guid": ffs_guid_text(bytes.fromhex(f["guid"])),
            "ffs_offset": f["offset"],
            "ffs_size": f["size"],
            "pe_hashes": [sha256_bytes(s["body"]) for s in pe_sections],
            "dep_hashes": [sha256_bytes(s["body"]) for s in dep_sections],
            "pe_bodies": [s["body"] for s in pe_sections],
            "dep_bodies": [s["body"] for s in dep_sections],
        })
    return {"extracted": extracted, "modules": modules}


def occurrences(modules: list[dict[str, Any]], needle: bytes) -> list[dict[str, Any]]:
    out = []
    for module in modules:
        for section_index, body in enumerate(module["pe_bodies"]):
            offset = 0
            while True:
                pos = body.find(needle, offset)
                if pos < 0:
                    break
                out.append({
                    "ffs_guid": module["guid"],
                    "pe_section_index": section_index,
                    "offset": pos,
                    "rva_hex": f"0x{pos:x}",
                })
                offset = pos + 1
    return out


def dep_occurrences(modules: list[dict[str, Any]], needle: bytes) -> list[dict[str, Any]]:
    out = []
    for module in modules:
        for section_index, body in enumerate(module["dep_bodies"]):
            pos = body.find(needle)
            if pos >= 0:
                out.append({
                    "ffs_guid": module["guid"],
                    "dep_section_index": section_index,
                    "offset": pos,
                })
    return out


def known_names_from_r233(report: dict[str, Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for name, info in report.get("module_identity", {}).get("A", {}).get("modules", {}).items():
        guid = info.get("guid")
        if guid:
            names[str(guid).upper()] = name
    names[UNIXNU_DXE_GUID] = "UniXNUDxe"
    return names


def module_label(guid: str, names: dict[str, str]) -> str:
    return names.get(guid, guid)


def source_review(root: Path) -> dict[str, Any]:
    dxe_files = sorted((root / "Platforms/Msm8998Binaries").glob("*/dxe.inc"))
    dxe_glink = []
    dxe_npa = []
    for path in dxe_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        if "GlinkDxe" in text:
            dxe_glink.append(str(path.relative_to(root)))
        if "NpaDxe" in text:
            dxe_npa.append(str(path.relative_to(root)))
    board_dsc = root / "Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.dsc"
    board_fdf = root / "Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.fdf"
    common_apriori = root / "Platforms/Msm8998Binaries/cheeseburger/APRIORI.inc"
    common_dxe = root / "Platforms/Msm8998Binaries/cheeseburger/dxe.inc"
    glink_inf = root / "Platforms/Msm8998Binaries/common/Binaries/GlinkDxe/GlinkDxe.inf"
    npa_inf = root / "Platforms/Msm8998Binaries/common/Binaries/NpaDxe/NpaDxe.inf"
    dsc_text = board_dsc.read_text(encoding="utf-8", errors="replace") if board_dsc.is_file() else ""
    fdf_text = board_fdf.read_text(encoding="utf-8", errors="replace") if board_fdf.is_file() else ""
    apriori_text = common_apriori.read_text(encoding="utf-8", errors="replace") if common_apriori.is_file() else ""
    dxe_text = common_dxe.read_text(encoding="utf-8", errors="replace") if common_dxe.is_file() else ""
    return {
        "source_root": str(root),
        "dxe_inc_count": len(dxe_files),
        "dxe_inc_with_glink": dxe_glink,
        "dxe_inc_with_npa": dxe_npa,
        "all_platform_dxe_include_both": len(dxe_files) > 0 and len(dxe_glink) == len(dxe_files) and len(dxe_npa) == len(dxe_files),
        "board_dsc_match": board_dsc.is_file(),
        "board_fdf_match": board_fdf.is_file(),
        "board_dsc_includes_msm8998_dsc": "Msm8998.dsc" in dsc_text,
        "board_fdf_uses_apriori": "APRIORI.inc" in fdf_text,
        "board_fdf_uses_dxe_inc": "dxe.inc" in fdf_text,
        "cheeseburger_dxe_has_glink": "GlinkDxe" in dxe_text,
        "cheeseburger_dxe_has_npa": "NpaDxe" in dxe_text,
        "cheeseburger_apriori_has_glink": "GlinkDxe" in apriori_text,
        "cheeseburger_apriori_has_npa": "NpaDxe" in apriori_text,
        "glink_inf_depex_true": glink_inf.is_file() and "[Depex]" in glink_inf.read_text(encoding="utf-8", errors="replace") and "TRUE" in glink_inf.read_text(encoding="utf-8", errors="replace"),
        "npa_inf_depex_true": npa_inf.is_file() and "[Depex]" in npa_inf.read_text(encoding="utf-8", errors="replace") and "TRUE" in npa_inf.read_text(encoding="utf-8", errors="replace"),
        "board_dsc_or_fdf_has_explicit_glink_npa_pcd_switch": any(
            token in (dsc_text + "\n" + fdf_text)
            for token in ("PcdGlink", "PcdNpa", "Glink.*disable", "Npa.*disable")
        ),
        "note": "All current Msm8998 platform dxe.inc files include both GlinkDxe and NpaDxe; no board-level no-RPM toggle was found in the cheeseburger DSC/FDF.",
    }


def build_report(source_root: Path | None = None) -> dict[str, Any]:
    fd_path = WORKSPACE / R264_FD
    fd = fd_path.read_bytes()
    parsed = parse_module_armor(fd)
    modules = parsed["modules"]
    names = known_names_from_r233(read_json(R233_REPORT))
    # The FFS and protocol GUIDs are distinct; use explicit byte order for the
    # protocol GUID byte strings found in PE and dependency-section payloads.
    proto_glink = guid_le(GLINK_PROTOCOL)
    proto_npa = guid_le(NPA_PROTOCOL)
    proto_npa2 = guid_le(NPA_SECOND_PROTOCOL)
    proto_clock = guid_le(CLOCK_PROTOCOL)

    glink_pe_refs = occurrences(modules, proto_glink)
    npa_pe_refs = occurrences(modules, proto_npa)
    npa2_pe_refs = occurrences(modules, proto_npa2)
    clock_pe_refs = occurrences(modules, proto_clock)
    glink_dep_refs = dep_occurrences(modules, proto_glink)
    npa_dep_refs = dep_occurrences(modules, proto_npa)

    module_by_guid = {m["guid"]: m for m in modules}
    r233 = read_json(R233_REPORT)
    r233_modules = r233.get("module_identity", {}).get("A", {}).get("modules", {})
    identity_checks = {}
    for name, info in r233_modules.items():
        if name == "DxeCore":
            continue
        expected = info.get("guid", "").upper()
        actual = module_by_guid.get(expected)
        identity_checks[name] = {
            "guid": expected,
            "present": actual is not None,
            "pe_hashes": actual.get("pe_hashes", []) if actual else [],
            "matches_r233_A": actual is not None and info.get("pe_sha256") in actual.get("pe_hashes", []),
        }

    glink_ref_labels = sorted({module_label(x["ffs_guid"], names) for x in glink_pe_refs})
    npa_ref_labels = sorted({module_label(x["ffs_guid"], names) for x in npa_pe_refs})

    source = source_review(source_root) if source_root is not None and source_root.is_dir() else {
        "available": False,
        "note": "source root not supplied; local FD protocol/DEPEX audit still applies",
    }
    if source_root is not None and source_root.is_dir():
        source["available"] = True

    a_analysis = read_json(WORKSPACE / A_RESULT) if (WORKSPACE / A_RESULT).is_file() else None
    b_analysis = read_json(WORKSPACE / B_RESULT) if (WORKSPACE / B_RESULT).is_file() else None

    return {
        "round": "R2.69",
        "schema": 1,
        "scope": "offline boot-dependency review; no module deletion, no firmware build, no device/RPM/SCM/SSR",
        "r264_fd": {
            "path": str(fd_path),
            "sha256": sha256_bytes(fd),
            "bytes": len(fd),
            "module_count": len(modules),
            "pe_section_count": sum(len(m["pe_hashes"]) for m in modules),
            "dependency_section_count": sum(len(m["dep_hashes"]) for m in modules),
            "glink_ffs_present": any(m["guid"] == GLINK_GUID for m in modules),
            "npa_ffs_present": any(m["guid"] == NPA_GUID for m in modules),
        },
        "protocol_and_depex": {
            "protocol_guids": {
                "glink": GLINK_PROTOCOL,
                "npa": NPA_PROTOCOL,
                "npa_second": NPA_SECOND_PROTOCOL,
                "clock": CLOCK_PROTOCOL,
            },
            "glink_pe_occurrences": glink_pe_refs,
            "glink_pe_labels": glink_ref_labels,
            "npa_pe_occurrences": npa_pe_refs,
            "npa_pe_labels": npa_ref_labels,
            "npa_second_pe_occurrences": npa2_pe_refs,
            "clock_pe_occurrences": clock_pe_refs,
            "glink_dep_occurrences": glink_dep_refs,
            "npa_dep_occurrences": npa_dep_refs,
            "dep_deadlock_observation": "No dependency section contains the GLINK or NPA protocol GUID; DEPEX does not schedule either by protocol, so absence would manifest as runtime LocateProtocol behavior rather than a DEPEX deadlock.",
        },
        "module_identity_crosscheck": identity_checks,
        "source_review": source,
        "prior_dependency_findings": {
            "source_report": "tools/rpm-trace-probe/uefi-rpm-r233-audit-20261230.json",
            "npa_protocol_consumers": ["ClockDxe", "PmicDxe", "UsbConfigDxe", "UniXNUDxe"],
            "glink_protocol_consumer": ["NpaDxe"],
            "glink_provider": "GlinkDxe",
            "npa_provider": "NpaDxe",
            "npa_dependent_critical_modules": ["PmicDxe", "ClockDxe", "UsbConfigDxe"],
            "pmic_npa_behavior": "R2.33 reports a static DEBUG assert/self-loop path at PmicDxe 0x13f5c after a failed NPA/GLINK resource lookup; exact runtime PC for the R2.32a B failure was not instrumented.",
            "clock_npa_behavior": "ClockDxe wraps several NPA calls and skips the vtable path on LocateProtocol failure; missing NPA can silently degrade clock resource setup.",
            "unixnu_touch_power": "UniXNUDxe handles a failed Npa protocol lookup as a nonfatal path; this does not establish PmicDxe/ClockDxe hardware safety.",
            "glink_absence_path": "NpaDxe initialization dynamically LocateProtocol(glink); missing Glink follows the R2.33 audited failure path before its EBS callback/NPA protocol installation.",
        },
        "observed_boot_records": {
            "a_main": {
                "classification": a_analysis.get("classification") if a_analysis else "unavailable",
                "booted_to_springboard": bool(a_analysis and a_analysis.get("a_normal_log_evidence")),
                "a_main_fd": "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182",
            },
            "b_main": {
                "classification": b_analysis.get("classification") if b_analysis else "unavailable",
                "stopped_before_xnu_com": bool(b_analysis and b_analysis.get("com_enumeration", {}).get("result") == "no-apple-com"),
                "b_main_fd": "d805d900c7a34c965d0e88ae4768472357be3e021e99dec1ecfd1176899d1390",
                "limits": "Photo last visible UEFI stage around PmicDxe; exact failing instruction/dependency not proven by instrumentation.",
            },
        },
        "routes": {
            "instrumented_handoff": {
                "feasible_offline": True,
                "risk": "medium",
                "removes_known_writer": False,
                "strength": "uses hash-matched exact PE plus R2.68 record; can distinguish open result, TX publish, wait predicate and post-access in a controlled run",
                "limits": "requires binary-level passive instrumentation and safe load-time pointer binding; cannot alone prove remote reset or TZ/HYP exclusion",
            },
            "minimal_boot_without_glink_npa": {
                "feasible_now": False,
                "risk": "high",
                "removes_known_writer": True,
                "blocking_evidence": "The only built/tested A-main vs B-main pair (81->79 modules) failed in early UEFI before XNU COM; static dependency graph points to NPA consumers including PmicDxe and ClockDxe, with PmicDxe NPA failure path requiring further offline closure.",
                "remaining_unknown": "Whether a minimal UEFI path can omit PmicDxe/ClockDxe and their dependent hardware initialization while preserving display, input, storage and payload loading; no verified no-NPA/no-Glink configuration exists.",
            },
        },
        "recommendation": {
            "route": "instrumented_handoff",
            "r2_70_task": "R2.70: offline exact-PE GlinkDxe load-to-EBS passive instrumentation prototype with safe load-time record binding, instruction-equivalent AArch64 replay, and R2.68 event classification.",
            "entry_conditions": [
                "exact GlinkDxe PE hash 7937a8bb...",
                "no EBS-time Boot Services or allocations",
                "no extra RX intent, queue write/clear, or SSR",
                "per-patch register/stack/condition-code equivalence and record coverage proven by host replay",
            ],
            "acceptance": [
                "host replay distinguishes never-open, open-failure with established history, published-incomplete, wait-zero, post-access, and missing/duplicate/out-of-order events",
                "before/after codes preserve original control flow and return values",
                "R2.68 record fields have real producers for every required event",
            ],
            "stop_conditions": [
                "no safe load-time pointer binding",
                "instrumentation changes branch/register/stack semantics or needs Boot Services in EBS",
                "event coverage cannot distinguish missing records from zero events",
                "any proposal deletes or alters GlinkDxe/NpaDxe in default boot without a fully revalidated dependency closure",
            ],
        },
        "gates": {
            "production_enabled": False,
            "r3_authorized": False,
            "modules_deleted": False,
            "firmware_packaged": False,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    report = build_report(args.source_root.resolve() if args.source_root else None)
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} sha256={sha256_bytes(text.encode())}")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
