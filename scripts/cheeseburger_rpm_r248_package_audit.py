#!/usr/bin/env python3
"""Offline R2.48 package/preflight audit: boot image <-> FD/payload/args."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r247_package_audit as r247  # noqa: E402

R248_IMAGE_SHA = "2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377"
R248_IMAGE_BYTES = 81383424
R248_FD_SHA = "2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c"
R248_DXE_SHA = "2fecaf3ec7eeef874f8813a91e31f3f1279c589860f53348fa35f103fe96eb44"
R248_DXE_BYTES = 360448
R248_PAYLOAD_SHA = "ab4c55cd0a9d925828f89ac10537ef162901775dfb1f0d791c17a45e638c4920"
R248_KERNEL_SHA = "57c227cb49ca022d3d58d4c1b004a4f8d0ffb267bdcf8ddc5e8b7644cab0baaf"
R248_ADT_SHA = "15359448193fa0f27eac31c9a4ba291866fe31648010a1ec78627067ad46749c"
R248_SECTION_SHA = "14283e32008b497278b07c45a05495408b2155d4cd49143a75d0f8c2e08ac15e"
R248_TEMPLATE_SHA = "ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6"
R247_FD_SHA = "31c5e2b2b13380f46522236ebae53f9bc990f0c70978dddd60d1af9a5e167e41"
R247_IMAGE_SHA = "7a2477b7d8adcd7a220570140fac77e27829c6019ebf8f4a50249ea3d8ccea9c"
R241_IMAGE_SHA = "f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18"
R232A_FALLBACK_SHA = "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89"
DXE_GUID_RAW = "7fcba2d6186a2f4eb43b9920a733700a"
DEFAULT_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r248-npa-token-20261231",
    Path("/Users/lss/ios16/r248-npa-token-20261231"),
]
R247_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r247-stack-guard-20261231",
    Path("/Users/lss/ios16/r247-stack-guard-20261231"),
]
R241_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r241-ebs-guid-fix-20261231",
    Path("/Users/lss/ios16/r241-ebs-guid-fix-20261231"),
]
R232A_FALLBACKS = [
    WORKSPACE / "img/ab-runs/r232a-boot-main-a7faf4cb-20261231/boot/cheeseburger-r232a-A-main-d5b4390f.img",
    Path("/Users/lss/ios16/r232a-boot-main-a7faf4cb-20261231/boot/cheeseburger-r232a-A-main-d5b4390f.img"),
]
TEMPLATE_CANDIDATES = [
    WORKSPACE / "img/ab-runs/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img",
    Path("/Users/lss/ios16/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img"),
]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def first_file(dirs: list[Path], rel: str, explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for directory in dirs:
        candidate = directory / rel
        if candidate.is_file():
            return candidate
    return None


def first_image(dirs: list[Path], explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for directory in dirs:
        if directory.is_dir():
            images = sorted(directory.glob("cheeseburger-*.img"))
            if images:
                return images[0]
    return None


def module_diff(old: bytes, new: bytes) -> dict[str, Any]:
    old_mods, old_hash = r247.module_view(old)
    new_mods, new_hash = r247.module_view(new)
    diff = [new_mods[i][0] for i in range(min(len(old_mods), len(new_mods)))
            if old_hash[i] != new_hash[i]]
    return {
        "old_sha256": sha(old),
        "new_sha256": sha(new),
        "module_count_old": len(old_mods),
        "module_count_new": len(new_mods),
        "module_order_same": [x[0] for x in old_mods] == [x[0] for x in new_mods],
        "module_hashes_identical_except": diff,
        "only_dxecore_changed": diff == [DXE_GUID_RAW] and len(old_mods) == len(new_mods),
        "header_8000_same": old[:0x8000] == new[:0x8000],
        "dtb_slot_7ff8_same": old[0x7ff8:0x8000] == new[0x7ff8:0x8000],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--r247-fd", type=Path, default=None)
    ap.add_argument("--r247-image", type=Path, default=None)
    ap.add_argument("--r241-fd", type=Path, default=None)
    ap.add_argument("--r241-image", type=Path, default=None)
    ap.add_argument("--r232a-image", type=Path, default=None)
    ap.add_argument("--template", type=Path, default=None)
    args = ap.parse_args(argv)

    run = args.run_dir
    if run is None:
        run = next((candidate for candidate in DEFAULT_RUN_DIRS if candidate.is_dir()), None)
    if run is None or not run.is_dir():
        print("error: R2.48 run directory not found; pass --run-dir", file=sys.stderr)
        return 2

    image_path = run / "cheeseburger-r248-A-rebs.img"
    image = image_path.read_bytes()
    image_meta = r247.parse_boot(image)
    fd_file = (run / "firmware/MSM8998PKG_UEFI.fd").read_bytes()
    dxe_file = (run / "firmware/DxeCore-r248.efi").read_bytes()
    payload = (run / "payload.img").read_bytes()
    payload_json = json.loads((run / "payload.json").read_text(encoding="utf-8"))
    pack_json = json.loads((run / "pack.log").read_text(encoding="utf-8"))
    toml_path = run / "r247.toml"
    toml_doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    toml_line = toml_doc["entry"][0]["args"]
    arg_check = r247.check_args(toml_line)

    boot = image_meta
    boot["image_matches_expected"] = sha(image) == R248_IMAGE_SHA and len(image) == R248_IMAGE_BYTES
    boot["fd_matches_source"] = boot["fd"] == fd_file and boot["fd_sha256"] == R248_FD_SHA
    boot["ramdisk_matches_payload"] = boot["ramdisk"] == payload and boot["ramdisk_sha256"] == R248_PAYLOAD_SHA
    boot["kernel_section_matches_pack"] = (
        boot["kernel_section_sha256"] == R248_SECTION_SHA == pack_json.get("kernel_sha256"))
    boot["nosection_trailing"] = boot["parsed_end"] == len(image)

    template_path = args.template
    if template_path is None:
        candidate = Path(pack_json.get("template", ""))
        if candidate.is_file():
            template_path = candidate
        else:
            template_path = next((p for p in TEMPLATE_CANDIDATES if p.is_file()), None)
    template_info: dict[str, Any] = {"provided": bool(template_path and template_path.is_file())}
    if template_info["provided"]:
        template = template_path.read_bytes()
        tboot = r247.parse_boot(template)
        template_info.update({
            "path": str(template_path),
            "sha256": sha(template),
            "sha_matches_expected": sha(template) == R248_TEMPLATE_SHA,
            "bytes": len(template),
            "margin": len(template) - len(image),
            "dtb_matches": tboot["dtb"] == boot["dtb"],
            "image_fits_template": len(image) <= len(template),
        })

    r247_fd_path = first_file(R247_RUN_DIRS, "firmware/MSM8998PKG_UEFI.fd", args.r247_fd)
    r241_fd_path = first_file(R241_RUN_DIRS, "firmware/MSM8998PKG_UEFI.fd", args.r241_fd)
    fd_report: dict[str, Any] = {"size": len(fd_file), "sha256": sha(fd_file)}
    if r247_fd_path:
        fd_report["vs_r247"] = module_diff(r247_fd_path.read_bytes(), fd_file)
        fd_report["r247_fd_sha256"] = sha(r247_fd_path.read_bytes())
    if r241_fd_path:
        fd_report["vs_r241"] = module_diff(r241_fd_path.read_bytes(), fd_file)
    inner, mods = base.extract_inner(fd_file)
    dxe_item = r244._module_pe_section(inner, mods, DXE_GUID_RAW)
    dxe_pe = dxe_item.get("pe") if dxe_item else None
    fd_report["module_count"] = len(mods)
    fd_report["dxecore_pe_matches_file"] = bool(dxe_pe == dxe_file)
    fd_report["dxecore_sha256"] = sha(dxe_file)
    fd_report["dxecore_bytes"] = len(dxe_file)
    fd_report["dxecore_size_same_as_r247"] = len(dxe_file) == R248_DXE_BYTES

    payload_report = {
        "bytes": len(payload),
        "sha256": sha(payload),
        "matches_r247_payload": sha(payload) == R248_PAYLOAD_SHA,
        "json_payload_sha256": payload_json.get("payload_sha256"),
        "json_payload_bytes": payload_json.get("payload_bytes"),
        "kernel_sha256": payload_json.get("payload_kernel_sha256"),
        "adt_sha256": payload_json.get("adt_sha256"),
        "args_bytes_with_nul": payload_json.get("kernel_args_bytes_with_nul"),
        "args_limit": payload_json.get("kernel_args_limit_bytes"),
        "args_equal_toml": payload_json.get("kernel_args") == toml_line,
        "kernel_file_sha256": sha((run / "r247.kernel").read_bytes()) if (run / "r247.kernel").is_file() else None,
        "adt_file_sha256": sha((run / "r247.adt").read_bytes()) if (run / "r247.adt").is_file() else None,
    }
    payload_report["kernel_matches_r247"] = payload_report["kernel_file_sha256"] == R248_KERNEL_SHA
    payload_report["adt_matches_r247"] = payload_report["adt_file_sha256"] == R248_ADT_SHA
    payload_report["json_hashes_match_files"] = (
        payload_report["json_payload_sha256"] == sha(payload) and
        payload_report["kernel_sha256"] == payload_report["kernel_file_sha256"] and
        payload_report["adt_sha256"] == payload_report["adt_file_sha256"])

    space_report: dict[str, Any] = {}
    log_path = run / "fd-build.log"
    if log_path.is_file():
        log = log_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"FVMAIN \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        c = re.search(r"FVMAIN_COMPACT \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        if m:
            space_report["fvmain"] = {"percent": int(m.group(1)), "total": int(m.group(2)),
                                      "used": int(m.group(3)), "free": int(m.group(4)),
                                      "same_8_byte_free_as_r247": int(m.group(4)) == 8}
        if c:
            space_report["fvmain_compact"] = {"percent": int(c.group(1)), "total": int(c.group(2)),
                                              "used": int(c.group(3)), "free": int(c.group(4))}
        space_report["multi_threaded_build_invoked"] = "Build total time:" in log

    fallbacks: dict[str, Any] = {"r247": None, "r241": None, "r232a": None}
    for label, dirs, explicit, expected in (
        ("r247", R247_RUN_DIRS, args.r247_image, R247_IMAGE_SHA),
        ("r241", R241_RUN_DIRS, args.r241_image, R241_IMAGE_SHA),
        ("r232a", [], args.r232a_image, R232A_FALLBACK_SHA),
    ):
        path = explicit if explicit and explicit.is_file() else None
        if path is None:
            path = first_image(dirs, None)
        if path is None and label == "r232a":
            path = next((p for p in R232A_FALLBACKS if p.is_file()), None)
        if path is not None:
            digest = sha(path.read_bytes())
            fallbacks[label] = {"path": str(path), "sha256": digest, "matches": digest == expected}

    boot_json = {k: v for k, v in boot.items() if k not in ("fd", "dtb", "ramdisk", "kernel_section")}
    summary = {
        "image_ok": boot["image_matches_expected"] and boot["nosection_trailing"],
        "fd_ok": (
            boot["fd_matches_source"] and fd_report.get("dxecore_pe_matches_file") is True and
            fd_report.get("module_count") == 81 and fd_report.get("dxecore_bytes") == R248_DXE_BYTES),
        "fd_vs_r247_ok": fd_report.get("vs_r247", {}).get("only_dxecore_changed") is True,
        "fd_vs_r241_ok": fd_report.get("vs_r241", {}).get("only_dxecore_changed") is True,
        "payload_ok": (
            boot["ramdisk_matches_payload"] and payload_report["matches_r247_payload"] and
            payload_report["kernel_matches_r247"] and payload_report["adt_matches_r247"] and
            payload_report["json_hashes_match_files"] and payload_report["args_equal_toml"] and
            payload_report["json_payload_bytes"] == len(payload)),
        "args_ok": (
            arg_check["required_present"] and arg_check["bytes_with_nul"] <= 1024 and
            arg_check["count"] == arg_check["unique"] and arg_check["bytes_with_nul"] == 993),
        "template_ok": (
            template_info.get("provided") and template_info.get("image_fits_template") and
            template_info.get("dtb_matches") and template_info.get("sha_matches_expected") and
            template_info.get("margin") == 0),
        "space_ok": space_report.get("fvmain", {}).get("same_8_byte_free_as_r247") is True,
        "fallbacks_present": all(v is not None and v.get("matches") for v in fallbacks.values()),
        "hardware_authorization": False,
    }
    report = {
        "schema": 1,
        "scope": "offline R2.48 NPA shared-token boot/FD/payload/preflight audit; no device operation",
        "boot": boot_json,
        "template": template_info,
        "args": arg_check,
        "fd": fd_report,
        "payload": payload_report,
        "space": space_report,
        "fallbacks": fallbacks,
        "pack_json": pack_json,
        "summary": summary,
    }
    print(json.dumps(report, indent=2))
    return 0 if all(value is True for key, value in summary.items()
                    if key != "hardware_authorization") else 2


if __name__ == "__main__":
    raise SystemExit(main())
