from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r247_package_audit as r247  # noqa: E402
import cheeseburger_rpm_r248_package_audit as r248  # noqa: E402
import cheeseburger_rpm_r249_reader_pipeline_audit as r249  # noqa: E402

R252_IMAGE_SHA = "9c4be0339a69f5387514daa73993617d2f74a2689e8d4fd7706553020deee634"
R252_IMAGE_BYTES = 81383424
R252_FD_SHA = "5af11182298af036649887b5aca456c92c0ea8b1542a3b22091c6e37b353d355"
R252_DXE_SHA = "116f0bdd791fe167d8b7c708a1e86063d759507fbb7b06343038915f7963f6d7"
R252_DXE_BYTES = 360448
R252_PAYLOAD_SHA = "01736caad0188c77b29b01681add835c320dec969a6d1da59b78d80d77481651"
R252_PAYLOAD_KERNEL_SHA = "97fb37f6668db067f5a2f93e61f7068079d4cbd5a47d95e83ffa7d338599fe40"
R252_KERNEL_SHA = "edd331a69f05c795d77827d55cdb099bd9cbbc1b8e00be10481740f4cc5284fa"
R252_ADT_SHA = "2e6e781b4cf3e4f9ca279daa2e1fd2995ec7708b88c5a2ccf90b0cfe8c2b3bd0"
R252_SECTION_SHA = "9eeab1447ea4c3c6954627750bae92fd2c89ea44b1b21d99c54231729a681b00"
R252_TEMPLATE_SHA = "ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6"
R248_FD_SHA = "2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c"
R248_IMAGE_SHA = "2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377"
R247_FD_SHA = "31c5e2b2b13380f46522236ebae53f9bc990f0c70978dddd60d1af9a5e167e41"
R247_IMAGE_SHA = "7a2477b7d8adcd7a220570140fac77e27829c6019ebf8f4a50249ea3d8ccea9c"
R241_IMAGE_SHA = "f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18"
R232A_FALLBACK_SHA = "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89"
DXE_GUID_RAW = "7fcba2d6186a2f4eb43b9920a733700a"
DARWINBOOT_GUID_RAW = "87af641b1584574b9b16680d70913b9f"
DEFAULT_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r252-npa-diag-20261231",
    Path("/Users/lss/ios16/r252-npa-diag-20261231"),
]
R248_RUN_DIRS = [WORKSPACE / "img/ab-runs/r248-npa-token-20261231",
                 Path("/Users/lss/ios16/r248-npa-token-20261231")]
R247_RUN_DIRS = [WORKSPACE / "img/ab-runs/r247-stack-guard-20261231",
                 Path("/Users/lss/ios16/r247-stack-guard-20261231")]
R241_RUN_DIRS = [WORKSPACE / "img/ab-runs/r241-ebs-guid-fix-20261231",
                 Path("/Users/lss/ios16/r241-ebs-guid-fix-20261231")]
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


def expected_module_changes(diff: dict[str, Any]) -> bool:
    return set(diff.get("module_hashes_identical_except", [])) == {DXE_GUID_RAW, DARWINBOOT_GUID_RAW}


def adt_placeholder(adt: bytes, name: bytes, length: int) -> dict[str, Any] | None:
    idx = adt.find(name)
    if idx < 0 or idx + 36 + length > len(adt):
        return None
    n = int.from_bytes(adt[idx + 32:idx + 36], "little")
    return {"offset": idx, "length": n, "all_zero": not any(adt[idx + 36:idx + 36 + n]),
            "expected_length": length, "ok": n == length and not any(adt[idx + 36:idx + 36 + n])}


def adt_u32(adt: bytes, name: bytes) -> int | None:
    idx = adt.find(name)
    if idx < 0 or idx + 40 > len(adt):
        return None
    return int.from_bytes(adt[idx + 36:idx + 40], "little")


def adt_bytes(adt: bytes, name: bytes) -> bytes | None:
    idx = adt.find(name)
    if idx < 0 or idx + 36 > len(adt):
        return None
    n = int.from_bytes(adt[idx + 32:idx + 36], "little")
    if n > 1024 or idx + 36 + n > len(adt):
        return None
    return adt[idx + 36:idx + 36 + n]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--r248-fd", type=Path, default=None)
    ap.add_argument("--r247-fd", type=Path, default=None)
    ap.add_argument("--r241-fd", type=Path, default=None)
    ap.add_argument("--r248-image", type=Path, default=None)
    ap.add_argument("--r247-image", type=Path, default=None)
    ap.add_argument("--r241-image", type=Path, default=None)
    ap.add_argument("--r232a-image", type=Path, default=None)
    ap.add_argument("--template", type=Path, default=None)
    args = ap.parse_args(argv)

    run = args.run_dir or next((p for p in DEFAULT_RUN_DIRS if p.is_dir()), None)
    if run is None or not run.is_dir():
        print("error: R2.52 run directory not found; pass --run-dir", file=sys.stderr)
        return 2

    image_path = run / "cheeseburger-r252-A-rebs.img"
    image = image_path.read_bytes()
    image_meta = r247.parse_boot(image)
    fd_file = (run / "firmware/MSM8998PKG_UEFI.fd").read_bytes()
    dxe_file = (run / "firmware/DxeCore-r252.efi").read_bytes()
    payload_path = run / "payload.img"
    payload = payload_path.read_bytes()
    payload_json = json.loads((run / "payload.json").read_text(encoding="utf-8"))
    pack_json = json.loads((run / "pack.log").read_text(encoding="utf-8"))
    image_json = json.loads((run / "cheeseburger-r252-A-rebs.img.json").read_text(encoding="utf-8"))
    toml_doc = tomllib.loads((run / "r252.toml").read_text(encoding="utf-8"))
    toml_line = toml_doc["entry"][0]["args"]
    arg_check = r247.check_args(toml_line)
    adt = (run / "r252.adt").read_bytes()
    build_kernel = (run / "r252.kernel").read_bytes()

    boot = image_meta
    boot["image_matches_expected"] = sha(image) == R252_IMAGE_SHA and len(image) == R252_IMAGE_BYTES
    boot["fd_matches_source"] = boot["fd"] == fd_file and boot["fd_sha256"] == R252_FD_SHA
    boot["ramdisk_matches_payload"] = boot["ramdisk"] == payload and boot["ramdisk_sha256"] == R252_PAYLOAD_SHA
    boot["kernel_section_matches_pack"] = (
        boot["kernel_section_sha256"] == R252_SECTION_SHA == pack_json.get("kernel_sha256"))
    boot["nosection_trailing"] = boot["parsed_end"] == len(image)

    template_path = args.template
    if template_path is None:
        candidate = Path(pack_json.get("template", ""))
        template_path = candidate if candidate.is_file() else next((p for p in TEMPLATE_CANDIDATES if p.is_file()), None)
    template_info: dict[str, Any] = {"provided": bool(template_path and template_path.is_file())}
    if template_info["provided"]:
        template = template_path.read_bytes()
        tboot = r247.parse_boot(template)
        template_info.update({
            "path": str(template_path), "sha256": sha(template),
            "sha_matches_expected": sha(template) == R252_TEMPLATE_SHA,
            "bytes": len(template), "margin": len(template) - len(image),
            "dtb_matches": tboot["dtb"] == boot["dtb"],
            "image_fits_template": len(image) <= len(template),
        })

    r248_fd_path = first_file(R248_RUN_DIRS, "firmware/MSM8998PKG_UEFI.fd", args.r248_fd)
    r247_fd_path = first_file(R247_RUN_DIRS, "firmware/MSM8998PKG_UEFI.fd", args.r247_fd)
    r241_fd_path = first_file(R241_RUN_DIRS, "firmware/MSM8998PKG_UEFI.fd", args.r241_fd)
    fd_report: dict[str, Any] = {"size": len(fd_file), "sha256": sha(fd_file)}
    for label, path in (("r248", r248_fd_path), ("r247", r247_fd_path), ("r241", r241_fd_path)):
        if path:
            diff = r248.module_diff(path.read_bytes(), fd_file)
            fd_report[f"vs_{label}"] = diff
            fd_report[f"{label}_fd_sha256"] = sha(path.read_bytes())
    inner, mods = base.extract_inner(fd_file)
    dxe_item = r244._module_pe_section(inner, mods, DXE_GUID_RAW)
    dxe_pe = dxe_item.get("pe") if dxe_item else None
    fd_report.update({
        "module_count": len(mods), "dxecore_pe_matches_file": bool(dxe_pe == dxe_file),
        "dxecore_sha256": sha(dxe_file), "dxecore_bytes": len(dxe_file),
        "dxecore_matches_expected": sha(dxe_file) == R252_DXE_SHA and len(dxe_file) == R252_DXE_BYTES,
        "dxecore_and_darwinboot_only_vs_r248": expected_module_changes(fd_report.get("vs_r248", {})),
        "dxecore_and_darwinboot_only_vs_r241": expected_module_changes(fd_report.get("vs_r241", {})),
    })

    with tempfile.TemporaryDirectory(prefix="r252-payload-") as td:
        payload_kernel = r249.extract_payload_kernel(payload_path, Path(td))
    # R2.52 predates the R2.53 diag-tracker/diag-life reader lines.  Freeze
    # this historical audit to the formats that actually existed in R2.52.
    formats = [fmt for fmt in r249.source_reader_format_strings()
               if "diag-tracker" not in fmt and "diag-life" not in fmt]
    present = {fmt: payload_kernel.count(fmt.encode("utf-8")) for fmt in formats}
    diagnostic_formats = [fmt for fmt in formats if "CB-REBS diag-" in fmt]
    payload_report = {
        "bytes": len(payload), "sha256": sha(payload),
        "matches_expected": sha(payload) == R252_PAYLOAD_SHA,
        "json_payload_sha256": payload_json.get("payload_sha256"),
        "json_payload_bytes": payload_json.get("payload_bytes"),
        "kernel_sha256": payload_json.get("payload_kernel_sha256"),
        "payload_kernel_extracted_sha256": sha(payload_kernel),
        "payload_kernel_matches_expected": sha(payload_kernel) == R252_PAYLOAD_KERNEL_SHA,
        "adt_sha256": payload_json.get("adt_sha256"),
        "adt_file_sha256": sha(adt), "adt_matches_expected": sha(adt) == R252_ADT_SHA,
        "kernel_build_sha256": sha(build_kernel),
        "kernel_build_matches_expected": sha(build_kernel) == R252_KERNEL_SHA,
        "args_bytes_with_nul": payload_json.get("kernel_args_bytes_with_nul"),
        "args_limit": payload_json.get("kernel_args_limit_bytes"),
        "args_equal_toml": payload_json.get("kernel_args") == toml_line,
        "json_hashes_match_files": (
            payload_json.get("payload_sha256") == sha(payload) and
            payload_json.get("payload_kernel_sha256") == sha(payload_kernel) and
            payload_json.get("adt_sha256") == sha(adt)),
        "diagnostic_format_strings": diagnostic_formats,
        "diagnostic_format_occurrences": {fmt: present[fmt] for fmt in diagnostic_formats},
        "all_reader_formats_present": bool(formats) and all(v > 0 for v in present.values()),
    }

    adt_report = {
        "sha256": sha(adt),
        "capture_placeholder": adt_placeholder(adt, b"unixnu,rpm-ebs-capture-v1", 4608),
        "status_placeholder": adt_placeholder(adt, b"unixnu,rpm-ebs-status-v1", 96),
        "unixnu_log": {k: adt_u32(adt, k.encode()) for k in ("debug", "sinks", "serial")},
        "unique_chip_id_hex": (adt_bytes(adt, b"unique-chip-id") or b"").hex(),
    }

    space_report: dict[str, Any] = {}
    log_path = run / "fd-build.log"
    if log_path.is_file():
        log = log_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"FVMAIN \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        c = re.search(r"FVMAIN_COMPACT \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        if m:
            space_report["fvmain"] = {"percent": int(m.group(1)), "total": int(m.group(2)),
                                      "used": int(m.group(3)), "free": int(m.group(4)), "free_is_8": int(m.group(4)) == 8}
        if c:
            space_report["fvmain_compact"] = {"percent": int(c.group(1)), "total": int(c.group(2)),
                                              "used": int(c.group(3)), "free": int(c.group(4))}
        space_report["multi_threaded_build_invoked"] = "Build total time:" in log

    fallbacks: dict[str, Any] = {}
    for label, dirs, explicit, expected in (
        ("r248", R248_RUN_DIRS, args.r248_image, R248_IMAGE_SHA),
        ("r247", R247_RUN_DIRS, args.r247_image, R247_IMAGE_SHA),
        ("r241", R241_RUN_DIRS, args.r241_image, R241_IMAGE_SHA),
        ("r232a", [], args.r232a_image, R232A_FALLBACK_SHA),
    ):
        path = first_image(dirs, explicit)
        if path is None and label == "r232a":
            path = next((p for p in R232A_FALLBACKS if p.is_file()), None)
        if path is not None:
            digest = sha(path.read_bytes())
            fallbacks[label] = {"path": str(path), "sha256": digest, "matches": digest == expected}

    pack_ok = (
        pack_json.get("image_sha256") == R252_IMAGE_SHA and
        pack_json.get("firmware_sha256") == R252_FD_SHA and
        pack_json.get("ramdisk_sha256") == R252_PAYLOAD_SHA and
        pack_json.get("kernel_sha256") == R252_SECTION_SHA and
        pack_json.get("command_line_limit_bytes") == 1024 and
        pack_json.get("command_lines") == image_json.get("command_lines"))

    summary = {
        "image_ok": boot["image_matches_expected"] and boot["nosection_trailing"],
        "fd_ok": (
            boot["fd_matches_source"] and fd_report.get("dxecore_pe_matches_file") is True and
            fd_report.get("dxecore_matches_expected") is True and fd_report.get("module_count") == 81),
        "fd_diff_ok": (
            fd_report.get("dxecore_and_darwinboot_only_vs_r248") is True and
            fd_report.get("dxecore_and_darwinboot_only_vs_r241") is True),
        "payload_ok": (
            boot["ramdisk_matches_payload"] and payload_report["matches_expected"] and
            payload_report["payload_kernel_matches_expected"] and payload_report["adt_matches_expected"] and
            payload_report["kernel_build_matches_expected"] and payload_report["json_hashes_match_files"] and
            payload_report["args_equal_toml"] and payload_report["json_payload_bytes"] == len(payload) and
            payload_report["all_reader_formats_present"]),
        "args_ok": (
            arg_check["required_present"] and arg_check["bytes_with_nul"] <= 1024 and
            arg_check["count"] == arg_check["unique"] and arg_check["bytes_with_nul"] == 993 and
            "cb-rebs=1" in arg_check["args"]),
        "adj_ok": (
            adt_report["capture_placeholder"] and adt_report["capture_placeholder"]["ok"] and
            adt_report["status_placeholder"] and adt_report["status_placeholder"]["ok"] and
            adt_report["unixnu_log"] == {"debug": 1, "sinks": 2, "serial": 1} and
            adt_report["unique_chip_id_hex"] == "efcdab8967452301"),
        "template_ok": (
            template_info.get("provided") and template_info.get("image_fits_template") and
            template_info.get("dtb_matches") and template_info.get("sha_matches_expected") and
            template_info.get("margin") == 0),
        "space_ok": space_report.get("fvmain", {}).get("free_is_8") is True,
        "pack_ok": pack_ok,
        "fallbacks_present": all(k in fallbacks and fallbacks[k]["matches"] for k in ("r248", "r247", "r241", "r232a")),
        "hardware_authorization": False,
    }
    report = {
        "schema": 1,
        "scope": "offline R2.52 NPA diagnostic boot/FD/payload/preflight audit; no device operation",
        "boot": {k: v for k, v in boot.items() if k not in ("fd", "dtb", "ramdisk", "kernel_section")},
        "template": template_info, "args": arg_check, "fd": fd_report,
        "payload": payload_report, "adt": adt_report, "space": space_report,
        "fallbacks": fallbacks, "pack_json": pack_json, "summary": summary,
    }
    print(json.dumps(report, indent=2))
    return 0 if all(value is True for key, value in summary.items()
                    if key != "hardware_authorization") else 2


if __name__ == "__main__":
    raise SystemExit(main())
