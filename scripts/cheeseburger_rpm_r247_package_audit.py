#!/usr/bin/env python3
"""Offline R2.47 package/preflight audit: boot image <-> FD/payload/args."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import sys
import tomllib
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

R247_IMAGE_SHA = "7a2477b7d8adcd7a220570140fac77e27829c6019ebf8f4a50249ea3d8ccea9c"
R247_IMAGE_BYTES = 81383424
R247_FD_SHA = "31c5e2b2b13380f46522236ebae53f9bc990f0c70978dddd60d1af9a5e167e41"
R247_DXE_SHA = "8255b47bbc544f2a2e1606209ea430297c09cb42b2c32e88f649580a6196398b"
R247_DXE_BYTES = 360448
R247_PAYLOAD_SHA = "ab4c55cd0a9d925828f89ac10537ef162901775dfb1f0d791c17a45e638c4920"
R247_KERNEL_SHA = "57c227cb49ca022d3d58d4c1b004a4f8d0ffb267bdcf8ddc5e8b7644cab0baaf"
R247_ADT_SHA = "15359448193fa0f27eac31c9a4ba291866fe31648010a1ec78627067ad46749c"
R247_KERNEL_BUILD_SHA = "93e8474eae31bf5cb10f2ec43b3ca907b9c07d3e193a33d77ce913e5974b1ef1"
R247_SECTION_SHA = "6e41854fedf5772d13af1382f2335f1cbfe87d65f8e570d73e4627ded70efb4e"
R241_IMAGE_SHA = "f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18"
R241_FD_SHA = "aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf"
R232A_FALLBACK_SHA = "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89"
DXE_GUID_RAW = "7fcba2d6186a2f4eb43b9920a733700a"
PAGE = 2048
DEFAULT_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r247-stack-guard-20261231",
    Path("/Users/lss/ios16/r247-stack-guard-20261231"),
]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & -boundary


def parse_boot(data: bytes) -> dict[str, Any]:
    if data[:8] != b"ANDROID!" or len(data) < 48:
        raise ValueError("not an Android boot image")
    fields = struct.unpack_from("<8s10I", data, 0)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, _, tags_addr, page, version, _ = fields[1:]
    if second_size != 0:
        raise ValueError("unexpected second section")
    ksec = data[page:page + kernel_size]
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    fd = dec.decompress(ksec)
    if not dec.eof:
        raise ValueError("kernel section is not a complete gzip stream")
    dtb = dec.unused_data
    ramdisk_start = page + align(kernel_size, page)
    ramdisk = data[ramdisk_start:ramdisk_start + ramdisk_size]
    end = ramdisk_start + align(ramdisk_size, page)
    return {
        "fields": {"kernel_size": kernel_size, "kernel_addr": kernel_addr,
                   "ramdisk_size": ramdisk_size, "ramdisk_addr": ramdisk_addr,
                   "tags_addr": tags_addr, "page": page, "header_version": version},
        "kernel_section": ksec, "kernel_section_sha256": sha(ksec),
        "fd": fd, "fd_sha256": sha(fd), "dtb": dtb, "dtb_bytes": len(dtb),
        "ramdisk": ramdisk, "ramdisk_sha256": sha(ramdisk),
        "ramdisk_start": ramdisk_start, "parsed_end": end,
    }


def module_view(fd: bytes) -> tuple[list[tuple[str, int, int]], list[tuple[str, str]]]:
    inner, modules = base.extract_inner(fd)
    hashes = [(g, sha(inner[q:q + size])) for g, q, size in modules]
    return modules, hashes


def check_args(line: str) -> dict[str, Any]:
    args = line.split()
    required = {"cufsroot=1", "offline-scaler-cpu=1", "rd=md0-ufs", "cb-rebs=1",
                "sheng-data-persist=2", "allow-root-hash-mismatch=1"}
    return {
        "bytes_without_nul": len(line.encode("ascii")),
        "bytes_with_nul": len(line.encode("ascii")) + 1,
        "limit": 1024,
        "count": len(args),
        "unique": len(set(args)),
        "required_present": required.issubset(set(args)),
        "args": args,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--r241-fd", type=Path, default=None)
    ap.add_argument("--r241-image", type=Path, default=None)
    ap.add_argument("--r232a-image", type=Path, default=None)
    ap.add_argument("--template", type=Path, default=None)
    ap.add_argument("--skip-mcopy", action="store_true")
    args = ap.parse_args(argv)
    run = args.run_dir
    if run is None:
        run = next((candidate for candidate in DEFAULT_RUN_DIRS if candidate.is_dir()), None)
    if run is None or not run.is_dir():
        print("error: R2.47 run directory not found; pass --run-dir", file=sys.stderr)
        return 2
    image = (run / "cheeseburger-r247-A-rebs.img").read_bytes()
    image_meta = parse_boot(image)
    fd_file = (run / "firmware/MSM8998PKG_UEFI.fd").read_bytes()
    dxe_file = (run / "firmware/DxeCore-r247.efi").read_bytes()
    payload = (run / "payload.img").read_bytes()
    payload_json = json.loads((run / "payload.json").read_text(encoding="utf-8"))
    pack_json = json.loads((run / "pack.log").read_text(encoding="utf-8"))
    toml_path = run / "r247.toml"
    toml_doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    toml_line = toml_doc["entry"][0]["args"]
    arg_check = check_args(toml_line)

    # Independent decode of the actual boot image.
    boot = parse_boot(image)
    boot["image_matches_expected"] = sha(image) == R247_IMAGE_SHA and len(image) == R247_IMAGE_BYTES
    boot["fd_matches_source"] = boot["fd"] == fd_file and boot["fd_sha256"] == R247_FD_SHA
    boot["ramdisk_matches_payload"] = boot["ramdisk"] == payload and boot["ramdisk_sha256"] == R247_PAYLOAD_SHA
    boot["kernel_section_matches_pack"] = boot["kernel_section_sha256"] == R247_SECTION_SHA
    boot["nosection_trailing"] = boot["parsed_end"] == len(image)

    template_info = {"provided": bool(args.template and args.template.is_file())}
    if template_info["provided"]:
        template = args.template.read_bytes()
        tboot = parse_boot(template)
        template_info.update({
            "sha256": sha(template), "bytes": len(template),
            "margin": len(template) - len(image),
            "dtb_matches": tboot["dtb"] == boot["dtb"],
            "image_fits_template": len(image) <= len(template),
        })

    # FD contains exactly one changed FFS module versus R2.41: DxeCore.
    fd_report = {"size": len(fd_file), "sha256": sha(fd_file), "modules": None}
    if args.r241_fd and args.r241_fd.is_file():
        old_fd = args.r241_fd.read_bytes()
        old_mods, old_hash = module_view(old_fd)
        new_mods, new_hash = module_view(fd_file)
        diff = [new_mods[i][0] for i in range(min(len(old_mods), len(new_mods)))
                if old_hash[i] != new_hash[i]]
        fd_report.update({
            "r241_fd_sha256": sha(old_fd),
            "module_count": len(new_mods),
            "module_order_same": [x[0] for x in old_mods] == [x[0] for x in new_mods],
            "module_hashes_identical_except": diff,
            "only_dxecore_changed": diff == [DXE_GUID_RAW],
            "header_8000_same": old_fd[:0x8000] == fd_file[:0x8000],
            "dtb_slot_7ff8_same": old_fd[0x7ff8:0x8000] == fd_file[0x7ff8:0x8000],
        })
    inner, mods = base.extract_inner(fd_file)
    dxe_item = r244._module_pe_section(inner, mods, DXE_GUID_RAW)
    dxe_pe = dxe_item.get("pe") if dxe_item else None
    fd_report["dxecore_pe_matches_file"] = bool(dxe_pe == dxe_file)
    fd_report["dxecore_sha256"] = sha(dxe_file)
    fd_report["dxecore_bytes"] = len(dxe_file)

    payload_report = {
        "bytes": len(payload),
        "sha256": sha(payload),
        "matches_r241_payload": sha(payload) == R247_PAYLOAD_SHA,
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

    space_report: dict[str, Any] = {}
    log_path = run / "fd-build.log"
    if log_path.is_file():
        log = log_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"FVMAIN \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        c = re.search(r"FVMAIN_COMPACT \[(\d+)%Full\] (\d+) \(0x[0-9a-f]+\) total, (\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", log)
        if m:
            space_report["fvmain"] = {"percent": int(m.group(1)), "total": int(m.group(2)),
                                      "used": int(m.group(3)), "free": int(m.group(4))}
        if c:
            space_report["fvmain_compact"] = {"percent": int(c.group(1)), "total": int(c.group(2)),
                                               "used": int(c.group(3)), "free": int(c.group(4))}
    fallbacks: dict[str, Any] = {"r241": None, "r232a": None}
    if args.r241_image and args.r241_image.is_file():
        fallbacks["r241"] = {"sha256": sha(args.r241_image.read_bytes()),
                             "matches": sha(args.r241_image.read_bytes()) == R241_IMAGE_SHA}
    if args.r232a_image and args.r232a_image.is_file():
        fallbacks["r232a"] = {"sha256": sha(args.r232a_image.read_bytes()),
                              "matches": sha(args.r232a_image.read_bytes()) == R232A_FALLBACK_SHA}

    boot_json = {k: v for k, v in boot.items() if k not in ("fd", "dtb", "ramdisk", "kernel_section")}
    report = {
        "schema": 1,
        "scope": "offline R2.47 boot/FD/payload/preflight audit; no device operation",
        "boot": boot_json,
        "template": template_info,
        "args": arg_check,
        "fd": fd_report,
        "payload": payload_report,
        "space": space_report,
        "fallbacks": fallbacks,
        "pack_json": pack_json,
        "summary": {
            "image_ok": boot["image_matches_expected"],
            "fd_ok": boot["fd_matches_source"] and fd_report.get("only_dxecore_changed") is True,
            "payload_ok": boot["ramdisk_matches_payload"] and payload_report["matches_r241_payload"] and payload_report["args_equal_toml"],
            "args_ok": arg_check["required_present"] and arg_check["bytes_with_nul"] <= 1024 and arg_check["count"] == arg_check["unique"],
            "template_ok": (not template_info["provided"]) or (template_info["image_fits_template"] and template_info["dtb_matches"]),
            "fallbacks_present": all(v is not None and v["matches"] for v in fallbacks.values()) if any(fallbacks.values()) else None,
            "hardware_authorization": False,
        },
    }
    print(json.dumps(report, indent=2))
    s = report["summary"]
    checks = [s["image_ok"], s["fd_ok"], s["payload_ok"], s["args_ok"],
              s["template_ok"], s.get("fallbacks_present")]
    return 0 if all(v is True for v in checks if v is not None) else 2


if __name__ == "__main__":
    raise SystemExit(main())
