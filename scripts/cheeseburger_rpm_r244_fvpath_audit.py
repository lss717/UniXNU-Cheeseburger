#!/usr/bin/env python3
"""Offline R2.44 audit: real DxeCore FV device-path and PE identity fixture.

This reads only local artifacts/source.  It verifies the actual EDK2/DxeCore
call chain on a Mac source checkout when available, extracts real FFS GUIDs
and PE32 section payloads from the pinned A-main FD, and can compile/run the
host test against the production RpmEbs DxeCore glue header.  It never touches
a device, firmware, boot image, or RPM/SCM/SSR state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as base  # noqa: E402

PINNED_A_FD_SHA = "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182"
EDK2_COMMIT = "e7aac7fc137e247edad22f7ee53b9a1fba227397"
OUTER_UEFI_COMMIT = "c4cf20d68584d58553a45776f9273d59e026387b"

DEFAULT_FD_CANDIDATES = [
    WORKSPACE / "img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd",
    WORKSPACE / "r241-uefi-main-699bcf1f/artifacts/A-main/MSM8998PKG_UEFI.fd",
    Path("/Users/lss/ios16/r241-uefi-main-699bcf1f/artifacts/A-main/MSM8998PKG_UEFI.fd"),
]
DEFAULT_EDK2_CANDIDATES = [
    WORKSPACE / "r241-uefi-main-699bcf1f/edk2-msm8998-186b2512/Common/edk2",
    Path("/Users/lss/ios16/r241-uefi-main-699bcf1f/edk2-msm8998-186b2512/Common/edk2"),
]

TARGETS = {
    "DALSys": {
        "kind": 1,
        "expected_size": 0x2e000,
        "expected_sha256": "af43ce1190b8c4520e7f2a6a16f2119d837d1eaefeada1dbbd1c0b066e9c3673",
        "guid_hex": "60d19b8e84b1df1194e20800200c9a66",
    },
    "NpaDxe": {
        "kind": 2,
        "expected_size": 0x1b000,
        "expected_sha256": "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5",
        "guid_hex": "d1f429cb377f9246a41693e82e219711",
    },
    "GlinkDxe": {
        "kind": 3,
        "expected_size": 0xc000,
        "expected_sha256": "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba",
        "guid_hex": "eba74279d5b72e4eb908831e4de55b58",
    },
}

# Actual same-size non-target FFS GUIDs from the pinned A-main FD.  The names
# are only diagnostic labels; the audit uses raw GUID bytes for matching.
SAME_SIZE_NON_TARGETS = {
    "PcdDxe": "5772cf80ab87f947a3fed50b76d89541",
    "SPI": "23bd327a35f7574faa1a447d2fe3be0d",
    "UsbKbDxe": "cf622e2dcf9eb743821994e7fc713dfe",
    "UsbMassStorageDxe": "a7b4b49fc042cd4b85409bcc6711f83e",
    "PartitionDxe": "9ef3a11ffffeae4abd7b38a070a3b609",
}

# Upstream file hashes at EDK2 e7aac7fc.  Working-tree hashes can differ for
# the R2.41-patched DxeCore files; the source audit records both.
UPSTREAM_FILE_HASHES = {
    "MdeModulePkg/Core/Dxe/Dispatcher/Dispatcher.c": "5ebe20f18b78907c388044266123a822ce71654080c450a751f9d9600aec0fa4",
    "MdeModulePkg/Core/Dxe/Image/Image.c": "5dc9abf6f665fe83a696252e421ca49600223d9581c5f1b1bfdb306f607617a3",
    "MdePkg/Library/UefiLib/UefiNotTiano.c": "d8b62146bcf9d5afd868001b6ea4c179835f5d8c3ff76afeaace4308c65f356a",
    "MdePkg/Include/Protocol/DevicePath.h": "81b9d259bfc475966b0e477ecc20904306069a69a113595fba6a72aa3501a9f2",
    "MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c": "0714d88f6e75a68c1be158fa7637ab876e5f3e5efa0c4fda3d73c45f9298dc4a",
    "MdePkg/Library/DxeServicesLib/DxeServicesLib.c": "7bd7029aba901566c68d261e10074b1befaef03e4990ca45b6225bd794d02988",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 2], "little")


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "little")


def _normalize(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def find_existing(paths: list[Path], explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    for path in paths:
        if path.is_file():
            return path
    return None


def _find_file_for_guid(inner: bytes, modules: list[tuple[str, int, int]], guid_hex: str):
    for guid, q, size in modules:
        if guid == guid_hex:
            return guid, q, size
    return None


def _module_pe_section(inner: bytes, modules: list[tuple[str, int, int]], guid_hex: str):
    item = _find_file_for_guid(inner, modules, guid_hex)
    if item is None:
        return None
    guid, q, size = item
    payload = inner[q + 24:q + size]
    sections = base.parse_sections(payload)
    candidates = []
    for _, _, typ, body in sections:
        if typ == 0x10 and body[:2] == b"MZ":
            candidates.append((typ, body))
        elif typ == 0x12 and body[:2] == b"MZ":
            candidates.append((typ, body))
    if not candidates:
        return {
            "guid_hex": guid,
            "file_offset": q,
            "file_size": size,
            "sections": [(hex(t), len(body)) for _, _, t, body in sections],
            "pe": None,
        }
    typ, pe = candidates[0]
    return {
        "guid_hex": guid,
        "file_offset": q,
        "file_size": size,
        "section_type": typ,
        "section_type_hex": f"0x{typ:02x}",
        "sections": [(hex(t), len(body)) for _, _, t, body in sections],
        "pe": pe,
    }


def _pe_info(pe: bytes) -> dict[str, Any]:
    pe_off = _u32(pe, 0x3c)
    opt = _u16(pe, pe_off + 20)
    size_of_image = _u32(pe, pe_off + 24 + 56)
    nsec = _u16(pe, pe_off + 6)
    sec_table = pe_off + 24 + opt
    text = None
    for i in range(nsec):
        q = sec_table + i * 40
        name = pe[q:q + 8].rstrip(b"\x00")
        if name == b".text":
            vs = _u32(pe, q + 8)
            va = _u32(pe, q + 12)
            rs = _u32(pe, q + 16)
            ro = _u32(pe, q + 20)
            text = {
                "virtual_size": vs, "virtual_address": va,
                "raw_size": rs, "raw_offset": ro,
                "sha256": sha256(pe[ro:ro + min(rs, max(vs, rs))]),
            }
            break
    return {
        "raw_bytes": len(pe),
        "raw_sha256": sha256(pe),
        "size_of_image": size_of_image,
        "sizes_match": len(pe) == size_of_image,
        "text": text,
    }


def audit_fd(fd_path: Path) -> dict[str, Any]:
    fd = fd_path.read_bytes()
    inner, modules = base.extract_inner(fd)
    targets: dict[str, Any] = {}
    target_ok = True
    for name, spec in TARGETS.items():
        item = _module_pe_section(inner, modules, spec["guid_hex"])
        if item is None or item.get("pe") is None:
            targets[name] = {"found": False, "guid_hex": spec["guid_hex"]}
            target_ok = False
            continue
        pe = item["pe"]
        info = _pe_info(pe)
        matches = {
            "guid_raw_matches": item["guid_hex"] == spec["guid_hex"],
            "size_matches_expected": len(pe) == spec["expected_size"],
            "sha_matches_expected": info["raw_sha256"] == spec["expected_sha256"],
            "size_of_image_matches_raw": info["sizes_match"],
            "ffs_section_pe32": item.get("section_type") == 0x10,
            "text_present": info["text"] is not None,
            "text_raw_offset_equals_rva": (
                info["text"] is not None
                and info["text"]["raw_offset"] == info["text"]["virtual_address"]
            ),
        }
        targets[name] = {
            "found": True,
            "guid_hex": item["guid_hex"],
            "ffs_file_offset": item["file_offset"],
            "ffs_file_size": item["file_size"],
            "ffs_section_type_hex": item.get("section_type_hex"),
            "pe": info,
            "expected_size": spec["expected_size"],
            "expected_sha256": spec["expected_sha256"],
            "checks": matches,
        }
        target_ok = target_ok and all(matches.values())

    non_targets: dict[str, Any] = {}
    for name, guid_hex in SAME_SIZE_NON_TARGETS.items():
        item = _module_pe_section(inner, modules, guid_hex)
        pe = item.get("pe") if item else None
        non_targets[name] = {
            "guid_hex": guid_hex,
            "found": bool(item and pe),
            "pe_bytes": len(pe) if pe else None,
            "c000_size": bool(pe and len(pe) == 0xc000),
            "section_type_hex": item.get("section_type_hex") if item else None,
        }

    return {
        "fd_path": str(fd_path),
        "fd_sha256": sha256(fd),
        "pinned_a_fd_sha256": PINNED_A_FD_SHA,
        "fd_matches_pinned_a": sha256(fd) == PINNED_A_FD_SHA,
        "targets": targets,
        "same_size_non_targets": non_targets,
        "target_checks_ok": target_ok,
    }


def _git_show_text(root: Path, rel: str) -> bytes | None:
    try:
        p = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{rel}"],
            capture_output=True, check=False,
        )
        if p.returncode == 0:
            return p.stdout
    except OSError:
        pass
    return None


def audit_edk2_source(root: Path) -> dict[str, Any]:
    if not root.is_dir():
        return {"available": False, "reason": f"EDK2 source directory not found: {root}"}
    files: dict[str, Any] = {}
    for rel in UPSTREAM_FILE_HASHES:
        path = root / rel
        raw = path.read_bytes() if path.is_file() else None
        upstream = _git_show_text(root, rel)
        files[rel] = {
            "present": raw is not None,
            "working_sha256": sha256(raw) if raw is not None else None,
            "upstream_sha256": sha256(upstream) if upstream is not None else None,
            "upstream_matches_pinned": (
                upstream is not None and sha256(upstream) == UPSTREAM_FILE_HASHES[rel]
            ),
            "working_differs_from_upstream": (
                raw is not None and upstream is not None and raw != upstream
            ),
        }

    def text(rel: str) -> str:
        path = root / rel
        return _normalize(path.read_text(encoding="utf-8", errors="replace")) if path.is_file() else ""

    dispatcher = text("MdeModulePkg/Core/Dxe/Dispatcher/Dispatcher.c")
    image = text("MdeModulePkg/Core/Dxe/Image/Image.c")
    nottiano = text("MdePkg/Library/UefiLib/UefiNotTiano.c")
    devpath = text("MdePkg/Include/Protocol/DevicePath.h")
    dmain = text("MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c")
    services = text("MdePkg/Library/DxeServicesLib/DxeServicesLib.c")

    hook_call = image.find("RpmEbsR239ObserveLoadedImage (")
    protect_pos = image.find("ProtectUefiImage (&Image->Info, Image->LoadedImageDevicePath);")
    done_pos = image.find("\nDone:\n", hook_call if hook_call >= 0 else 0)
    free_source_pos = image.find("CoreFreePool (FHand.Source);", done_pos if done_pos >= 0 else 0)
    free_path_pos = image.find("CoreFreePool (OriginalFilePath);", done_pos if done_pos >= 0 else 0)

    source_checks = {
        "dispatcher_calls_loadimage_with_fv_file_path": all(
            token in dispatcher for token in (
                "CoreFvToDevicePath",
                "DriverEntry->FvFileDevicePath",
                "CoreLoadImage (",
                "NULL,",
                "0,",
            )
        ) and "Status = CoreLoadImage (" in dispatcher,
        "dispatcher_builds_fv_file_device_path": all(
            token in dispatcher for token in (
                "EfiInitializeFwVolDevicepathNode (&mFvDevicePath.File, DriverName);",
                "AppendDevicePath (",
                "mFvDevicePath",
            )
        ),
        "devicepath_node_type_subtype": all(
            token in devpath for token in (
                "#define MEDIA_DEVICE_PATH",
                "#define MEDIA_PIWG_FW_FILE_DP  0x06",
                "MEDIA_FW_VOL_FILEPATH_DEVICE_PATH",
                "FvFileName",
            )
        ),
        "efi_fv_node_builder_sets_guid": all(
            token in nottiano for token in (
                "FvDevicePathNode->Header.Type    = MEDIA_DEVICE_PATH;",
                "FvDevicePathNode->Header.SubType = MEDIA_PIWG_FW_FILE_DP;",
                "SetDevicePathNodeLength (&FvDevicePathNode->Header, sizeof (MEDIA_FW_VOL_FILEPATH_DEVICE_PATH));",
                "CopyGuid (&FvDevicePathNode->FvFileName, NameGuid);",
            )
        ),
        "get_file_buffer_reads_full_fv_pe_section": all(
            token in services for token in (
                "GetFileBufferByFilePath (",
                "SectionType = EFI_SECTION_PE32;",
                "FwVol->ReadSection (",
                "*FileSize = ImageBufferSize;",
            )
        ),
        "load_image_common_keeps_original_file_path": "OriginalFilePath     = FilePath;" in image,
        "load_image_common_sets_fhand_source_and_size": all(
            token in image for token in (
                "FHand.Source     = SourceBuffer;",
                "FHand.SourceSize = SourceSize;",
                "FHand.Source = GetFileBufferByFilePath (",
                "&FHand.SourceSize,",
                "FHand.FreeBuffer = TRUE;",
            )
        ),
        "load_image_common_uses_image_context_size": "Image->Info.ImageSize     = Image->ImageContext.ImageSize;" in image,
        "hook_after_protect_and_before_done": hook_call >= 0 and protect_pos >= 0 and done_pos > hook_call and protect_pos < hook_call,
        "hook_receives_source_size_image_size_and_path": all(
            token in image[hook_call:hook_call + 500] for token in (
                "FHand.Source,",
                "FHand.SourceSize,",
                "Image->Info.ImageSize,",
                "OriginalFilePath",
            )
        ) if hook_call >= 0 else False,
        "hook_before_source_and_path_free": (
            hook_call >= 0 and free_source_pos > hook_call and free_path_pos > hook_call
        ),
        "source_only_freed_when_fhand_owns_buffer": "if (FHand.FreeBuffer) {" in image and free_source_pos > 0,
        "core_load_image_forwards_source_arguments": all(
            token in image for token in (
                "CoreLoadImage (",
                "SourceBuffer   OPTIONAL",
                "SourceSize,",
                "CoreLoadImageCommon (",
            )
        ),
        "dxe_main_exports_core_load_image": "CoreLoadImage" in dmain and "LoadImage" in dmain,
    }

    return {
        "available": True,
        "root": str(root),
        "git_head": _git_head(root),
        "expected_edk2_commit": EDK2_COMMIT,
        "expected_outer_uefi_commit": OUTER_UEFI_COMMIT,
        "files": files,
        "checks": source_checks,
        "checks_ok": all(source_checks.values()),
    }


def _git_head(root: Path) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True)
        return p.stdout.strip() if p.returncode == 0 else None
    except OSError:
        return None


def run_host_cpp(module_dir: Path, repo_root: Path, skip: bool = False) -> dict[str, Any]:
    if skip:
        return {"attempted": False, "skipped": True, "reason": "--skip-host-cpp"}
    if shutil.which("xcrun"):
        compiler = ["xcrun", "clang++"]
    elif shutil.which("clang++"):
        compiler = ["clang++"]
    else:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun not found"}
    source = repo_root / "tests/macos/cheeseburger_rpm_r244_fvpath_core.cpp"
    stubs = repo_root / "tests/macos/r244_stubs"
    glue = repo_root / "tools/rpm-trace-probe/uefi-r241"
    drivers = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    if not source.is_file() or not stubs.is_dir():
        return {"attempted": False, "skipped": True, "reason": "host test source/stubs missing"}
    exe = module_dir / "r244-host"
    cmd = [
        *compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
        "-Wno-null-arithmetic", "-Wno-unused-function",
        "-I", str(stubs), "-I", str(glue), "-I", str(drivers),
        str(source), "-o", str(exe),
    ]
    cp = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if cp.returncode != 0:
        return {
            "attempted": True, "compiled": False, "exit": cp.returncode,
            "compiler": cmd, "stdout": cp.stdout, "stderr": cp.stderr,
        }
    rp = subprocess.run([str(exe), str(module_dir)], cwd=repo_root, capture_output=True, text=True)
    return {
        "attempted": True, "compiled": True, "compiler": cmd,
        "exit": rp.returncode, "stdout": rp.stdout, "stderr": rp.stderr,
        "ok": rp.returncode == 0,
    }


def extract_fixture_modules(fd_path: Path, module_dir: Path) -> dict[str, Any]:
    fd = fd_path.read_bytes()
    inner, modules = base.extract_inner(fd)
    written = {}
    for name, spec in TARGETS.items():
        item = _module_pe_section(inner, modules, spec["guid_hex"])
        if item is None or item.get("pe") is None:
            raise RuntimeError(f"missing target PE in FD: {name}")
        # Keep the filenames stable and explicit for the host C++ test.
        p = module_dir / {"DALSys": "dalsys.pe", "NpaDxe": "npa.pe", "GlinkDxe": "glink.pe"}[name]
        p.write_bytes(item["pe"])
        written[name] = {"filename": p.name, "bytes": len(item["pe"])}
    spi = _module_pe_section(inner, modules, SAME_SIZE_NON_TARGETS["SPI"])
    if spi is None or spi.get("pe") is None:
        raise RuntimeError("missing SPI PE in FD")
    (module_dir / "spi.pe").write_bytes(spi["pe"])
    written["SPI"] = {"filename": "spi.pe", "bytes": len(spi["pe"])}
    return written


def build_report(fd_path: Path, edk2_root: Path | None, module_dir: Path,
                 run_cpp: bool = True) -> dict[str, Any]:
    fd_report = audit_fd(fd_path)
    extracted = extract_fixture_modules(fd_path, module_dir) if run_cpp else {}
    source_report = audit_edk2_source(edk2_root) if edk2_root is not None else {
        "available": False, "reason": "no EDK2 source path supplied/discovered"
    }
    host = run_host_cpp(module_dir, ROOT, skip=not run_cpp) if run_cpp else {
        "attempted": False, "skipped": True, "reason": "disabled"
    }
    fd_ok = fd_report["fd_matches_pinned_a"] and fd_report["target_checks_ok"]
    source_ok = source_report.get("checks_ok") is True if source_report.get("available") else None
    host_ok = (host.get("ok") is True) if host.get("attempted") else None
    return {
        "schema": 1,
        "scope": "offline only; no device/firmware modification",
        "fd": fd_report,
        "extracted_modules": extracted,
        "source": source_report,
        "host_cpp": host,
        "summary": {
            "fd_ok": fd_ok,
            "source_ok": source_ok,
            "host_cpp_ok": host_ok,
            "on_device_runtime_path": "unknown; host fixture does not prove the live firmware's exact DevicePath bytes",
            "rpm_or_fifo_authorization": False,
        },
    }


def default_fd() -> Path | None:
    return find_existing(DEFAULT_FD_CANDIDATES)


def default_edk2() -> Path | None:
    for p in DEFAULT_EDK2_CANDIDATES:
        if p.is_dir():
            return p
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--edk2-root", type=Path, default=None)
    ap.add_argument("--module-dir", type=Path, default=None)
    ap.add_argument("--skip-host-cpp", action="store_true")
    ap.add_argument("--require-source", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    fd = args.fd or default_fd()
    if fd is None or not fd.is_file():
        print("error: pinned A-main FD not found; pass --fd", file=sys.stderr)
        return 2
    edk2 = args.edk2_root if args.edk2_root is not None else default_edk2()
    if args.module_dir is not None:
        module_dir = args.module_dir
        module_dir.mkdir(parents=True, exist_ok=True)
        cleanup = False
    else:
        td = tempfile.TemporaryDirectory(prefix="rpm-ebs-r244-")
        module_dir = Path(td.name)
        cleanup = True

    try:
        report = build_report(fd, edk2, module_dir, run_cpp=not args.skip_host_cpp)
    finally:
        if cleanup:
            td.cleanup()

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(json.dumps(report, indent=2))
    if args.require_source and report["summary"]["source_ok"] is not True:
        return 2
    if not report["summary"]["fd_ok"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
