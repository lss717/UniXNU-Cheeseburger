#!/usr/bin/env python3
"""R2.118 offline package audit for the same-boot handoff-evidence record.

The audit is pure Python and never opens a device.  It reads the final boot
image and its archived build outputs, verifies the boot/FAT payload/FD
structure, and emits a candidate-specific JSON report.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_rpm_r275_audit as r275  # noqa: E402
from cheeseburger_modem_ufs_audit import AuditError, FatVolume  # noqa: E402
from cheeseburger_rpm_r278_audit import parse_adt_node, parse_boot, sha, u32, walk_adt  # noqa: E402

IMAGE_NAME = "cheeseburger-r2118-handoff-evidence.img"
IMAGE_SHA256 = "acbd60425473d1085052c39d1828e7143b90b366fc25e2311688ee75d4d67402"
IMAGE_BYTES = 81393664
FIRMWARE_SHA256 = "44b78710d471ffbd1741842313b68ece27ebec6340177774db4359ee905ab9bc"
DXECORE_SHA256 = "bf80f12cd2a753b2dcb6613fef64ed6264ffeb8e98971e00a9fccfdb6965d93e"
DXECORE_BYTES = 376832
DARWINBOOT_SHA256 = "c62917dea9d16fba4ae2428cf67e01e0e470df2bdb0103099deb455fef4c9a39"
DARWINBOOT_BYTES = 90112
PAYLOAD_SHA256 = "02d5c90af0172da73242045632100811ffd62eae209a112a65bd47439f1fb66a"
BASE_KERNEL_SHA256 = "c8bc1508b4e3568a45ec4b9666628a97ac2e605f13bf486ce63ab9438549c2be"
KERNEL_SHA256 = "f5f36765ed79198e6d8d6c066ae7c2b752565487a92c75e13e4126db3c8e09ce"
ADT_SHA256 = "f630ae18d9c97bad4e358be834a0643af13f935575c1a00186924eed0a0c4e8e"
TRUST_SHA256 = "b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290"
ADDON_SHA256 = "f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a"
DATA_SHA256 = "8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0"
TOML_SHA256 = "d04658f779e864275d51230062ff4f14542b164ecf2f78a588166d833e9c2b0e"
TEMPLATE_SHA256 = "ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6"
APPENDED_DTB_SHA256 = "53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0"
APPENDED_DTB_BYTES = 421048
KERNEL_SECTION_SHA256 = "fbcf71d1af736e5c9df7064fa743f54b7e59b6b3eca53c66ae7b717247a08ed4"
MODULE_ORDER_SHA256 = "6267c180beb5d2acf7188c839f4aaaacf73a67e448355c1d25a75859073d5e29"
MODULE_SIZE_MAP_SHA256 = "67f2700b04f95b4ff3e11c87c5ee8e271dd999ec3187d04e74b78217e4213751"
DALSYS_GUID = "60d19b8e84b1df1194e20800200c9a66"
NPA_GUID = "d1f429cb377f9246a41693e82e219711"
GLINK_GUID = "eba74279d5b72e4eb908831e4de55b58"
DXECORE_GUID = "7fcba2d6186a2f4eb43b9920a733700a"
DARWINBOOT_GUID = "87af641b1584574b9b16680d70913b9f"
DALSYS_SHA256 = "af43ce1190b8c4520e7f2a6a16f2119d837d1eaefeada1dbbd1c0b066e9c3673"
NPA_SHA256 = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
GLINK_SHA256 = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
WRAPPER_WORDS = (
    0xA9BE7BFD, 0xF9000BF3, 0x910003FD, 0xAA0303F3, 0xAA0003F0,
    0xAA0103E0, 0xAA0203E1, 0xD63F0200, 0xB9000260, 0x52800028,
    0xB9000668, 0xF9400BF3, 0xA8C27BFD, 0xD65F03C0,
)
WRAPPER_PATTERN = b"".join(struct.pack("<I", word) for word in WRAPPER_WORDS)
READ_ONLY_PAYLOAD_FILES = (
    "EFI/UniXNU/Payloads/kernel.macho",
    "EFI/UniXNU/Payloads/kernel.macho.adt",
    "EFI/UniXNU/Payloads/kernel.macho.trustcache",
    "EFI/UniXNU/Payloads/kernel.macho.gpuaddon",
    "EFI/UniXNU/Payloads/scratch-data.img",
    "EFI/UniXNU/unixnu.toml",
)
PLACEHOLDER_LENGTHS = {
    "unixnu,rpm-usb-diag-v1": 640,
    "unixnu,aarch64-debug-cal-v1": 472,
    "unixnu,rpm-ebs-capture-v1": 4608,
    "unixnu,rpm-ebs-status-v1": 96,
    "unixnu,rpm-handoff-evidence-v1": 256,
}


def _must_file(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(path)


def _args_tokens(args: str) -> list[str]:
    return args.split()


def _normalized_board(board: dict[str, Any]) -> dict[str, Any]:
    normalized = copy.deepcopy(board)
    normalized["logging"]["debug"] = False
    normalized["logging"]["serial"] = False
    normalized["payload"]["kernel_args"] = [
        token for token in normalized["payload"]["kernel_args"]
        if token != "cb-rebs=1"
    ]
    return normalized


def collect_evidence(archive: Path, image_name: str = IMAGE_NAME) -> dict[str, Any]:
    archive = archive.resolve()
    image_path = archive / image_name
    artifacts = archive / "artifacts"
    logs = archive / "logs"
    paths = {
        "image": image_path,
        "pack": image_path.with_suffix(image_path.suffix + ".json"),
        "verify": archive / "verify.json",
        "payload": artifacts / "r2118-payload.img",
        "payload_json": artifacts / "r2118-payload.json",
        "base_kernel": artifacts / "r2118-base-kernel.macho",
        "kernel_artifact": artifacts / "r2118-kernel.macho",
        "adt_artifact": artifacts / "r2118-adt.bin",
        "trust_artifact": artifacts / "r2118-trustcache.bundle",
        "addon_artifact": artifacts / "r2118-extracted-gpuaddon.bin",
        "data_artifact": artifacts / "r2118-data-seed.img",
        "toml_artifact": artifacts / "r2118-unixnu.toml",
        "fd": artifacts / "r2118-MSM8998PKG_UEFI.fd",
        "dxe": artifacts / "r2118-DxeCore.efi",
        "build_log": logs / "uefi-build.log",
        "default_board": artifacts / "r2118-board-default.toml",
        "test_board": artifacts / "r2118-board-test.toml",
    }
    for path in paths.values():
        _must_file(path)

    image = image_path.read_bytes()
    boot = parse_boot(image)
    payload_bytes = paths["payload"].read_bytes()
    artifact_hashes = {
        key: sha(paths[key].read_bytes())
        for key in (
            "payload", "base_kernel", "kernel_artifact", "adt_artifact",
            "trust_artifact", "addon_artifact", "data_artifact", "toml_artifact",
            "fd", "dxe",
        )
    }

    if boot["ramdisk"] != payload_bytes:
        raise ValueError("boot embedded ramdisk differs from r2118-payload.img")
    volume = FatVolume(boot["ramdisk"])
    tree = volume.verify_tree(compute_hashes=True)
    files = {name: volume.read_file(name) for name in READ_ONLY_PAYLOAD_FILES}
    files_sha = {name: sha(data) for name, data in files.items()}
    toml = tomllib.loads(files["EFI/UniXNU/unixnu.toml"].decode("ascii"))
    args = toml["entry"][0]["args"]
    tokens = _args_tokens(args)

    adt = files["EFI/UniXNU/Payloads/kernel.macho.adt"]
    root, adt_end = parse_adt_node(adt)
    nodes = list(walk_adt(root))
    chosen = next((node for path, node in nodes if path.endswith("/chosen")), None)
    if chosen is None:
        raise ValueError("payload ADT lacks /chosen")
    log_node = next(
        (child for child in chosen["children"]
         if child["props"].get("name", b"").split(b"\0", 1)[0] == b"unixnu-log"),
        None,
    )
    placeholders: dict[str, Any] = {}
    for prop, expected_length in PLACEHOLDER_LENGTHS.items():
        raw = chosen["props"].get(prop)
        placeholders[prop] = None if raw is None else {
            "length": len(raw), "all_zero": not any(raw),
            "expected_length": expected_length,
        }
    unique_chip = next(
        (node["props"]["unique-chip-id"] for _, node in nodes
         if "unique-chip-id" in node["props"]),
        b"",
    )
    kernel_blob = files["EFI/UniXNU/Payloads/kernel.macho"]

    fd = r275.parse_fd(paths["fd"])
    fd["path"] = paths["fd"].relative_to(archive).as_posix()
    dxe = fd["module_pe_objects"].get(DXECORE_GUID) or b""
    darwin = fd["module_pe_objects"].get(DARWINBOOT_GUID) or b""
    module_order_digest = sha("\n".join(fd["module_guid_order"]).encode("ascii"))
    module_size_digest = sha("\n".join(
        f"{guid}:{fd['module_pe_bytes'].get(guid)}"
        for guid in fd["module_guid_order"]
    ).encode("ascii"))
    build_log = r275.parse_build_log(paths["build_log"])
    build_log["path"] = paths["build_log"].relative_to(archive).as_posix()

    default_board = tomllib.loads(paths["default_board"].read_text(encoding="utf-8"))
    test_board = tomllib.loads(paths["test_board"].read_text(encoding="utf-8"))
    payload_json = json.loads(paths["payload_json"].read_text(encoding="utf-8"))
    verify = json.loads(paths["verify"].read_text(encoding="utf-8"))
    pack = json.loads(paths["pack"].read_text(encoding="utf-8"))

    return {
        "paths": {key: str(path) for key, path in paths.items()},
        "image": {
            "bytes": len(image), "sha256": sha(image),
            "firmware_sha256": sha(boot["firmware_bytes"]),
            "firmware_bytes": len(boot["firmware_bytes"]),
            "kernel_section_sha256": boot["kernel_sha256"],
            "appended_dtb_sha256": sha(boot["dtb"]),
            "appended_dtb_bytes": len(boot["dtb"]),
            "payload_sha256": boot["ramdisk_sha256"],
            "payload_bytes": len(boot["ramdisk"]),
            "artifact_hashes": artifact_hashes,
        },
        "payload": {
            "tree": {
                "files": len(tree["files"]), "directories": len(tree["directories"]),
                "duplicates": len(tree["duplicate_names"]),
            },
            "files_sha256": files_sha,
            "args": args,
            "tokens": tokens,
            "args_bytes_without_nul": len(args.encode("ascii")),
            "args_bytes_with_nul": len(args.encode("ascii")) + 1,
            "toml_logging": toml.get("logging", {}),
            "kernel_blob": kernel_blob,
            "adt": adt,
            "payload_json": payload_json,
            "memory_sha256": {
                "payload": sha(payload_bytes),
                "base_kernel": sha(paths["base_kernel"].read_bytes()),
                "kernel": sha(files["EFI/UniXNU/Payloads/kernel.macho"]),
                "adt": sha(adt),
                "trust": sha(files["EFI/UniXNU/Payloads/kernel.macho.trustcache"]),
                "addon": sha(files["EFI/UniXNU/Payloads/kernel.macho.gpuaddon"]),
                "data": sha(files["EFI/UniXNU/Payloads/scratch-data.img"]),
                "toml": sha(files["EFI/UniXNU/unixnu.toml"]),
            },
        },
        "adt": {
            "parse_complete": adt_end == len(adt),
            "log": {key: u32(log_node, key) for key in ("debug", "sinks", "serial")}
                   if log_node is not None else None,
            "placeholders": placeholders,
            "unique_chip_id": unique_chip.hex(),
            "random_seed_length": len(chosen["props"].get("random-seed", b"")),
        },
        "kernel_features": {
            "cb_hev_hdr": kernel_blob.count(b"CB-HEV hdr"),
            "cb_hev_chunk": kernel_blob.count(b"CB-HEV chunk"),
            "cb_hev_end": kernel_blob.count(b"CB-HEV end"),
            "handoff_property": kernel_blob.count(b"unixnu,rpm-handoff-evidence-v1"),
            "existing_glink_w0_text": kernel_blob.count(b"CB-REBS glink-w0 present=%u valid=%u w0=%08x"),
        },
        "fd": {
            "bytes": fd["bytes"], "sha256": fd["sha256"],
            "module_count": fd["module_count"],
            "module_order_sha256": module_order_digest,
            "module_size_map_sha256": module_size_digest,
            "modules": {
                name: {
                    "guid": guid,
                    "sha256": fd["module_pe_sha256"].get(guid),
                    "bytes": fd["module_pe_bytes"].get(guid),
                }
                for name, guid in (
                    ("DALSys", DALSYS_GUID), ("NpaDxe", NPA_GUID),
                    ("GlinkDxe", GLINK_GUID), ("DxeCore", DXECORE_GUID),
                    ("DarwinBoot", DARWINBOOT_GUID),
                )
            },
            "dxe_wrapper_pattern_count": dxe.count(WRAPPER_PATTERN),
            "darwinboot_handoff_property_count": darwin.count(b"unixnu,rpm-handoff-evidence-v1"),
            "build_log": build_log,
        },
        "boards": {
            "default_logging": default_board.get("logging"),
            "test_logging": test_board.get("logging"),
            "default_cb_rebs_count": default_board["payload"]["kernel_args"].count("cb-rebs=1"),
            "test_cb_rebs_count": test_board["payload"]["kernel_args"].count("cb-rebs=1"),
            "normalized_equal": _normalized_board(default_board) == _normalized_board(test_board),
            "default_placeholder": default_board["adt"]["chosen"]["bytes"].get(
                "unixnu,rpm-handoff-evidence-v1"),
            "test_placeholder": test_board["adt"]["chosen"]["bytes"].get(
                "unixnu,rpm-handoff-evidence-v1"),
        },
        "verify": verify,
        "pack": pack,
    }


def evaluate_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    image = evidence["image"]
    payload = evidence["payload"]
    memory = payload["memory_sha256"]
    payload_json = payload["payload_json"]
    adt = evidence["adt"]
    fd = evidence["fd"]
    modules = fd["modules"]
    build_log = fd["build_log"]
    verify = evidence["verify"]
    pack = evidence["pack"]
    boards = evidence["boards"]
    kernel = evidence["kernel_features"]
    tokens = payload["tokens"]
    args = payload["args"]

    required_tokens = ("cufsroot=1", "offline-scaler-cpu=1", "cb-rebs=1")
    forbidden_present = [
        token for token in tokens
        if token in {
            "cb-usbdiag=1", "cb-rpm-bundle=1", "cb-dbgcal=1",
            "cb-rpm-toc=1", "cb-rpm-desc=1", "w1", "w1=18", "w1=34",
            "cb-tp=1", "cb-ts=1",
        } or token.startswith(("w1=", "cb-bt-", "cb-gpu-"))
    ]
    placeholder_ok = all(
        adt["placeholders"].get(prop) == {
            "length": length, "all_zero": True, "expected_length": length,
        }
        for prop, length in PLACEHOLDER_LENGTHS.items()
    )
    no_payload_file_changed = all(
        memory[key] == expected
        for key, expected in (
            ("kernel", KERNEL_SHA256),
            ("adt", ADT_SHA256),
            ("trust", TRUST_SHA256),
            ("addon", ADDON_SHA256),
            ("data", DATA_SHA256),
            ("toml", TOML_SHA256),
        )
    )
    checks = {
        "boot_sha256_expected": image["sha256"] == IMAGE_SHA256,
        "boot_bytes_expected": image["bytes"] == IMAGE_BYTES,
        "boot_pack_sha_matches": pack.get("image_sha256") == image["sha256"],
        "boot_verify_sha_matches": verify.get("boot_sha256") == image["sha256"],
        "boot_kernel_section_expected": image["kernel_section_sha256"] == KERNEL_SECTION_SHA256,
        "template_sha256_expected": pack.get("template_sha256") == TEMPLATE_SHA256,
        "template_dtb_preserved": (
            image["appended_dtb_sha256"] == APPENDED_DTB_SHA256 and
            image["appended_dtb_bytes"] == APPENDED_DTB_BYTES),
        "firmware_exact": (
            image["firmware_sha256"] == FIRMWARE_SHA256 and
            image["artifact_hashes"]["fd"] == FIRMWARE_SHA256 and
            pack.get("firmware_sha256") == FIRMWARE_SHA256),
        "payload_exact": (
            image["payload_sha256"] == memory["payload"] == PAYLOAD_SHA256 and
            payload_json.get("payload_sha256") == PAYLOAD_SHA256 and
            pack.get("ramdisk_sha256") == PAYLOAD_SHA256),
        "payload_json_base_kernel_exact": (
            memory["base_kernel"] == BASE_KERNEL_SHA256 and
            payload_json.get("kernel_sha256") == BASE_KERNEL_SHA256),
        "payload_json_kernel_exact": (
            memory["kernel"] == KERNEL_SHA256 and
            payload_json.get("payload_kernel_sha256") == KERNEL_SHA256),
        "payload_json_adt_exact": (
            memory["adt"] == ADT_SHA256 == payload_json.get("adt_sha256")),
        "payload_json_trust_exact": (
            memory["trust"] == TRUST_SHA256 == payload_json.get("trust_cache_sha256")),
        "payload_json_addon_exact": (
            memory["addon"] == ADDON_SHA256 == payload_json.get("gpu_addon_sha256")),
        "payload_json_data_exact": (
            memory["data"] == DATA_SHA256 == payload_json.get("data_ramdisk_sha256")),
        "payload_json_toml_exact": (
            memory["toml"] == TOML_SHA256),
        "archived_artifacts_match_embedded": (
            image["artifact_hashes"]["payload"] == memory["payload"] and
            image["artifact_hashes"]["base_kernel"] == memory["base_kernel"] and
            image["artifact_hashes"]["kernel_artifact"] == memory["kernel"] and
            image["artifact_hashes"]["adt_artifact"] == memory["adt"] and
            image["artifact_hashes"]["trust_artifact"] == memory["trust"] and
            image["artifact_hashes"]["addon_artifact"] == memory["addon"] and
            image["artifact_hashes"]["data_artifact"] == memory["data"] and
            image["artifact_hashes"]["toml_artifact"] == memory["toml"]),
        "payload_fat_tree_valid": (
            payload["tree"]["directories"] >= 1 and payload["tree"]["files"] >= 6 and
            payload["tree"]["duplicates"] == 0),
        "verify_sources_match": all(verify.get(key) is True for key in (
            "payload_matches_source", "kernel_matches_source", "adt_matches_source",
            "trust_cache_matches_source", "adt_trust_cache_mapping",
            "trust_cache_valid_for_darwinboot")),
        "args_match_all_manifests": (
            args == payload_json.get("kernel_args") ==
            verify.get("command_lines", [{}])[0].get("line") and
            pack.get("command_lines", [{}])[0].get("line") == args),
        "args_required_once": all(tokens.count(token) == 1 for token in required_tokens),
        "args_no_mixed_diagnostics": not forbidden_present,
        "args_bytes_exact": (
            payload["args_bytes_without_nul"] == 992 and
            payload["args_bytes_with_nul"] == 993 and
            payload["args_bytes_with_nul"] <= 1024),
        "toml_logging_debug": payload["toml_logging"].get("debug") is True,
        "adt_parse_complete": adt["parse_complete"] is True,
        "adt_logging_debug_serial_usb": adt["log"] == {
            "debug": 1, "sinks": 2, "serial": 1,
        },
        "adt_placeholders_all_zero": placeholder_ok,
        "adt_unique_chip_seed": adt["unique_chip_id"] == "efcdab8967452301",
        "fd_module_count_81": fd["module_count"] == 81,
        "fd_module_order_expected": fd["module_order_sha256"] == MODULE_ORDER_SHA256,
        "fd_module_size_map_expected": fd["module_size_map_sha256"] == MODULE_SIZE_MAP_SHA256,
        "fd_dxe_expected": (
            modules["DxeCore"]["sha256"] == DXECORE_SHA256 and
            modules["DxeCore"]["bytes"] == DXECORE_BYTES and
            evidence["paths"]["dxe"] and image["artifact_hashes"]["dxe"] == DXECORE_SHA256),
        "fd_darwinboot_expected": (
            modules["DarwinBoot"]["sha256"] == DARWINBOOT_SHA256 and
            modules["DarwinBoot"]["bytes"] == DARWINBOOT_BYTES),
        "vendor_modules_unchanged": (
            modules["DALSys"]["sha256"] == DALSYS_SHA256 and
            modules["NpaDxe"]["sha256"] == NPA_SHA256 and
            modules["GlinkDxe"]["sha256"] == GLINK_SHA256),
        "dxe_wrapper_once": fd["dxe_wrapper_pattern_count"] == 1,
        "darwinboot_handoff_code_once": fd["darwinboot_handoff_property_count"] == 1,
        "build_log_done_no_errors": build_log.get("done") is True and not build_log.get("errors"),
        "fvmain_budget_exact": build_log.get("fvmain") == {
            "total": 6726976, "used": 6726968, "free": 8,
        },
        "fvmain_compact_has_space": (
            (build_log.get("fvmain_compact") or {}).get("free", 0) > 0 and
            (build_log.get("fvmain_compact") or {}).get("used") == 1313288),
        "kernel_has_cb_hev_hdr_chunk_end": all(kernel[key] >= 1 for key in (
            "cb_hev_hdr", "cb_hev_chunk", "cb_hev_end")),
        "kernel_has_handoff_property": kernel["handoff_property"] >= 1,
        "kernel_keeps_existing_glink_w0_text": kernel["existing_glink_w0_text"] == 1,
        "board_default_logging_unchanged": (
            boards["default_logging"].get("debug") is False and
            boards["default_logging"].get("serial") is False),
        "board_test_logging_debug_serial": (
            boards["test_logging"].get("debug") is True and
            boards["test_logging"].get("serial") is True),
        "board_test_only_cb_rebs_delta": (
            boards["default_cb_rebs_count"] == 0 and
            boards["test_cb_rebs_count"] == 1 and
            boards["normalized_equal"] is True),
        "board_placeholder_256_zero": (
            boards["default_placeholder"] == "00" * 256 and
            boards["test_placeholder"] == "00" * 256),
    }
    return checks


def audit(archive: Path, image_name: str = IMAGE_NAME) -> dict[str, Any]:
    archive = archive.resolve()
    evidence = collect_evidence(archive, image_name)
    checks = evaluate_evidence(evidence)
    failed = [key for key, ok in checks.items() if not ok]
    result = {
        "round": "R2.118",
        "schema": 1,
        "status": "offline_package_verified_pending_single_ram_boot" if not failed else "failed",
        "archive": archive.name,
        "image": {
            **evidence["image"],
            "base_kernel_sha256": evidence["payload"]["memory_sha256"]["base_kernel"],
            "payload_kernel_sha256": evidence["payload"]["memory_sha256"]["kernel"],
            "adt_sha256": evidence["payload"]["memory_sha256"]["adt"],
            "trust_sha256": evidence["payload"]["memory_sha256"]["trust"],
            "addon_sha256": evidence["payload"]["memory_sha256"]["addon"],
            "data_sha256": evidence["payload"]["memory_sha256"]["data"],
            "toml_sha256": evidence["payload"]["memory_sha256"]["toml"],
        },
        "args": {
            "line": evidence["payload"]["args"],
            "tokens": evidence["payload"]["tokens"],
            "bytes_without_nul": evidence["payload"]["args_bytes_without_nul"],
            "bytes_with_nul": evidence["payload"]["args_bytes_with_nul"],
            "limit": 1024,
        },
        "adt_log": evidence["adt"]["log"],
        "placeholders": evidence["adt"]["placeholders"],
        "fd": evidence["fd"],
        "kernel_features": evidence["kernel_features"],
        "boards": evidence["boards"],
        "checks": checks,
        "passed": sum(1 for ok in checks.values() if ok),
        "total": len(checks),
        "failed_checks": failed,
        "scope": (
            "Offline R2.118 package audit only; proves package identity and "
            "the presence/absence of configured diagnostics, not runtime "
            "execution, queued-message completion, clean peer state, FIFO "
            "exclusivity or R3/production permission."
        ),
    }
    with (archive / "r2118-package-audit.json").open(
            "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--image-name", default=IMAGE_NAME)
    args = parser.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({
        "status": result["status"], "passed": result["passed"], "total": result["total"],
        "image": result["image"], "failed_checks": result["failed_checks"],
    }, indent=2, sort_keys=True))
    return 0 if result["status"].startswith("offline_package_verified") else 1


if __name__ == "__main__":
    raise SystemExit(main())
