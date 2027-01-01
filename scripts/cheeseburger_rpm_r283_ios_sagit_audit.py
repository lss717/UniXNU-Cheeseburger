#!/usr/bin/env python3
"""R2.83 offline audit of MC-XiaoXiao/ios_sagit at the pinned commit.

The audit reads only a local checkout, locally retained EDK2 binaries, and the
already-built OnePlus 5 A-main FD.  It never opens a device, maps a register,
writes firmware, or invokes RPM/SCM/SSR.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r275_audit as r275  # noqa: E402

SAGIT_COMMIT = "f27abb29c3da42dd4a749b94c2b79b24ab338aa6"
EDK2_REPO_COMMIT = "ace27110b9b9b6c591387d50cf748ec646402b4a"
EDK2_SUBMODULE_COMMIT = "e7aac7fc137e247edad22f7ee53b9a1fba227397"
SIMPLE_INIT_COMMIT = "29e062805776db5ab7a61d07ef040d43aed71161"

GLINK_SHA = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
NPA_SHA = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
USBCONFIG_SHA = "c81450d139adbb7bc1744a2dc21388e35dac7876913224d04b1c298c4f386d6f"
MAIN_R281_FD_SHA = "9c1559b7332bc3ac914244ed4a6a683a1641a5af46137c4a75a79c78abbef438"

DEFAULT_SAGIT = (WORKSPACE / "img/ab-runs/r283-ios-sagit-audit-20270101/ios_sagit")
DEFAULT_BINARIES = (WORKSPACE / "img/ab-runs/r283-ios-sagit-audit-20270101/edk2-binaries")
DEFAULT_MAIN_FD = (WORKSPACE / "img/ab-runs/r281-daif-fix-20270101/artifacts/MSM8998PKG_UEFI.fd")
DEFAULT_OUTPUT = (WORKSPACE / "img/ab-runs/r283-ios-sagit-audit-20270101/r283-ios-sagit-audit.json")

SOURCE_FILES = [
    "tools/project/build/bridge.py",
    "boards/xiaomi/sagit/board.toml",
    "boards/xiaomi/sagit/edk2.json",
    "boot/bridge/firmware/firmware_rpm.h",
    "boot/bridge/firmware/firmware_rpm_cold.h",
    "boot/bridge/handoff/usb_rpm.cpp",
    "boot/bridge/handoff/usb_firmware_stop.h",
    "boot/bridge/handoff/usb_firmware_stop.cpp",
    "boot/bridge/handoff/gpu_handoff.cpp",
    "boot/bridge/entry/uefi.c",
    "drivers/power/QcomRPM/QcomRPM.cpp",
    "drivers/power/QcomRPM/RPMTransport.h",
    "drivers/power/QcomRPM/RPMResourceHandoff.h",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_info(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"path": str(path), "present": False}
    data = path.read_bytes()
    return {"path": str(path), "present": True, "bytes": len(data),
            "sha256": sha256_bytes(data)}


def find_line(text: str, needle: str) -> int | None:
    pos = text.find(needle)
    if pos < 0:
        return None
    return text.count("\n", 0, pos) + 1


def source_ref(root: Path, relative: str, lines_text: str, needle: str) -> dict[str, Any]:
    return {"file": relative, "line": find_line(lines_text, needle), "snippet": needle}


def run_git(root: Path, *args: str) -> str:
    cp = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                        text=True, timeout=30)
    if cp.returncode != 0:
        raise RuntimeError(cp.stderr.strip() or cp.stdout.strip())
    return cp.stdout.strip()


def audit(sagit: Path, binaries: Path, main_fd: Path) -> dict[str, Any]:
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {}
    source_text: dict[str, str] = {}
    source_files = {relative: file_info(sagit / relative) for relative in SOURCE_FILES}
    for relative in SOURCE_FILES:
        path = sagit / relative
        if path.is_file():
            source_text[relative] = path.read_text(encoding="utf-8", errors="replace")

    checks["sagit_checkout_present"] = all(info["present"] for info in source_files.values())
    if checks["sagit_checkout_present"]:
        checks["sagit_head_matches"] = run_git(sagit, "rev-parse", "HEAD") == SAGIT_COMMIT
        checks["sagit_worktree_clean"] = run_git(sagit, "status", "--porcelain") == ""
    else:
        checks["sagit_head_matches"] = False
        checks["sagit_worktree_clean"] = False
    evidence["sagit_commit"] = SAGIT_COMMIT
    evidence["source_files"] = source_files

    edk2_manifest = {}
    edk2_path = sagit / "boards/xiaomi/sagit/edk2.json"
    if edk2_path.is_file():
        edk2_manifest = json.loads(edk2_path.read_text(encoding="utf-8"))
    repos = {item.get("path"): item for item in edk2_manifest.get("repositories", [])}
    checks["edk2_repo_commit_matches"] = repos.get("boot/edk2-msm8998", {}).get("commit") == EDK2_REPO_COMMIT
    checks["edk2_submodule_commit_matches"] = repos.get("boot/edk2-msm8998/Common/edk2", {}).get("commit") == EDK2_SUBMODULE_COMMIT
    checks["simple_init_commit_matches"] = repos.get("boot/edk2-msm8998/GPLDrivers/Library/simple-init", {}).get("commit") == SIMPLE_INIT_COMMIT
    # Some manifests spell this repository with a trailing '/'; accept only an exact fixed commit.

    bin_info = {}
    for name, expected in (("GlinkDxe.efi", GLINK_SHA),
                           ("NpaDxe.efi", NPA_SHA),
                           ("UsbConfigDxe.efi", USBCONFIG_SHA)):
        info = file_info(binaries / name)
        bin_info[name] = info
        checks[f"binary_{name}_sha_matches"] = info.get("sha256") == expected
    evidence["binaries"] = bin_info

    def require(name: str, relative: str, needle: str) -> None:
        text = source_text.get(relative, "")
        present = needle in text
        checks[name] = checks.get(name, True) and present
        if name not in evidence:
            evidence[name] = source_ref(sagit, relative, text, needle)

    require("bridge_v2_requires_existing_live_handoff",
            "tools/project/build/bridge.py",
            "if rpm.get('qcom,rpm-handoff-version') != struct.pack('>I',2) or len(rpm.get('qcom,rpm-transport-handoff',b''))!=48:")
    require("bridge_v3_rejects_live_handoff",
            "tools/project/build/bridge.py",
            "if 'qcom,rpm-transport-handoff' in rpm:")
    require("bridge_v3_sets_version_3",
            "tools/project/build/bridge.py",
            "rpm['qcom,rpm-handoff-version'] = struct.pack('>I',3)")
    require("bridge_writes_40_byte_cold_record",
            "tools/project/build/bridge.py",
            "rpm['qcom,rpm-transport-cold-handoff'] = bytes(40)")
    require("bridge_reports_unverified",
            "tools/project/build/bridge.py",
            "'hardware_verified':False")
    require("bridge_usb_profile_enables_cold_handoff",
            "tools/project/build/bridge.py",
            "args.usb_rpm_cold_handoff = args.usb_rpm_cold_handoff or args.usb_hardware_stop")
    require("bridge_cold_requires_gpu_cold_when_gpu_present",
            "tools/project/build/bridge.py",
            "if args.usb_rpm_cold_handoff and args.gpu_handoff_profile and not args.gpu_cold_start:")
    require("bridge_checks_qcomrpm_min_version_1_5",
            "tools/project/build/bridge.py",
            "< (1,5,0):")
    require("sagit_desktop_enables_gpu_cold_start",
            "boards/xiaomi/sagit/board.toml",
            "--gpu-cold-start")
    require("sagit_desktop_enables_usb_resource_profile",
            "boards/xiaomi/sagit/board.toml",
            "--usb-resource-profile")
    require("qcomrpm_v2_adopt",
            "drivers/power/QcomRPM/QcomRPM.cpp",
            "if(fTransport.adopt(hardwareIO(),0x7000,handoff)!=QcomPower::OK)return reject();")
    require("qcomrpm_v2_sets_adopted_property",
            "drivers/power/QcomRPM/QcomRPM.cpp",
            'setProperty("BootTransportAdopted",true);')
    require("qcomrpm_v3_initialize_cold",
            "drivers/power/QcomRPM/QcomRPM.cpp",
            "if(fTransport.initializeCold(hardwareIO(),0x7000,coldState)!=QcomPower::OK)return reject();")
    require("qcomrpm_v3_sets_cold_property",
            "drivers/power/QcomRPM/QcomRPM.cpp",
            'setProperty("BootTransportColdInitialized",true);')
    require("transport_cold_input_preserves_versions",
            "drivers/power/QcomRPM/RPMTransport.h",
            "bool coldInput(uint32_t head) const")
    require("transport_initialize_cold_no_reset",
            "drivers/power/QcomRPM/RPMTransport.h",
            "return send(0,1,0); // fresh handshake; no cursor reset and no inferred ACK")
    require("transport_adopt_accepts_remote_head_advance",
            "drivers/power/QcomRPM/RPMTransport.h",
            "// Remote RX head may advance after publication. Local cursors and the")
    require("transport_stale_reply_notready",
            "drivers/power/QcomRPM/RPMTransport.h",
            "if (id != expectedID || !expectedID) return NotReady; // stale ACK never completes a new vote.")
    require("gpu_uses_cold_record_for_boot_rpm",
            "boot/bridge/handoff/gpu_handoff.cpp",
            "QcomPower::RPMTransportCold h{};memcpy(&h,cold,sizeof(h));status=bootRPM.initializeCold(access,0x7000,h);")
    require("gpu_publishes_live_channel_handoff",
            "boot/bridge/handoff/gpu_handoff.cpp",
            "if(!rpm || !s.unchanged() || s.bootRPM.handoff(channel)!=QcomPower::OK)return -12;")
    require("gpu_marks_channel_yielded",
            "boot/bridge/handoff/gpu_handoff.cpp",
            "s.channelYielded=true;memcpy(rpm,&channel,sizeof(channel));")
    require("usb_rpm_finish_checks_npa_then_cold",
            "boot/bridge/handoff/usb_rpm.cpp",
            "if(!requests.finish())return -1;")
    require("usb_rpm_finish_checks_cold",
            "boot/bridge/handoff/usb_rpm.cpp",
            "if(!cold.finish(stop))return -2;")
    require("uefi_rpm_finish_before_gpu_takeover",
            "boot/bridge/entry/uefi.c",
            "gpu_status = bridge_gpu_takeover(tree, arena, ARENA_SIZE);")
    require("npa_capture_requires_revision_10002",
            "boot/bridge/firmware/firmware_rpm.h",
            "if (pair(candidate)!=0x10002) continue;")
    require("npa_capture_finish_readback_unchanged",
            "boot/bridge/firmware/firmware_rpm.h",
            "if (!ready || !destination || !unchanged() || !equal(destination,&result,sizeof(result)))")
    require("glink_cold_finish_requires_stop_and_zero_indices",
            "boot/bridge/firmware/firmware_rpm_cold.h",
            "if(!prepared || !stop.valid() || !immutable() || !tocUnchanged() || IO::read(record.txOffset) || IO::read(record.txOffset+4) ||")
    require("glink_cold_finish_never_clears",
            "boot/bridge/firmware/firmware_rpm_cold.h",
            "record.flags=QcomPower::RPMTransportCold::Required;")

    # Check ordering within uefi.c rather than relying on the snippet alone.
    uefi_text = source_text.get("boot/bridge/entry/uefi.c", "")
    finish_pos = uefi_text.find("if (bridge_usb_rpm_finish())")
    takeover_pos = uefi_text.find("gpu_status = bridge_gpu_takeover")
    checks["uefi_rpm_finish_ordered_before_gpu_takeover"] = (
        0 <= finish_pos < takeover_pos)

    # Source identity of the two pins in bridge.py.
    bridge_text = source_text.get("tools/project/build/bridge.py", "")
    checks["bridge_pack_glink_sha_matches"] = GLINK_SHA in bridge_text
    checks["bridge_pack_npa_sha_matches"] = NPA_SHA in bridge_text
    checks["bridge_pack_usbconfig_sha_matches"] = USBCONFIG_SHA in bridge_text

    # Runtime evidence is deliberately separate from source/build evidence.
    readme_text = (sagit / "README.md").read_text(encoding="utf-8", errors="replace") if (sagit / "README.md").is_file() else ""
    evidence["runtime_status"] = {
        "readme_claims_device_boots_to_springboard": "SpringBoard home screen" in readme_text,
        "readme_lists_wifi_unavailable": "| Wi-Fi | Unavailable |" in readme_text,
        "readme_lists_cellular_unavailable": "| Cellular | Unavailable |" in readme_text,
        "readme_lists_power_partial": "| Power management | Partial |" in readme_text,
        "repository_contains_built_boot_image_or_runtime_rpm_log": False,
        "note": "No repository artifact provides a per-boot RPM/MBA/GLINK channel-adoption trace or proves QcomRPM::BootTransportAdopted/Initialized on hardware.",
    }

    # Verify the local OnePlus 5 A-main FD carries the same exact PE images.
    fd_info = file_info(main_fd)
    evidence["main_r281_fd"] = fd_info
    checks["main_r281_fd_sha_matches"] = fd_info.get("sha256") == MAIN_R281_FD_SHA
    if fd_info.get("present"):
        parsed = r275.parse_fd(main_fd)
        parsed.pop("module_pe_objects", None)
        pe_hashes = parsed.get("module_pe_sha256", {})
        glink_guid = r244.TARGETS["GlinkDxe"]["guid_hex"]
        npa_guid = r244.TARGETS["NpaDxe"]["guid_hex"]
        usb_guid = next((guid for guid, value in pe_hashes.items()
                         if value == USBCONFIG_SHA), None)
        evidence["main_fd"] = {
            "module_count": parsed.get("module_count"),
            "glink_guid": glink_guid,
            "glink_pe_sha256": pe_hashes.get(glink_guid),
            "npa_guid": npa_guid,
            "npa_pe_sha256": pe_hashes.get(npa_guid),
            "usbconfig_guid": usb_guid,
            "usbconfig_pe_sha256": pe_hashes.get(usb_guid) if usb_guid else None,
        }
        checks["main_fd_has_81_modules"] = parsed.get("module_count") == 81
        checks["main_fd_glink_pe_matches_sagit_binary"] = pe_hashes.get(glink_guid) == GLINK_SHA
        checks["main_fd_npa_pe_matches_sagit_binary"] = pe_hashes.get(npa_guid) == NPA_SHA
        checks["main_fd_usbconfig_pe_matches_sagit_binary"] = pe_hashes.get(usb_guid) == USBCONFIG_SHA

    # Static comparison with the local main tree.  Absence is evidence of a
    # missing handoff producer in this repository, not proof about device runtime.
    main_sources = {}
    for relative in ("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
                     "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h",
                     "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h",
                     "drivers/CheeseburgerInput/CheeseburgerRpmHandoffReadOnlyCore.h"):
        path = ROOT / relative
        main_sources[relative] = file_info(path)
    main_text_all = "\n".join(
        (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        for relative in ("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
                         "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h",
                         "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h")
    )
    evidence["main_static_comparison"] = {
        "sources": main_sources,
        "has_rpm_handoff_version_property": "qcom,rpm-handoff-version" in main_text_all,
        "has_rpm_transport_handoff_property": "qcom,rpm-transport-handoff" in main_text_all,
        "has_rpm_transport_cold_property": "qcom,rpm-transport-cold-handoff" in main_text_all,
        "has_initialize_cold": "initializeCold" in main_text_all,
        "has_bridge_usb_rpm_finish": "bridge_usb_rpm_finish" in main_text_all,
        "has_readonly_handoff_core": (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmHandoffReadOnlyCore.h").is_file(),
        "note": "The new read-only core is host-only and is not wired to Native or production admission.",
    }
    # These are intentionally recorded expectations, not hidden assertions.
    checks["main_lacks_v2_v3_dts_handoff_producer"] = not any((
        evidence["main_static_comparison"]["has_rpm_handoff_version_property"],
        evidence["main_static_comparison"]["has_rpm_transport_cold_property"],
        evidence["main_static_comparison"]["has_initialize_cold"],
        evidence["main_static_comparison"]["has_bridge_usb_rpm_finish"],
    ))
    checks["main_has_readonly_handoff_core"] = evidence["main_static_comparison"]["has_readonly_handoff_core"]

    report = {
        "scope": "R2.83/R2.84/R2.85/R2.86 ios_sagit RPM handoff audit and local read-only comparison",
        "checks": checks,
        "ok": all(checks.values()),
        "evidence": evidence,
        "conclusions": {
            "sagit_default_desktop_path": "bridge.py sees --gpu-cold-start plus --usb-resource-profile, so configure_usb_rpm_cold uses the bridge-consumer version 2 path: the bridge itself performs initializeCold from the 40-byte cold record, later publishes the 48-byte live channel record only after GPU resource completion, and XNU QcomRPM adopts it.",
            "version_3_path": "USB-only/no-GPU-cold-start path sets qcom,rpm-handoff-version=3 and installs the 40-byte cold record; XNU QcomRPM calls initializeCold and sets BootTransportColdInitialized. It is not the default sagit desktop path.",
            "firmware_stop_evidence": "The 40-byte cold record is produced only after NPA request capture stability, USB software producer stop, pinned GlinkDxe identity/TOC checks, and a zero four-index local snapshot. That is a local boot-owner fence, not proof of peer cleanup or global exclusivity.",
            "runtime_evidence": "The checkout provides source/build hooks and reports hardware_verified=false; it does not contain a captured same-boot RPM adoption trace or independent hardware proof. This audit does not call the route hardware-verified on OnePlus 5.",
            "remote_cleanup_and_exclusivity": "Even a valid cold/live record and four zero indices do not prove remote cleanup, AP FIFO exclusivity, or absence of another writer.",
            "read_only_verifier": "R2.85 adds CheeseburgerRpmHandoffReadOnlyCore.h: it validates the 40/48-byte ABI against PVT1, reads stable indices only, never writes/resets, accepts only up to 256 bytes of initial VERSION/VERSION_ACK frames in cold mode, and reports remote_cleanup_proven=false and exclusive_proven=false unconditionally.",
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sagit", type=Path, default=DEFAULT_SAGIT)
    parser.add_argument("--binaries", type=Path, default=DEFAULT_BINARIES)
    parser.add_argument("--main-fd", type=Path, default=DEFAULT_MAIN_FD)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    report = audit(args.sagit, args.binaries, args.main_fd)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": report["ok"],
        "checks": len(report["checks"]),
        "failed": sorted(k for k, v in report["checks"].items() if not v),
        "output": str(args.output),
    }, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
