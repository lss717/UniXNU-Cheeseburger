#!/usr/bin/env python3
"""GPU-A2b.26 offline RPM boot-handoff and firmware-exclusion audit.

The audit separates what the fixed PLT1/XBL/TZ/ABL/UEFI artifacts actually
show from what a same-boot runtime could prove.  It performs no hardware
access, no RPM queue operation and no write.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

REVIEW_BASE_COMMIT = "2d5bf146a0b56d1a5f6fe72c08b12066f5a66f6d"

RPM_MSG_BASE = 0x00778000
RPM_MSG_SIZE = 0x00007000
XBL_RPM_MAP_SIZE = 0x00008000
RPM_REQUESTS = b"rpm_requests\0"
RPM_EDGE = b"rpm\0"

REPO_FILES = (
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B26.h",
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
    "package/UniXNUPkg/Library/UniXNULib/Inject.c",
    "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c",
    "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h",
    "devices/cheeseburger/board.toml",
    "components.toml",
    "scripts/build-cheeseburger-input.py",
    "tests/macos/cheeseburger_gpu_a2b26_core.cpp",
)

A7_REL = Path("img/a7-boot-handoff-20261228/extracted-boot")
UEFI_REL = Path("img/wifi-fpd/MSM8998PKG_UEFI-al.fd")
ANDROID_DMESG_REL = Path("img/android-dmesg-ramoops.txt")
COM_REL = Path(
    "img/ab-runs/gpu-a2b23-handshake-511901b2-20261228-1137/"
    "on-device-20261228-115843/com.txt"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def occurrences(data: bytes, needle: bytes) -> list[int]:
    result: list[int] = []
    start = 0
    while True:
        at = data.find(needle, start)
        if at < 0:
            return result
        result.append(at)
        start = at + 1


def sign_extend(value: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (value ^ mask) - mask


def decode_adrp(word: int, pc: int) -> tuple[int, int] | None:
    if (word & 0x9F000000) != 0x90000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = sign_extend((immhi << 2) | immlo, 21) << 12
    return rd, ((pc & ~0xFFF) + imm) & 0xFFFFFFFFFFFFFFFF


def decode_add_imm(word: int) -> tuple[int, int, int] | None:
    # ADD (immediate), 64-bit, unshifted imm12.
    if (word & 0xFFC00000) != 0x91000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm = (word >> 10) & 0xFFF
    return rd, rn, imm


def elf64_program_headers(data: bytes) -> list[dict[str, int]]:
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1,
            "expected little-endian ELF64")
    machine = struct.unpack_from("<H", data, 18)[0]
    require(machine == 183, f"expected AArch64 ELF, machine={machine}")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    result = []
    for index in range(phnum):
        off = phoff + index * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", data, off))
        result.append({
            "type": p_type, "flags": p_flags, "offset": p_offset,
            "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz,
        })
    return result


def va_of_file_offset(phdrs: list[dict[str, int]], offset: int) -> int | None:
    for ph in phdrs:
        if ph["type"] != 1:
            continue
        if ph["offset"] <= offset < ph["offset"] + ph["filesz"]:
            return ph["vaddr"] + (offset - ph["offset"])
    return None


def find_adrp_add_refs(path: Path, needle: bytes) -> dict[str, Any]:
    data = path.read_bytes()
    phdrs = elf64_program_headers(data)
    offsets = occurrences(data, needle)
    targets: list[int] = []
    for off in offsets:
        va = va_of_file_offset(phdrs, off)
        if va is not None:
            targets.append(va)
    refs: list[dict[str, Any]] = []
    for ph in phdrs:
        if ph["type"] != 1 or (ph["flags"] & 1) == 0:
            continue
        seg = data[ph["offset"]:ph["offset"] + ph["filesz"]]
        words = list(struct.unpack("<%dI" % (len(seg) // 4), seg[: len(seg) // 4 * 4]))
        for idx, word in enumerate(words):
            add = decode_add_imm(word)
            if add is None:
                continue
            _rd, rn, imm = add
            pc = ph["vaddr"] + idx * 4
            for back in range(max(0, idx - 8), idx):
                adrp = decode_adrp(words[back], ph["vaddr"] + back * 4)
                if adrp is None or adrp[0] != rn:
                    continue
                target = adrp[1] + imm
                if target in targets:
                    refs.append({
                        "string_va": target,
                        "string": needle.rstrip(b"\0").decode("ascii"),
                        "adrp_pc": ph["vaddr"] + back * 4,
                        "add_pc": pc,
                    })
                    break
    # Deduplicate while preserving address order.
    unique = {}
    for ref in refs:
        unique[(ref["string_va"], ref["adrp_pc"], ref["add_pc"])] = ref
    return {
        "file": path.name,
        "sha256": sha256_file(path),
        "bytes": len(data),
        "string_file_offsets": offsets,
        "string_vas": targets,
        "code_refs": [unique[k] for k in sorted(unique)],
    }


def scan_bytes(data: bytes, needles: list[bytes]) -> dict[str, Any]:
    return {
        "matches": {
            needle.decode("ascii", errors="replace"): occurrences(data, needle)
            for needle in needles
        },
        "match_counts": {
            needle.decode("ascii", errors="replace"): len(occurrences(data, needle))
            for needle in needles
        },
    }


def inspect_boot_artifacts(project: Path) -> dict[str, Any]:
    a7 = project / A7_REL
    xbl_path = a7 / "xbl.elf"
    tz_path = a7 / "tz.mbn"
    abl_path = a7 / "abl.elf"
    uefi_path = project / UEFI_REL
    xbl_data = xbl_path.read_bytes()
    tz_data = tz_path.read_bytes()
    abl_data = abl_path.read_bytes()
    uefi_data = uefi_path.read_bytes()

    rpm_image = b"RPM Image Loaded, Delta"
    rpm_buffer = b"rpm_buffer_addr"
    rpm_map = b'0x00778000, 0x00008000, "RPM MSG RAM"'
    tz_rpm_requests = find_adrp_add_refs(tz_path, RPM_REQUESTS)
    tz_rpm_edge = find_adrp_add_refs(tz_path, RPM_EDGE)
    single_code_refs = tz_rpm_requests["code_refs"]
    same_code_region = bool(single_code_refs)
    if single_code_refs:
        lo = min(item["add_pc"] for item in tz_rpm_edge["code_refs"] +
                 single_code_refs)
        hi = max(item["add_pc"] for item in tz_rpm_edge["code_refs"] +
                 single_code_refs)
        same_code_region = (hi - lo) <= 0x1000

    return {
        "xbl": {
            "file": str(A7_REL / "xbl.elf"),
            "sha256": sha256_file(xbl_path),
            "bytes": len(xbl_data),
            "rpm_image_loaded_string": occurrences(xbl_data, rpm_image),
            "rpm_buffer_addr_strings": occurrences(xbl_data, rpm_buffer),
            "rpm_msg_ram_map_strings": occurrences(xbl_data, rpm_map),
            "classification": "boot-time RPM firmware load and fixed message-RAM resource plan",
            "does_not_prove": [
                "which AP-side software previously owned the queue",
                "an explicit predecessor release or quiescent barrier",
                "runtime execution of every static string on the current boot",
            ],
        },
        "abl": {
            "file": str(A7_REL / "abl.elf"),
            "sha256": sha256_file(abl_path),
            "bytes": len(abl_data),
            **scan_bytes(abl_data, [b"rpm_requests", b"RPM Image Loaded", b"rpm_buffer_addr"]),
            "classification": "no RPM/GLINK ownership or channel string found",
            "does_not_prove": "absence of binary code using another encoding or indirect path",
        },
        "tz": {
            "file": str(A7_REL / "tz.mbn"),
            "sha256": sha256_file(tz_path),
            "bytes": len(tz_data),
            "rpm_requests": tz_rpm_requests,
            "rpm_edge": tz_rpm_edge,
            "same_code_region": same_code_region,
            "classification": "secure-world code contains rpm + rpm_requests references",
            "possible_secure_world_rpm_client": same_code_region and bool(single_code_refs),
            "does_not_prove": "runtime execution or that the path is quiescent on this boot",
        },
        "vendor_uefi": {
            "file": str(UEFI_REL),
            "sha256": sha256_file(uefi_path),
            "bytes": len(uefi_data),
            **scan_bytes(uefi_data, [b"rpm_requests", b"RPM MSG RAM", b"RPM Image Loaded"]),
            "classification": "ASCII screen only; compressed/opaque content is not ownership proof",
            "does_not_prove": "absence of RPM access in vendor DXE drivers",
        },
    }


def inspect_uefi_capture_sources(root: Path) -> dict[str, Any]:
    inject = (root / "package/UniXNUPkg/Library/UniXNULib/Inject.c").read_text(
        encoding="utf-8")
    darwin = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").read_text(
        encoding="utf-8")
    rpmo = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h").read_text(
        encoding="utf-8")
    board = (root / "devices/cheeseburger/board.toml").read_text(encoding="utf-8")
    core = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h").read_text(
        encoding="utf-8")
    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    runtime = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B26.h").read_text(
        encoding="utf-8")
    placeholder = '"unixnu,rpm-boot-observation-v1" = "' + ('0' * 368) + '"'
    return {
        # The A2b.26 app-side capture was on the wrong path: loader=firmware
        # leaves Entry->Dtb NULL, and DarwinBoot rejects Request->DeviceTree != NULL.
        "inject_capture_removed": all(token not in inject for token in (
            "CaptureRpmBootObservation", "unixnu,rpm-boot-observation-v1",
            "UNIXNU_RPM_OBS_PROP",
        )),
        "darwinboot_capture_present": all(token in darwin for token in (
            "WriteRpmObservation", "RPM_OBSERVATION_PROPERTY",
            "RpmObservationGate (CommandLine)", "ExitBootServices",
            "RpmObservationOffset", "ReadFile", ".adt",
        )),
        "darwinboot_gate_tokens": all(token in rpmo for token in (
            "cb-gpu-a2b26=1", "w1=0", "Forbidden", "cb-gpu-a2b24",
            "RPM_OBSERVATION_TARGET_SIZE      0x00007000ULL",
            "RPM_OBSERVATION_SIZE             184u",
        )),
        "board_placeholder_present": placeholder in board,
        "xnu_parser_present": all(token in core for token in (
            "parseObservation", "assessHandoff", "kRpmMessageRamBase",
            "kRpmMessageRamSize", "kRpmTocOffset", "kRpmTxDescOffset",
            "kRpmRxDescOffset", "firmware_global_exclusion_proven",
        )),
        "xnu_parser_has_no_hardware_access": all(token not in core for token in (
            "IODeviceMemory", "readMmio", "writeMmio", "RpmTransport",
            "submit(", "pollOne(",
        )),
        "native_gate_present": all(token in native for token in (
            "gA2b26ProbePresent", "cb-gpu-a2b26", "runGpuA2B26Once",
            "kPredecessorHandoffProven = false",
            "kFirmwareGlobalExclusionProven = false",
        )),
        "runtime_never_promotes_gates": all(token in runtime for token in (
            "predecessor_release_observed = false",
            "predecessor_quiescent_observed = false",
            "firmware_enumeration_complete = false",
            "single_owner_grant_observed = false",
            "same_fifo_layout_observed = false",
            "FirmwareClientState::Unknown",
        )),
    }

def inspect_xnu_sources(root: Path) -> dict[str, Any]:
    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    return {
        "local_owner_claim_present": all(token in native for token in (
            "gA2b24ProbePresent", "W1RpmAccessScope", "w1RpmOwnerSession",
            "claimExclusiveAccess", "w1RpmA2b24HandshakeOnce",
        )),
        "predecessor_gate_constant_false": "constexpr bool kPredecessorHandoffProven = false;" in native,
        "firmware_global_gate_constant_false": "constexpr bool kFirmwareGlobalExclusionProven = false;" in native,
        "scope": "XNU-local W1/RPM entry exclusion only; not firmware or global proof",
    }


def inspect_historical_logs(project: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    dmesg_path = project / ANDROID_DMESG_REL
    if dmesg_path.is_file():
        text = dmesg_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        result["android_dmesg"] = {
            "file": str(ANDROID_DMESG_REL),
            "sha256": sha256_file(dmesg_path),
            "apss_rpm_glink_lines": [line for line in lines if "APSS-RPM communication over GLINK" in line],
            "rpm_requests_lines": [line for line in lines if "rpm_requests" in line],
            "same_boot": False,
            "classification": "historical Android boot only",
        }
    com_path = project / COM_REL
    if com_path.is_file():
        text = com_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        result["a2b23_handshake"] = {
            "file": str(COM_REL),
            "sha256": sha256_file(com_path),
            "cb_rp_lines": sum(1 for line in lines if "CB-RP " in line),
            "cb_rg_lines": sum(1 for line in lines if "CB-RG " in line),
            "cb_wv_lines": sum(1 for line in lines if "CB-WV " in line),
            "cb_wu_lines": sum(1 for line in lines if "CB-WU " in line),
            "peer_ack_observed": "peerVerAck=1" in text and "peerOpenAck=1" in text,
            "same_boot": False,
            "classification": "real prior A2b.23 handshake; VERSION/OPEN peer activity only",
            "does_not_prove": "predecessor release or global exclusion",
        }
    return result


def verify_repo_sources(root: Path) -> dict[str, str]:
    hashes = {}
    for rel in REPO_FILES:
        path = root / rel
        require(path.is_file(), f"missing repo source: {rel}")
        hashes[rel] = sha256_repo_file(path)
    return hashes


def build_report(root: Path, project: Path | None = None) -> dict[str, Any]:
    project = project or root.parent
    repo_hashes = verify_repo_sources(root)
    artifacts = inspect_boot_artifacts(project)
    capture_sources = inspect_uefi_capture_sources(root)
    xnu = inspect_xnu_sources(root)
    logs = inspect_historical_logs(project)
    require(artifacts["xbl"]["rpm_image_loaded_string"], "XBL RPM image string missing")
    require(artifacts["xbl"]["rpm_msg_ram_map_strings"], "XBL RPM message map missing")
    require(artifacts["tz"]["rpm_requests"]["code_refs"],
            "TZ rpm_requests code reference missing")
    require(artifacts["tz"]["rpm_edge"]["code_refs"],
            "TZ rpm edge code reference missing")
    require(capture_sources["darwinboot_capture_present"],
            "DarwinBoot handoff memory-map capture missing")
    require(capture_sources["inject_capture_removed"],
            "dead UniXNU DTB capture path is still present")
    require(capture_sources["xnu_parser_present"],
            "XNU observation parser missing")

    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b26-rpm-handoff-audit",
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-audit-and-capture-core; runtime gates remain closed",
        "hardware_access": False,
        "runtime_write_permit": False,
        "repo_files": repo_hashes,
        "boot_artifacts": artifacts,
        "capture_sources": capture_sources,
        "xnu": xnu,
        "historical_logs": logs,
        "gates": {
            "predecessor_handoff_proven": False,
            "firmware_global_exclusion_proven": False,
            "xnu_single_owner_claim_ready": True,
            "reasons": [
                "XBL statically reserves RPM MSG RAM 0x778000+0x8000; PVT1 active msgram is 0x778000+0x7000 (TOC 0x6f00), but no predecessor release/quiescence record exists",
                "UEFI source contains no RPM queue access, but vendor DXE absence is not proven by ASCII strings",
                "TZ contains references to rpm and rpm_requests, but that does not prove the same AP-side FIFO (tx 0x200/rx 0x900, sizes 0x6f8) is shared; the index-writer state remains unresolved",
                "A2b.23 peer ACKs and historical Android GLINK probe are real but not same-boot ownership or handoff evidence",
                "the XNU W1 access scope is local to this branch and does not establish firmware-global exclusion",
            ],
        },
        "earliest_observable": [
            "XBL early boot: RPM Image Loaded and RPM MSG RAM resource-map strings are static firmware evidence, not owner records",
            "DarwinBoot immediately before ExitBootServices: WriteRpmObservation records same-boot descriptors covering active msgram 0x778000+0x7000 in the final .adt (184-byte property)",
            "XNU after handoff: the ADT property can be replayed offline, but it remains descriptive and never opens either gate",
            "First live RPM ring touch is too late and cannot prove that no predecessor or secure-world client used the queue",
        ],
        "minimal_validation_plan": [
            "only if a later index-owner experiment is authorized, build with the ADT placeholder and run cb-gpu-a2b26=1 w1=0; expect DarwinBoot to fill the final ADT and XNU CB-GA2B26 replay",
            "require descriptor coverage of 0x778000+0x7000, no overflow, exact target base/size, and no same-pair index-writer proof; otherwise stop",
            "separately obtain an explicit predecessor release/quiescence record for predecessor_handoff_proven",
            "separately enumerate TZ and other firmware clients and obtain a protocol-level single-owner grant for firmware_global_exclusion_proven",
            "do not convert memory-map coverage, an empty queue, historical ACKs or w1=0 into either proof",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--project", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    project = args.project.resolve() if args.project else root.parent
    report = build_report(root, project)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        print(encoded, end="")
    print("PASS: GPU-A2b.26 RPM handoff audit; both global gates remain closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
