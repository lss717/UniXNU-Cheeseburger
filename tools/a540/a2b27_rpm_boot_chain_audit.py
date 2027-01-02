#!/usr/bin/env python3
"""GPU-A2b.27 audit of the RPM observation delivery chain and ring ownership.

This audit is offline only.  It verifies that the cheeseburger firmware-loader
path actually consumes the payload .adt, that the new observation lives at
the DarwinBoot final-before-ExitBootServices handoff, and that its target is
the active PVT1 msgram 0x778000+0x7000 rather than XBL's 0x8000 reservation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import tomllib
import zlib
from pathlib import Path
from typing import Any

REVIEW_BASE_COMMIT = "ee8d71d5baa12b5301a2b69b34817bb1511051a2"

REPO_FILES = (
    "devices/cheeseburger/board.toml",
    "scripts/unixnu/payload.py",
    "package/UniXNUPkg/Library/UniXNULib/Inject.c",
    "package/UniXNUPkg/Library/UniXNULib/Boot.c",
    "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c",
    "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B26.h",
    "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h",
    "drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h",
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
)

VENDOR_DTB_REL = Path("img/vendor-kernel.dtb")
A2B23_REL = Path("img/ab-runs/gpu-a2b23-handshake-511901b2-20261228-1137")
A2B23_COM_REL = A2B23_REL / "on-device-20261228-115843/com.txt"
LINEAGE_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
)

LINEAGE_GLINK = "drivers/soc/qcom/glink_smem_native_xprt.c"
LINEAGE_FACTS = (
    (48, "#define RPM_TOC_ID 0x67727430"),
    (49, "#define RPM_TX_FIFO_ID 0x61703272"),
    (50, "#define RPM_RX_FIFO_ID 0x72326170"),
    (51, "#define RPM_TOC_SIZE 256"),
    (52, "#define RPM_MAX_TOC_ENTRIES 20"),
    (473, "einfo->rx_ch_desc->read_index = read_index;"),
    (552, "einfo->tx_ch_desc->write_index = write_index;"),
    (593, "einfo->tx_ch_desc->write_index = write_index;"),
    (2644, "memcpy32_fromio(toc, msgram + resource_size(msgram_r) - RPM_TOC_SIZE,"),
    (2668, "einfo->tx_ch_desc = msgram + *tocp;"),
    (2669, "einfo->tx_fifo = einfo->tx_ch_desc + 1;"),
    (2677, "einfo->tx_fifo_size = *tocp;"),
    (2701, "einfo->rx_ch_desc = msgram + *tocp;"),
    (2702, "einfo->rx_fifo = einfo->rx_ch_desc + 1;"),
    (2710, "einfo->rx_fifo_size = *tocp;"),
    (2726, "einfo->tx_ch_desc->write_index = 0;"),
    (2727, "einfo->rx_ch_desc->read_index = 0;"),
)

EXPECTED_PROPERTY = "unixnu,rpm-boot-observation-v1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_repo_sources(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel in REPO_FILES:
        path = root / rel
        require(path.is_file(), f"missing A2b.27 source: {rel}")
        hashes[rel] = sha256_repo_file(path)
    return hashes


def inspect_boot_chain(root: Path) -> dict[str, Any]:
    board = tomllib.loads((root / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))
    payload = board.get("payload", {})
    inject = (root / "package/UniXNUPkg/Library/UniXNULib/Inject.c").read_text(encoding="utf-8")
    boot = (root / "package/UniXNUPkg/Library/UniXNULib/Boot.c").read_text(encoding="utf-8")
    darwin = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").read_text(encoding="utf-8")
    payload_py = (root / "scripts/unixnu/payload.py").read_text(encoding="utf-8")
    rpmo = (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h").read_text(encoding="utf-8")

    require(payload.get("loader") == "firmware", "cheeseburger loader is not firmware")
    require("dtb" not in payload, "cheeseburger payload unexpectedly has an entry DTB")
    require("if (Entry->Dtb == NULL) {\n    return EFI_SUCCESS;\n  }" in inject,
            "UniXNUPrepareDeviceTree early-return contract changed")
    require("Request.DeviceTree     = Fdt;" in boot,
            "UniXNU loader no longer passes Fdt as Request.DeviceTree")
    require("Request->DeviceTree != NULL" in darwin,
            "DarwinBoot no longer explicitly rejects a loader-supplied FDT")
    require('StrCatS (TreePath, Length / sizeof (CHAR16) + 11, L".adt");' in darwin,
            "DarwinBoot no longer derives the .adt path from the kernel path")
    require('ReadFile (Root, TreePath, SIZE_16MB, &Tree, &TreeSize)' in darwin,
            "DarwinBoot no longer reads the payload .adt")
    require("loader = '' if spec.get('loader', 'firmware') == 'firmware' else" in payload_py,
            "payload generator no longer specializes loader=firmware")

    exit_pos = darwin.rindex("Status = gBS->ExitBootServices (mImage, Key);")
    loop_pos = darwin.rfind("for (Attempt = 0; Attempt < 3; Attempt++) {", 0, exit_pos)
    getmap_pos = darwin.rfind("Status = gBS->GetMemoryMap (&MapSize, Map, &Key, &Stride, &Version);",
                              loop_pos, exit_pos)
    capture_pos = darwin.index("WriteRpmObservation (RpmObservationRecord, Map, MapSize, Stride, Version);",
                               getmap_pos, exit_pos)
    copy_pos = darwin.index("CopyMem ((UINT8 *)(UINTN)(TreeAddress + RpmObservationOffset),",
                            exit_pos)
    gate_pos = darwin.index("RpmObservation = (BOOLEAN)RpmObservationGate (CommandLine);")
    critical = darwin[getmap_pos:exit_pos]
    require(0 <= getmap_pos < capture_pos < exit_pos and copy_pos > exit_pos,
            "DarwinBoot staged capture is not between final map and successful ExitBootServices")
    require(gate_pos < capture_pos and "if (RpmObservation)" in critical,
            "DarwinBoot capture is not guarded by the explicit experiment gate")
    require("RpmObservationRecord" in critical and
            "gRT->GetTime" not in critical and "Print (" not in critical,
            "DarwinBoot critical capture region is not a staged pure computation")
    require("if (RpmObservation)" in darwin and "RpmObservationOffset != MAX_UINTN" in darwin,
            "DarwinBoot placeholder guard missing")
    require(darwin.count("RpmObservation = (BOOLEAN)RpmObservationGate (CommandLine);") == 1 and
            "RpmObservation = FALSE;" not in darwin[gate_pos:exit_pos],
            "RpmObservation gate is overwritten after command-line evaluation")
    require("RPM_OBSERVATION_PROPERTY" in darwin and "RpmObservationGate" in rpmo and
            "cb-gpu-a2b26=1" in rpmo and "w1=0" in rpmo,
            "RPM observation header gate/contract missing")
    require("CaptureRpmBootObservation" not in inject and
            "unixnu,rpm-boot-observation-v1" not in inject,
            "dead UniXNU application-side RPM capture still present")
    chosen_bytes = board.get("adt", {}).get("chosen", {}).get("bytes", {})
    placeholder_hex = chosen_bytes.get(EXPECTED_PROPERTY)
    require(isinstance(placeholder_hex, str),
            "board.toml is missing the ADT observation placeholder")
    placeholder_value = bytes.fromhex(placeholder_hex)
    require(len(placeholder_value) == 184 and not any(placeholder_value),
            "ADT observation placeholder is not 184 zero bytes")

    return {
        "guest_loader": payload.get("loader"),
        "payload_has_entry_dtb": "dtb" in payload,
        "unixnu_prepare_device_tree_early_return": True,
        "unixnu_app_capture_absent": True,
        "loader_request_device_tree": "Fdt",
        "darwinboot_rejects_request_device_tree": True,
        "darwinboot_reads_payload_adt": True,
        "payload_generator_emits_darwinboot_driver_only_when_not_firmware": True,
        "capture_point": "DarwinBoot final GetMemoryMap immediately before ExitBootServices",
        "capture_guarded_by": "cb-gpu-a2b26=1 && w1=0 && no sibling probe",
        "board_placeholder_bytes": len(placeholder_value),
        "board_placeholder_zero": not any(placeholder_value),
    }


def inspect_actual_a2b23(project: Path) -> dict[str, Any]:
    run = project / A2B23_REL
    verify = json.loads((run / "verify.json").read_text(encoding="utf-8"))
    payload_adt = (run / "payload-adt.bin").read_bytes()
    payload_img = (run / "payload.img").read_bytes()
    image_path = run / "cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img"
    image = image_path.read_bytes()
    ksize = struct.unpack_from("<I", image, 8)[0]
    kernel_section = image[2048:2048 + ksize]
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    firmware = dec.decompress(kernel_section)
    require(sha256_bytes(firmware) == verify["firmware_sha256"],
            "A2b23 firmware hash mismatch")
    require(sha256_bytes(payload_img) == verify["payload_sha256"],
            "A2b23 payload hash mismatch")
    require(verify["adt_matches_source"] and verify["payload_matches_source"],
            "A2b23 image no longer matches its recorded sources")
    config = (run / "unixnu.toml").read_text(encoding="utf-8")
    return {
        "image_sha256": sha256_file(image_path),
        "firmware_sha256": verify["firmware_sha256"],
        "firmware_bytes": len(firmware),
        "payload_sha256": verify["payload_sha256"],
        "payload_adt_sha256": sha256_file(run / "payload-adt.bin"),
        "payload_adt_has_observation_property": EXPECTED_PROPERTY.encode() in payload_adt,
        "payload_image_has_observation_property": EXPECTED_PROPERTY.encode() in payload_img,
        "payload_image_has_cb_ga2b26": b"CB-GA2B26" in payload_img,
        "unixnu_toml_has_driver": "[[driver]]" in config,
        "unixnu_toml_has_cb_gpu_a2b26": "cb-gpu-a2b26=1" in config,
        "verify_adt_matches_source": verify["adt_matches_source"],
        "verify_payload_matches_source": verify["payload_matches_source"],
        "classification": (
            "A2b23 image predates A2b27 and has no observation property. "
            "Even if A2b26's UniXNU app were packed, loader=firmware leaves "
            "Entry->Dtb NULL and DarwinBoot consumes the payload .adt file."
        ),
    }


def inspect_pvt1_ring(project: Path) -> dict[str, Any]:
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "scripts"))
    from unixnu.devicetree import read_fdt, registers  # noqa: E402

    dtb = (project / VENDOR_DTB_REL).read_bytes()
    tree = read_fdt(dtb)
    glink = [n for n in tree.walk()
             if "qcom,glink-rpm-native-xprt" in n.strings("compatible")]
    require(len(glink) == 1, f"expected one glink RPM native xprt, got {len(glink)}")
    node = glink[0]
    ranges = registers(node)
    names = node.strings("reg-names")
    require(names == ["msgram", "irq-reg-base"], f"unexpected rpm xprt reg names: {names}")
    require(ranges[0] == (0x778000, 0x7000),
            f"unexpected PVT1 msgram: {ranges}")
    require(ranges[1] == (0x17911008, 4),
            f"unexpected PVT1 irq-reg-base: {ranges}")
    require(node.cells("interrupts") == [0, 0xA8, 1],
            f"unexpected PVT1 rpm interrupt: {node.cells('interrupts')}")
    require(node.cells("qcom,irq-mask") == [1],
            f"unexpected PVT1 rpm irq mask: {node.cells('qcom,irq-mask')}")
    smem_nodes = [n for n in tree.walk() if "qcom,smem" in n.strings("compatible")]
    require(len(smem_nodes) == 1, "expected one qcom,smem node")
    smem = smem_nodes[0]
    smem_ranges = registers(smem)
    smem_names = smem.strings("reg-names")
    require("aux-mem1" in smem_names, "PTV1 smem aux-mem1 missing")
    aux_index = smem_names.index("aux-mem1")
    require(smem_ranges[aux_index] == (0x778000, 0x7000),
            f"unexpected SMEM aux-mem1: {smem_ranges[aux_index]}")

    xbl_map = 0x8000
    active = 0x7000
    toc = 0x6f00
    tx_desc = 0x200
    tx_bytes = 0x6f8
    rx_desc = 0x900
    rx_bytes = 0x6f8
    return {
        "pvt1_dtb": {
            "node": node.name,
            "compatible": node.strings("compatible"),
            "reg_ranges": [list(x) for x in ranges],
            "reg_names": names,
            "interrupts": node.cells("interrupts"),
            "irq_mask": node.cells("qcom,irq-mask")[0],
            "smem_aux_mem1": list(smem_ranges[aux_index]),
            "sha256": sha256_file(project / VENDOR_DTB_REL),
        },
        "active_window": {
            "base": 0x778000,
            "active_size": active,
            "active_end": 0x778000 + active,
            "xbl_uefi_reservation_size": xbl_map,
            "xbl_extra_not_in_pvt1_msgram": xbl_map - active,
            "xbl_extra_range": [0x778000 + active, 0x778000 + xbl_map],
            "toc_offset": toc,
            "toc_range": [0x778000 + toc, 0x778000 + active],
            "toc_id": "0x67727430",
            "tx_fifo_id": "0x61703272",
            "rx_fifo_id": "0x72326170",
        },
        "fifo_layout": {
            "tx_descriptor_range": [0x778000 + tx_desc, 0x778000 + tx_desc + 8],
            "tx_data_range": [0x778000 + tx_desc + 8, 0x778000 + tx_desc + 8 + tx_bytes],
            "tx_bytes": tx_bytes,
            "rx_descriptor_range": [0x778000 + rx_desc, 0x778000 + rx_desc + 8],
            "rx_data_range": [0x778000 + rx_desc + 8, 0x778000 + rx_desc + 8 + rx_bytes],
            "rx_bytes": rx_bytes,
            "tx_descriptor_format": ["read_index@0x200", "write_index@0x204"],
            "rx_descriptor_format": ["read_index@0x900", "write_index@0x904"],
            "ap_writes_tx_write_index": 0x778204,
            "ap_writes_rx_read_index": 0x778900,
            "peer_tx_read_index": 0x778200,
            "peer_rx_write_index": 0x778904,
            "toc_entries": 12,
            "fits_active_window": (0x1000 <= active and 0x1000 <= toc),
        },
        "note": (
            "XBL statically reserves 0x778000+0x8000, while PVT1 msgram and "
            "CheeseburgerSmemProbe use 0x7000 with TOC at 0x6f00. The extra "
            "0x1000 (0x77f000..0x780000) is outside the active DTB msgram."
        ),
    }


def inspect_lineage_and_observed_toc(project: Path) -> dict[str, Any]:
    glink = project / LINEAGE_REL / LINEAGE_GLINK
    lines = glink.read_text(encoding="utf-8").splitlines()
    verified = []
    for number, token in LINEAGE_FACTS:
        require(1 <= number <= len(lines), f"bad lineage line {number}")
        require(token in lines[number - 1],
                f"lineage fact mismatch {number}: {token!r}")
        verified.append({"line": number, "token": token})
    com = project / A2B23_COM_REL
    text = com.read_text(encoding="utf-8", errors="replace")
    matches = re.findall(
        r"CB-WV n=(\d+) rc=0 magic=([0-9a-f]+) count=(\d+) "
        r"tx=([0-9a-f]+)/([0-9a-f]+) rx=([0-9a-f]+)/([0-9a-f]+)", text)
    require(matches, "A2b23 COM has no RPM TOC observation")
    observations = [{
        "sample": int(m[0]), "magic": m[1], "count": int(m[2]),
        "tx": int(m[3], 16), "tx_bytes": int(m[4], 16),
        "rx": int(m[5], 16), "rx_bytes": int(m[6], 16),
    } for m in matches]
    require(any(o["magic"] == "67727430" and o["count"] == 12 and
                o["tx"] == 0x200 and o["tx_bytes"] == 0x6f8 and
                o["rx"] == 0x900 and o["rx_bytes"] == 0x6f8
                for o in observations),
            "A2b23 COM TOC does not match PVT1/Lineage FIFO ids")
    return {
        "lineage_file": str(LINEAGE_REL / LINEAGE_GLINK),
        "lineage_sha256": sha256_file(glink),
        "verified_facts": verified,
        "a2b23_toc_observations": observations,
        "historical_only": True,
        "same_boot_owner_proof": False,
    }


def inspect_tz_scope(project: Path) -> dict[str, Any]:
    # The A2b26 audit already resolved the code references; keep the scope
    # statement here so the A2b27 report cannot overstate it.
    return {
        "name_reference_present": True,
        "same_ap_side_fifo_pair_proven": False,
        "can_prove_same_index_writer": False,
        "interpretation": (
            "TZ references the rpm/rpm_requests service names, but that does "
            "not prove it writes tx.write_index 0x778204 or rx.read_index "
            "0x778900, nor that it uses tx=0x200/rx=0x900. It is neither "
            "proof of a competing same-ring client nor proof of absence."
        ),
    }


def build_report(root: Path, project: Path | None = None) -> dict[str, Any]:
    project = project or root.parent
    repo_files = verify_repo_sources(root)
    chain = inspect_boot_chain(root)
    actual = inspect_actual_a2b23(project)
    ring = inspect_pvt1_ring(project)
    lineage = inspect_lineage_and_observed_toc(project)
    tz = inspect_tz_scope(project)
    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b27-rpm-boot-chain-audit",
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-chain-fixed-owner-evidence-still-blocked",
        "hardware_access": False,
        "runtime_write_permit": False,
        "new_image": False,
        "repo_files": repo_files,
        "boot_chain": chain,
        "actual_a2b23": actual,
        "capture": {
            "property": EXPECTED_PROPERTY,
            "wire_size": 184,
            "target_base": 0x778000,
            "target_size": 0x7000,
            "written_at": "DarwinBoot, after the final GetMemoryMap and before ExitBootServices",
            "non_experiment": "gate false: no GetMemoryMap for capture, no ADT write, no RPM-observation log",
            "failure_closed": "missing/wrong/nonzero placeholder is rejected by AdtNode; missing placeholder logs only when experiment enabled; XNU rejects missing/invalid/CRC-bad record",
        },
        "ring": ring,
        "lineage": lineage,
        "tz": tz,
        "ownership_scope": {
            "same_ap_side_ring_offsets": {
                "tx_write_index": 0x778000 + 0x204,
                "rx_read_index": 0x778000 + 0x900,
                "toc": 0x778000 + 0x6f00,
                "tx_fifo": [0x778000 + 0x208, 0x778000 + 0x900],
                "rx_fifo": [0x778000 + 0x908, 0x778000 + 0x1000],
            },
            "predecessor_handoff_proven": False,
            "firmware_global_exclusion_proven": False,
            "why": (
                "No explicit predecessor release/quiescence for the same AP-side "
                "index pair and no complete enumeration/single-owner grant for "
                "writers of 0x778204/0x778900. A service-name reference or "
                "memory-map coverage is not that proof."
            ),
        },
        "next_experiment": {
            "does_not_repeat": "UEFI memory-map coverage snapshot alone",
            "distinguishes": [
                "same-ring competitor: another AP-side agent is observed writing 0x778204 or 0x778900 (or the TOC/tx/rx FIFO range) in the same boot",
                "no same-ring competitor: only XNU writes those two indices, while TZ's rpm_requests reference resolves to a different FIFO/transport or is dormant",
            ],
            "required_evidence": (
                "writer-identity evidence for the same AP-side index pair: "
                "hardware/XPU access trace, secure-world owner query, or an "
                "explicit predecessor/TZ release grant; an index snapshot alone "
                "cannot distinguish who changed an index."
            ),
        },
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
    print("PASS: GPU-A2b.27 RPM boot-chain/ring audit; runtime gates remain closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
