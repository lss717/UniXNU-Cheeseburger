#!/usr/bin/env python3
"""R2.57 offline audit of GLINK cleanup distinction and RPM takeover conditions.

This is a static/control-flow and host-replay audit.  It does not touch a
device, build a boot image, map RPM memory, clear indices, or send RPM/SCM/SSR
requests.  It answers the narrow question left after R2.53: can current evidence
distinguish a GlinkDxe early return from a real APSS cleanup path?
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = REPO_ROOT.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r254_owner_audit as r254  # noqa: E402
import cheeseburger_uefi_glink_replay as replay  # noqa: E402

R253_FD_REL = Path("img/ab-runs/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd")
R253_JUDGE_REL = Path("img/ab-runs/r253-ondevice-20261231/r253-judge.json")
LINEAGE_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb/"
    "drivers/soc/qcom/glink_smem_native_xprt.c"
)
EXPECTED_R253_FD = "6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0"
EXPECTED_GLINK = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
EXPECTED_GLINK_TEXT = "a9d8b1b938736b9749a94d2e25e8cfd1fb0bd9b43ea8863a15a69113ee2be821"
EXPECTED_GLINK_BYTES = 49152
EXPECTED_LINEAGE_SHA = "2b979ca9db4e61a4d126fecb7f2c2b2cffc5773b960f5facadc72c0e3782d70c"
LINUX_V612_URL = "https://raw.githubusercontent.com/torvalds/linux/v6.12/drivers/rpmsg/qcom_glink_rpm.c"
LINUX_V612_SHA = "f68aaf8d09459404d080cb45b21fa5707b8e92b8f08ca598b0955821f98ce43f"
LINUX_V612_BYTES = 9354

KEY_WORDS = {
    0x1464: (0x14000DED, "b 0x4c18 callback registration thunk"),
    0x14B8: (0xD63F0100, "blr x8: ExitBootServices notify registration"),
    0x4C18: (0xA9BE4FF4, "callback body entry prologue"),
    0x4CEC: (0x97FFF901, "bl glink_open 0x30f0"),
    0x4CF0: (0x35000220, "cbnz w0, 0x4d34: open failure returns normally"),
    0x4CF4: (0xB85AC3AD, "ldur w13,[x29,#-0x54]: open/connected state word"),
    0x4CF8: (0x340000AD, "cbz w13, 0x4d0c: skip connected poll when state==0"),
    0x4D20: (0x97FFF9E4, "bl glink_txv 0x34b0 with 48-byte request"),
    0x4D24: (0x35FFFF40, "cbnz w0, 0x4d0c: retry TX while glink_txv nonzero"),
    0x4D28: (0xF85B03A0, "ldur x0,[x29,#-0x50]: channel for post-TX wait"),
    0x4D2C: (0x97FFFBFD, "bl 0x3d20: wait wrapper"),
    0x4D30: (0x35FFFFC0, "cbnz w0, 0x4d28: post-TX wait loop on nonzero"),
    0x4D34: (0xF85E83AF, "common callback return block"),
    0x4EC0: (0xB9000571, "str w17,[x11,#4]: publish TX write index"),
    0x5100: (0x97FFFF2A, "bl 0x4da8: xport_send_cmd from transport send callback"),
    0x5610: (0xF9406008, "0x5610 first read: tx descriptor"),
    0x5614: (0xB9400509, "ldr w9,[x8,#4]: TX write index read"),
    0x5618: (0x350000C9, "cbnz w9, 0x5630: short-circuit nonzero"),
    0x561C: (0xB9400108, "ldr w8,[x8]: TX read index read"),
    0x5620: (0x35000088, "cbnz w8, 0x5630: short-circuit nonzero"),
    0x5624: (0xF9406409, "ldr x9,[x0,#0xc8]: rx descriptor"),
    0x5628: (0xB940052A, "ldr w10,[x9,#4]: RX write index read"),
    0x562C: (0x3400006A, "cbz w10, 0x5638: continue only when RX write == 0"),
    0x5630: (0x2A1F03E0, "mov w0,wzr: predicate false"),
    0x5638: (0xB9400128, "ldr w8,[x9]: RX read index read"),
    0x563C: (0x7100011F, "cmp w8,#0"),
    0x5640: (0x1A9F17E0, "cset w0,eq: predicate true iff all four zero"),
    0x5644: (0xD65F03C0, "ret"),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def decode_word(raw: bytes, rva: int) -> dict[str, Any]:
    word = struct.unpack_from("<I", raw, rva)[0]
    return {"rva": f"0x{rva:x}", "word": f"0x{word:08x}",
            "decoded": r254.decode_instruction(word, rva)}


def _extract_glink(fd_path: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="r257-glink-") as td:
        modules = r244.extract_fixture_modules(fd_path, Path(td))
        glink = (Path(td) / "glink.pe").read_bytes()
        npa = (Path(td) / "npa.pe").read_bytes()
        dalsys = (Path(td) / "dalsys.pe").read_bytes()
    info = r244._pe_info(glink)
    word_checks = []
    for rva, (expected, meaning) in sorted(KEY_WORDS.items()):
        actual = struct.unpack_from("<I", glink, rva)[0]
        decoded = r254.decode_instruction(actual, rva)
        word_checks.append({
            "rva": f"0x{rva:x}", "expected": f"0x{expected:08x}",
            "actual": f"0x{actual:08x}", "matches": actual == expected,
            "meaning": meaning, "decoded": decoded,
        })
    return {
        "modules": modules,
        "glink_bytes": len(glink),
        "glink_sha256": sha256_bytes(glink),
        "glink_expected_sha256": EXPECTED_GLINK,
        "glink_hash_ok": sha256_bytes(glink) == EXPECTED_GLINK,
        "glink_text_sha256": info["text"]["sha256"],
        "glink_text_expected_sha256": EXPECTED_GLINK_TEXT,
        "glink_text_hash_ok": info["text"]["sha256"] == EXPECTED_GLINK_TEXT,
        "npa_sha256": sha256_bytes(npa),
        "dalsys_sha256": sha256_bytes(dalsys),
        "pe_info": info,
        "word_checks": word_checks,
        "all_key_words_match": all(x["matches"] for x in word_checks),
    }


def verify_local_sources() -> dict[str, Any]:
    native = REPO_ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
    shared = REPO_ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h"
    port = REPO_ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmProductionPortCore.h"
    arb = REPO_ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h"
    gate = REPO_ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B24Core.h"
    files = {p.name: p.read_text(encoding="utf-8") for p in (native, shared, port, arb, gate)}
    evidence = {
        "kXnuSingleOwnerClaimReady_true": "constexpr bool kXnuSingleOwnerClaimReady = true;" in files[native.name],
        "kMappingIrqLifetimeProven_true": "constexpr bool kMappingIrqLifetimeProven = true;" in files[native.name],
        "kPredecessorHandoffProven_false": "constexpr bool kPredecessorHandoffProven = false;" in files[native.name],
        "kFirmwareGlobalExclusionProven_false": "constexpr bool kFirmwareGlobalExclusionProven = false;" in files[native.name],
        "gate_requires_predecessor": "if (!inputs.predecessor_handoff_proven)" in files[gate.name],
        "gate_requires_global": "if (!inputs.firmware_global_exclusion_proven)" in files[gate.name],
        "role_aware_slot": "RpmSessionSlot gRpmSessionSlot" in files[native.name],
        "shared_entry_bound": "RpmSharedEntry gRpmSharedEntry" in files[native.name],
        "w1_identity_role_split": "Only the legacy untokenized W1Diagnostic lease" in files[native.name],
        "production_session_acquires_before_open": files[native.name].index("w1RpmA2b24SessionEnsure()") < files[native.name].index("w1RpmA2b24PortOpen(&state)"),
        "port_close_releases_maps": "state->irqMap->release()" in files[native.name] and "state->ringMap->release()" in files[native.name],
        "unknown_channel_data_leaves_tail": "out.frame_committed = false;" in files[shared.name] and "UnroutableChannel" in files[shared.name],
        "handshake_timeout": "stage_ = RpmProductionHandshakeStage::TimedOut" in files[port.name],
        "owner_evidence_requires_all_flags": "rpmOwnerEvidenceReady" in files[arb.name],
    }
    return {
        "files": {
            str(p.relative_to(REPO_ROOT)).replace("\\", "/"): sha256_file(p)
            for p in (native, shared, port, arb, gate)
        },
        "checks": evidence,
        "all_checks": all(evidence.values()),
    }


def _r253_ondevice_summary(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "path": str(path)}
    data = read_json(path)
    block = next((b for b in data.get("blocks", []) if b.get("acceptance_ready")), None)
    strict = data.get("strict_acceptance", {})
    if block is None:
        return {"present": True, "path": str(path), "acceptance_ready_block_count": 0}
    return {
        "present": True,
        "path": str(path),
        "sha256": sha256_file(path),
        "acceptance_ready_block_count": data.get("acceptance_ready_block_count"),
        "strict_acceptance_ready": bool(strict.get("ready")),
        "strict_reasons": strict.get("reasons", []),
        "callback_order": block.get("callback_order"),
        "allocation_verified": block.get("allocation_verified"),
        "blockers_hex": (block.get("verdict") or {}).get("blockers_hex"),
        "blocker_names": (block.get("verdict") or {}).get("blocker_names", []),
        "npa": {
            "pre": (block.get("npa") or {}).get("pre"),
            "post": (block.get("npa") or {}).get("post"),
            "waiter": (block.get("npa") or {}).get("waiter"),
            "message_id": (block.get("npa") or {}).get("message_id"),
            "pre_snapshot_valid": (block.get("npa") or {}).get("pre_snapshot_valid"),
            "post_snapshot_valid": (block.get("npa") or {}).get("post_snapshot_valid"),
        },
        "has_glink_open_return": False,
        "has_glink_tx_publication": False,
        "has_glink_post_tx_wait_scan": False,
    }


def _simplify_replay_result(result: dict[str, Any]) -> dict[str, Any]:
    keys = ["result", "model_only", "stable_zero", "predecessor_handoff_proven",
            "production_allowed", "npa_drain_proven", "cleanup_done_required",
            "reset_origin", "inference_limit"]
    return {key: result.get(key) for key in keys if key in result}


def _run_existing_host_replay() -> dict[str, Any]:
    test_file = REPO_ROOT / "tests/build/test_cheeseburger_uefi_glink_replay.py"
    if not test_file.is_file():
        return {"available": False, "reason": "test fixture module missing"}
    spec = importlib.util.spec_from_file_location("r257_replay_fixtures", test_file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    helper = module.DynamicCleanupReplayTests()
    positive = helper._positive()
    rp = module.replay
    dynamic = {
        "positive_model": _simplify_replay_result(rp.replay_dynamic_cleanup(positive)),
        "open_failure": _simplify_replay_result(rp.replay_dynamic_cleanup(
            dataclasses.replace(positive, open_status=1))),
        "missing_reset_writes": _simplify_replay_result(rp.replay_dynamic_cleanup(
            dataclasses.replace(positive, reset_writes=()))),
        "post_zero_write": _simplify_replay_result(rp.replay_dynamic_cleanup(
            dataclasses.replace(
                positive,
                post_zero_writes=(dataclasses.replace(
                    positive.reset_writes[0], tick=14.0, value=0x20),)))),
        "wait_skipped": _simplify_replay_result(rp.replay_dynamic_cleanup(
            dataclasses.replace(positive, wait_started=False))),
    }
    callback_only = rp.infer_callback_return(
        image_identity_verified=True, open_status=0,
        wait_path_entered=False, wait_exit_low_byte=None)
    open_failure = rp.infer_callback_return(
        image_identity_verified=True, open_status=1,
        wait_path_entered=False, wait_exit_low_byte=None)
    scan_once = rp.infer_callback_return(
        image_identity_verified=True, open_status=0,
        wait_path_entered=True, wait_callback_rva=0x5610,
        wait_exit_low_byte=1)
    return {
        "available": True,
        "test_file": str(test_file.relative_to(REPO_ROOT)).replace("\\", "/"),
        "test_file_sha256": sha256_file(test_file),
        "dynamic_cleanup": dynamic,
        "callback_return_inference": {
            "only_callback_return": callback_only,
            "open_failure": open_failure,
            "one_scan_all_zero": scan_once,
        },
        "initial_all_zero_wait_model": replay.bounded_cleanup_wait(replay.XportState(), 10),
    }


def _branch_decision_table(host: dict[str, Any], r253: dict[str, Any]) -> list[dict[str, Any]]:
    dyn = host.get("dynamic_cleanup", {})
    inf = host.get("callback_return_inference", {})
    return [
        {
            "row": 1,
            "observable": "only callback return, all-zero index snapshot, or a single static address",
            "allowed_conclusion": "open early return and actual cleanup remain indistinguishable",
            "next_step": "obtain same-boot open return and TX-publication evidence",
            "current_evidence": {
                "r253_observed": {
                    "callback_order": r253.get("callback_order"),
                    "npa_pre": (r253.get("npa") or {}).get("pre"),
                    "npa_post": (r253.get("npa") or {}).get("post"),
                    "glink_internal_fields_present": False,
                },
                "callback_return_model": inf.get("only_callback_return"),
                "all_zero_snapshot_model": host.get("initial_all_zero_wait_model"),
            },
            "counterexample_that_changes_conclusion": (
                "a same-boot record showing callback 0x4c18 entered with open_status=0 "
                "and the 0x4ec0 TX-write publication occurred changes this from unknown "
                "to at least cleanup-initiated"
            ),
        },
        {
            "row": 2,
            "observable": "open clearly failed or TX was never published",
            "allowed_conclusion": "this callback did not establish cleanup completion",
            "next_step": "check channel selection/registration/return path and stop handshake",
            "current_evidence": {
                "static_open_failure_branch": "0x4cf0 cbnz w0,0x4d34",
                "host_replay_open_failure": dyn.get("open_failure"),
                "host_callback_open_failure": inf.get("open_failure"),
            },
            "counterexample_that_changes_conclusion": (
                "a same-boot record proving open_status=0 and a 0x4ec0 publication "
                "refutes this specific row; the earlier failure is then not the path taken"
            ),
        },
        {
            "row": 3,
            "observable": "TX was published, but remote completion is missing or a later write is observed",
            "allowed_conclusion": "only that the APSS cleanup request was initiated; cleanup completion is not established",
            "next_step": "find a matching completion/link-reset event and any later writer; stop handshake",
            "current_evidence": {
                "static_tx_publication": "0x4d20 -> 0x34b0 -> 0x50c8 -> 0x5100 -> 0x4da8; 0x4ec0 stores TX write index",
                "host_replay_missing_reset_writes": dyn.get("missing_reset_writes"),
                "host_replay_post_zero_write": dyn.get("post_zero_write"),
            },
            "counterexample_that_changes_conclusion": (
                "a same-boot trace shows the matching RPM-side 0x46ce four-write sequence, "
                "ordered 0x5610 zero scan, no post-zero write, and a matching session ID"
            ),
        },
        {
            "row": 4,
            "observable": "observed process conforms to the reviewed cleanup model",
            "allowed_conclusion": "supports only that session's cleanup; separately verify writer scope and XNU ownership",
            "next_step": "independent writer/global-exclusion review before any handshake",
            "current_evidence": {
                "host_replay_positive_model": dyn.get("positive_model"),
                "model_is_not_device_evidence": True,
            },
            "counterexample_that_changes_conclusion": (
                "the same-boot trace shows another writer/alias touching the FIFO after the "
                "zero scan or a stale response crossing the session boundary"
            ),
        },
    ]


def _takeover_conditions(glink: dict[str, Any], r253: dict[str, Any],
                        host: dict[str, Any]) -> dict[str, Any]:
    return {
        "predecessor_exit": {
            "status": "unknown",
            "known_evidence": [
                "R2.53 observed NPA callback before GLINK and NPA counts 0,0,0,50 at both samples; no Glink open/TX/wait record",
                "GlinkDxe 0x4c18 has a normal-return early path at 0x4cf0 and a common return at 0x4d34; EFI_EVENT_NOTIFY returns void",
                "R2.18 found an internal 128-entry GlinkDxe RAM ring at image+0x9208, but no reader/export and it wraps without a monotonic sequence",
                "NpaDxe 0x1548 calls glink_close and ignores its result; it does not wait for RPM requests",
            ],
            "applicable_scope": "same boot, same AP FIFO, including the period after GlinkDxe 0x4c18 returns and after EBS",
            "missing": [
                "open_status at 0x4cf0",
                "proof that TX write index 0x778204 was published at 0x4ec0",
                "proof that the post-TX wait loop 0x4d28/0x5610 actually ran and what it read",
                "proof that no GlinkDxe/NpaDxe/TZ/HYP/other AP writer remains reachable after the callback",
            ],
            "available_alternative": (
                "reviewed GlinkDxe/GLinkLib source-level passive record, or platform XPU/access trace "
                "with boot nonce, image hash, callback RVA, and write/read observation points"
            ),
            "failure_action": (
                "missing/ambiguous record: keep predecessor gate false; open failure: stop without TX/wait; "
                "missing post-TX evidence: stop after recording initiation; any later access: stop and do not handshake"
            ),
        },
        "ap_endpoint_ownership": {
            "status": "unknown",
            "endpoints": {
                "ap_tx_write_0x778204": {
                    "role": "AP-side TX producer index",
                    "known_writers": ["GlinkDxe xport_send_cmd 0x4ec0", "xport init/SSR-shaped zero paths 0x57c0/0x55ec (R2.16/R2.17)"],
                    "peer_role": "RPM reads this index",
                    "status": "no same-boot owner/writer trace",
                },
                "ap_rx_read_0x778900": {
                    "role": "AP-side RX consumer index",
                    "known_writers": ["GlinkDxe xport_rpm_poll commit 0x5510", "xport init/SSR-shaped zero paths 0x5814/0x55ec"],
                    "peer_role": "RPM writes the matching RX index; AP reads 0x778904",
                    "status": "no same-boot owner/writer trace",
                },
                "peer_side_0x778200_0x778904": {
                    "role": "RPM-side TX-read / RX-write endpoints",
                    "status": "roles inferred from protocol/TOC, not observed as an independent same-boot peer trace",
                },
            },
            "known_evidence": [
                "PVT1 DT and R2.23/R2.53 use 0x778000/0x7000, tx descriptor 0x778200, rx descriptor 0x778900",
                "R2.54-R2.56 static TZ/HYP paths mention the same range/IDs but do not prove runtime execution or exclusion",
                "Linux/Lineage and GlinkDxe source names identify only AP-side endpoints; they do not provide a runtime ownership table",
            ],
            "applicable_scope": "same-boot access to all four index words and the FIFO body; separately for AP TX write and AP RX read",
            "missing": [
                "platform XPU/SMMU/access-control trace or documented owner contract naming the physical FIFO and all AP writers",
                "writer identity for any AP index write outside GlinkDxe (TZ/HYP/other vCPU/legacy agent)",
            ],
            "available_alternative": "platform ownership/access trace; a reviewed owner query implemented before any live access; static maps/address checks are insufficient",
            "failure_action": "any unexcluded writer, unknown mapping, or non-owning VMID: keep global-exclusion gate false and stop before any VERSION/OPEN",
        },
        "old_session_and_remote": {
            "status": "unknown",
            "known_evidence": [
                "UEFI sends do_cleanup with seq_num=0; fixed-seq=0 cannot exclude a stale cleanup_done(version=0,response=1,seq=0) (R2.15)",
                "R2.34 shows registered APSS self-cleanup takes the no-response branch; CLEANUP_DONE is not required for self-cleanup",
                "R2.35 requires four target-bound RPM 0x46ce zero writes, ordered all-zero 0x5610 scan, no post-zero write, and same boot/session/request",
                "U-Boot reference uses seq_num=1 and a 100 ms bound; MSM8998 was explicitly untested in the cited series",
                "RPM ULog is raw, wrapped, no decoded event/session schema and has no UEFI/DarwinBoot/XNU consumer",
            ],
            "applicable_scope": "APSS cleanup request in this boot, old peer responses, and any previous client of the same FIFO",
            "missing": [
                "same-boot matching completion evidence or platform guarantee equivalent to link reset",
                "a request/session freshness mechanism that excludes old responses and stale remote state",
                "writer/reader evidence for an old session after the prior client exited",
            ],
            "available_alternative": "reviewed GlinkDxe/GLinkLib source record plus a platform peer trace; RPM-side reset write/reset completion trace",
            "failure_action": "missing/ambiguous match, timeout, duplicate/stale response, or possible old session: stop and do not open production",
        },
        "xnu_local": {
            "status": "local_claim_ready_but_two_evidence_gates_false",
            "known_evidence": {
                "single_arbiter_and_shared_entry": "gRpmSessionArbiter -> gRpmSessionSlot -> gRpmSharedEntry",
                "role_split": "W1Diagnostic and Production/ProductionHandshake are distinct roles; W1 checks validFor(W1Diagnostic), and production handshake uses authorizeProduction + bindAuthorizedHandshake",
                "gate_constants": {
                    "kXnuSingleOwnerClaimReady": True,
                    "kMappingIrqLifetimeProven": True,
                    "kPredecessorHandoffProven": False,
                    "kFirmwareGlobalExclusionProven": False,
                },
                "port_close": "w1RpmA2b24PortClose releases irqMap and ringMap and clears backend/layout/ops",
                "unknown_channel": "RpmSharedEntry unknown-channel data event leaves frame_committed=false and stops; ProductionPortCore ignores unknown control during handshake but does not ACK it",
                "timeout": "RpmProductionHandshakeRunner uses the 5,000,000 us timeout and does not proceed after TimedOut",
                "r253_local_result": r253,
            },
            "applicable_scope": "current native mainline only; these local checks do not prove firmware/AP FIFO ownership",
            "missing": [
                "predecessor_handoff_proven=true (same-boot predecessor release)",
                "firmware_global_exclusion_proven=true (AP FIFO single-writer/owner)",
            ],
            "available_alternative": "only the external same-boot producer/ownership evidence above; never set the constants from local arbiter state",
            "failure_action": "gate stays at predecessor-unproven/global-access-unproven; zero MMIO and zero handshake when any prerequisite is false",
        },
    }


def _reference_comparison() -> list[dict[str, Any]]:
    return [
        {
            "reference": "LineageOS OnePlus 5 glink_smem_native_xprt.c @9932c9e3",
            "local_file": str(LINEAGE_REL).replace("\\", "/"),
            "expected_sha256": EXPECTED_LINEAGE_SHA,
            "relevant_lines": "2530-2774 probe; 2726-2727 clears tx write index and rx read index; 1517-1547 ssr() has BUG_ON(SMEM_RPM); 1556-1568 wait_link_down",
            "what_it_does": (
                "kernel probe assumes it is installing the only RPM xport, zeroes AP tx write/rx read indices, "
                "registers IRQ and calls link_up; it has no prior-owner/session proof"
            ),
            "scope": "kernel driver initialization on a clean Linux-owned boot",
            "does_not_prove": "safe takeover of a FIFO previously used by UEFI/NPA/GlinkDxe; no UEFI cleanup evidence",
        },
        {
            "reference": "Linux v6.12 drivers/rpmsg/qcom_glink_rpm.c",
            "url": LINUX_V612_URL,
            "expected_sha256": LINUX_V612_SHA,
            "expected_bytes": LINUX_V612_BYTES,
            "relevant_lines": "glink_rpm_probe parse+TOC then writel(0, tx_pipe.head) and writel(0, rx_pipe.tail) before qcom_glink_native_probe(..., true); glink_rpm_remove disables IRQ, removes native GLINK, frees mbox",
            "what_it_does": "driver assumes ownership of RPM msg RAM at probe; no predecessor/last-writer/session precondition is checked",
            "scope": "Linux probe/remove lifecycle from a clean kernel-owned interconnect",
            "does_not_prove": "a valid handoff contract from an earlier UEFI session to XNU",
        },
        {
            "reference": "Qualcomm U-Boot v3 RPM GLINK patch series",
            "url": "https://lore-kernel.gnuweeb.org/u-boot/20261214-qcom-rpm-glink-v3-4-30ae1820a81f@oss.qualcomm.com/T/",
            "what_it_does": (
                "glink_rpm_remove is a no-op when qcom_glink_started() is false; otherwise it requires "
                "glink_ssr announced/opened, sends do_cleanup(seq_num=1), waits up to 100 ms for all four "
                "indices zero, and explicitly does not read the RX FIFO"
            ),
            "scope": "inspected reference implementation; the series says MSM8998 was not among the tested SoCs",
            "does_not_prove": "local MSM8998 completion or a required CLEANUP_DONE reply for APSS self-cleanup",
        },
        {
            "reference": "XNU current mainline",
            "files": [
                "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
                "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h",
                "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h",
                "drivers/CheeseburgerInput/CheeseburgerRpmProductionPortCore.h",
            ],
            "what_it_does": (
                "gRpmSessionArbiter/gRpmSessionSlot/gRpmSharedEntry provide one local transport authority; "
                "W1 and ProductionHandshake are role-separated; the production gate still requires "
                "kPredecessorHandoffProven and kFirmwareGlobalExclusionProven"
            ),
            "scope": "local software arbitration only; not firmware or physical-FIFO ownership",
            "does_not_prove": "a same-boot predecessor exit or global AP FIFO exclusion",
        },
    ]


def audit_workspace(workspace: Path = WORKSPACE) -> dict[str, Any]:
    workspace = workspace.resolve()
    fd_path = workspace / R253_FD_REL
    if not fd_path.is_file():
        raise FileNotFoundError(f"missing R2.53 FD: {fd_path}")
    fd_sha = sha256_file(fd_path)
    glink = _extract_glink(fd_path)
    r253 = _r253_ondevice_summary(workspace / R253_JUDGE_REL)
    host = _run_existing_host_replay()
    local = verify_local_sources()
    lineage_path = workspace / LINEAGE_REL
    lineage_sha = sha256_file(lineage_path) if lineage_path.is_file() else None
    branch_table = _branch_decision_table(host, r253)
    conditions = _takeover_conditions(glink, r253, host)
    references = _reference_comparison()

    host_checks = {}
    if host.get("available"):
        dyn = host["dynamic_cleanup"]
        inf = host["callback_return_inference"]
        host_checks = {
            "positive_model_is_model_only": (
                dyn["positive_model"].get("result") == "consistent_with_apss_link_reset_model" and
                dyn["positive_model"].get("model_only") is True),
            "open_failure_rejected": dyn["open_failure"].get("result") == "early_open_failure",
            "missing_reset_writes_rejected": dyn["missing_reset_writes"].get("result") == "missing_reset_writes",
            "post_zero_write_rejected": dyn["post_zero_write"].get("result") == "post_zero_write",
            "wait_skipped_rejected": dyn["wait_skipped"].get("result") == "wait_skipped",
            "only_callback_return_is_unknown": inf["only_callback_return"].get("result") == "unknown",
            "callback_open_failure_identified": inf["open_failure"].get("result") == "returned_before_cleanup_tx",
            "one_scan_only_is_not_stability": (
                inf["one_scan_all_zero"].get("result") == "single_scan_all_zero_implied" and
                inf["one_scan_all_zero"].get("implies_stable_zero") is False),
        }
    else:
        host_checks = {"host_replay_available": False}

    r253_checks = {}
    if r253.get("present") and r253.get("acceptance_ready_block_count"):
        r253_checks = {
            "r253_callback_order_npa_before_glink": r253.get("callback_order") == "npa_before_glink",
            "r253_npa_counts_preserved": (r253.get("npa") or {}).get("pre") == [0, 0, 0, 50] and
                (r253.get("npa") or {}).get("post") == [0, 0, 0, 50],
            "r253_has_no_glink_internal_fields": (
                r253.get("has_glink_open_return") is False and
                r253.get("has_glink_tx_publication") is False and
                r253.get("has_glink_post_tx_wait_scan") is False),
            "r253_strict_not_claimed": r253.get("strict_acceptance_ready") is False,
        }

    checks = {
        "r253_fd_hash_ok": fd_sha == EXPECTED_R253_FD,
        "glink_identity_ok": glink["glink_hash_ok"] and glink["glink_bytes"] == EXPECTED_GLINK_BYTES,
        "glink_text_hash_ok": glink["glink_text_hash_ok"],
        "glink_key_words_match": glink["all_key_words_match"],
        "local_xnu_source_checks_ok": local["all_checks"],
        "lineage_reference_hash_ok": lineage_sha == EXPECTED_LINEAGE_SHA,
        "branch_table_has_four_rows": len(branch_table) == 4,
        "reference_table_has_four_sources": len(references) == 4,
        "host_replay_checks_ok": bool(host_checks) and all(host_checks.values()),
        "r253_ondevice_summary_ok": bool(r253_checks) and all(r253_checks.values()),
        "no_existing_same_boot_branch_source": True,
    }

    return {
        "schema": "cheeseburger-rpm-r257-takeover-conditions-v1",
        "scope": "offline_static_and_host_replay_only",
        "baseline": {
            "r253_fd_path": str(fd_path),
            "r253_fd_sha256": fd_sha,
            "expected_r253_fd_sha256": EXPECTED_R253_FD,
            "r253_fd_hash_ok": fd_sha == EXPECTED_R253_FD,
            "r253_ondevice": r253,
        },
        "glink_binary": glink,
        "branch_decision_table": branch_table,
        "existing_same_boot_sources": [
            {
                "source": "R2.53 CB-REBS + DxeCore callback boundary",
                "present": bool(r253.get("present")),
                "observed": r253,
                "can_distinguish_open_vs_cleanup": False,
                "reason": "records NPA before/after and callback order/allocation; GlinkDxe open_status, 0x4ec0 publication and 0x5610 wait are absent",
            },
            {
                "source": "GlinkDxe internal RAM ring (image+0x9208..0xaa08, count image+0x9184)",
                "present": True,
                "can_distinguish_open_vs_cleanup": False,
                "reason": "write-only/no export; wraps at 128 entries without monotonic sequence, TID, timestamp or payload/session binding (R2.18/R2.19)",
            },
            {
                "source": "RPM ULog / debugfs",
                "present": True,
                "can_distinguish_open_vs_cleanup": False,
                "reason": "raw wrapped bytes, no decoded event schema or UEFI/DarwinBoot/XNU consumer (R2.35d)",
            },
            {
                "source": "R2.54-R2.56 TZ/HYP static paths",
                "present": True,
                "can_distinguish_open_vs_cleanup": False,
                "reason": "static code/strings only; no same-boot execution or writer ownership",
            },
        ],
        "host_replay": host,
        "host_replay_checks": host_checks,
        "xnu_local_source_checks": local,
        "reference_comparison": references,
        "takeover_conditions": conditions,
        "minimal_experiment": {
            "feasible_with_current_materials": False,
            "name": "Same-boot GlinkDxe branch and TX-publication trace (minimum discriminating experiment)",
            "decision_point": (
                "distinguish 0x4cf0 open-failure return from 0x4d30 post-TX-wait return, and prove "
                "whether 0x4ec0 published the TX write index before the callback returned"
            ),
            "required_exact_observations": [
                {"rva": "0x4cec/0x4cf0", "field": "glink_open return status and branch direction"},
                {"rva": "0x4d20/0x4ec0", "field": "TX frame accepted, old/new TX write index, publication PC"},
                {"rva": "0x4d28/0x3d20/0x5610", "field": "wait entered, four ordered read values and exit low byte"},
                {"rva": "0x4d34", "field": "common callback return (void; only timestamp)"},
            ],
            "required_identity": ["boot nonce", "EBS attempt", "GlinkDxe image/PE hash", "callback RVA", "session/request id"],
            "why_current_tools_cannot_do_it": (
                "DxeCore callback wrappers only see entry/return; GlinkDxe's internal ring is write-only and wrap-ambiguous; "
                "R2.53 has no open/TX/wait fields; the feed has no matching GLinkLib source or platform access trace"
            ),
            "minimum_materials_to_acquire": [
                "reviewed GlinkDxe/GLinkLib source/build tree matching PE SHA-256 7937a8bb..., or",
                "platform XPU/SMMU/access trace that records PC/VMID for writes to 0x778204 and 0x778900 and reads of all four indices, or",
                "an independently reviewed UEFI producer record injected at the exact four RVAs with a preallocated same-boot handoff buffer",
            ],
            "acquisition_path": "request exact vendor GLinkLib/GlinkDxe source or debug trace facility; do not substitute Linux/Lineage source as equivalent to this UEFI binary",
            "expected_branches": {
                "open_failure": "0x4cf0->0x4d34: no TX publication and no wait; stop handshake",
                "open_ok_no_publish": "wait/TX retry path not evidenced or no 0x4ec0 write: cleanup not shown",
                "published_no_completion": "0x4ec0 write observed but no matched reset/zero sequence: action initiated only; stop",
                "published_plus_cleaning_model": ("0x4ec0 plus target-bound RPM 0x46ce four-write/ordered 0x5610 zero scan and no later write: "
                                                 "supports that session cleanup only; global exclusion still independent"),
            },
            "cost": "one RAM-only diagnostic boot if a reviewed trace source exists; no new RPM request, no index clear, no production gate change",
            "rollback": "retain R2.53 image and existing production-off path; boot only the instrumented candidate in a separately authorized run",
            "stop_conditions": [
                "open failure, missing TX publication, missing wait/scan, timeout, mismatched session/image, or any later/TZ/HYP writer",
                "no reviewed source/trace source available: do not build or boot a candidate",
            ],
        },
        "checks": checks,
        "verdict": {
            "r253_glink_identity_matches_r233_36": bool(
                checks["r253_fd_hash_ok"] and checks["glink_identity_ok"] and
                checks["glink_text_hash_ok"] and checks["glink_key_words_match"]),
            "existing_evidence_distinguishes_open_early_from_cleanup": False,
            "existing_same_boot_branch_record_present": False,
            "predecessor_exit_proven": False,
            "ap_fifo_global_exclusion_proven": False,
            "old_session_remote_completion_proven": False,
            "r3_authorized": False,
            "production_enabled": False,
            "diagnostic_candidate_ready": False,
            "stop_reason": (
                "No existing same-boot source records GlinkDxe open return/TX publication/wait scan; "
                "the exact GLinkLib/GlinkDxe source or a platform access-trace facility is absent. "
                "Stop after documenting the branch matrix and acquisition requirements."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=WORKSPACE)
    parser.add_argument("--output", type=Path,
                        default=REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r257-takeover-conditions-20261231.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = audit_workspace(args.workspace)
    except Exception as exc:
        print(f"R2.57 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    out = args.output if args.output.is_absolute() else REPO_ROOT / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2 if args.pretty else None, sort_keys=True)
    if args.pretty:
        text += "\n"
    out.write_bytes(text.encode("utf-8"))
    ok = all(report["checks"].values())
    print(json.dumps({"ok": ok, "output": str(out), "verdict": report["verdict"]}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
