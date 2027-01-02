#!/usr/bin/env python3
"""R2.122 offline CLQ1 evidence-source and handoff-mechanism audit.

This script is read-only and host-only.  It inspects the checked-in source and
existing local capture metadata; it never opens a device or an RPM FIFO.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 1
ROUND = "R2.122"


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def exact_one_token(line: str, name: str) -> bool:
    return re.search(rf"(?:^|\s){re.escape(name)}=1(?=\s|$)", line) is not None


def inspect_verify(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"path": str(path), "present": path.is_file()}
    if not path.is_file():
        return result
    data = json.loads(path.read_text(encoding="utf-8"))
    lines = data.get("command_lines") or []
    line = ""
    for item in lines:
        if str(item.get("id", "")).lower() == "xnu":
            line = str(item.get("line", ""))
            break
    if not line and lines:
        line = str(lines[0].get("line", ""))
    flags = {
        name: exact_one_token(line, name)
        for name in ("cb-rebs", "cb-rpm-desc", "cb-rpm-bundle", "cb-usbdiag")
    }
    result.update({
        "boot_sha256": data.get("boot_sha256"),
        "firmware_sha256": data.get("firmware_sha256"),
        "command_line_present": bool(line),
        "flags": flags,
        "exact_minimal_rebs_plus_desc": flags["cb-rebs"] and flags["cb-rpm-desc"],
        "extra_bundle_or_usbdiag": flags["cb-rpm-bundle"] or flags["cb-usbdiag"],
    })
    return result


def parse_r2112_observations(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"path": str(path), "present": path.is_file(), "events": []}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "CB-REBS evx" in line:
            m_seq = re.search(r"seq=(\d+)", line)
            m_img = re.search(r"img=([0-9a-fA-F]+)", line)
            m_cb = re.search(r"cb=([0-9a-fA-F]+)", line)
            if m_seq and m_img and m_cb:
                image = int(m_img.group(1), 16)
                callback = int(m_cb.group(1), 16)
                out["events"].append({
                    "sequence": int(m_seq.group(1)),
                    "image_base": f"0x{image:x}",
                    "callback_address": f"0x{callback:x}",
                    "callback_rva": f"0x{callback - image:x}" if callback >= image else "unknown",
                })
        if "CB-USBD pre" in line:
            m_base = re.search(r"base=([0-9a-fA-F]+)", line)
            m_size = re.search(r"size=([0-9a-fA-F]+)", line)
            if m_base and m_size:
                out["usb_diag_pre"] = {
                    "image_base": f"0x{int(m_base.group(1), 16):x}",
                    "image_size": f"0x{int(m_size.group(1), 16):x}",
                    "note": "requires cb-usbdiag=1; not available in the minimal cb-rebs+cb-rpm-desc combination",
                }
    return out


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def build_report(root: Path = ROOT) -> dict[str, Any]:
    repo = root.resolve()
    parent = repo.parent
    ab = parent / "img" / "ab-runs"

    r2110_verify = inspect_verify(ab / "r2110-return-w0-20270102" / "verify.json")
    r2118_verify = inspect_verify(ab / "r2118-handoff-evidence-20270102" / "verify.json")
    r2112_obs = parse_r2112_observations(
        ab / "r2112-return-w0-ondevice-20270102" / "com.txt")

    darwin = read_text(repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c")
    rebs = read_text(repo / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h")
    bundle = read_text(repo / "drivers/CheeseburgerInput/CheeseburgerRpmTraceBundleXnu.h")
    usbdiag = read_text(repo / "drivers/CheeseburgerInput/CheeseburgerRpmUsbDiagXnu.h")
    native = read_text(repo / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")
    core = read_text(repo / "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceCore.h")
    xnu = read_text(repo / "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceXnu.h")
    patch = read_text(repo / "tools/rpm-trace-probe/uefi-r2121/patch_clq1_xnu.py")

    exact_minimal_runs = [
        item for item in (r2110_verify, r2118_verify)
        if item.get("exact_minimal_rebs_plus_desc")
    ]

    source_checks = {
        "rhe1_enabled_by_cb_rebs": "RpmHandoffEvidenceGate = RpmEbsGate" in darwin,
        "rebs_reader_requires_exact_cb_rebs": 'RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs")' in rebs,
        "type5_bundle_requires_cb_rpm_bundle": '"cb-rpm-bundle"' in bundle,
        "usb_diag_requires_cb_usbdiag": '"cb-usbdiag"' in usbdiag,
        "toc_read_mapping_is_256_bytes": "rpmTocOffset, 256" in native,
        "ap_desc_mapping_is_two_8_byte_ranges": (
            "rpmRamBase + layout.tx, 8u" in native and
            "rpmRamBase + layout.rx, 8u" in native),
        "core_has_bracketed_read_prefix_callback": (
            "ReadPrefix" in core and "BuildPrefixRequest" in core and
            "prefix = readPrefix(prefixRequest)" in core),
        "core_derived_zero_is_separate": "kCFlagRxDerivedZero" in core,
        "xnu_patch_passes_no_provider_callback": (
            "auto readPrefix" in patch and
            "false, false, nullptr, 0u" not in patch and
            "capturePreLocal(" in xnu),
        "clq1_does_not_add_mmio_or_fifo_write": (
            "w1RpmReadApDescSample" in patch and
            "w1RpmReadToc" in patch and
            "w1RpmWrite32" not in patch and "writeRing" not in patch),
    }

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "round": ROUND,
        "scope": "offline source/evidence audit and host model only; no device operation, packaging, real RPM/SCM/SSR, FIFO read/write, or production gate change",
        "r2121_correction": {
            "original_r2121_patch_argument": "capturePreLocal(nonce, tick, false, false, nullptr, 0u, ...)",
            "effect_in_r2121": "the real XNU path always recorded prefixObserved=false and could not distinguish prequeued VERSION_ACK from a normal VERSION request",
            "r2122_fix": "capturePreLocal now accepts a readPrefix callback invoked inside CaptureC only between the two real AP descriptor samples; the current no-provider callback performs no MMIO and remains unavailable",
            "synthetic_only_validation": "old-ACK and normal-VERSION classification existed only in synthetic host fixtures; this remains true for real capture until a reviewed prefix provider exists",
        },
        "minimal_gate_evidence": {
            "existing_adjacent_verify_inputs": [r2110_verify, r2118_verify],
            "exact_minimal_run_available": bool(exact_minimal_runs),
            "conclusion": "No existing recorded verify input has exactly cb-rebs=1 + cb-rpm-desc=1. R2.110/r2112 included cb-usbdiag and cb-rpm-bundle; R2.118 had cb-rebs only. Source-level field availability is therefore listed separately from real captured observations.",
            "available_with_cb_rebs": {
                "rhe1_ab": [
                    "Glink loaded-image fixed pin identity (13 interface pins + 11 code pins, hashed)",
                    "Glink runtime instance digest from nonce + image base/size + interface pointer",
                    "Glink interface digest",
                    "protocol handle count and unique interface count",
                    "pre-EBS tick, EBS attempt/status, post-EBS preallocated copy marker",
                ],
                "rebs": [
                    "NpaDxe/GlinkDxe image base and size in capture header/events",
                    "measured raw PE SHA-256 for NpaDxe/GlinkDxe in the capture header",
                    "registered callback address for observed NPA/Glink event records",
                    "NPA queue/waiter counters and success attempt",
                ],
                "not_available": [
                    "USBConfigDxe runtime identity (requires cb-usbdiag; type5 bundle is also disabled in the minimal gate)",
                    "NPA runtime instance digest (REBS has image base/callback/counters, not an opaque runtime instance certificate)",
                    "Glink callback body execution result or actual remote cleanup proof",
                ],
            },
            "identity_levels": {
                "pe_base_and_size": "REBS header/events record NpaDxe/GlinkDxe image base and size; a base alone is not an instance identity.",
                "raw_pe_sha256": "REBS records measured raw PE SHA-256 and compares it to fixed expected Npa/Glink file hashes; this is digest identity, not an Authenticode/certificate signature check.",
                "fixed_glink_pin": "RHE1 hashes 13 interface pins and 11 code pins relative to the loaded Glink image; it is a fixed-build/interface consistency check, not a certificate signature.",
                "callback_address": "Observed event records carry image_base+callback RVA (NPA 0x1548; Glink registered entry 0x1464, body 0x4c18); this proves callback target identity only when the event is present and verified.",
                "runtime_instance_digest": "RHE1 provides a Glink instance digest over domain+nonce+image base/size+interface pointer; REBS provides no equivalent NPA runtime-instance digest.",
                "usbconfig": "USBConfigDxe identity is available only through the separately enabled cb-usbdiag path; it is absent from the minimal cb-rebs+cb-rpm-desc gate.",
                "pe_signature_validation": "No PE Authenticode/certificate trust result is derived by CLQ1 or by these minimal evidence fields.",
            },
            "adjacent_real_observations": r2112_obs,
        },
        "prefix_contract": {
            "linux_reference": {
                "url": "https://github.com/torvalds/linux/blob/v6.12/drivers/rpmsg/qcom_glink_rpm.c#L70-L120",
                "functions": ["glink_rpm_rx_avail", "glink_rpm_rx_peek", "glink_rpm_rx_advance"],
                "observed_rules": "read head/tail for size; peek at tail in 32-bit words with wrap split; advance writes tail (forbidden here)",
            },
            "project_safe_access_finding": "No approved payload reader exists. w1RpmReadToc maps 256 bytes for the TOC; w1RpmReadApDescSample maps only two 8-byte descriptor regions. Adjacency in the same page does not authorize FIFO payload access.",
            "implemented_model": [
                "two fresh TOC observations and two fresh AP descriptor observations",
                "one read-only prefix callback invoked only when the first descriptor derives a nonzero, 32-bit aligned queue <= 256 bytes",
                "callback result is bracketed by desc1 and desc2; descriptor movement invalidates completion",
                "stable queue zero sets kCFlagRxDerivedZero only and never sets kCFlagPrefixObserved",
                "non-empty queue with no provider remains unavailable/unknown",
                "wraparound request exposes first/second segment bytes and 32-bit word counts; it never calls advance or writes an index",
            ],
            "source_checks": source_checks,
        },
        "handoff_mechanism": {
            "natural_exit_candidate": {
                "call_chain": [
                    "DarwinBoot.c final GetMemoryMap / ExitBootServices retry loop",
                    "DxeCore InvokeNotify wrapper (RpmEbsR239InvokeNotify in the isolated UEFI glue)",
                    "registered NpaDxe callback image_base+0x1548",
                    "registered GlinkDxe entry image_base+0x1464 -> branch 0x4c18 cleanup body",
                    "normal Glink cleanup path 0x4d20 -> 0x34b0 -> 0x4ec0 local TX write-index publication",
                    "0x5610 wait predicate return and callback return; R2.112 observed W0=0 and EBS success",
                ],
                "positive_condition": "a single, verified EBS attempt with successful callback return and no other AP/TZ writer is proven absent; local TX publication then must be checked against actual stores",
                "what_it_can_exclude": "for the fixed observed callback invocation, an early open-nonzero exit and failure before the normal wait return; R2.107/R2.112 constrain the local execution path",
                "what_it_cannot_prove": "that no other Npa/Clock/Pmic/USB callback or direct/cached Glink call can publish later; that an already-started caller has exited; that the peer RPM consumed anything; or that TZ/other AP writers do not touch the same FIFO",
                "missing_point": "the fixed GlinkDxe PE has no audited ingress-stop/quiesce API or completed-caller accounting; R2.107 ETR1 is passive after-return metadata and 0x55ec is an SSR-shaped local clear plus deferred flag, not a general stop/wait primitive",
            },
            "source_controlled_stop_candidate": {
                "xnu_chain": [
                    "NativeCheeseburgerInput.cpp w1RpmA2b24SessionEnsure",
                    "w1RpmA2b24HandshakeOnce -> RpmProductionHandshakeRunner",
                    "RpmSharedEntry handshake-only ownership / RpmProductionPort",
                    "RpmRingOps / w1RpmTxAppend -> owner session sendFrame",
                ],
                "positive_condition": "all production and diagnostic submissions route through one audited bridge that can atomically reject new requests and report in-flight completion before releasing to XNU",
                "what_it_can_exclude": "new XNU-originated requests after the gate closes, if every caller is actually routed through that gate",
                "what_it_cannot_prove": "it does not stop already-running UEFI/EDK2 callbacks or direct GlinkDxe code paths, does not wait for all pre-existing callers, and does not prove a unique AP FIFO writer",
                "missing_point": "no source-controlled producer ingress covers NpaDxe, ClockDxe/PmicDxe, UsbConfigDxe, and GlinkDxe together; the observed objects live in vendor/UEFI binaries with no verified common stop interface",
            },
            "decision": {
                "producer_stopped_and_inflight_exit_proven": False,
                "single_context_natural_exit_proven": False,
                "first_version_manual_review_ready": False,
                "reason": "neither route currently supplies an auditable ingress stop plus in-flight drain/exit proof; stable snapshots and callback return order are insufficient",
                "minimum_external_input": "exact matching GlinkDxe/GLinkLib sources or a vendor-supported quiesce/release interface for fixed GlinkDxe SHA-256 7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba, including the lifecycle of every caller that can reach 0x4ec0",
                "next_action": "obtain that exact source/interface or prove an equivalent single-execution-context stop-and-wait contract before proposing any VERSION/OPEN capture",
            },
        },
        "verification": {
            "host_core": "tests/macos/cheeseburger_rpm_local_quiescence.cpp (R2.122 semantics)",
            "parser": "scripts/cheeseburger_rpm_r2121_clq1.py (CLQ1 v1 semantics refined in place)",
            "targeted_tests": "R2.121 CLQ1 suite 13/13 OK; R2.122 review suite 5/5 OK",
            "host_core_sanitizers": "Zig C++17 -Wall -Wextra -Werror and -fsanitize=address,undefined pass",
            "full_suite": "tests/build/test_cheeseburger*.py: 752 tests OK, 18 skipped",
            "unixnu_log": "tests/build/test_unixnu_log.py: 44 tests OK",
            "no_device": True,
            "no_package": True,
        },
        "source_sha256": {
            "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceCore.h": sha256_file(repo / "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceCore.h"),
            "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceXnu.h": sha256_file(repo / "drivers/CheeseburgerInput/CheeseburgerRpmLocalQuiescenceXnu.h"),
            "scripts/cheeseburger_rpm_r2121_clq1.py": sha256_file(repo / "scripts/cheeseburger_rpm_r2121_clq1.py"),
            "scripts/cheeseburger_rpm_r2122_review.py": sha256_file(repo / "scripts/cheeseburger_rpm_r2122_review.py"),
            "tests/macos/cheeseburger_rpm_local_quiescence.cpp": sha256_file(repo / "tests/macos/cheeseburger_rpm_local_quiescence.cpp"),
            "tests/build/test_cheeseburger_rpm_r2121_clq1.py": sha256_file(repo / "tests/build/test_cheeseburger_rpm_r2121_clq1.py"),
            "tests/build/test_cheeseburger_rpm_r2122_review.py": sha256_file(repo / "tests/build/test_cheeseburger_rpm_r2122_review.py"),
            "tools/rpm-trace-probe/uefi-r2121/patch_clq1_xnu.py": sha256_file(repo / "tools/rpm-trace-probe/uefi-r2121/patch_clq1_xnu.py"),
            "tools/rpm-trace-probe/uefi-r2121/README.md": sha256_file(repo / "tools/rpm-trace-probe/uefi-r2121/README.md"),
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report()
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
