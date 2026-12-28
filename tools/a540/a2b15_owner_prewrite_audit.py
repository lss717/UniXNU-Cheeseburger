#!/usr/bin/env python3
"""GPU-A2b.15 offline owner-semantics and read-only pre-write audit.

Consumes the compact A2b.14 on-device evidence plus the 18 normalized CB-GA2B14
records, the selected PVT1 FDT and pinned LineageOS SPMI arbiter source.  It
produces an evidence report only; it never touches hardware or opens a write
path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

REVIEW_BASE_COMMIT = "d1f970361bd8cae7242071c0a9c988c5ec4ef79a"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
LINEAGE_FILE = "drivers/spmi/spmi-pmic-arb.c"
LINEAGE_HASH = "f815416387a74b3311af6af9bdbc06d2fb63df03ba95668ddbecdb6791a2c9b5"
VENDOR_DTB_SHA256 = "29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1"

REPO_FILES = {
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h": "90489fd90ed87b5a50431cbe8b79164055d195928c4ee1f6cbf605cb9a001e59",
    "tests/macos/cheeseburger_gpu_a2b15_core.cpp": "5ec32892dc2685b19a3fd06bb6ce6e3254295460d6ec03e92576b673f22738bf",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B14Core.h":
        "e4b1a74f90290c240b7b267246ef0fa5fe78a655498894e4571afa2d316f30f0",
    "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h":
        "1f29c52fb0fa9059786a5c25e3618a9f724d436975d9bb8484c8ea3ef77f569e",
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h":
        "59c53c90eb5f1eece88739a1c7931d7a809339599df7b2d98b1cbebe3c74e9e6",
    "tools/a540/evidence/20g81-a2b14-on-device.json":
        "87f262f297c023aec0d65a00821d946454ef01437226bc596005af36c4daa688",
}

# Exact source-line facts for the v2/v3 and v5 ownership paths and dispatch.
LINEAGE_FACTS = (
    (31, "#define PMIC_ARB_VERSION_V2_MIN"),
    (32, "#define PMIC_ARB_VERSION_V3_MIN"),
    (33, "#define PMIC_ARB_VERSION_V5_MIN"),
    (884, "*mode = 0600;"),
    (914, "pa->apid_data[apid].irq_owner"),
    (915, "SPMI_OWNERSHIP_PERIPH2OWNER(regval)"),
    (916, "pa->apid_data[apid].write_owner = pa->apid_data[apid].irq_owner;"),
    (983, "is_irq_owner = PMIC_ARB_CHAN_IS_IRQ_OWNER(regval);"),
    (985, "regval = readl_relaxed(pa->cnfg +"),
    (987, "pa->apid_data[apid].write_owner"),
    (990, "pa->apid_data[apid].irq_owner = is_irq_owner ?"),
    (996, "if (valid && is_irq_owner &&"),
    (1002, "pa->apid_data[prev_apid].irq_owner"),
    (1047, "rc = pa->ver_ops->ppid_to_apid(pa, sid, addr, &apid);"),
    (1052, "*mode |= 0400;"),
    (1054, "if (pa->ee == pa->apid_data[apid].write_owner)"),
    (1055, "*mode |= 0200;"),
    (1067, "pmic_arb_ppid_to_apid_v2(pa, sid, addr, &apid)"),
    (1071, "0x1000 * pa->ee + 0x8000 * apid"),
    (1173, "return 0x800 + 0x4 * n;"),
    (1209, "static const struct pmic_arb_ver_ops pmic_arb_v3 = {"),
    (1211, "pmic_arb_ppid_to_apid_v2"),
    (1212, "pmic_arb_mode_v1_v3"),
    (1214, "pmic_arb_offset_v2"),
    (1220, "pmic_arb_channel_map_offset_v2"),
    (1289, "hw_ver = readl_relaxed(core + PMIC_ARB_VERSION);"),
    (1291, "if (hw_ver < PMIC_ARB_VERSION_V2_MIN)"),
    (1298, "if (hw_ver < PMIC_ARB_VERSION_V3_MIN)"),
    (1300, "else if (hw_ver < PMIC_ARB_VERSION_V5_MIN)"),
    (1301, "pa->ver_ops = &pmic_arb_v3;"),
    (1303, "pa->ver_ops = &pmic_arb_v5;"),
)

KIND_ORDER = (
    "gate-open", "board-pass", "isolation", "map", "ownership",
    "consumer-apids", "consumer-owners", "consumer-lanes",
    "probe-lane-before", "identity", "capture", "probe-lane-after",
    "cfg-set", "cfg-uls", "baseline", "evidence", "writes", "done",
)

# Pre-write blocker bits, identical to CheeseburgerGpuA2B15Core.h.
B = {
    "replay-invalid": 1 << 0,
    "reported-values-inconsistent": 1 << 1,
    "pmic-writes-observed": 1 << 2,
    "capture-incomplete": 1 << 3,
    "owner-semantics-unresolved": 1 << 4,
    "local-owner-unverified": 1 << 5,
    "shared-lock-lane-unverified": 1 << 6,
    "rpm-w1-raw-conflict": 1 << 7,
    "external-consumer-state-unknown": 1 << 8,
    "external-consumer-conflict": 1 << 9,
    "baseline-invalid": 1 << 10,
    "baseline-drift": 1 << 11,
    "fresh-reread-missing": 1 << 12,
    "owner-changed-at-reread": 1 << 13,
    "baseline-changed-at-reread": 1 << 14,
    "reread-timeout-or-lane-poisoned": 1 << 15,
    "actual-rail-state-unknown": 1 << 16,
    "pm8005-write-path-missing": 1 << 17,
    "rpm-owner-not-ready": 1 << 18,
    "gx-supply-not-ready": 1 << 19,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_code(text: str) -> int:
    return {"not-attempted": 0, "ok": 1, "timeout": 2, "failed": 3}[text]


def parse_a2b14_source(com_path: Path, expected_com_sha256: str | None = None) -> dict:
    text = com_path.read_text(encoding="utf-8", errors="replace")
    digest = sha256_bytes(com_path.read_bytes())
    if expected_com_sha256 is not None:
        require(digest == expected_com_sha256,
                "raw COM SHA-256 does not match pinned A2b.14 evidence")

    version_lines = [line.strip() for line in text.splitlines()
                     if "CB-IN keys init" in line]
    require(len(version_lines) == 1,
            f"expected one CB-IN keys init line, found {len(version_lines)}")
    version_line = version_lines[0]
    vm = re.search(r"CB-IN keys init arb=([0-9a-fA-F]+) feat=([0-9a-fA-F]+)", version_line)
    require(vm is not None, "cannot parse CB-IN keys init arb/feat")
    arb = int(vm.group(1), 16)
    feat = int(vm.group(2), 16)
    require(arb == 0x30000000, f"unexpected observed arb version 0x{arb:08x}")
    require(feat == 3, f"unexpected observed arb feature set 0x{feat:x}")

    records = []
    for match in re.finditer(r"CB-GA2B14", text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        if line_end < 0:
            line_end = len(text)
        line = text[line_start:line_end]
        tail = line[match.start() - line_start + len("CB-GA2B14"):].strip()
        if tail.startswith("stage=gate"):
            require("result=open" in tail, "A2b14 gate was not open")
            records.append({"kind": "gate-open", "v": [1]})
        elif tail.startswith("board"):
            require("ok=1" in tail and "result=pass" in tail, "A2b14 board gate failed")
            records.append({"kind": "board-pass", "v": [1, 1]})
        elif tail.startswith("isolation"):
            m = re.search(r"w1=(\d+) prior_gpu=(\d+) new_rpm_reader=(\d+) rpm_global=(\w+)", tail)
            require(m is not None, "cannot parse isolation record")
            records.append({"kind": "isolation", "v": [
                int(m.group(1)), int(m.group(2)), int(m.group(3)),
                1 if m.group(4) == "unknown" else 0]})
        elif tail.startswith("map "):
            m = re.search(r"result=(\w+) matches=(\d+) apid=(\d+) own=(\d+) raw=([0-9a-fA-F]+)", tail)
            require(m is not None, "cannot parse map record")
            records.append({"kind": "map", "v": [
                0 if m.group(1) == "ok" else 99,
                int(m.group(2)), int(m.group(3)), int(m.group(4)),
                int(m.group(5), 16)]})
        elif tail.startswith("ownership"):
            m = re.search(r"apid=(\d+) ppid=([0-9a-fA-F]+) sid=(\d+) per=([0-9a-fA-F]+) "
                          r"own=(\d+) raw=([0-9a-fA-F]+) wr_ee=(\d+) irq_ee=(\d+) "
                          r"read_owner=(\w+)", tail)
            require(m is not None, "cannot parse ownership record")
            require(m.group(9) == "unknown", "ownership record overclaimed read owner")
            records.append({"kind": "ownership", "v": [
                int(m.group(1)), int(m.group(2), 16), int(m.group(3)),
                int(m.group(4), 16), int(m.group(5)), int(m.group(6), 16),
                int(m.group(7)), int(m.group(8))]})
        elif tail.startswith("consumer-apids"):
            m = re.search(r"a0=(-?\d+) a1=(-?\d+) a2=(-?\d+) r=(-?\d+) o=(-?\d+) "
                          r"active=(\d+) scan=(\d+)", tail)
            require(m is not None, "cannot parse consumer-apids record")
            records.append({"kind": "consumer-apids", "v": [
                int(m.group(i)) for i in range(1, 8)]})
        elif tail.startswith("consumer-owners"):
            m = re.search(r"a0=(\d+) a1=(\d+) a2=(\d+) r=(\d+) o=(\d+)", tail)
            require(m is not None, "cannot parse consumer-owners record")
            records.append({"kind": "consumer-owners", "v": [
                int(m.group(i)) for i in range(1, 6)]})
        elif tail.startswith("consumer-lanes"):
            m = re.search(r"h=(\d+)/(\d+)/(\d+) t=(\d+)/(\d+)/(\d+) c=(\d+)/(\d+)/(\d+)", tail)
            require(m is not None, "cannot parse consumer-lanes record")
            records.append({"kind": "consumer-lanes", "v": [
                int(m.group(i)) for i in range(1, 10)]})
        elif tail.startswith("probe-lane before"):
            m = re.search(r"g=(\d+) a=(\d+) p=(\d+)", tail)
            require(m is not None, "cannot parse probe-lane before")
            records.append({"kind": "probe-lane-before", "v": [
                int(m.group(1)), int(m.group(2)), int(m.group(3))]})
        elif tail.startswith("identity"):
            m = re.search(r"result=(\w+) type=([0-9a-fA-F]+) subtype=([0-9a-fA-F]+) reads=(\d+)", tail)
            require(m is not None, "cannot parse identity record")
            records.append({"kind": "identity", "v": [
                1 if m.group(1) == "ok" else 0, int(m.group(2), 16),
                int(m.group(3), 16), int(m.group(4))]})
        elif tail.startswith("capture"):
            m = re.search(r"result=(\w+) reads=(\d+) wr_txn=(\d+) wr_cb=(\d+)", tail)
            require(m is not None, "cannot parse capture record")
            records.append({"kind": "capture", "v": [
                1 if m.group(1) == "success" else 0, int(m.group(2)),
                int(m.group(3)), int(m.group(4))]})
        elif tail.startswith("probe-lane after"):
            m = re.search(r"g=(\d+) a=(\d+) p=(\d+)", tail)
            require(m is not None, "cannot parse probe-lane after")
            records.append({"kind": "probe-lane-after", "v": [
                int(m.group(1)), int(m.group(2)), int(m.group(3))]})
        elif tail.startswith("cfg set"):
            m = re.search(r"set=([0-9a-fA-F]+)/(\d+) rd=(\w+) mode=([0-9a-fA-F]+)/(\w+) "
                          r"rd=(\w+) en=([0-9a-fA-F]+)/(\d+) rd=(\w+)", tail)
            require(m is not None, "cannot parse cfg set record")
            records.append({"kind": "cfg-set", "v": [
                int(m.group(1), 16), int(m.group(2)), read_code(m.group(3)),
                int(m.group(4), 16), 1 if m.group(5) == "auto" else 0,
                read_code(m.group(6)), int(m.group(7), 16), int(m.group(8)),
                read_code(m.group(9))]})
        elif tail.startswith("cfg uls"):
            m = re.search(r"uls=([0-9a-fA-F]+)/(\d+) rd=(\w+) step=([0-9a-fA-F]+)/(\d+) "
                          r"rd=(\w+) summary=(\w+)", tail)
            require(m is not None, "cannot parse cfg uls record")
            summary = {"disabled": 0, "ok": 1, "partial": 2, "incomplete": 3}.get(m.group(7), 9)
            records.append({"kind": "cfg-uls", "v": [
                int(m.group(1), 16), int(m.group(2)), read_code(m.group(3)),
                int(m.group(4), 16), int(m.group(5)), read_code(m.group(6)),
                summary]})
        elif tail.startswith("baseline"):
            m = re.search(r"internal=(\d+) reference=(\d+) drift=(\d+) compat=(\d+)", tail)
            require(m is not None, "cannot parse baseline record")
            records.append({"kind": "baseline", "v": [int(m.group(i)) for i in range(1, 5)]})
        elif tail.startswith("evidence"):
            records.append({"kind": "evidence", "v": [0]})
        elif tail.startswith("writes"):
            m = re.search(r"obsreads=(\d+) obs_cmd=(\d+) pmicwr=(\d+) provider_wr=(\d+) "
                          r"wr_cb=(\d+) err=([0-9a-fA-F]+)", tail)
            require(m is not None, "cannot parse writes record")
            records.append({"kind": "writes", "v": [int(m.group(i), 16) for i in range(1, 7)]})
        elif tail.startswith("stage=done"):
            m = re.search(r"result=(\w+) obsreads=(\d+) obs_cmd=(\d+) pmicwr=(\d+) "
                          r"provider_wr=(\d+) wr_cb=(\d+) err=([0-9a-fA-F]+)", tail)
            require(m is not None, "cannot parse done record")
            records.append({"kind": "done", "v": [
                1 if m.group(1) == "ok" else 0, int(m.group(2)), int(m.group(3)),
                int(m.group(4)), int(m.group(5)), int(m.group(6)),
                int(m.group(7), 16)]})
        else:
            raise ValueError(f"unknown CB-GA2B14 record: {tail[:80]!r}")

    require(tuple(r["kind"] for r in records) == KIND_ORDER,
            f"A2b14 record order mismatch: {[r['kind'] for r in records]}")
    return {
        "com_sha256": digest,
        "version_line": version_line,
        "arb_version": f"0x{arb:08x}",
        "features": feat,
        "record_count": len(records),
        "records": records,
    }


def verify_lineage_sources(lineage_root: Path) -> dict:
    path = lineage_root / LINEAGE_FILE
    require(path.is_file(), f"missing Lineage source: {LINEAGE_FILE}")
    actual = sha256_bytes(path.read_bytes())
    require(actual == LINEAGE_HASH, f"Lineage source hash mismatch: {LINEAGE_FILE}")
    lines = path.read_text(encoding="utf-8").splitlines()
    for line_number, token in LINEAGE_FACTS:
        require(1 <= line_number <= len(lines),
                f"Lineage assertion line invalid: {LINEAGE_FILE}:{line_number}")
        require(token in lines[line_number - 1],
                f"Lineage assertion mismatch: {LINEAGE_FILE}:{line_number}: {token!r}")
    return {
        "commit": LINEAGE_COMMIT,
        "file": LINEAGE_FILE,
        "sha256": actual,
        "status": "verified",
        "facts_verified": len(LINEAGE_FACTS),
    }


def verify_board(board_dtb: Path) -> dict:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import board_inventory as bi
    spec = json.loads((Path(__file__).resolve().parent / "target_20g81.json").read_text(
        encoding="utf-8"))["board"]["dtb"]
    raw = board_dtb.read_bytes()
    require(len(raw) == spec["bytes"], "vendor DTB size mismatch")
    require(sha256_bytes(raw) == spec["sha256"], "vendor DTB SHA-256 mismatch")
    require(sha256_bytes(raw) == VENDOR_DTB_SHA256, "pinned vendor DTB hash mismatch")
    fdts = bi.parse_container(raw, spec["fdt_count"])
    fdt = bi.select_board(fdts, spec["board_id"])
    require(fdt.index == 3 and fdt.offset == spec["pvt1_offset"] and
            fdt.total == spec["pvt1_bytes"], "PVT1 FDT selection mismatch")

    spmi_path = "/soc/qcom,spmi@800f000"
    spmi = fdt.nodes[spmi_path]
    require(b"qcom,spmi-pmic-arb\0" in spmi.get("compatible", b""),
            "SPMI arbiter compatible missing")
    require(bi.u32_values(spmi.get("qcom,channel"), "qcom,channel") == [0],
            "SPMI channel is not 0")
    require(bi.u32_values(spmi.get("qcom,ee"), "qcom,ee") == [0],
            "SPMI EE is not 0")
    require(bi.u32_values(spmi.get("qcom,reserved-chan"), "qcom,reserved-chan") == [511],
            "SPMI reserved-chan is not 511")

    pm8005_path = spmi_path + "/qcom,pm8005@5"
    pm8005 = fdt.nodes[pm8005_path]
    require(b"qcom,spmi-pmic\0" in pm8005.get("compatible", b""),
            "PM8005 is not a qcom,spmi-pmic")
    pm_reg = bi.u32_values(pm8005.get("reg"), "pm8005 reg")
    require(pm_reg == [5, 0], f"PM8005 reg mismatch: {pm_reg}")

    s1_path = pm8005_path + "/regulator@1400"
    s1 = fdt.nodes[s1_path]
    require(b"qcom,qpnp-regulator\0" in s1.get("compatible", b""),
            "PM8005 S1 compatible mismatch")
    reg = bi.u32_values(s1.get("reg"), "PM8005 S1 reg")
    require(reg == [0x1400, 0x100], f"PM8005 S1 reg mismatch: {reg}")
    require(bi.u32_values(s1.get("qcom,enable-time"), "qcom,enable-time") == [500],
            "PM8005 S1 enable time is not 500us")
    require(b"qcom,force-type" not in s1, "PM8005 S1 unexpectedly has force-type")
    sid = pm_reg[0]
    ppid = (sid << 8) | ((reg[0] >> 8) & 0xff)
    require(ppid == 0x514, f"PM8005 S1 PPID mismatch: 0x{ppid:03x}")
    return {
        "fdt_index": fdt.index,
        "fdt_offset": fdt.offset,
        "fdt_bytes": fdt.total,
        "dtb_sha256": sha256_bytes(raw),
        "spmi_path": spmi_path,
        "spmi_compatible": "qcom,spmi-pmic-arb",
        "channel": 0,
        "ee": 0,
        "reserved_chan": 511,
        "pm8005_path": s1_path,
        "sid": sid,
        "ppid": f"0x{ppid:03x}",
        "reg_base": "0x1400",
        "reg_size": "0x100",
        "enable_time_us": 500,
        "force_type_present": False,
    }


def verify_repo_sources(root: Path) -> dict:
    hashes = {}
    for rel, expected in REPO_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing A2b.15 source: {rel}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"A2b.15 source hash mismatch: {rel}")
        hashes[rel] = actual
    core = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h").read_text(
        encoding="utf-8")
    test = (root / "tests/macos/cheeseburger_gpu_a2b15_core.cpp").read_text(
        encoding="utf-8")
    for token in ("resolveSpmiOwnerSemantics", "pmic_arb_mode_v1_v3",
                  "replayA2b14Records", "evaluateA2b15Prewrite",
                  "authorizes_write = false", "Pm8005OwnerBinding",
                  "kPrewriteBlockerExternalUnknown", "fresh_reread"):
        require(token in core, f"A2b.15 core missing token: {token!r}")
    for token in ("PASS: GPU-A2b.15 owner semantics and read-only pre-write regressions",
                  "BindingBlocked", "Incomplete", "Pm8005ProviderOutcome::InvalidBaseline",
                  "rpm-w1-raw-diagnostic-selected", "external-consumer-state-unknown"):
        require(token in test or token in core,
                f"A2b.15 regression missing token: {token!r}")
    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    for forbidden in ("CheeseburgerGpuA2B15Core.h", "CheeseburgerGpuA2B15.h"):
        require(forbidden not in native,
                f"A2b.15 offline core was unexpectedly wired into Native: {forbidden}")
    return hashes


def build_report(root: Path, lineage_root: Path, source: dict,
                 board_dtb: Path | None = None) -> dict:
    require(source.get("record_count") == 18, "A2b14 record count is not 18")
    require(tuple(r["kind"] for r in source["records"]) == KIND_ORDER,
            "A2b14 normalized record order mismatch")

    # The board's observed version is 0x30000000.  The Linux dispatch at
    # lines 1289-1303 selects pmic_arb_v3; v3 uses the v2 ppid_to_apid and
    # mode_v1_v3, so find_apid (not v5 map parsing) supplies the owner aliases.
    # Therefore the single ownership-table low3 field implies both derived
    # write_owner and irq_owner on this board; the raw field itself contains
    # neither a separate read owner nor a global exclusion proof.
    owner_resolution = {
        "raw_owner_observed": True,
        "raw_owner_value": "0x00000000",
        "raw_owner_low3": 0,
        "raw_owner_reserved_zero": True,
        "branch": "v3",
        "version_dispatch": (
            "hw_ver=0x30000000 satisfies V3_MIN(0x30000000) <= hw_ver < "
            "V5_MIN(0x50000000); pmic_arb_v3 selected"
        ),
        "v3_ops": {
            "ppid_to_apid": "pmic_arb_ppid_to_apid_v2",
            "mode": "pmic_arb_mode_v1_v3",
            "offset": "pmic_arb_offset_v2",
            "channel_map_offset": "pmic_arb_channel_map_offset_v2",
        },
        "derived_write_owner": 0,
        "derived_irq_owner": 0,
        "derivation_basis": (
            "spmi-pmic-arb.c:912-916: pmic_arb_find_apid reads ownership table "
            "and assigns write_owner = irq_owner = low3; reached through "
            "pmic_arb_ppid_to_apid_v2 selected by pmic_arb_v3"
        ),
        "v5_contrast": {
            "lines": "983-1004",
            "behavior": (
                "pmic_arb_read_apid_map_v5 uses map word bit24 as is_irq_owner, "
                "reads ownership table separately as write_owner, and applies "
                "duplicate-PPID irq-owner override rules"
            ),
            "applies_to_board": False,
        },
        "read_owner_known": False,
        "global_exclusive_owner_known": False,
        "unproven": [
            "hardware enforcement beyond the selected Linux source dispatch",
            "an independent read owner (v3 exposes no separate field)",
            "global ownership/quiescence across every possible XNU/secure-world consumer",
        ],
    }

    # The actual normalized records prove the local read path but not the
    # external consumer, physical rail, or write path.
    s1_blockers = [
        "external-consumer-state-unknown",
        "fresh-reread-missing",
        "actual-rail-state-unknown",
        "pm8005-write-path-missing",
    ]
    s1_mask = sum(B[x] for x in s1_blockers)
    gx_mask = s1_mask | B["rpm-owner-not-ready"] | B["gx-supply-not-ready"]

    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-owner-semantics-and-readonly-prewrite",
        "hardware_access": False,
        "runtime_write_permit": False,
        "production_write_path": False,
        "repo_files": verify_repo_sources(root),
        "source_audit": verify_lineage_sources(lineage_root),
        "board_fdt": verify_board(board_dtb) if board_dtb is not None else {
            "status": "not-rechecked-here",
            "pinned_vendor_dtb_sha256": VENDOR_DTB_SHA256,
            "expected_fdt_index": 3,
        },
        "on_device_source": source,
        "owner_semantics": owner_resolution,
        "a2b14_compact_crosscheck": {
            "map_result": "ok",
            "map_matches": 1,
            "apid": 1,
            "ppid": "0x514",
            "sid": 5,
            "peripheral": "0x14",
            "owner_raw": "0x00000000",
            "derived_write_owner": 0,
            "derived_irq_owner": 0,
            "identity_type": "0x1c",
            "identity_subtype": "0x0a",
            "capture_reads": 5,
            "capture_write_transactions": 0,
            "capture_write_callbacks": 0,
            "observer_commands": 7,
            "pmic_peripheral_writes": 0,
            "software_enable_bit": "0x00",
            "baseline": {
                "voltage_raw": "0x02f0",
                "voltage_uv": 752000,
                "mode_raw": "0x06",
                "enable_raw": "0x00",
                "upper_limit_raw": "0x0460",
                "upper_limit_uv": 1120000,
                "step_raw": "0x81",
                "slew_uv_per_us": 4363,
                "summary": "disabled",
            },
        },
        "prewrite_decision": {
            "local_owner_verified": True,
            "local_owner_scope": "PmicButtons shared SPMI manager + unique APID/PPID mapping + EE0 ownership field + FTS426 identity; not a global RPM/SPMI exclusion proof",
            "shared_lock_lane_ready": True,
            "provider_binding": {
                "shared_spmi_owner_ready": True,
                "shared_lock_and_lane_ready": True,
                "unique_ppid_514_ee0_mapping": True,
                "fts426_identity_verified": True,
                "external_consumer_state_known": False,
            },
            "baseline_internal_ok": True,
            "baseline_reference_match": True,
            "baseline_drift": False,
            "software_enable_bit_observed": True,
            "software_enable_bit_set": False,
            "actual_rail_state_known": False,
            "rail_inferred_from_enable": False,
            "w1_zero_observed": True,
            "w1_conflict": False,
            "rpm_global_owner_proven": False,
            "rpm_inferred_from_w1": False,
            "rpm_owner_first_blocker": "rpm-production-owner-missing",
            "gx_supply_first_blocker": "pm8005-s1-provider-missing",
            "s1_blocker_mask": f"0x{s1_mask:x}",
            "s1_blockers": s1_blockers,
            "s1_first_blocker": "external-consumer-state-unknown",
            "s1_preconditions_met": False,
            "gx_blocker_mask": f"0x{gx_mask:x}",
            "gx_first_blocker": "external-consumer-state-unknown",
            "gx_preconditions_met": False,
            "authorizes_write": False,
            "runtime_write_permit": False,
        },
        "first_missing_evidence": {
            "s1_independent_experiment": "external-consumer-state-unknown",
            "why": (
                "A2b.14 observes one APID mapping, EE0 ownership field, known PmicButtons "
                "consumers and a clean local lane, but cannot see other XNU, secure-world "
                "or bootloader consumers of PM8005 S1. w1=0 only says this probe did not "
                "run W1; enable=0 only reads the COMMON2 software bit, not the rail."
            ),
            "acquisition": [
                "enumerate every PM8005 S1 consumer/channel in the running XNU and obtain the single shared owner's live ownership/quiescence evidence",
                "obtain an approved bootloader/TrustZone handoff statement for PM8005 S1 state; do not infer it from w1=0, enable=0, or one APID mapping",
                "at the future write site, perform a fresh owner/config/lane reread immediately before arming; old A2b.14 records are not a write-time snapshot",
                "measure actual rail state with an approved and independently verified method, separate from COMMON2 setpoint and enable bit",
                "before any production write, bind exactly one PmicButtons-owned write callback/lane and prove bounded rollback; none is wired in this branch",
            ],
            "not_accepted_as_proof": [
                "w1=0",
                "software enable raw=0",
                "one APID mapping alone",
                "A2b.4 baseline equality alone",
                "local object ownership",
            ],
        },
        "supply_chain": {
            "S1_standalone": {
                "resource": "PM8005 S1 qcom,qpnp-regulator, SPMI SID 5 / PPID 0x514, enable-time 500 us",
                "observed": [
                    "unique APID 1 mapping and EE0 ownership field",
                    "FTS426 identity 0x1c/0x0a",
                    "five COMMON2/step captures, baseline 752mV mode auto software-disabled, drift 0",
                    "local lane clean before/after, observer commands 7, PMIC writes 0",
                ],
                "missing": [
                    "external consumer/quiescence proof (first missing evidence)",
                    "fresh pre-write owner/config/lane reread",
                    "actual rail state (software enable=0 is not rail off)",
                    "production PmicButtons write callback/bounded rollback path",
                ],
                "does_not_require_yet": [
                    "CPR4 programming",
                    "mem-acc selector",
                    "shared MX/RPM vote",
                    "gfx3d root clock",
                    "GX GDSC/clamp/reset",
                ],
                "first_missing_evidence": "external-consumer-state-unknown",
                "experiment_ready": False,
            },
            "GX_powerup": {
                "dependency_order": [
                    "PM8005 S1 (SPMI qpnp-regulator)",
                    "CPR4 gfx_corner (MMSS)",
                    "gfx_mem_acc",
                    "shared MX rwmx/id0 through one RPM owner",
                    "gfx3d_clk_src/root clock",
                    "GX GDSC/reset/clamp with verified GDSCR wait state",
                ],
                "current_supply_first_blocker": "pm8005-s1-provider-missing",
                "current_rpm_first_blocker": "rpm-production-owner-missing",
                "remaining_missing": [
                    "RPM global owner/identity/single reader/writer/transport/RX/quiescence and authoritative MX baseline",
                    "CPR4 controller owner and access-proofed fuse/calibration input",
                    "calibrated PM8005 S1 target (660mV remains a model prediction)",
                    "gfx_mem_acc provider",
                    "gfx3d root-clock owner",
                    "GX GDSC owner, reset/clamp sequencing, GDSCR wait configuration",
                ],
                "first_missing_evidence": "external-consumer-state-unknown (then RPM owner and MX baseline after S1)",
                "experiment_ready": False,
            },
        },
        "tests_required_before_any_write": [
            "owner mismatch/change and fresh-reread mismatch",
            "baseline drift/invalid",
            "external consumer unknown/conflict",
            "W1 raw diagnostic selected/touched",
            "read timeout or poisoned lane",
            "provider binding blocked and invalid baseline with zero write callbacks",
            "lease preflight blocked with zero provider/MX/transport calls",
        ],
        "notes": [
            "A2b.14 historical evidence files were not modified.",
            "A2b.15 is pure offline source/evidence replay; no image, device run, RPM, PMIC write, voltage change or production write path is introduced.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--lineage-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--com", type=Path)
    parser.add_argument("--board-dtb", type=Path)
    args = parser.parse_args()
    try:
        source = None
        if args.com is not None:
            compact_path = args.root / "tools/a540/evidence/20g81-a2b14-on-device.json"
            compact = json.loads(compact_path.read_text(encoding="utf-8"))
            source = parse_a2b14_source(
                args.com, compact["capture"]["com_txt"]["sha256"])
        else:
            if not args.output.is_file():
                raise ValueError("--com is required when the output does not yet exist")
            old = json.loads(args.output.read_text(encoding="utf-8"))
            source = old["on_device_source"]
        report = build_report(
            args.root.resolve(), args.lineage_root.resolve(), source,
            args.board_dtb.resolve() if args.board_dtb is not None else None)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.15 owner semantics/prewrite audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
