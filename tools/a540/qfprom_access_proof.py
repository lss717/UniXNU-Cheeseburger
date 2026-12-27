#!/usr/bin/env python3
"""Evidence-backed access qualification for the CPR4 QFPROM fuse window.

The A2b.7 run proved that five named reads completed once on the target.  It
did not turn the two former boolean fields into independent proof.  This module
therefore makes the proof boundary explicit:

* the XNU 8796.141.3 mapping contract is pinned by source commit, file hashes
  and exact source assertions;
* a runtime observation is bound to the A2b.7 evidence by hashes;
* an access claim is accepted only when separate, reviewable basis records are
  present for XPU/TZ permission, read side-effect freedom and owner/quiescence.

No hardware access, subprocess execution or network access is implemented here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

PROOF_SCHEMA = "a2b8-qfprom-access-v1"
EXPECTED_BOARD = "oneplus,cheeseburger"
EXPECTED_CHIP_ID = 0x05040001
EXPECTED_FUSE_BASE = 0x00784000
EXPECTED_FUSE_SIZE = 0x1000
EXPECTED_ROWS = [39, 41, 65, 66, 100]

XNU_VERSION = "xnu-8796.141.3"
XNU_COMMIT = "1b191cb58250d0705d8a51287127505aa4bc0789"

# Files from the XNU source tree actually used to build the 20G81 payload.
XNU_SOURCE_FILES = {
    "iokit/IOKit/IOMapTypes.h":
        "b1f69f417aba9a7bb08b39299b907da369a0d224f23a25a167809227393770c7",
    "iokit/IOKit/IOMemoryDescriptor.h":
        "56988da525cc7fff243a910f98752d2b76949c5f2d07a3bde2f8f407f6c79cf2",
    "iokit/Kernel/IODeviceMemory.cpp":
        "56024e4d728732a9d8b43b93a1715a8915099e1aa3573200e4aa85b944eff02e",
    "iokit/Kernel/IOMemoryDescriptor.cpp":
        "9963ef1a82cfe5e1bfca797c17c686c54eeea6e631ed349babfc80ac8c824379",
    "osfmk/arm/pmap/pmap.c":
        "78cdd8a97fae341dd2b757c8def4799e824f56e79ccb8d1b654f92cd6c78e375",
    "osfmk/mach/memory_object_types.h":
        "3e9fb05c03b21dad311c952b1ca4e0d5ff6931bc9602b97bec31948a1030206f",
    "osfmk/vm/vm_map.h":
        "5d168bdc917dec6bd729fae6801046f3655e08280fca67b3f4f267469e72973e",
}

# Exact line assertions verified against the pinned tree.  The strings are
# substrings of the numbered line, not whole-file token-free claims.
XNU_ASSERTIONS = (
    ("iokit/IOKit/IOMapTypes.h", 39, "kIOInhibitCache"),
    ("iokit/IOKit/IOMapTypes.h", 57, "kIOMapInhibitCache"),
    ("iokit/IOKit/IOMapTypes.h", 69, "kIOMapReadOnly"),
    ("iokit/IOKit/IOMemoryDescriptor.h", 749,
     "kIOMapReadOnly to allow only read only accesses to the memory"),
    ("iokit/Kernel/IODeviceMemory.cpp", 35, "IODeviceMemory::withRange("),
    ("iokit/Kernel/IODeviceMemory.cpp", 39,
     "IOMemoryDescriptor::withAddressRange("),
    ("iokit/Kernel/IODeviceMemory.cpp", 40,
     "kIODirectionNone | kIOMemoryMapperNone"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 362,
     "[kIOInhibitCache] = {VM_WIMG_IO, MAP_MEM_IO},"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 958, "prot = VM_PROT_READ;"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 959,
     "if (!(kIOMapReadOnly & options)) {"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 960, "prot |= VM_PROT_WRITE;"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 962, "prot &= ref->prot;"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 967,
     "memEntryCacheMode = (MAP_MEM_ONLY | VM_PROT_WRITE | prot | vmProtForCacheMode(cacheMode));"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 1141,
     "memEntryCacheMode"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 1182,
     "vm_map_enter_mem_object(map,"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 1189, "prot,               // cur"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 1190, "prot,               // max"),
    ("iokit/Kernel/IOMemoryDescriptor.cpp", 5678,
     "return createMappingInTask( kernel_task, 0,"),
    ("osfmk/vm/vm_map.h", 1636, "case MAP_MEM_IO:"),
    ("osfmk/arm/pmap/pmap.c", 5651, "case VM_WIMG_IO:"),
    ("osfmk/arm/pmap/pmap.c", 5660,
     "pte = ARM_PTE_ATTRINDX(CACHE_ATTRINDX_DISABLE);"),
    ("osfmk/arm/pmap/pmap.c", 5762, "if (pmap == kernel_pmap) {"),
    ("osfmk/arm/pmap/pmap.c", 5766, "if (prot & VM_PROT_WRITE) {"),
    ("osfmk/arm/pmap/pmap.c", 5770, "pte |= ARM_PTE_AP(AP_RONA);"),
)

TOP_KEYS = {
    "schema", "board", "chip_id", "dtb_fuse_base", "dtb_fuse_size",
    "mapping_owner", "access_mode", "writes", "region_scan", "rows_requested",
    "mapping_contract", "runtime_observation", "permission_evidence",
    "ownership_evidence",
}
CONTRACT_KEYS = {
    "xnu_version", "xnu_commit", "source_digest", "status",
    "runtime_pte_inspected", "files", "assertions",
}
RUNTIME_KEYS = {
    "status", "probe_evidence_sha256", "image_sha256", "com_sha256",
    "reads", "writes", "faults",
}
PERMISSION_KEYS = {
    "runtime_read_observed", "policy_basis", "side_effect_basis",
}
OWNERSHIP_KEYS = {
    "other_xnu_consumers_found", "scan_scope", "quiescence_basis",
}
BASIS_KEYS = {"kind", "artifact", "sha256", "scope", "reviewed"}

PERMISSION_BASIS_KINDS = {"xpu-tz-read-policy", "read-side-effect-free"}
OWNERSHIP_BASIS_KINDS = {"firmware-quiescence", "exclusive-owner"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ProofError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ProofError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_sha256(value) -> str:
    """Hash JSON data independently of checkout line endings and formatting."""
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return sha256_bytes(canonical)


def load_json_no_duplicates(text: str, what: str) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ProofError(f"{what}: duplicate key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as exc:
        raise ProofError(f"{what}: invalid JSON: {exc}") from exc
    require(isinstance(value, dict), f"{what}: top level must be an object")
    return value


def _contract_from_specs(files: dict[str, str], assertions: tuple[tuple[str, int, str], ...]) -> dict:
    ordered_files = [{"path": path, "sha256": files[path]} for path in sorted(files)]
    canonical = json.dumps(ordered_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "xnu_version": XNU_VERSION,
        "xnu_commit": XNU_COMMIT,
        "source_digest": sha256_bytes(canonical),
        "status": "verified",
        "runtime_pte_inspected": False,
        "files": ordered_files,
        "assertions": [
            {"path": path, "line": line, "token": token}
            for path, line, token in assertions
        ],
    }


def expected_mapping_contract() -> dict:
    return _contract_from_specs(XNU_SOURCE_FILES, XNU_ASSERTIONS)


def expected_contract_digest() -> str:
    return expected_mapping_contract()["source_digest"]


def verify_xnu_mapping_contract(
        xnu_root: Path,
        files: dict[str, str] | None = None,
        assertions: tuple[tuple[str, int, str], ...] | None = None,
) -> dict:
    """Verify the pinned source snapshot and return a mapping-contract report."""
    files = XNU_SOURCE_FILES if files is None else files
    assertions = XNU_ASSERTIONS if assertions is None else assertions
    require(isinstance(xnu_root, Path), "xnu_root must be a Path")
    by_path: dict[str, list[tuple[int, str]]] = {}
    for path, line, token in assertions:
        by_path.setdefault(path, []).append((line, token))

    verified_files = []
    for path in sorted(files):
        expected = files[path]
        full = xnu_root / path
        require(full.is_file(), f"missing XNU source file: {path}")
        raw = full.read_bytes()
        actual = sha256_bytes(raw)
        require(actual == expected,
                f"XNU source hash mismatch for {path}: {actual} != {expected}")
        text = raw.decode("utf-8", errors="strict")
        lines = text.splitlines()
        for line, token in by_path.get(path, []):
            require(1 <= line <= len(lines),
                    f"XNU assertion line out of range: {path}:{line}")
            require(token in lines[line - 1],
                    f"XNU assertion mismatch at {path}:{line}: missing {token!r}")
        verified_files.append({"path": path, "sha256": actual})

    return {
        "xnu_version": XNU_VERSION,
        "xnu_commit": XNU_COMMIT,
        "source_digest": _contract_from_specs(files, assertions)["source_digest"],
        "status": "verified",
        "runtime_pte_inspected": False,
        "files": verified_files,
        "assertions": [
            {"path": path, "line": line, "token": token}
            for path, line, token in assertions
        ],
    }


def _parse_int(value, what: str) -> int:
    if isinstance(value, bool):
        raise ProofError(f"{what}: boolean is not an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise ProofError(f"{what}: invalid integer {value!r}") from exc
    raise ProofError(f"{what}: invalid integer type")


def _is_sha256(value) -> bool:
    return isinstance(value, str) and bool(SHA256_RE.fullmatch(value))


def _validate_basis(items, allowed_kinds: set[str], field: str) -> tuple[set[str], list[str]]:
    blockers: list[str] = []
    kinds: set[str] = set()
    if items is None:
        return kinds, blockers
    if not isinstance(items, list):
        return kinds, [f"{field}-malformed"]
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != BASIS_KEYS:
            blockers.append(f"{field}-malformed")
            continue
        kind = item.get("kind")
        artifact = item.get("artifact")
        digest = item.get("sha256")
        scope = item.get("scope")
        if (kind not in allowed_kinds or
                not isinstance(artifact, str) or not artifact or
                artifact.startswith(("/", "\\")) or Path(artifact).is_absolute() or ".." in Path(artifact).parts or
                not _is_sha256(digest) or
                not isinstance(scope, str) or not scope.strip() or
                item.get("reviewed") is not True):
            blockers.append(f"{field}-malformed")
            continue
        kinds.add(kind)
    return kinds, blockers


def _evidence_fault_count(evidence: dict) -> int:
    system = evidence.get("system")
    require(isinstance(system, dict), "runtime evidence missing system")
    keys = ("panic_count", "kernel_trap_count", "kernel_data_abort_count",
            "undefined_kernel_count", "900e_count")
    total = 0
    for key in keys:
        value = system.get(key)
        require(isinstance(value, int) and not isinstance(value, bool) and value >= 0,
                f"runtime evidence invalid system.{key}")
        total += value
    return total


def _validate_runtime_observation(
        section,
        runtime_evidence_path: Path | None,
) -> tuple[list[str], dict | None]:
    blockers: list[str] = []
    if not isinstance(section, dict) or set(section) != RUNTIME_KEYS:
        return ["runtime-observation-malformed"], None
    if section.get("status") != "observed-once":
        blockers.append("runtime-observation-not-single-run")
    for key in ("probe_evidence_sha256", "image_sha256", "com_sha256"):
        if not _is_sha256(section.get(key)):
            blockers.append(f"runtime-{key}-invalid")
    for key, expected in (("reads", 5), ("writes", 0), ("faults", 0)):
        value = section.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value != expected:
            blockers.append(f"runtime-{key}-invalid")
    if blockers or runtime_evidence_path is None:
        return blockers, None

    try:
        raw = runtime_evidence_path.read_bytes()
        evidence = load_json_no_duplicates(raw.decode("utf-8"), "runtime evidence")
        require(canonical_json_sha256(evidence) == section["probe_evidence_sha256"],
                "runtime evidence raw SHA-256 mismatch")
        image = evidence.get("image")
        capture = evidence.get("capture")
        probe = evidence.get("probe")
        require(isinstance(image, dict) and image.get("sha256") == section["image_sha256"],
                "runtime evidence image SHA-256 mismatch")
        require(isinstance(capture, dict) and
                capture.get("com_txt_sha256") == section["com_sha256"],
                "runtime evidence COM SHA-256 mismatch")
        require(isinstance(probe, dict), "runtime evidence missing probe")
        require(probe.get("reads") == section["reads"] and
                probe.get("writes") == section["writes"],
                "runtime evidence read/write counts mismatch")
        faults = _evidence_fault_count(evidence)
        require(faults == section["faults"],
                "runtime evidence fault count mismatch")
    except (OSError, UnicodeDecodeError, ProofError) as exc:
        blockers.append(f"runtime-observation-evidence-mismatch:{exc}")
    return blockers, evidence


def verify_bundle(
        bundle: dict,
        xnu_root: Path | None = None,
        runtime_evidence_path: Path | None = None,
) -> dict:
    """Verify an access proof without ever treating booleans as proof."""
    blockers: list[str] = []

    if not isinstance(bundle, dict):
        return {
            "schema": PROOF_SCHEMA,
            "status": "blocked",
            "accepted_for_model": False,
            "blockers": ["access-proof-not-evidence-backed"],
            "mapping_contract": "blocked",
            "runtime_observation": "blocked",
            "permission": "blocked",
            "ownership": "blocked",
            "source_recheck": "not-run",
        }
    if set(bundle) != TOP_KEYS or bundle.get("schema") != PROOF_SCHEMA:
        return {
            "schema": bundle.get("schema"),
            "status": "blocked",
            "accepted_for_model": False,
            "blockers": ["access-proof-not-evidence-backed"],
            "mapping_contract": "blocked",
            "runtime_observation": "blocked",
            "permission": "blocked",
            "ownership": "blocked",
            "source_recheck": "not-run",
        }

    if bundle.get("board") != EXPECTED_BOARD:
        blockers.append("wrong-board")
    try:
        if _parse_int(bundle.get("chip_id"), "chip_id") != EXPECTED_CHIP_ID:
            blockers.append("wrong-chip-id")
        if _parse_int(bundle.get("dtb_fuse_base"), "dtb_fuse_base") != EXPECTED_FUSE_BASE:
            blockers.append("wrong-fuse-base")
        if _parse_int(bundle.get("dtb_fuse_size"), "dtb_fuse_size") != EXPECTED_FUSE_SIZE:
            blockers.append("wrong-fuse-size")
        if _parse_int(bundle.get("writes"), "writes") != 0:
            blockers.append("writes-not-zero")
    except ProofError:
        blockers.append("access-integer-invalid")
    owner = bundle.get("mapping_owner")
    if not isinstance(owner, str) or not owner.strip():
        blockers.append("mapping-owner-missing")
    if bundle.get("access_mode") != "read-only":
        blockers.append("access-mode-not-read-only")
    if bundle.get("region_scan") is not False:
        blockers.append("region-scan-prohibited")
    if bundle.get("rows_requested") != EXPECTED_ROWS:
        blockers.append("rows-requested-not-exact-five")

    # Mapping contract: exact pinned source manifest and assertions.
    contract = bundle.get("mapping_contract")
    contract_blockers: list[str] = []
    source_recheck = "not-run"
    if not isinstance(contract, dict) or set(contract) != CONTRACT_KEYS:
        contract_blockers.append("mapping-contract-missing")
    else:
        if contract.get("xnu_version") != XNU_VERSION or contract.get("xnu_commit") != XNU_COMMIT:
            contract_blockers.append("mapping-contract-wrong-xnu")
        if contract.get("status") != "verified":
            contract_blockers.append("mapping-contract-unverified")
        if contract.get("runtime_pte_inspected") is not False:
            contract_blockers.append("mapping-contract-claims-runtime-pte")
        expected = expected_mapping_contract()
        if contract.get("files") != expected["files"]:
            contract_blockers.append("mapping-contract-files-mismatch")
        if contract.get("assertions") != expected["assertions"]:
            contract_blockers.append("mapping-contract-assertions-mismatch")
        if contract.get("source_digest") != expected["source_digest"]:
            contract_blockers.append("mapping-contract-digest-mismatch")
        if xnu_root is not None and not contract_blockers:
            try:
                actual = verify_xnu_mapping_contract(xnu_root)
                if actual != contract:
                    contract_blockers.append("mapping-contract-source-recheck-mismatch")
                else:
                    source_recheck = "verified"
            except ProofError:
                contract_blockers.append("mapping-contract-source-recheck-failed")
                source_recheck = "failed"
    blockers.extend(contract_blockers)

    # Runtime observation remains an observation, never a permission proof.
    runtime_blockers, _ = _validate_runtime_observation(
        bundle.get("runtime_observation"), runtime_evidence_path)
    blockers.extend(runtime_blockers)

    # Permission and ownership need separate evidence records.
    permission = bundle.get("permission_evidence")
    permission_complete = False
    if not isinstance(permission, dict) or set(permission) != PERMISSION_KEYS:
        blockers.append("permission-evidence-malformed")
    else:
        if permission.get("runtime_read_observed") is not True:
            blockers.append("runtime-read-not-observed")
        policy_kinds, malformed = _validate_basis(
            permission.get("policy_basis"), {"xpu-tz-read-policy"},
            "permission-policy-basis")
        blockers.extend(malformed)
        if "xpu-tz-read-policy" not in policy_kinds:
            blockers.append("xpu-tz-read-policy-proof-missing")
        side_kinds, malformed = _validate_basis(
            permission.get("side_effect_basis"), {"read-side-effect-free"},
            "read-side-effect-basis")
        blockers.extend(malformed)
        if "read-side-effect-free" not in side_kinds:
            blockers.append("read-side-effect-proof-missing")
        permission_complete = (
            "xpu-tz-read-policy" in policy_kinds and
            "read-side-effect-free" in side_kinds and
            permission.get("runtime_read_observed") is True
        )

    ownership = bundle.get("ownership_evidence")
    ownership_complete = False
    if not isinstance(ownership, dict) or set(ownership) != OWNERSHIP_KEYS:
        blockers.append("ownership-evidence-malformed")
    else:
        other = ownership.get("other_xnu_consumers_found")
        if not isinstance(other, int) or isinstance(other, bool) or other != 0:
            blockers.append("other-xnu-consumers-unknown-or-present")
        scope = ownership.get("scan_scope")
        if not isinstance(scope, str) or not scope.strip():
            blockers.append("owner-scan-scope-missing")
        owner_kinds, malformed = _validate_basis(
            ownership.get("quiescence_basis"), OWNERSHIP_BASIS_KINDS,
            "ownership-quiescence-basis")
        blockers.extend(malformed)
        if not owner_kinds:
            blockers.append("single-owner-quiescence-proof-missing")
        ownership_complete = (
            isinstance(other, int) and not isinstance(other, bool) and other == 0 and
            isinstance(scope, str) and bool(scope.strip()) and bool(owner_kinds)
        )

    accepted = not blockers
    return {
        "schema": PROOF_SCHEMA,
        "status": "accepted" if accepted else "blocked",
        "accepted_for_model": accepted,
        "blockers": blockers,
        "mapping_contract": "verified-source-contract" if not contract_blockers else "blocked",
        "runtime_observation": "observed-once" if not runtime_blockers else "blocked",
        "permission": "proven" if permission_complete else "runtime-observed-only",
        "ownership": "proven" if ownership_complete else "unproven",
        "source_recheck": source_recheck,
        "source_digest": expected_mapping_contract()["source_digest"],
        "runtime_permission_proof": False,
        "runtime_pte_inspected": False,
    }


def derive_bundle(xnu_root: Path, runtime_evidence_path: Path) -> dict:
    contract = verify_xnu_mapping_contract(xnu_root)
    raw = runtime_evidence_path.read_bytes()
    evidence = load_json_no_duplicates(raw.decode("utf-8"), "runtime evidence")
    require(evidence.get("schema") == 1, "runtime evidence schema mismatch")
    image = evidence.get("image")
    capture = evidence.get("capture")
    probe = evidence.get("probe")
    require(isinstance(image, dict) and _is_sha256(image.get("sha256")),
            "runtime evidence image invalid")
    require(isinstance(capture, dict) and _is_sha256(capture.get("com_txt_sha256")),
            "runtime evidence capture invalid")
    require(isinstance(probe, dict), "runtime evidence probe invalid")
    require(probe.get("reads") == 5 and probe.get("writes") == 0,
            "runtime evidence is not a five-read zero-write run")
    require(probe.get("access_proof_known") is False and
            probe.get("owner_proof_known") is False,
            "runtime evidence already claims access or owner proof")
    faults = _evidence_fault_count(evidence)
    require(faults == 0, "runtime evidence reports a kernel fault")

    return {
        "schema": PROOF_SCHEMA,
        "board": EXPECTED_BOARD,
        "chip_id": f"0x{EXPECTED_CHIP_ID:08x}",
        "dtb_fuse_base": f"0x{EXPECTED_FUSE_BASE:08x}",
        "dtb_fuse_size": EXPECTED_FUSE_SIZE,
        "mapping_owner": "xnu-gpu-a2b7-oncegate",
        "access_mode": "read-only",
        "writes": 0,
        "region_scan": False,
        "rows_requested": list(EXPECTED_ROWS),
        "mapping_contract": contract,
        "runtime_observation": {
            "status": "observed-once",
            "probe_evidence_sha256": canonical_json_sha256(evidence),
            "image_sha256": image["sha256"],
            "com_sha256": capture["com_txt_sha256"],
            "reads": 5,
            "writes": 0,
            "faults": 0,
        },
        "permission_evidence": {
            "runtime_read_observed": True,
            "policy_basis": [],
            "side_effect_basis": [],
        },
        "ownership_evidence": {
            "other_xnu_consumers_found": 0,
            "scan_scope": (
                "xnu-8796.141.3 source tree regex qfprom|qcom,cpr4|0x0*784000|0x0*5061000|cpr4-msm8998 -> 0 hits; "
                "consumer; boot firmware and TrustZone quiescence not observed"
            ),
            "quiescence_basis": [],
        },
    }


def _write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    derive = sub.add_parser("derive", help="derive a blocked proof bundle from XNU source and A2b.7 evidence")
    derive.add_argument("--xnu-root", required=True, type=Path)
    derive.add_argument("--runtime-evidence", required=True, type=Path)
    derive.add_argument("--output", required=True, type=Path)

    verify = sub.add_parser("verify", help="verify an access proof bundle")
    verify.add_argument("--proof", required=True, type=Path)
    verify.add_argument("--xnu-root", type=Path)
    verify.add_argument("--runtime-evidence", type=Path)
    verify.add_argument("--output", required=True, type=Path)

    args = parser.parse_args()
    if args.command == "derive":
        bundle = derive_bundle(args.xnu_root, args.runtime_evidence)
        _write_json(args.output, bundle)
        print(f"derived schema={bundle['schema']} source_digest={bundle['mapping_contract']['source_digest']}")
        return 0

    try:
        bundle = load_json_no_duplicates(args.proof.read_text(encoding="utf-8"), "access proof")
        report = verify_bundle(bundle, args.xnu_root, args.runtime_evidence)
    except (OSError, UnicodeDecodeError, ProofError) as exc:
        report = {
            "schema": PROOF_SCHEMA,
            "status": "blocked",
            "accepted_for_model": False,
            "blockers": [f"proof-load-error:{exc}"],
        }
    _write_json(args.output, report)
    print(f"status={report['status']} blockers={len(report.get('blockers', []))}")
    return 0 if report.get("accepted_for_model") else 2


if __name__ == "__main__":
    raise SystemExit(main())
