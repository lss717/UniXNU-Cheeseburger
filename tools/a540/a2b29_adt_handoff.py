#!/usr/bin/env python3
"""GPU-A2b.29 end-to-end offline ADT -> DarwinBoot -> XNU handoff test.

The test builds the cheeseburger ADT from the real board.toml, compiles the
actual DarwinBoot AdtNode/WriteRpmObservation code plus the XNU observation
parser on the host, and checks byte-level changes.  It never opens a device or
maps memory.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / "devices/cheeseburger/board.toml"
DTS = ROOT / "devices/cheeseburger/dts/cheeseburger.dts"
FIXTURE = ROOT / "tests/a540/fixtures/cheeseburger-hardware.json"
DARWIN = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
RPMO = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h"
XNU = ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h"
HARNESS = ROOT / "tests/macos/cheeseburger_rpm_handoff_e2e.cpp"

PROPERTY = "unixnu,rpm-boot-observation-v1"
OBSERVATION_SIZE = 184
DETERMINISTIC_CHIP = "0x1122334455667788"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def fixture_hardware():
    blob = json.loads(FIXTURE.read_text(encoding="utf-8"))
    dtb = base64.b64decode(blob["dtb_base64"], validate=True)
    require(sha256(dtb) == blob["dtb_sha256"], "hardware DTB fixture hash mismatch")
    require(sha256(DTS.read_bytes()) == blob["source_dts_sha256"],
            "hardware DTS source changed without refreshing the fixture")
    return dtb, blob


def hardware_dtb_bytes(work: Path | None = None) -> tuple[bytes, dict]:
    """Recompile the real DTS when the pinned DTSI/dtc are available, else use fixture."""
    fixed, fixture = fixture_hardware()
    dtc = shutil.which("dtc") or ("/opt/local/bin/dtc" if Path("/opt/local/bin/dtc").is_file() else None)
    dtsi = None
    for candidate in sorted((ROOT / "out/feeds").glob("*/dts/msm8998.dtsi")):
        if sha256(candidate.read_bytes()) == fixture["soc_dtsi_sha256"]:
            dtsi = candidate
            break
    if work is None or dtc is None or dtsi is None:
        return fixed, {
            "mode": "fixture",
            "sha256": fixture["dtb_sha256"],
            "source_dts_sha256": fixture["source_dts_sha256"],
            "soc_dtsi_sha256": fixture["soc_dtsi_sha256"],
        }
    output = work / "cheeseburger-hardware.dtb"
    subprocess.run([dtc, "-I", "dts", "-O", "dtb", "-o", str(output),
                    "-i", str(dtsi.parent), str(DTS)],
                   check=True, capture_output=True, text=True, timeout=30)
    built = output.read_bytes()
    require(sha256(built) == fixture["dtb_sha256"],
            "recompiled hardware DTB differs from the pinned fixture")
    return built, {
        "mode": "recompiled",
        "sha256": sha256(built),
        "source_dts_sha256": fixture["source_dts_sha256"],
        "soc_dtsi_sha256": fixture["soc_dtsi_sha256"],
    }


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _node_name(data: bytes, offset: int) -> str:
    if offset + 44 > len(data):
        raise ValueError("truncated ADT node")
    length = struct.unpack_from("<I", data, offset + 40)[0]
    if offset + 44 + length > len(data):
        raise ValueError("truncated ADT node name")
    raw = data[offset + 44:offset + 44 + length]
    return raw.split(b"\0", 1)[0].decode("utf-8")


def scan_adt_properties(data: bytes):
    records = []

    def walk(offset: int, path: tuple[str, ...]) -> int:
        if offset + 8 > len(data):
            raise ValueError("truncated ADT node header")
        prop_count, child_count = struct.unpack_from("<II", data, offset)
        cursor = offset + 8
        for _ in range(prop_count):
            if cursor + 36 > len(data):
                raise ValueError("truncated ADT property")
            key = data[cursor:cursor + 32].split(b"\0", 1)[0].decode("ascii")
            length = struct.unpack_from("<I", data, cursor + 32)[0]
            value_offset = cursor + 36
            if value_offset + length > len(data):
                raise ValueError("truncated ADT property value")
            records.append({
                "path": path,
                "key": key,
                "length_offset": cursor + 32,
                "value_offset": value_offset,
                "length": length,
            })
            cursor = _align4(value_offset + length)
        for _ in range(child_count):
            child_name = _node_name(data, cursor)
            cursor = walk(cursor, path + (child_name,))
        return cursor

    root_name = _node_name(data, 0)
    end = walk(0, (root_name,))
    require(end == len(data), "ADT scanner did not consume the exact tree")
    return records


def observation_property(data: bytes) -> dict:
    found = [item for item in scan_adt_properties(data)
             if item["path"] == ("device-tree", "chosen") and item["key"] == PROPERTY]
    require(len(found) == 1, "generated ADT must contain one chosen observation property")
    require(found[0]["length"] == OBSERVATION_SIZE,
            "generated observation placeholder has the wrong length")
    return found[0]


def generate_adt(work: Path, hardware: bytes | None = None) -> tuple[bytes, dict]:
    sys.path.insert(0, str(ROOT / "scripts"))
    from unixnu import devicetree  # noqa: E402

    if hardware is None:
        hardware, _ = hardware_dtb_bytes()
    board = tomllib.loads(BOARD.read_text(encoding="utf-8"))
    hardware_path = work / "hardware.dtb"
    hardware_path.write_bytes(hardware)
    seed = bytes((index * 13 + 7) & 0xFF for index in range(256))
    with mock.patch.object(devicetree.os, "urandom", return_value=seed) as urandom:
        adt = devicetree.generate(
            hardware_path, board, unique_chip_id=DETERMINISTIC_CHIP,
            data=True, trust=True, addon=True, root_policies=True,
            device_identity=None)
        urandom.assert_called_once_with(256)
    return adt, board


def compiler_commands() -> tuple[list[str], list[str]]:
    if sys.platform == "darwin" and shutil.which("xcrun"):
        return ["xcrun", "clang"], ["xcrun", "clang++"]
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    if not clang or not clangxx:
        raise RuntimeError("host clang/clang++ is required for the A2b.29 DarwinBoot replay")
    return [clang], [clangxx]


def bridge_source(include_correlated: bool = False) -> str:
    source = DARWIN.read_text(encoding="utf-8")
    parser = source[source.index("STATIC\nBOOLEAN\nAdtNode ("):
                    source.index("STATIC\nBOOLEAN\nValidTrustCaches")]
    start = source.index("STATIC\nVOID\nWriteRpmObservation (")
    fallback = source.index("// End of the run of EfiConventionalMemory", start)
    ebs_anchor = "STATIC\nVOID\nWriteRpmEbsHandoff"
    boundary = (source.index(ebs_anchor, start)
                if ebs_anchor in source[start:fallback] else fallback)
    correlated = "STATIC\nBOOLEAN\nWriteRpmObservationCorrelated ("
    if include_correlated:
        writer_end = boundary
    elif correlated in source[start:boundary]:
        writer_end = source.index(correlated, start)
    else:
        writer_end = boundary
    writer = source[start:writer_end]
    preamble = r'''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "RpmObservation.h"
#include "RpmEbsCapture.h"
#include "RpmEbsStatus.h"
#include "RpmDebugCalibrationRecord.h"
#include "RpmUsbDiag.h"
#include "WindowSize.h"

#define DARWIN_INPUT_COUNT 2
#define DARWIN_INPUT_RECORD_SIZE 32
typedef uint8_t UINT8;
typedef char CHAR8;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef size_t UINTN;
typedef int BOOLEAN;
typedef uint32_t EFI_MEMORY_TYPE;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef uint64_t EFI_VIRTUAL_ADDRESS;
typedef uint64_t EFI_MEMORY_ATTRIBUTE;
typedef struct {
  EFI_MEMORY_TYPE Type;
  uint32_t Pad;
  EFI_PHYSICAL_ADDRESS PhysicalStart;
  EFI_VIRTUAL_ADDRESS VirtualStart;
  UINT64 NumberOfPages;
  EFI_MEMORY_ATTRIBUTE Attribute;
} EFI_MEMORY_DESCRIPTOR;
#define STATIC static
#define CONST const
#define VOID void
#define IN
#define OUT
#define TRUE 1
#define FALSE 0
#define MAX_UINTN ((UINTN)~(UINTN)0)
#define MAX_UINT64 ((UINT64)~(UINT64)0)
#define EFI_PAGE_SIZE 4096u
#define ALIGN_VALUE(a,b) (((a)+(b)-1)&~((b)-1))
#define AsciiStrCmp strcmp
#define CompareMem memcmp
static const void *ScanMem8(const void *p, size_t n, int v) { return memchr(p, v, n); }
static BOOLEAN IsZeroBuffer(const void *p, size_t n) {
  const UINT8 *b = p;
  while (n--) { if (*b++) return FALSE; }
  return TRUE;
}
static UINT32 U32(const void *p) { UINT32 v; memcpy(&v, p, 4); return v; }
static UINT64 U64(const void *p) { UINT64 v; memcpy(&v, p, 8); return v; }
'''
    exports = r'''
int a2b29_parse_adt(const UINT8 *Data, UINTN Size, UINT64 *RpmOffset)
{
  UINTN At = 0;
  UINTN Ramdisk = MAX_UINTN, Trust = MAX_UINTN, Addon = MAX_UINTN, Policy = MAX_UINTN;
  UINTN Excluded = MAX_UINTN, Capacity = 0, Inputs = MAX_UINTN, UsbDma = MAX_UINTN;
  UINTN Observation = MAX_UINTN;
  UINTN RpmEbs = MAX_UINTN;
  UINTN RpmEbsStatus = MAX_UINTN;
  UINTN RpmDebugCalibration = MAX_UINTN;
  UINTN RpmUsbDiag = MAX_UINTN;
  UINT64 Window = 0;
  BOOLEAN Packed = FALSE, Debug = FALSE;
  if (RpmOffset == NULL) return 0;
  *RpmOffset = MAX_UINT64;
  if (Data == NULL || Size == 0) return 0;
  if (!AdtNode(Data, Size, &At, 0, 3, &Ramdisk, &Trust, &Addon, &Policy,
               &Window, &Packed, &Excluded, &Capacity, &Inputs, &UsbDma,
               &Observation, &RpmEbs, &RpmEbsStatus, &RpmDebugCalibration, &RpmUsbDiag, &Debug) || At != Size)
    return 0;
  if (Observation == MAX_UINTN) return 0;
  *RpmOffset = (UINT64)Observation;
  return 1;
}

int a2b29_write_if_gate(UINT8 *Data, UINTN Size, const char *CommandLine, UINT64 *RpmOffset)
{
  EFI_MEMORY_DESCRIPTOR Map[3];
  UINT64 Offset = MAX_UINT64;
  if (!a2b29_parse_adt(Data, Size, &Offset) || RpmOffset == NULL)
    return 0;
  *RpmOffset = Offset;
  if (!RpmObservationGate(CommandLine))
    return 0;
  memset(Map, 0, sizeof(Map));
  Map[0].Type = 7u;
  Map[0].PhysicalStart = 0x00100000ULL;
  Map[0].NumberOfPages = 1u;
  Map[0].Attribute = 0x800000000000000cULL;
  Map[1].Type = 0u;
  Map[1].PhysicalStart = 0x00778000ULL;
  Map[1].NumberOfPages = 7u;
  Map[1].Attribute = 0x800000000000000cULL;
  Map[2].Type = 7u;
  Map[2].PhysicalStart = 0x00900000ULL;
  Map[2].NumberOfPages = 1u;
  Map[2].Attribute = 0x800000000000000cULL;
  WriteRpmObservation(Data + (UINTN)Offset, Map, sizeof(Map),
                      sizeof(EFI_MEMORY_DESCRIPTOR), 1u);
  return 1;
}
'''
    return preamble + "\n" + parser + "\n" + writer + "\n" + exports


def build_harness(work: Path) -> Path:
    clang, clangxx = compiler_commands()
    bridge = work / "adt_bridge.c"
    bridge.write_text(bridge_source(), encoding="utf-8", newline="\n")
    c_obj = work / "adt_bridge.o"
    cpp_obj = work / "handoff_e2e.o"
    exe = work / "a2b29_handoff"
    common = ["-O1", "-g", "-Wall", "-Wextra", "-Werror",
              "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    subprocess.run([*clang, "-std=c11", *common, "-c", str(bridge),
                    "-I", str(RPMO.parent), "-o", str(c_obj)], check=True)
    subprocess.run([*clangxx, "-std=c++17", *common, "-c", str(HARNESS),
                    "-I", str(XNU.parent), "-o", str(cpp_obj)], check=True)
    subprocess.run([*clangxx, "-fsanitize=address,undefined", str(c_obj), str(cpp_obj),
                    "-o", str(exe)], check=True)
    return exe


def run_handoff(exe: Path, work: Path, adt: bytes, command_line: str) -> tuple[bytes, dict]:
    source = work / "input.adt"
    output = work / "output.adt"
    source.write_bytes(adt)
    proc = subprocess.run([str(exe), str(source), command_line, str(output)],
                          check=True, capture_output=True, text=True, timeout=30,
                          env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    return output.read_bytes(), json.loads(proc.stdout)


def parse_record(exe: Path, work: Path, record: bytes) -> dict:
    path = work / "record.bin"
    path.write_bytes(record)
    proc = subprocess.run([str(exe), "--parse-record", str(path)], check=True,
                          capture_output=True, text=True, timeout=30,
                          env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    return json.loads(proc.stdout)


def diff_summary(before: bytes, after: bytes, offset: int) -> dict:
    changed = [index for index, (left, right) in enumerate(zip(before, after)) if left != right]
    require(len(before) == len(after), "ADT length changed")
    end = offset + OBSERVATION_SIZE
    outside = [index for index in changed if not offset <= index < end]
    return {
        "changed_byte_count": len(changed),
        "changed_min": min(changed) if changed else None,
        "changed_max": max(changed) if changed else None,
        "changes_only_within_observation": not outside,
        "outside_change_count": len(outside),
    }


def build_report(work: Path) -> dict:
    hardware, hardware_meta = hardware_dtb_bytes(work)
    adt, board = generate_adt(work, hardware)
    observation = observation_property(adt)
    offset = observation["value_offset"]
    require(adt[offset:offset + OBSERVATION_SIZE] == bytes(OBSERVATION_SIZE),
            "generated placeholder is not all zero")
    exe = build_harness(work)

    ordinary_cmd = "serial=3 cpus=8 gpu-addon=1"
    ordinary_out, ordinary = run_handoff(exe, work, adt, ordinary_cmd)
    require(ordinary["parsed"] and not ordinary["gate"], "ordinary boot unexpectedly gated")
    require(ordinary_out == adt, "ordinary boot changed bytes")
    require(ordinary["xnu_result"] == "missing", "ordinary placeholder was not empty")

    experiments = {}
    for name, command in (
        ("exact", "cb-gpu-a2b26=1 w1=0"),
        ("missing_w1", "cb-gpu-a2b26=1"),
        ("duplicate_w1", "cb-gpu-a2b26=1 w1=0 w1=0"),
        ("duplicate_flag", "cb-gpu-a2b26=1 cb-gpu-a2b26=1 w1=0"),
        ("forbidden_sibling", "cb-gpu-a2b26=1 w1=0 cb-gpu-a2b24=1"),
    ):
        out, result = run_handoff(exe, work, adt, command)
        diff = diff_summary(adt, out, offset)
        expected_gate = name == "exact"
        require(result["parsed"] and result["gate"] == expected_gate,
                f"{name}: unexpected gate result")
        if expected_gate:
            require(result["xnu_result"] == "ok", "XNU parser rejected experiment record")
            require(result["status"] == 0 and result["match_count"] == 1 and result["overflow"] == 0,
                    "XNU parser did not decode the synthetic covering descriptor")
            require(result["target_base"] == 0x778000 and result["target_size"] == 0x7000,
                    "XNU parser target changed")
            require(result["rpm_region_observed"] and result["exact_descriptor_observed"],
                    "XNU handoff assessment did not observe the exact RPM range")
            require(not result["predecessor_handoff_proven"] and
                    not result["firmware_global_exclusion_proven"],
                    "observation alone must not open either ownership gate")
            require(diff["changes_only_within_observation"] and diff["changed_byte_count"] > 0,
                    "experiment changed bytes outside the observation range")
        else:
            require(out == adt, f"{name}: non-experiment changed ADT bytes")
        experiments[name] = {
            "command_line": command,
            "gate": result["gate"],
            "parsed": result["parsed"],
            "xnu_result": result["xnu_result"],
            "status": result["status"],
            "target_base": result["target_base"],
            "target_size": result["target_size"],
            "match_count": result["match_count"],
            "overflow": result["overflow"],
            "rpm_region_observed": result["rpm_region_observed"],
            "exact_descriptor_observed": result["exact_descriptor_observed"],
            "predecessor_handoff_proven": result["predecessor_handoff_proven"],
            "firmware_global_exclusion_proven": result["firmware_global_exclusion_proven"],
            "blockers": result["blockers"],
            "byte_diff": diff,
            "after_sha256": sha256(out),
        }

    exact_out, exact = run_handoff(exe, work, adt, "cb-gpu-a2b26=1 w1=0")
    record = exact_out[offset:offset + OBSERVATION_SIZE]
    good_parse = parse_record(exe, work, record)
    require(good_parse["xnu_result"] == "ok", "good record did not parse")

    bad_nonzero = bytearray(adt)
    bad_nonzero[offset] = 1
    bad_path = work / "bad-nonzero.adt"
    bad_path.write_bytes(bad_nonzero)
    proc = subprocess.run([str(exe), str(bad_path), ordinary_cmd, str(work / "bad-nonzero.out")],
                          check=True, capture_output=True, text=True, timeout=30,
                          env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    bad_nonzero_result = json.loads(proc.stdout)
    require(not bad_nonzero_result["parsed"], "nonzero placeholder was accepted")
    bad_nonzero_out = (work / "bad-nonzero.out").read_bytes()
    require(bad_nonzero_out == bytes(bad_nonzero), "rejected nonzero placeholder ADT was rewritten")

    bad_length = bytearray(adt)
    struct.pack_into("<I", bad_length, observation["length_offset"], OBSERVATION_SIZE - 1)
    bad_length_path = work / "bad-length.adt"
    bad_length_path.write_bytes(bad_length)
    proc = subprocess.run([str(exe), str(bad_length_path), ordinary_cmd,
                           str(work / "bad-length.out")],
                          check=True, capture_output=True, text=True, timeout=30,
                          env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    bad_length_result = json.loads(proc.stdout)
    require(not bad_length_result["parsed"], "short placeholder was accepted")
    bad_length_out = (work / "bad-length.out").read_bytes()
    require(bad_length_out == bytes(bad_length), "rejected short placeholder ADT was rewritten")

    corrupted = bytearray(record)
    corrupted[-1] ^= 1
    bad_crc_parse = parse_record(exe, work, bytes(corrupted))
    require(bad_crc_parse["xnu_result"] == "bad-crc", "XNU parser accepted a corrupted CRC")

    source_hashes = {
        str(path.relative_to(ROOT)).replace("\\", "/"): sha256(path.read_bytes())
        for path in (BOARD, DTS, DARWIN, RPMO, XNU, HARNESS, FIXTURE)
    }
    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b29-adt-handoff-e2e",
        "status": "offline-e2e-pass-no-hardware-proof",
        "boundary": {
            "uses_real_board_toml": True,
            "uses_real_cheeseburger_dts": True,
            "uses_actual_darwinboot_adtnode": True,
            "uses_actual_darwinboot_write_rpm_observation": True,
            "uses_actual_xnu_parser": True,
            "hardware": False,
            "boot_image": False,
            "rpm_mmio": False,
            "ownership_gate_opened": False,
        },
        "inputs": {
            "board_toml": str(BOARD.relative_to(ROOT)).replace("\\", "/"),
            "board_sha256": source_hashes[str(BOARD.relative_to(ROOT)).replace("\\", "/")],
            "hardware_dtb": hardware_meta,
            "deterministic_chip_id": DETERMINISTIC_CHIP,
            "deterministic_random_seed": "byte(i*13+7) for i in 0..255",
            "hardware_dtb_fixture_sha256": sha256(FIXTURE.read_bytes()),
            "source_sha256": source_hashes,
        },
        "generated_adt": {
            "size": len(adt),
            "sha256": sha256(adt),
            "observation_offset": offset,
            "observation_length": OBSERVATION_SIZE,
            "placeholder_zero": True,
        },
        "ordinary_boot": {
            "command_line": ordinary_cmd,
            "gate": ordinary["gate"],
            "parsed": ordinary["parsed"],
            "xnu_result": ordinary["xnu_result"],
            "unchanged": True,
            "sha256": sha256(ordinary_out),
            "byte_diff": diff_summary(adt, ordinary_out, offset),
        },
        "command_line_cases": experiments,
        "record_checks": {
            "experiment_record_sha256": sha256(record),
            "good_xnu_parse": good_parse,
            "bad_nonzero_placeholder": bad_nonzero_result,
            "bad_short_placeholder": bad_length_result,
            "bad_crc_xnu_parse": bad_crc_parse,
            "bad_placeholder_unchanged": True,
            "bad_nonzero_output_unchanged": True,
            "bad_short_output_unchanged": True,
        },
        "final_handoff": {
            "observation_only": True,
            "predecessor_handoff_proven": exact["predecessor_handoff_proven"],
            "firmware_global_exclusion_proven": exact["firmware_global_exclusion_proven"],
            "blockers": exact["blockers"],
            "interpretation": (
                "The real DarwinBoot writer and XNU parser agree on the 184-byte record, "
                "but the observation is still memory-map coverage only. Missing predecessor "
                "release, FIFO-layout observation, firmware enumeration and single-owner grant "
                "remain blockers, so neither gate opens."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="a2b29-adt-") as temp:
        report = build_report(Path(temp))
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    print("PASS: GPU-A2b.29 real ADT -> DarwinBoot -> XNU handoff replay; hardware gates stay closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())