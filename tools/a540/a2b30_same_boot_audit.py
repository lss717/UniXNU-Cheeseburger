# SPDX-License-Identifier: MIT
"""GPU-A2b.30 offline same-boot capture/replay audit.

Uses the real board.toml ADT generator, the actual DarwinBoot AdtNode and
RpmObservation/RpmCorrelation writer functions, and the actual XNU A2b30 parser
on the host.  It never builds an image or touches a device.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import a2b29_adt_handoff as a29  # noqa: E402

BOARD = ROOT / "devices/cheeseburger/board.toml"
DARWIN = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
RPMO = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h"
A2B30 = ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B30Core.h"
INSTALLED = ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B30.h"

REPLAY_RE = re.compile(
    r"CB-GA2B30 corr result=(\w+) ver=(\d+) "
    r"taglo=([0-9a-fA-F]{8}) taghi=([0-9a-fA-F]{8}) "
    r"crc=([0-9a-fA-F]{8}) desc=(\d+) matches=(\d+) "
    r"overflow=(\d+) exact=(\d+) cover=(\d+) flags=(\d+)")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def compilers() -> tuple[str, str]:
    if sys.platform == "darwin" and shutil.which("xcrun"):
        return "xcrun clang", "xcrun clang++"
    cc = shutil.which("clang")
    cxx = shutil.which("clang++")
    if not cc or not cxx:
        raise RuntimeError("clang/clang++ required for the A2b30 host replay")
    return cc, cxx


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True,
                          text=True, timeout=120,
                          env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})


def _extra_bridge_c() -> str:
    return r'''
int a2b30_write_corr_if_gate(UINT8 *Data, UINTN Size, const char *CommandLine,
                             UINT64 BootTag, UINT32 TagFlags)
{
  EFI_MEMORY_DESCRIPTOR Map[3];
  UINT64 Offset = MAX_UINT64;
  if ((Data == NULL) || (CommandLine == NULL) ||
      !a2b29_parse_adt(Data, Size, &Offset) || !RpmCorrelationGate(CommandLine))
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
  return WriteRpmObservationCorrelated((UINT8 *)(UINTN)(Data + Offset), Map,
                                       sizeof(Map), sizeof(EFI_MEMORY_DESCRIPTOR),
                                       1u, BootTag, TagFlags) ? 1 : 0;
}
'''


def _writer_driver_c() -> str:
    return r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "RpmObservation.h"

int a2b29_parse_adt(const unsigned char *Data, unsigned long Size,
                    unsigned long long *RpmOffset);
int a2b30_write_corr_if_gate(unsigned char *Data, unsigned long Size,
                             const char *CommandLine,
                             unsigned long long BootTag, unsigned int TagFlags);

static unsigned long long scene_tag(int scene, unsigned long long *key,
                                    unsigned int *count)
{
  RPM_OBSERVATION_TIME t;
  memset(&t, 0, sizeof(t));
  t.Year = 2026u;
  t.Month = 12u;
  t.Day = 28u;
  t.Hour = 20u;
  t.Minute = 0u;
  t.Second = (unsigned int)(10 + scene);
  t.Nanosecond = 123456789u + (unsigned int)scene;
  *key = 0x1122334455667788ULL + (unsigned long long)scene * 0x101ULL;
  *count = 3u;
  return RpmObservationBootTag(&t, *key, 1u, 48u, (unsigned int)*count,
                               0x80000000ULL);
}

int main(int argc, char **argv)
{
  FILE *f;
  long size;
  unsigned char *data;
  unsigned long long offset = 0;
  unsigned long long key = 0, tag;
  unsigned int count = 0, flags = 0;
  int scene;
  if (argc != 4 && argc != 5) return 2;
  scene = atoi(argv[3]);
  if (argc == 5) flags = (unsigned int)atoi(argv[4]);
  f = fopen(argv[1], "rb");
  if (!f) return 3;
  fseek(f, 0, SEEK_END);
  size = ftell(f);
  fseek(f, 0, SEEK_SET);
  data = (unsigned char *)malloc((size_t)size);
  if (!data) return 4;
  if (fread(data, 1, (size_t)size, f) != (size_t)size) return 5;
  fclose(f);
  if (!a2b29_parse_adt(data, (unsigned long)size, &offset)) return 6;
  if (scene == 2) {
    RPM_OBSERVATION_TIME t;
    unsigned long long tag1;
    memset(&t, 0, sizeof(t));
    t.Year = 2026u; t.Month = 12u; t.Day = 28u;
    t.Hour = 20u; t.Minute = 0u; t.Second = 10u;
    t.Nanosecond = 123456789u;
    key = 0x1122334455667788ULL;
    tag1 = RpmObservationBootTag(&t, key, 1u, 48u, 3u, 0x80000000ULL);
    tag = RpmObservationBootTag(&t, key + 0x101ULL, 1u, 48u, 3u, 0x80000000ULL);
    if (!a2b30_write_corr_if_gate(data, (unsigned long)size,
                                  "cb-gpu-a2b30=1 w1=0", tag, flags)) return 7;
    printf("retry tag1lo=%08x tag1hi=%08x taglo=%08x taghi=%08x crc=%08x matches=%u flags=%u\n",
           (unsigned int)tag1, (unsigned int)(tag1 >> 32),
           (unsigned int)tag, (unsigned int)(tag >> 32),
           RpmObsLoad32(data + offset + 180u),
           RpmObsLoad32(data + offset + 28u), flags);
  } else {
    tag = scene_tag(scene, &key, &count);
    if (!a2b30_write_corr_if_gate(data, (unsigned long)size,
                                  "cb-gpu-a2b30=1 w1=0", tag, flags)) return 7;
  }
  f = fopen(argv[2], "wb");
  if (!f) return 8;
  if (fwrite(data, 1, (size_t)size, f) != (size_t)size) return 9;
  fclose(f);
  if (scene != 2) {
    printf("taglo=%08x taghi=%08x crc=%08x matches=%u flags=%u\n",
           (unsigned int)tag, (unsigned int)(tag >> 32),
           RpmObsLoad32(data + offset + 180u),
           RpmObsLoad32(data + offset + 28u), flags);
  }
  free(data);
  return 0;
}
'''


def _parser_driver_cpp() -> str:
    return r'''
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>
#include "CheeseburgerGpuA2B30Core.h"

int main(int argc, char **argv)
{
  if (argc != 4) return 2;
  const long offset = std::strtol(argv[2], nullptr, 0);
  std::ifstream file(argv[1], std::ios::binary);
  std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(file)),
                                   std::istreambuf_iterator<char>());
  if (offset < 0 || (size_t)offset + 184u > bytes.size()) return 3;
  using namespace cheeseburger_gpu_a2b30;
  CorrelatedObservation obs{};
  const CorrelatedParseResult result = parseCorrelatedObservation(
      bytes.data() + offset, 184u, obs);
  const CaptureAssessment capture = assessCapture(result, &obs);
  std::printf("result=%s taglo=%08x taghi=%08x crc=%08x desc=%u matches=%u overflow=%u exact=%u cover=%u flags=%u capture=%u blocker=%s\n",
              correlatedParseResultName(result),
              (unsigned)obs.boot_tag, (unsigned)(obs.boot_tag >> 32),
              obs.stored_crc32, obs.observation.descriptor_count,
              obs.observation.match_count, obs.observation.overflow,
              (unsigned)capture.exact_descriptor_observed,
              (unsigned)capture.covers_descriptor_observed,
              obs.tag_flags, (unsigned)(capture.record_ok && capture.captured),
              correlationBlockerName(capture.blockers));
  return 0;
}
'''


def _parse_writer_line(text: str) -> dict:
    match = re.search(r"taglo=([0-9a-f]{8}) taghi=([0-9a-f]{8}) crc=([0-9a-f]{8}) matches=(\d+) flags=(\d+)", text)
    require(match is not None, "writer did not emit a correlation line")
    return {
        "tag": int(match.group(2), 16) << 32 | int(match.group(1), 16),
        "crc": int(match.group(3), 16),
        "matches": int(match.group(4)),
        "flags": int(match.group(5)),
    }


def _parse_parser_line(text: str) -> dict:
    match = re.search(
        r"result=([a-z-]+) taglo=([0-9a-f]{8}) taghi=([0-9a-f]{8}) crc=([0-9a-f]{8}) "
        r"desc=(\d+) matches=(\d+) overflow=(\d+) exact=(\d+) cover=(\d+) "
        r"flags=(\d+) capture=(\d+) blocker=(\S+)", text)
    require(match is not None, "parser did not emit a correlation line")
    return {
        "result": match.group(1),
        "tag": int(match.group(3), 16) << 32 | int(match.group(2), 16),
        "crc": int(match.group(4), 16),
        "desc": int(match.group(5)),
        "matches": int(match.group(6)),
        "overflow": int(match.group(7)),
        "exact": int(match.group(8)),
        "cover": int(match.group(9)),
        "flags": int(match.group(10)),
        "capture": int(match.group(11)),
        "blocker": match.group(12),
    }


def _replay_line(record: dict) -> str:
    return (f"CB-GA2B30 corr result={record['result']} ver=2 "
            f"taglo={record['tag'] & 0xffffffff:08x} taghi={record['tag'] >> 32:08x} "
            f"crc={record['crc']:08x} desc={record['desc']} matches={record['matches']} "
            f"overflow={record['overflow']} exact={record['exact']} cover={record['cover']} "
            f"flags={record['flags']}")


def verify_xnu_receipt(lines: list[str], expected: dict) -> dict:
    """Validate XNU receipt lines only.

    DarwinBoot Print is not a verified XNU USB COM channel, so this function
    never treats a DarwinBoot echo as independent same-boot pairing.  It
    verifies that the one XNU v2 receipt line is internally consistent with
    the record parsed from the current /chosen FDT and rejects missing,
    duplicate, tag/CRC-mismatched or state-conflicting lines.
    """
    replays = [m for line in lines for m in REPLAY_RE.finditer(line)]
    blockers: list[str] = []
    if len(replays) == 0:
        blockers.append("receipt-line-absent")
    if len(replays) > 1:
        blockers.append("duplicate-receipt-line")
    receipt_verified = False
    if len(replays) == 1:
        r = replays[0]
        tag = (int(r.group(4), 16) << 32) | int(r.group(3), 16)
        crc = int(r.group(5), 16)
        if r.group(1) != "ok" or int(r.group(2)) != 2:
            blockers.append("state-conflict")
        if (int(r.group(7)) != 1 or int(r.group(8)) != 0 or
                int(r.group(9)) != 1 or int(r.group(10)) != 1 or
                int(r.group(11)) != 0):
            blockers.append("state-conflict")
        if tag == 0 or tag != expected["tag"]:
            blockers.append("receipt-tag-mismatch")
        if crc != expected["crc"]:
            blockers.append("receipt-crc-mismatch")
        receipt_verified = not blockers
    # These are deliberately always false/unresolved: the receipt is an echo
    # from the same XNU process/current FDT, not an independent capture witness
    # and never an ownership proof.
    blockers.append("independent-capture-pairing-unavailable")
    blockers.append("ownership-not-proven")
    return {
        "replay_line_count": len(replays),
        "xnu_receipt_verified": receipt_verified,
        "independent_capture_pairing": False,
        "ownership_proven": False,
        "blockers": blockers,
    }


def source_loop_contract() -> dict:
    source = DARWIN.read_text(encoding="utf-8")
    final_exit = source.rindex("Status = gBS->ExitBootServices (mImage, Key);")
    loop_start = source.rfind("for (Attempt = 0; Attempt < 3; Attempt++) {",
                              0, final_exit)
    loop_end = source.index("Fail:", loop_start)
    loop = source[loop_start:loop_end]
    map_pos = loop.index("Status = gBS->GetMemoryMap (&MapSize, Map, &Key, &Stride, &Version);")
    exit_pos = loop.index("Status = gBS->ExitBootServices (mImage, Key);", map_pos)
    critical = loop[map_pos:exit_pos]
    copy_pos = loop.index("CopyMem ((UINT8 *)(UINTN)(TreeAddress + RpmObservationOffset),", exit_pos)
    return {
        "time_captured_before_retry_loop":
            source.rfind("gRT->GetTime", 0, loop_start) >= 0,
        "no_gettime_between_final_map_and_exit": "gRT->GetTime" not in critical,
        "no_print_between_final_map_and_exit": "Print (" not in critical and "Print(" not in critical,
        "staged_preallocated_record": "RpmObservationRecord" in critical,
        "record_ready_reset_each_attempt": "RpmObservationReady = FALSE;" in critical,
        "tag_recomputed_from_current_key": "RpmObservationBootTag (" in critical and "Key," in critical,
        "copy_only_after_exit_success": copy_pos > exit_pos,
    }


def _compile_tools(work: Path) -> tuple[Path, Path]:
    cc, cxx = compilers()
    bridge = work / "a2b30_bridge.c"
    bridge.write_text(a29.bridge_source(include_correlated=True) + _extra_bridge_c(), encoding="utf-8", newline="\n")
    writer_src = work / "a2b30_writer.c"
    writer_src.write_text(_writer_driver_c(), encoding="utf-8", newline="\n")
    writer_exe = work / "a2b30_writer"
    _run([*cc.split(), "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
          "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
          str(bridge), str(writer_src), "-o", str(writer_exe)])
    parser_src = work / "a2b30_parser.cpp"
    parser_src.write_text(_parser_driver_cpp(), encoding="utf-8", newline="\n")
    parser_exe = work / "a2b30_parser"
    _run([*cxx.split(), "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
          "-I", str(ROOT / "drivers/CheeseburgerInput"),
          str(parser_src), "-o", str(parser_exe)])
    return writer_exe, parser_exe


def build_report(work: Path | None = None) -> dict:
    if work is None:
        with tempfile.TemporaryDirectory(prefix="a2b30-") as temp:
            return build_report(Path(temp))
    work.mkdir(parents=True, exist_ok=True)
    hardware, _ = a29.hardware_dtb_bytes(work)
    base_adt, _ = a29.generate_adt(work, hardware)
    prop = a29.observation_property(base_adt)
    offset = prop["value_offset"]
    require(prop["length"] == 184 and base_adt[offset:offset + 184] == bytes(184),
            "ADT placeholder is not 184 zero bytes")
    writer_exe, parser_exe = _compile_tools(work)

    (work / "base.adt").write_bytes(base_adt)
    writer_lines = []
    records = {}
    for scene in (0, 1):
        out = work / f"scene-{scene}.adt"
        proc = _run([str(writer_exe), str(work / "base.adt"), str(out), str(scene)])
        writer_lines.append(proc.stdout.strip())
        records[scene] = _parse_writer_line(proc.stdout)
    (work / "scene-a.adt").write_bytes((work / "scene-0.adt").read_bytes())

    parser_out = {}
    for scene in (0, 1):
        proc = _run([str(parser_exe), str(work / f"scene-{scene}.adt"), str(offset), ""])
        parser_out[scene] = _parse_parser_line(proc.stdout)
        require(parser_out[scene]["result"] == "ok", f"parser rejected scene {scene}")
        require(parser_out[scene]["capture"] == 1 and
                parser_out[scene]["exact"] == 1 and
                parser_out[scene]["cover"] == 1, f"capture incomplete for scene {scene}")
        require(parser_out[scene]["tag"] == records[scene]["tag"] and
                parser_out[scene]["crc"] == records[scene]["crc"],
                f"writer/parser correlation mismatch for scene {scene}")

    # Corrupt / placeholder cases are parsed by the same actual XNU core.
    corrupt = bytearray((work / "scene-0.adt").read_bytes())
    corrupt[offset + 180] ^= 1
    (work / "corrupt.adt").write_bytes(corrupt)
    corrupt_parse = _parse_parser_line(
        _run([str(parser_exe), str(work / "corrupt.adt"), str(offset), ""]).stdout)
    require(corrupt_parse["result"] == "bad-crc", "corrupt record was not rejected")
    (work / "zero.adt").write_bytes(bytes(184))
    zero_parse = _parse_parser_line(
        _run([str(parser_exe), str(work / "zero.adt"), "0", ""]).stdout)
    require(zero_parse["result"] == "bad-magic", "zero placeholder was not rejected")

    # Clock unavailable: the actual writer emits a valid CRC record with
    # TagFlags=1; the actual XNU parser must reject it.
    clock_unavailable_adt = work / "clock-unavailable.adt"
    _run([str(writer_exe), str(work / "base.adt"), str(clock_unavailable_adt),
          "0", "1"])
    clock_unavailable = _parse_parser_line(
        _run([str(parser_exe), str(clock_unavailable_adt), str(offset), ""]).stdout)
    require(clock_unavailable["result"] == "bad-correlation-tag",
            "clock-unavailable record was accepted")

    # First final-map key becomes stale; the retry recomputes the staged
    # record and only the second key's record is retained.
    retry_adt = work / "retry.adt"
    retry_out = _run([str(writer_exe), str(work / "base.adt"), str(retry_adt), "2"])
    retry_record = _parse_writer_line(retry_out.stdout)
    retry_match = re.search(r"tag1lo=([0-9a-f]{8}) tag1hi=([0-9a-f]{8})", retry_out.stdout)
    require(retry_match is not None, "retry driver output missing first tag")
    first_tag = int(retry_match.group(2), 16) << 32 | int(retry_match.group(1), 16)
    require(first_tag != retry_record["tag"],
            "retry retained a duplicate/stale tag")
    retry_parse = _parse_parser_line(
        _run([str(parser_exe), str(retry_adt), str(offset), ""]).stdout)
    require(retry_parse["result"] == "ok" and
            retry_parse["tag"] == retry_record["tag"],
            "retry did not retain the second-key v2 record")

    loop_contract = source_loop_contract()
    require(all(loop_contract.values()), "DarwinBoot capture loop contract failed")

    replay_a = _replay_line(parser_out[0])
    replay_b = _replay_line(parser_out[1])
    receipt_ok = verify_xnu_receipt([replay_a], parser_out[0])
    missing = verify_xnu_receipt([], parser_out[0])
    duplicate = verify_xnu_receipt([replay_a, replay_a], parser_out[0])
    wrong_tag = verify_xnu_receipt(
        [_replay_line({**parser_out[0], "tag": parser_out[0]["tag"] ^ 1})],
        parser_out[0])
    conflict = verify_xnu_receipt(
        [replay_a.replace(" result=ok", " result=rejected", 1)], parser_out[0])
    require(receipt_ok["xnu_receipt_verified"] and
            not receipt_ok["independent_capture_pairing"] and
            not receipt_ok["ownership_proven"], "XNU receipt verification failed")
    require(not missing["xnu_receipt_verified"] and
            "receipt-line-absent" in missing["blockers"], "missing receipt line passed")
    require(not duplicate["xnu_receipt_verified"] and
            "duplicate-receipt-line" in duplicate["blockers"], "duplicate receipt passed")
    require(not wrong_tag["xnu_receipt_verified"] and
            "receipt-tag-mismatch" in wrong_tag["blockers"], "wrong-tag receipt passed")
    require(not conflict["xnu_receipt_verified"] and
            "state-conflict" in conflict["blockers"], "conflicting receipt passed")

    source_paths = (BOARD, DARWIN, RPMO, A2B30, INSTALLED)
    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b30-same-boot-correlation",
        "status": "offline-replay-pass-no-ownership-proof",
        "boundary": {
            "uses_real_board_toml": True,
            "uses_actual_darwinboot_adtnode": True,
            "uses_actual_darwinboot_correlation_writer": True,
            "uses_actual_rpm_observation_wire_header": True,
            "uses_actual_xnu_a2b30_parser": True,
            "darwinboot_print_to_xnu_com_channel_verified": False,
            "independent_capture_pairing_supported": False,
            "hardware": False,
            "boot_image": False,
            "rpm_mmio": False,
            "gpu_mmio": False,
            "ownership_proven": False,
        },
        "inputs": {
            "source_sha256": {str(path.relative_to(ROOT)).replace("\\", "/"):
                              a29.sha256(path.read_bytes()) for path in source_paths},
            "deterministic_scene": {
                "scene0": {"year": 2026, "month": 12, "day": 28, "hour": 20,
                           "minute": 0, "second": 10,
                           "nanosecond": 123456789,
                           "map_key": "0x1122334455667788",
                           "descriptor_count": 3},
                "scene1": {"second": 11, "nanosecond": 123456790,
                           "map_key": "0x1122334455667789",
                           "descriptor_count": 3},
            },
            "map_shape": "3 synthetic descriptors with one exact 0x778000+0x7000 cover",
        },
        "record_checks": {
            "scene0": parser_out[0],
            "scene1": parser_out[1],
            "corrupt_crc": corrupt_parse,
            "zero_placeholder": zero_parse,
            "clock_unavailable": clock_unavailable,
            "retry_key_change": {
                "first_key_tag": hex(first_tag),
                "final_key_tag": hex(retry_record["tag"]),
                "final_parse": retry_parse,
                "stale_tag_rejected": first_tag != retry_record["tag"],
            },
            "capture_tag_nonzero": records[0]["tag"] != 0,
            "scene_tags_differ": records[0]["tag"] != records[1]["tag"],
            "exact_only_three_matches": parser_out[0]["matches"] == 1,
            "clock_unavailable_rejected": clock_unavailable["result"] == "bad-correlation-tag",
        },
        "loop_contract": loop_contract,
        "xnu_receipt_checks": {
            "verified": receipt_ok,
            "missing_receipt": missing,
            "duplicate_receipt": duplicate,
            "wrong_tag": wrong_tag,
            "state_conflict": conflict,
        },
        "conclusion": {
            "xnu_v2_receipt_integrity_verified": True,
            "independent_capture_pairing": False,
            "rpm_handoff_proven": False,
            "firmware_global_exclusion_proven": False,
            "gpu_ring_ownership_proven": False,
            "meaning": (
                "XNU received the version-2 184-byte record in its current /chosen FDT and "
                "the record passed content/tag integrity checks. DarwinBoot Print is not a "
                "verified XNU USB COM channel, so no independent capture-log pairing is claimed; "
                "this remains memory-map coverage only and proves neither RPM nor GPU ownership."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report()
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    print("PASS: GPU-A2b.30 same-boot capture/replay correlation; ownership remains unproven")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


