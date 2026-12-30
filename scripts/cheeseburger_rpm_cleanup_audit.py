#!/usr/bin/env python3
"""Offline R2.35 audit of the RPM APSS self-cleanup branch.

This tool reads only local firmware candidates and never opens a device.  It
combines three host-side checks:

* a small ELF loader for the two known OnePlus 5 rpm.mbn candidates;
* static extraction of the packaged GLINK SSR configuration and exact RVA
  anchors for the cleanup handler/registration/reset callback; and
* an optional Unicorn replay of the actual ARM/Thumb bytes for the listed
  request cases.

The replay is a branch model: it supplies synthetic registration objects and a
locked/uncontended scheduler.  It is evidence about the firmware code, not a
capture of the currently installed RPM or of a particular boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

OPS_SHA256 = "3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044"
OTA_SHA256 = "97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb"
OTA_ZIP_NAME = "OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"
OPS_REL = Path("img/a7-boot-handoff-20261228/extracted-boot/rpm.mbn")
OTA_MEMBER = "firmware-update/rpm.mbn"

CONFIG_LOOKUP_PATH_RVA = 0x36D8
CONFIG_LOOKUP_PROPERTY_RVA = 0x36F4
CONFIG_INIT_RVA = 0x36FC
CLEANUP_HANDLER_RVA = 0x37D4
CLEANUP_HANDLER_END_RVA = 0x383C
SEND_CALL_RVA = 0x3830
RESET_CALLBACK_RVA = 0x46CE
REGISTRATION_CALLBACK_RVA = 0x3E18
RESPONSE_CONSTRUCTION_RVA = 0x381A
TARGET_LOOKUP_RVA = 0x3CD4
BASE_FIFO = 0x778000
FIFO_SIZE = 0x7000
TX_RING_SIZE = 0x6F8
TX_FRAME_BYTES = 64

EXPECTED_REGION_SHA256 = {
    "config_lookup_and_cleanup_handler_0x36b0_0x384c": "2ba5e75d8fcbb4da72a73dce56edbd667647b8b2eb95bc5cfd664c4aff29a10a",
    "registration_callback_0x3e18_0x3f4c": "c964477b3eedc90d2b39b530e850f4ab56c98f71087f6c847ced03526a27dc60",
    "deferred_flag_check_0x44ae_0x44f2": "ab46117bbdab895e149f0b12e2c48c7a006deb343650cc0b265e9a86daf1e76b",
    "reset_callback_0x46ce_0x4706": "f169107a6edce98843a7de181077b4beab9f3cd3f90451678c1b7074cdbd4b2a",
}


@dataclass(frozen=True)
class ProgramHeader:
    p_type: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_flags: int
    p_align: int


@dataclass(frozen=True)
class LoadedSegment:
    relative_address: int
    file_offset: int
    file_size: int
    memory_size: int
    flags: int


@dataclass(frozen=True)
class ReplayCase:
    name: str
    target: str
    sequence: int
    command: int
    registered: bool
    message_length: int | None = None


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RpmImage:
    """Minimal ELF32 little-endian loader at the firmware's relative layout."""

    def __init__(self, raw: bytes, *, label: str = "rpm", expected_sha256: str | None = None):
        self.raw = bytes(raw)
        self.label = label
        self.actual_sha256 = _sha256(self.raw)
        if expected_sha256 is not None and self.actual_sha256 != expected_sha256:
            raise ValueError(
                f"{label}: rpm.mbn SHA-256 {self.actual_sha256} != {expected_sha256}"
            )
        self._parse_elf()
        self.config_record, self.config_pointer_slots = self._find_config_record()
        if not self.config_pointer_slots:
            raise ValueError(f"{label}: packaged glink/ssr config record is unreferenced")

    def _parse_elf(self) -> None:
        raw = self.raw
        if len(raw) < 52 or raw[:4] != b"\x7fELF":
            raise ValueError(f"{self.label}: not an ELF file")
        if raw[4] != 1 or raw[5] != 1:
            raise ValueError(f"{self.label}: expected ELF32 little-endian")
        if struct.unpack_from("<H", raw, 18)[0] != 40:
            raise ValueError(f"{self.label}: expected EM_ARM")
        e_phoff = struct.unpack_from("<I", raw, 28)[0]
        e_phentsize = struct.unpack_from("<H", raw, 42)[0]
        e_phnum = struct.unpack_from("<H", raw, 44)[0]
        if e_phentsize != 32 or e_phoff + e_phentsize * e_phnum > len(raw):
            raise ValueError(f"{self.label}: malformed program-header table")

        headers: list[ProgramHeader] = []
        for index in range(e_phnum):
            off = e_phoff + index * e_phentsize
            values = struct.unpack_from("<8I", raw, off)
            header = ProgramHeader(*values)
            headers.append(header)
            if header.p_type == 1:
                if header.p_offset + header.p_filesz > len(raw):
                    raise ValueError(f"{self.label}: PT_LOAD {index} exceeds file")
        self.program_headers = tuple(headers)
        load_headers = [h for h in headers if h.p_type == 1]
        if not load_headers:
            raise ValueError(f"{self.label}: no PT_LOAD segments")

        self.load_base = min(h.p_vaddr for h in load_headers)
        segments: list[LoadedSegment] = []
        end = 0
        for header in load_headers:
            if header.p_memsz < header.p_filesz:
                raise ValueError(f"{self.label}: PT_LOAD memsz smaller than filesz")
            relative = header.p_vaddr - self.load_base
            if relative < 0:
                raise ValueError(f"{self.label}: segment below load base")
            segments.append(LoadedSegment(
                relative, header.p_offset, header.p_filesz,
                max(header.p_filesz, header.p_memsz), header.p_flags))
            end = max(end, relative + max(header.p_filesz, header.p_memsz))
        ordered = sorted(segments, key=lambda seg: seg.relative_address)
        for left, right in zip(ordered, ordered[1:]):
            if left.relative_address + left.memory_size > right.relative_address:
                raise ValueError(f"{self.label}: PT_LOAD segments overlap")
        self.segments = tuple(segments)
        self.mem = bytearray(end)
        for seg in self.segments:
            data = raw[seg.file_offset:seg.file_offset + seg.file_size]
            self.mem[seg.relative_address:seg.relative_address + len(data)] = data

    def u32(self, address: int) -> int:
        if address < 0 or address + 4 > len(self.mem):
            raise ValueError(f"{self.label}: address {address:#x} outside loaded image")
        return struct.unpack_from("<I", self.mem, address)[0]

    def cstring(self, address: int, limit: int = 128) -> str | None:
        if address < 0 or address >= len(self.mem):
            return None
        end = self.mem.find(b"\x00", address, min(len(self.mem), address + limit))
        if end < 0:
            return None
        try:
            return bytes(self.mem[address:end]).decode("ascii")
        except UnicodeDecodeError:
            return None

    def find_u32_occurrences(self, value: int) -> list[int]:
        needle = struct.pack("<I", value)
        found: list[int] = []
        start = 0
        while True:
            at = self.mem.find(needle, start)
            if at < 0:
                return found
            if at % 4 == 0:
                found.append(at)
            start = at + 1

    def _find_config_record(self) -> tuple[int, tuple[int, ...]]:
        expected = ("rpm", "apss", "glink_ssr", "RPM")
        matches: list[int] = []
        for address in range(0, len(self.mem) - 16 + 1, 4):
            values = struct.unpack_from("<4I", self.mem, address)
            if tuple(self.cstring(value) for value in values) == expected:
                matches.append(address)
        if len(matches) != 1:
            raise ValueError(f"{self.label}: expected one packaged glink/ssr config record, got {matches}")
        record = matches[0]
        refs = tuple(self.find_u32_occurrences(record))
        return record, refs

    def config_contract(self) -> dict[str, Any]:
        record = self.config_record
        if len(self.config_pointer_slots) != 1:
            raise ValueError(f"{self.label}: config record has ambiguous references: {self.config_pointer_slots}")
        fields = struct.unpack_from("<4I", self.mem, record)
        block = self.config_pointer_slots[0]
        block_refs = self.find_u32_occurrences(block)
        if len(block_refs) != 1:
            raise ValueError(f"{self.label}: config block reference is not unique: {block_refs}")
        block_descriptor = block_refs[0]
        path = self.cstring(CONFIG_LOOKUP_PATH_RVA)
        prop = self.cstring(CONFIG_LOOKUP_PROPERTY_RVA)
        if path != "/dev/core/mproc/glink/ssr" or prop != "config":
            raise ValueError(f"{self.label}: config lookup string contract changed")
        return {
            "lookup_function_rva": "0x36b0",
            "lookup_path_rva": "0x36d8",
            "lookup_path": path,
            "lookup_property_rva": "0x36f4",
            "lookup_property": prop,
            "init_function_rva": "0x36fc",
            "record_rva": f"0x{record:x}",
            "record_fields": [self.cstring(v) for v in fields],
            "record_pointer_slots": [f"0x{x:x}" for x in self.config_pointer_slots],
            "config_block_rva": f"0x{block:x}",
            "config_block_pointer_slot": f"0x{block_descriptor:x}",
            "config_block_size": self.u32(block_descriptor + 4),
            "static_table_pointer_chain": [
                f"0x{block_descriptor:x} -> 0x{block:x} ({self.u32(block_descriptor + 4):#x} bytes)",
                f"0x{block:x} -> 0x{record:x} (first of four subrecords)",
            ],
            "caveat": "0x36b0 obtains the final pointer through DAL/device configuration; this offline audit identifies the packaged static first subrecord but cannot prove which override the running device selects.",
        }

    def static_contract(self) -> dict[str, Any]:
        regions = {}
        region_ranges = {
            "config_lookup_and_cleanup_handler_0x36b0_0x384c": (0x36B0, 0x384C),
            "registration_callback_0x3e18_0x3f4c": (0x3E18, 0x3F4C),
            "deferred_flag_check_0x44ae_0x44f2": (0x44AE, 0x44F2),
            "reset_callback_0x46ce_0x4706": (0x46CE, 0x4706),
        }
        for name, (start, end) in region_ranges.items():
            digest = _sha256(bytes(self.mem[start:end]))
            regions[name] = {
                "range": [f"0x{start:x}", f"0x{end:x}"],
                "sha256": digest,
                "expected_sha256": EXPECTED_REGION_SHA256[name],
                "matches_expected": digest == EXPECTED_REGION_SHA256[name],
            }

        handler = bytes(self.mem[CLEANUP_HANDLER_RVA:CLEANUP_HANDLER_END_RVA])
        send_bl = bytes.fromhex("00f018f8")  # bl 0x3864 at 0x3830
        send_positions = [CLEANUP_HANDLER_RVA + i for i in range(len(handler))
                          if handler.startswith(send_bl, i)]
        checks = {
            "all_region_hashes_match_known_candidates": all(v["matches_expected"] for v in regions.values()),
            "registration_callback_literal_is_0x46cf": self.u32(0x42F4) == 0x46CF,
            "object_init_loads_and_stores_0x46cf_at_plus_0x40": bytes(
                self.mem[0x424C:0x4250]).hex() == "29490164",
            "allocator_head_literal_is_0x90874": self.u32(0x304C) == 0x90874,
            "g_link_ulog_string_at_0x2fe8": bytes(self.mem).find(b"G-LINK ULOG\x00") == 0x2FE8,
            "g_link_ulog_adr_at_0x2fd4": bytes(self.mem[0x2FD4:0x2FD6]).hex() == "04a1",
            "single_cleanup_send_call_site_is_0x3830": send_positions == [SEND_CALL_RVA],
            "reset_callback_zero_stores_are_four_words": bytes(
                self.mem[0x46E0:0x46F0]).hex() == "00214160206e0160606e4160606e0160",
            "deferred_flag_check_is_byte_at_object_plus_0x88": bytes(
                self.mem[0x44AE:0x44B6]).hex() == "94f88800002818bf",
        }
        return {
            "ranges": regions,
            "send_instruction_hex": send_bl.hex(),
            "send_call_sites_in_cleanup_handler": [f"0x{x:x}" for x in send_positions],
            "reset_callback_rva": "0x46ce",
            "registration_callback_rva": "0x3e18",
            "checks": checks,
            "ok": all(checks.values()),
        }

    def disassembly_witnesses(self) -> dict[str, Any]:
        try:
            from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
        except ImportError:
            return {"available": False, "reason": "capstone is not installed; raw hashes and Unicorn replay still apply"}
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        ranges = [
            ("config_lookup", 0x36B0, 0x36D8),
            ("config_init", 0x36FC, 0x3754),
            ("cleanup_handler", 0x37D4, 0x383C),
            ("registration_callback", 0x3E18, 0x3F4C),
            ("deferred_flag_check", 0x44AE, 0x44BA),
            ("reset_callback", 0x46CE, 0x4706),
        ]
        result: dict[str, Any] = {"available": True, "ranges": {}}
        for name, start, end in ranges:
            items = []
            for instruction in md.disasm(bytes(self.mem[start:end]), start):
                items.append({
                    "rva": f"0x{instruction.address:x}",
                    "bytes": instruction.bytes.hex(),
                    "text": f"{instruction.mnemonic} {instruction.op_str}".strip(),
                })
            result["ranges"][name] = items
        return result


def locate_candidates(workspace: Path) -> tuple[Path, Path]:
    ops = workspace / OPS_REL
    ota = next(iter(workspace.glob(f"*/{OTA_ZIP_NAME}")), None)
    if not ops.is_file():
        raise FileNotFoundError(f"missing OPS rpm.mbn candidate: {ops}")
    if ota is None:
        raise FileNotFoundError(f"missing OTA archive under {workspace}: {OTA_ZIP_NAME}")
    return ops, ota


def load_candidates(workspace: Path) -> dict[str, RpmImage]:
    ops_path, ota_path = locate_candidates(workspace)
    ops_raw = ops_path.read_bytes()
    with zipfile.ZipFile(ota_path) as archive:
        ota_raw = archive.read(OTA_MEMBER)
    return {
        "ops_200908": RpmImage(ops_raw, label="OPS-200908", expected_sha256=OPS_SHA256),
        "ota_201203": RpmImage(ota_raw, label="OTA-201203", expected_sha256=OTA_SHA256),
    }


def _replay_case_specs() -> tuple[ReplayCase, ...]:
    return (
        ReplayCase("apss_seq0_registered", "apss", 0, 0, True),
        ReplayCase("apss_seq7_registered", "apss", 7, 0, True),
        ReplayCase("mpss_seq7_registered", "mpss", 7, 0, True),
        ReplayCase("apss_seq0_unregistered", "apss", 0, 0, False),
        ReplayCase("apss_seq7_nonzero_command", "apss", 7, 1, True),
        ReplayCase("apss_seq7_short_message", "apss", 7, 0, True, message_length=16),
        ReplayCase("unknown_target_seq7", "nope", 7, 0, True),
    )


def _mock_descriptor_layout(target_index: int) -> dict[str, Any]:
    """Host-only descriptor addresses used by the branch replay fixture."""
    tx_base = 0xA5000 + 0x200 * target_index
    rx_base = tx_base + 0x100
    return {
        "target_object": f"target-object-{target_index}",
        "tx_descriptor_base": tx_base,
        "rx_descriptor_base": rx_base,
        "tx_size": 0x100,
        "rx_size": 0x100,
    }


def _expected_reset_writes(target_index: int) -> list[dict[str, Any]]:
    layout = _mock_descriptor_layout(target_index)
    specs = (
        ("tx_write_index", "tx", "tx_descriptor_base", 4),
        ("tx_read_index", "tx", "tx_descriptor_base", 0),
        ("rx_write_index", "rx", "rx_descriptor_base", 4),
        ("rx_read_index", "rx", "rx_descriptor_base", 0),
    )
    rows = []
    for sequence, (field, role, base_key, offset) in enumerate(specs):
        base = layout[base_key]
        rows.append({
            "field": field,
            "value": 0,
            "target_object": layout["target_object"],
            "descriptor_role": role,
            "descriptor_base": base,
            "relative_offset": offset,
            "address": base + offset,
            "sequence": sequence,
            "model_only": True,
        })
    return rows


def _response_payload(sequence: int) -> list[int]:
    return [0, 1, sequence]


def _expected_outcome(case: ReplayCase, allocator_condition: str = "baseline") -> dict[str, Any]:
    if allocator_condition not in ("baseline", "free12"):
        raise ValueError(f"unknown allocator condition: {allocator_condition}")
    if case.name == "unknown_target_seq7":
        if allocator_condition == "baseline":
            return {"terminal": "binary_assert_0x78", "reset_writes": [],
                    "send_call": None, "reaches_send_call_site": False,
                    "send_completed": False, "peer_received": False}
        payload = _response_payload(case.sequence)
        return {
            "terminal": "response_send_call_reached",
            "reset_writes": [],
            "send_call": {"target_index": -1, "size": 12,
                          "response_words": payload,
                          "payload_hex": struct.pack("<3I", *payload).hex()},
            "reaches_send_call_site": True,
            "send_completed": False,
            "peer_received": False,
        }
    if case.message_length is not None and case.message_length < 20:
        return {"terminal": "returned_without_response", "reset_writes": [],
                "send_call": None, "reaches_send_call_site": False,
                "send_completed": False, "peer_received": False}
    if case.command != 0:
        return {"terminal": "returned_without_response", "reset_writes": [],
                "send_call": None, "reaches_send_call_site": False,
                "send_completed": False, "peer_received": False}
    if not case.registered:
        return {"terminal": "returned_without_response", "reset_writes": [],
                "send_call": None, "reaches_send_call_site": False,
                "send_completed": False, "peer_received": False}
    target_index = {"apss": 0, "mpss": 1}.get(case.target)
    if target_index is None:
        return {"terminal": "binary_assert_0x78", "reset_writes": [],
                "send_call": None, "reaches_send_call_site": False,
                "send_completed": False, "peer_received": False}
    reset_rows = _expected_reset_writes(target_index)
    if case.target == "apss":
        return {
            "terminal": "returned_without_response",
            "reset_writes": reset_rows,
            "send_call": None,
            "reaches_send_call_site": False,
            "send_completed": False,
            "peer_received": False,
        }
    payload = _response_payload(case.sequence)
    return {
        "terminal": "response_send_call_reached",
        "reset_writes": reset_rows,
        "send_call": {"target_index": target_index, "size": 12,
                      "response_words": payload,
                      "payload_hex": struct.pack("<3I", *payload).hex()},
        "reaches_send_call_site": True,
        "send_completed": False,
        "peer_received": False,
    }


def _write_projection(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keys = ("field", "value", "target_object", "descriptor_role",
            "descriptor_base", "relative_offset", "address", "sequence", "model_only")
    return [{key: row.get(key) for key in keys} for row in rows]


def replay_case(image: RpmImage, case: ReplayCase, *,
                allocator_condition: str = "baseline") -> dict[str, Any]:
    """Execute the candidate bytes with one synthetic transport setup.

    The replay stops at the response-send *call site* 0x3830.  It never runs
    the send call, so ``send_completed`` and ``peer_received`` are always false.
    """
    if allocator_condition not in ("baseline", "free12"):
        raise ValueError(f"unknown allocator condition: {allocator_condition}")
    try:
        from unicorn import (
            UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
            UC_MODE_MCLASS, UC_MODE_THUMB, Uc, UcError,
        )
        from unicorn.arm_const import (
            UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
            UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R6,
            UC_ARM_REG_SP,
        )
    except ImportError as exc:
        raise RuntimeError("Unicorn 2 is required for the firmware branch replay") from exc

    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    u.mem_map(0, 0x28000)
    u.mem_write(0, bytes(image.mem[:0x27FE4]))
    u.mem_map(0x90000, 0x20000)
    u.mem_write(0x90000, bytes(image.mem[0x90000:0x9E0E0]))

    def put(address: int, *words: int) -> None:
        u.mem_write(address, struct.pack("<" + "I" * len(words), *words))

    def word(address: int) -> int:
        return struct.unpack("<I", bytes(u.mem_read(address, 4)))[0]

    u.reg_write(UC_ARM_REG_SP, 0xAFF00)
    u.reg_write(UC_ARM_REG_R0, image.config_record)
    u.emu_start(0x3707, 0x3714, count=60)
    if u.mem_read(word(0x90828), 5) != b"apss\x00" or u.mem_read(word(0x9082C), 10) != b"glink_ssr\x00":
        raise AssertionError("config init did not copy the expected apss/glink_ssr names")
    if word(0x90840) != 0x378D or word(0x42F4) != 0x46CF:
        raise AssertionError("runtime registration/reset function pointers changed")

    put(0x907F4, 0, 0)
    # The allocator's free-list head is at 0x90874 in both candidates.  Keep
    # the baseline empty, or expose exactly one 12-byte free node as requested
    # by the R2.35 review reproduction.
    put(0x90874, 0)
    if allocator_condition == "free12":
        put(0x90874, 0xA6000)
        put(0xA6000, 0, 12)

    registered = case.registered and case.name != "unknown_target_seq7"
    descriptor_regions: list[dict[str, Any]] = []
    for index in range(2):
        obj = 0xA2000 + 0x100 * index
        layout = _mock_descriptor_layout(index)
        tx_desc = layout["tx_descriptor_base"]
        rx_desc = layout["rx_descriptor_base"]
        entry = (obj, 1) if registered else (0, 0)
        put(0x908F0 + index * 8, *entry)
        put(0x90954 + index * 4, 0xA4000 + index * 0x20)
        put(obj + 0x40, word(0x42F4))
        put(obj + 0x4C, 0xA3000 + 0x100 * index)
        put(obj + 0x60, tx_desc, rx_desc)
        put(tx_desc, 24, 40)
        put(rx_desc, 112, 120)
        descriptor_regions.extend([
            {"object": layout["target_object"], "role": "tx", "base": tx_desc, "size": 0x100},
            {"object": layout["target_object"], "role": "rx", "base": rx_desc, "size": 0x100},
        ])

    target = case.target.encode("ascii")
    message = bytearray(48)
    struct.pack_into("<4I", message, 0, 0, case.command, case.sequence, len(target))
    message[16:16 + len(target)] = target
    u.mem_write(0xA0000, bytes(message))
    u.reg_write(UC_ARM_REG_R4, 0xA0000)
    u.reg_write(UC_ARM_REG_R6, case.message_length if case.message_length is not None else len(message))

    trace: list[int] = []
    writes: list[dict[str, Any]] = []
    sent: list[dict[str, Any]] = []
    hit_assert = False
    stop_reason = "returned"
    instruction_counter = 0
    ulog_related_pcs = {0x2FC4, 0x2FD4, 0x10988, 0x10990, 0x10A0C}
    reached_ulog_pcs: set[int] = set()
    marker_rvas = {
        0x37D4, 0x37DA, 0x37E0, 0x37E4, 0x37EE, 0x363C, 0x3696,
        0x37FE, 0x381A, 0x3830, 0x3E18, 0x46CE,
    }

    def step(uc, pc, size, data):
        nonlocal hit_assert, stop_reason, instruction_counter
        instruction_counter += 1
        if pc in ulog_related_pcs:
            reached_ulog_pcs.add(pc)
        if pc in (0x2F32, 0x2F3E):
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if pc == 0x78:
            hit_assert = True
            stop_reason = "binary_assert_0x78"
            uc.emu_stop()
            return
        if pc in marker_rvas:
            trace.append(pc)
        if pc == 0x3830:
            r1 = uc.reg_read(UC_ARM_REG_R1)
            r2 = uc.reg_read(UC_ARM_REG_R2)
            r3 = uc.reg_read(UC_ARM_REG_R3)
            payload = bytes(uc.mem_read(r2, 12))
            words = list(struct.unpack("<3I", payload))
            sent.append({
                "target_index": r1 if r1 < 0x80000000 else r1 - 0x100000000,
                "size": r3,
                "response_words": words,
                "payload_hex": payload.hex(),
            })
            stop_reason = "response_send_call_reached"
            uc.emu_stop()

    def track(uc, access, address, size, value, data):
        for region in descriptor_regions:
            base = region["base"]
            if not (base <= address < base + region["size"]):
                continue
            relative = address - base
            field_map = ({"tx_read_index": 0, "tx_write_index": 4}
                         if region["role"] == "tx" else
                         {"rx_read_index": 0, "rx_write_index": 4})
            field = next((name for name, off in field_map.items() if off == relative), None)
            if field is not None:
                writes.append({
                    "field": field,
                    "value": value & 0xFFFFFFFF,
                    "target_object": region["object"],
                    "descriptor_role": region["role"],
                    "descriptor_base": base,
                    "relative_offset": relative,
                    "address": address,
                    "sequence": len(writes),
                    "tick": float(instruction_counter),
                    "clock": "host-instruction-ordinal",
                    "model_only": True,
                })
            return

    u.hook_add(UC_HOOK_CODE, step)
    u.hook_add(UC_HOOK_MEM_WRITE, track)
    try:
        u.emu_start(0x37D5, 0x3834, count=5000)
    except UcError as exc:
        stop_reason = "unicorn_error"
        error_code = getattr(exc, "errno", None)
        raise AssertionError(f"{image.label}/{case.name}: unexpected UcError {error_code}") from exc

    if hit_assert:
        stop_reason = "binary_assert_0x78"
    elif sent:
        stop_reason = "response_send_call_reached"
    elif u.reg_read(UC_ARM_REG_PC) == 0x3834:
        stop_reason = "returned_without_response"
    else:
        stop_reason = "stopped_unknown"

    expected = _expected_outcome(case, allocator_condition)
    actual = {
        "terminal": stop_reason,
        "reset_writes": writes,
        "send_call": sent[0] if sent else None,
        "reaches_send_call_site": bool(sent),
        "send_completed": False,
        "peer_received": False,
    }
    if len(sent) > 1:
        raise AssertionError(f"{image.label}/{case.name}: multiple cleanup response calls")
    matches = (
        actual["terminal"] == expected["terminal"]
        and actual["send_call"] == expected["send_call"]
        and actual["reaches_send_call_site"] == expected["reaches_send_call_site"]
        and actual["send_completed"] == expected["send_completed"]
        and actual["peer_received"] == expected["peer_received"]
        and _write_projection(actual["reset_writes"]) == expected["reset_writes"]
    )
    return {
        "case": asdict(case),
        "allocator_condition": allocator_condition,
        "expected": expected,
        "actual": actual,
        "matches_expected": matches,
        "path_markers": [f"0x{x:x}" for x in trace],
        "registered_objects_modeled": 2 if registered else 0,
        "execution_model": {
            "model_only": True,
            "allocation_free_list_head": "0x90874",
            "allocation_free_node": "0xa6000" if allocator_condition == "free12" else None,
            "allocation_node_size": 12 if allocator_condition == "free12" else None,
            "clock": "host-instruction-ordinal",
            "stops_at": "0x3830 before the send call executes" if sent else ("0x78 assert helper" if hit_assert else "0x3834 return"),
            "ulog_related_pcs_reached": [f"0x{x:x}" for x in sorted(reached_ulog_pcs)],
            "ulog_event_write_observed": False,
        },
    }

def _review_input_signature(row: dict[str, Any]) -> tuple[Any, ...]:
    actual = row["actual"]
    writes = tuple((item["address"] - 0xA5000, item["value"])
                   for item in actual["reset_writes"])
    sent = actual["send_call"]
    sent_signature = None if sent is None else (
        sent["target_index"], sent["size"], tuple(sent["response_words"]))
    return actual["terminal"], writes, sent_signature


def _review_comparison(rows: list[dict[str, Any]]) -> dict[str, Any]:
    expected = {
        "apss_seq0_registered": ("returned_without_response", ((4, 0), (0, 0), (260, 0), (256, 0)), None),
        "apss_seq7_registered": ("returned_without_response", ((4, 0), (0, 0), (260, 0), (256, 0)), None),
        "mpss_seq7_registered": ("response_send_call_reached", ((516, 0), (512, 0), (772, 0), (768, 0)), (1, 12, (0, 1, 7))),
        "apss_seq0_unregistered": ("returned_without_response", (), None),
    }
    observed = {row["case"]["name"]: _review_input_signature(row) for row in rows}
    differences = {
        name: {"expected": expected_value, "actual": observed.get(name)}
        for name, expected_value in expected.items()
        if observed.get(name) != expected_value
    }
    return {
        "cases": list(expected),
        "matches": not differences,
        "differences": differences,
        "note": "compares the four cases reported in the independent R2.34 review input using R2.35 call-site terminology",
    }


def _semantic_outcome(row: dict[str, Any]) -> dict[str, Any]:
    actual = row["actual"]
    return {
        "terminal": actual["terminal"],
        "reset_writes": _write_projection(actual["reset_writes"]),
        "send_call": actual["send_call"],
        "reaches_send_call_site": actual["reaches_send_call_site"],
        "send_completed": actual["send_completed"],
        "peer_received": actual["peer_received"],
    }


def _allocator_invariance(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_name: dict[str, dict[str, dict[str, Any]]] = {}
    for row in rows:
        by_name.setdefault(row["case"]["name"], {})[row["allocator_condition"]] = _semantic_outcome(row)
    cases = {}
    for name, conditions in by_name.items():
        baseline = conditions.get("baseline")
        free12 = conditions.get("free12")
        cases[name] = {
            "identical_across_allocator_conditions": baseline == free12,
            "baseline": baseline,
            "free12": free12,
        }
    return {
        "all_six_shared_cases_identical": all(
            value["identical_across_allocator_conditions"]
            for name, value in cases.items() if name != "unknown_target_seq7"
        ),
        "cases": cases,
        "note": "only unknown_target_seq7 is expected to differ: baseline reaches the 0x78 assertion helper; with one 12-byte free node it reaches the 0x3830 send-call site",
    }


def analyze(workspace: Path) -> dict[str, Any]:
    candidates = load_candidates(workspace)
    cases = _replay_case_specs()
    allocator_conditions = ("baseline", "free12")
    report: dict[str, Any] = {
        "schema": 1,
        "kind": "cheeseburger-rpm-apss-cleanup-audit",
        "round": "R2.35",
        "date": "2026-12-30",
        "scope": "offline candidate-firmware ELF audit and synthetic branch replay; no device access, no firmware edit, no boot image build, no RPM/SCM/SSR request",
        "supersedes": "R2.34 report retained unchanged; R2.35 corrects unknown-target allocator attribution and call-site terminology",
        "constants": {
            "base_fifo": f"0x{BASE_FIFO:x}",
            "fifo_size": f"0x{FIFO_SIZE:x}",
            "tx_ring_size": f"0x{TX_RING_SIZE:x}",
            "tx_frame_bytes": TX_FRAME_BYTES,
            "cleanup_handler_rva": f"0x{CLEANUP_HANDLER_RVA:x}",
            "send_call_rva": f"0x{SEND_CALL_RVA:x}",
            "reset_callback_rva": f"0x{RESET_CALLBACK_RVA:x}",
            "allocator_free_list_head": "0x90874",
            "allocator_free_node": "0xa6000",
            "allocator_free_node_size": 12,
        },
        "allocator_conditions": {
            "baseline": "head at 0x90874 is explicitly empty",
            "free12": "head [0x90874]=0xa6000; node [0xa6000]=(next=0,size=12)",
            "scope": "host memory only; never accessed on a device",
        },
        "candidates": {},
        "host_acceptance": {
            "model": "scripts/cheeseburger_uefi_glink_replay.py:replay_dynamic_cleanup",
            "tests": "tests/build/test_cheeseburger_uefi_glink_replay.py",
            "result_on_positive_model": "consistent_with_apss_link_reset_model",
            "no_reply_is_not_success": True,
            "single_all_zero_scan_is_not_success": True,
            "independent_gates": {
                "npa_drain_proven": False,
                "predecessor_handoff_proven": False,
                "global_exclusion_proven": False,
                "production_allowed": False,
            },
            "mandatory_evidence": [
                "same boot/image/FIFO/session/request identity",
                "0x36b0 selected glink_ssr config record (package candidate only; runtime DAL result is not observed)",
                "registered target object for the configured target",
                "command=0, valid >=20-byte APSS do_cleanup request",
                "open_status=0 (reject 0x4cf0 early return)",
                "synchronous TX publication with matching 64-byte frame",
                "four reset writes bound to the same request/target/descriptor layout and RPM 0x46ce writer",
                "ordered four-read 0x5610 scan and continuous zero coverage through EBS success",
                "explicit callback start/end and EBS success ordering; same-tick events need explicit order evidence",
            ],
            "negative_cases": [
                "early glink_open return", "TX not published", "initial all-zero baseline",
                "target not registered", "mixed four-index scan", "stale cross-boot record",
                "write after zero", "missing reset-writer identity", "missing/partial reset writes",
                "wrong descriptor/session/request binding", "non-finite or reversed timestamps",
            ],
        },
        "gaps": {
            "runtime_firmware_identity": "Neither candidate hash is tied to a same-boot readback from the device; current installed RPM is unknown.",
            "runtime_config_selection": "The replay uses the packaged first subrecord at 0x1fce8. DAL/device configuration at 0x36b0 is not emulated, so runtime selection is unproven.",
            "apss_link_reset": "Firmware branch replay proves conditional behavior only; no same-boot observable records open_status, TX publish, four-index values, or writer identity.",
            "npa_drain": "No reviewed NpaDxe source or same-boot record shows rpm_mq drained before claiming handoff.",
            "predecessor_exit": "No reviewed GlinkDxe/GLinkLib source or external trace gives last predecessor access/cleanup completion.",
            "ap_fifo_exclusion": "No XPU/SMMU/owner trace or platform contract proves no TZ/HYP/other AP writer for 0x778000/0x7000.",
        },
        "conclusions": {
            "firmware_branch_verified_conditionally": True,
            "apss_self_cleanup_reply_expected": False,
            "cleanup_done_is_not_a_self_cleanup_success_condition": True,
            "mpss_or_other_known_target_reply_path_present": True,
            "unknown_target_baseline_assert_0x78": True,
            "unknown_target_with_free12_reaches_0x3830": True,
            "unknown_target_never_resets_target": True,
            "send_call_site_reached_is_not_send_completed": True,
            "same_boot_link_reset_observed": False,
            "runtime_firmware_candidate_match_known": False,
        },
        "gates": {
            "apss_link_reset_proven": False,
            "npa_drain_proven": False,
            "predecessor_handoff_proven": False,
            "global_exclusion_proven": False,
            "production_enabled": False,
            "r3_enabled": False,
        },
    }

    for key, image in candidates.items():
        contract = image.static_contract()
        if not contract["ok"]:
            raise AssertionError(f"{key}: static firmware contract failed: {contract['checks']}")
        replay_rows = [
            replay_case(image, case, allocator_condition=condition)
            for condition in allocator_conditions
            for case in cases
        ]
        mismatch = [
            f"{row['allocator_condition']}:{row['case']['name']}"
            for row in replay_rows if not row["matches_expected"]
        ]
        if mismatch:
            raise AssertionError(f"{key}: replay mismatch for {mismatch}")
        baseline_rows = [row for row in replay_rows if row["allocator_condition"] == "baseline"]
        free_rows = [row for row in replay_rows if row["allocator_condition"] == "free12"]
        unknown_by_condition = {
            row["allocator_condition"]: row for row in replay_rows
            if row["case"]["name"] == "unknown_target_seq7"
        }
        report["candidates"][key] = {
            "sha256": image.actual_sha256,
            "bytes": len(image.raw),
            "elf": {
                "load_base": f"0x{image.load_base:x}",
                "program_headers": [asdict(h) for h in image.program_headers],
                "loaded_segments": [asdict(seg) for seg in image.segments],
            },
            "config": image.config_contract(),
            "static_contract": contract,
            "disassembly": image.disassembly_witnesses(),
            "replay_cases": replay_rows,
            "allocator_invariance": _allocator_invariance(replay_rows),
            "unknown_target_reproduction": {
                "baseline": unknown_by_condition["baseline"]["actual"],
                "free12": unknown_by_condition["free12"]["actual"],
            },
            "case_counts": {
                "per_allocator_condition": len(cases),
                "baseline": len(baseline_rows),
                "free12": len(free_rows),
                "total": len(replay_rows),
            },
        }

    report["comparison"] = {
        "same_cleanup_handler_sha256": report["candidates"]["ops_200908"]["static_contract"]["ranges"]
            ["config_lookup_and_cleanup_handler_0x36b0_0x384c"]["sha256"],
        "same_reset_callback_sha256": report["candidates"]["ops_200908"]["static_contract"]["ranges"]
            ["reset_callback_0x46ce_0x4706"]["sha256"],
        "same_observed_branch_results": all(
            _semantic_outcome(ops_row) == _semantic_outcome(ota_row)
            for ops_row, ota_row in zip(
                report["candidates"]["ops_200908"]["replay_cases"],
                report["candidates"]["ota_201203"]["replay_cases"])
        ),
        "review_input_comparison": {
            key: _review_comparison([row for row in value["replay_cases"]
                                     if row["allocator_condition"] == "baseline"])
            for key, value in report["candidates"].items()
        },
        "allocator_invariance": {
            key: value["allocator_invariance"]
            for key, value in report["candidates"].items()
        },
        "conclusion": "Both candidates conditionally skip the 12-byte response for registered APSS self-cleanup and clear the target's four descriptor index words through 0x46ce; the same applies to MPSS before its response path. Unknown target without a free node asserts; with one 12-byte free node it reaches the 0x3830 call site with target index -1 and no reset. Reaching the call site does not prove the send completed or the peer received it.",
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path(__file__).resolve().parents[2],
                        help="ios16 workspace containing img/ and the OTA archive")
    parser.add_argument("--output", type=Path, help="write structured JSON here")
    args = parser.parse_args(argv)
    report = analyze(args.workspace.resolve())
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    for key, candidate in report["candidates"].items():
        rows = candidate["replay_cases"]
        summary = "; ".join(
            f"{row['allocator_condition']}:{row['case']['name']}={row['actual']['terminal']}"
            for row in rows if row["case"]["name"] == "unknown_target_seq7"
        )
        print(f"{key}: sha256={candidate['sha256']} total_cases={len(rows)} unknown={summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
