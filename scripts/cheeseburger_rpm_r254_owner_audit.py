#!/usr/bin/env python3
"""R2.54 offline audit of RPM AP-FIFO ownership-related firmware evidence.

This is a static audit of the locally extracted 200908 boot-chain artifacts.  It
does not read RAM, access a device, issue RPM/SCM/SSR requests, or prove that
any code path executed on a particular boot.  The goal is narrower: record the
owned FIFO IDs and explicit/conditional shared-state code paths that are
visible in the packaged TZ, XBL, HYP, ABL and RPM images.

Only the Python standard library is required.  A small AArch64 decoder covers
the exact instruction families used as evidence so the report does not depend
on host disassembler packages.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = REPO_ROOT.parent
DEFAULT_ARTIFACTS = Path("img/a7-boot-handoff-20261228/extracted-boot")
DEFAULT_OUTPUT = REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r254-owner-audit-20261231.json"

EXPECTED_SHA256 = {
    "tz.mbn": "66fdf707d973621c6710b9e6b7e579dbfca4e8f966c4cc334ceff4f92c827335",
    "xbl.elf": "3b36049b0bc932de763c29d12d92816eef974c4e14fbb9fb17c347355434c630",
    "hyp.mbn": "2d5705b96c76e928f830796497f346a4a1605b6384d03b5b1cf256fff242f936",
    "abl.elf": "e11c6578d631b7381d72e5957a1e1a531c39001647f26a7ac32b01cf5aaa7063",
    "rpm.mbn": "3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044",
}

RPM_MSGRAM_BASE = 0x00778000
RPM_MSGRAM_ACTIVE_SIZE = 0x00007000
RPM_TOC_BASE = 0x0077EF00
RPM_TOC_MAGIC = 0x67727430
AP_TX_FIFO_ID = 0x61703272  # "ap2r"
AP_RX_FIFO_ID = 0x72326170  # "r2ap"
TZ_TX_FIFO_ID = 0x747A3272  # canonical tz2r ID value
TZ_RX_FIFO_ID = 0x7232747A  # canonical r2tz ID value

TZ_CLEAR_FN = 0x1C0344C0
TZ_CLEAR_THUNK = 0x1C03116C
TZ_CONDITIONAL_CALLSITE = 0x1C01B97C
TZ_MMIO_HELPER = 0x1C095010
TZ_UNKNOWN_MMIO_ADDRESS = 0x0015F000

TZ_TOC_SLOT = 0x1C1065C8
TZ_STATIC_PAIR_VA = 0x1C1065C0


def hx(value: int) -> str:
    return f"0x{value:x}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def s32(value: int, bits: int = 32) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


@dataclass(frozen=True)
class Segment:
    index: int
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int

    @property
    def file_end(self) -> int:
        return self.p_offset + self.p_filesz

    @property
    def va_end(self) -> int:
        return self.p_vaddr + self.p_filesz

    @property
    def executable(self) -> bool:
        return bool(self.p_flags & 1)


class ELFImage:
    """Minimal little-endian ELF32/ELF64 PT_LOAD reader for fixed local files."""

    def __init__(self, raw: bytes, label: str = "elf", expected_sha256: str | None = None):
        self.raw = bytes(raw)
        self.label = label
        self.actual_sha256 = sha256_bytes(self.raw)
        self.hash_ok = expected_sha256 is None or self.actual_sha256 == expected_sha256
        if len(self.raw) < 52 or self.raw[:4] != b"\x7fELF":
            raise ValueError(f"{label}: not an ELF image")
        if self.raw[5] != 1:
            raise ValueError(f"{label}: expected little-endian ELF")
        self.elf_class = self.raw[4]
        self.segments: tuple[Segment, ...] = ()
        if self.elf_class == 2:
            self._parse_elf64()
        elif self.elf_class == 1:
            self._parse_elf32()
        else:
            raise ValueError(f"{label}: unsupported ELF class {self.elf_class}")

    def _parse_elf32(self) -> None:
        (
            _e_ident, e_type, e_machine, _e_version, _e_entry, e_phoff,
            _e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum,
            _e_shentsize, _e_shnum, _e_shstrndx,
        ) = struct.unpack_from("<16sHHIIIIIHHHHHH", self.raw, 0)
        if e_machine != 40 or e_phentsize != 32:
            raise ValueError(f"{self.label}: expected ELF32 ARM with 32-byte program headers")
        if e_phoff + e_phentsize * e_phnum > len(self.raw):
            raise ValueError(f"{self.label}: program-header table exceeds file")
        segs: list[Segment] = []
        for index in range(e_phnum):
            off = e_phoff + index * e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, _p_align = struct.unpack_from(
                "<IIIIIIII", self.raw, off)
            if p_type == 1 and p_filesz and p_offset + p_filesz > len(self.raw):
                raise ValueError(f"{self.label}: PT_LOAD {index} exceeds file")
            segs.append(Segment(index, p_type, p_flags, p_offset, p_vaddr,
                                p_paddr, p_filesz, p_memsz))
        self.segments = tuple(segs)

    def _parse_elf64(self) -> None:
        if len(self.raw) < 64:
            raise ValueError(f"{self.label}: truncated ELF64 header")
        if struct.unpack_from("<H", self.raw, 18)[0] != 183:
            raise ValueError(f"{self.label}: expected ELF64 AArch64")
        e_phoff = struct.unpack_from("<Q", self.raw, 32)[0]
        e_phentsize = struct.unpack_from("<H", self.raw, 54)[0]
        e_phnum = struct.unpack_from("<H", self.raw, 56)[0]
        if e_phentsize != 56:
            raise ValueError(f"{self.label}: unexpected ELF64 program-header size")
        if e_phoff + e_phentsize * e_phnum > len(self.raw):
            raise ValueError(f"{self.label}: program-header table exceeds file")
        segs: list[Segment] = []
        for index in range(e_phnum):
            off = e_phoff + index * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                "<IIQQQQQQ", self.raw, off)
            if p_type == 1 and p_filesz and p_offset + p_filesz > len(self.raw):
                raise ValueError(f"{self.label}: PT_LOAD {index} exceeds file")
            segs.append(Segment(index, p_type, p_flags, p_offset, p_vaddr,
                                p_paddr, p_filesz, p_memsz))
        self.segments = tuple(segs)

    def loaded_segments(self, *, executable_only: bool = False) -> Iterable[Segment]:
        for seg in self.segments:
            if seg.p_type == 1 and seg.p_filesz and (not executable_only or seg.executable):
                yield seg

    def va_to_file(self, address: int) -> int:
        for seg in self.loaded_segments():
            if seg.p_vaddr <= address < seg.va_end:
                return seg.p_offset + (address - seg.p_vaddr)
        raise ValueError(f"{self.label}: VA {hx(address)} is not file-backed")

    def file_to_va(self, file_offset: int) -> int:
        for seg in self.loaded_segments():
            if seg.p_offset <= file_offset < seg.file_end:
                return seg.p_vaddr + (file_offset - seg.p_offset)
        raise ValueError(f"{self.label}: file offset {hx(file_offset)} is not loaded")

    def file_backed_bytes(self) -> Iterable[tuple[int, bytes]]:
        for seg in self.loaded_segments():
            yield seg.p_vaddr, self.raw[seg.p_offset:seg.file_end]

    def read(self, address: int, length: int) -> bytes:
        for seg in self.loaded_segments():
            if seg.p_vaddr <= address and address + length <= seg.va_end:
                off = seg.p_offset + (address - seg.p_vaddr)
                return self.raw[off:off + length]
        raise ValueError(f"{self.label}: unreadable VA range {hx(address)}+{length}")

    def u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def u64(self, address: int) -> int:
        return struct.unpack("<Q", self.read(address, 8))[0]

    def cstring(self, address: int, limit: int = 256) -> str | None:
        data = bytearray()
        try:
            for index in range(limit):
                byte = self.read(address + index, 1)
                if byte == b"\0":
                    return data.decode("ascii")
                data.extend(byte)
        except (ValueError, UnicodeDecodeError):
            return None
        return None

    def find_pattern(self, pattern: bytes, *, alignment: int = 1) -> list[dict[str, int]]:
        hits: list[dict[str, int]] = []
        for va, data in self.file_backed_bytes():
            start = 0
            while True:
                pos = data.find(pattern, start)
                if pos < 0:
                    break
                if (va + pos) % alignment == 0:
                    hits.append({"va": va + pos, "file_offset": self.va_to_file(va + pos)})
                start = pos + 1
        return hits

    def word_hits(self, value: int, width: int = 4) -> list[dict[str, int]]:
        if width not in (4, 8):
            raise ValueError("width must be 4 or 8")
        fmt = "<I" if width == 4 else "<Q"
        return self.find_pattern(struct.pack(fmt, value), alignment=width)

    def direct_branch_callers(self, target: int) -> list[dict[str, Any]]:
        callers: list[dict[str, Any]] = []
        for seg in self.loaded_segments(executable_only=True):
            data = self.raw[seg.p_offset:seg.file_end]
            for off in range(0, len(data) - 3, 4):
                pc = seg.p_vaddr + off
                word = struct.unpack_from("<I", data, off)[0]
                decoded = decode_instruction(word, pc)
                if decoded and decoded["mnemonic"] in ("b", "bl") and decoded["target"] == target:
                    callers.append({"va": hx(pc), "mnemonic": decoded["mnemonic"],
                                    "word": hx(word)})
        return callers


def decode_instruction(word: int, pc: int) -> dict[str, Any] | None:
    """Decode the small AArch64 subset needed by this audit."""

    # ADRP
    if (word & 0x9F000000) == 0x90000000:
        rd = word & 31
        immlo = (word >> 29) & 3
        immhi = (word >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return {"mnemonic": "adrp", "rd": rd,
                "page": (pc & ~0xFFF) + (imm << 12)}

    # LDR Xt, [Xn, #uimm] (64-bit)
    if (word & 0xFFC00000) == 0xF9400000:
        rt = word & 31
        rn = (word >> 5) & 31
        imm = ((word >> 10) & 0xFFF) << 3
        return {"mnemonic": "ldr64", "rt": rt, "rn": rn, "imm": imm}

    # LDR Wt, [Xn, #uimm] (32-bit)
    if (word & 0xFFC00000) == 0xB9400000:
        rt = word & 31
        rn = (word >> 5) & 31
        imm = ((word >> 10) & 0xFFF) << 2
        return {"mnemonic": "ldr32", "rt": rt, "rn": rn, "imm": imm}

    # STR Wt, [Xn, #uimm] (32-bit)
    if (word & 0xFFC00000) == 0xB9000000:
        rt = word & 31
        rn = (word >> 5) & 31
        imm = ((word >> 10) & 0xFFF) << 2
        return {"mnemonic": "str32", "rt": rt, "rn": rn, "imm": imm}

    # MOVZ/MOVK 32-bit
    if (word & 0x7F800000) == 0x52800000:
        imm16 = (word >> 5) & 0xFFFF
        hw = (word >> 21) & 3
        return {"mnemonic": "movz32", "rd": word & 31, "hw": hw,
                "imm": (imm16 << (16 * hw)) & 0xFFFFFFFF}
    if (word & 0x7F800000) == 0x72800000:
        imm16 = (word >> 5) & 0xFFFF
        hw = (word >> 21) & 3
        return {"mnemonic": "movk32", "rd": word & 31, "hw": hw,
                "imm": (imm16 << (16 * hw)) & 0xFFFFFFFF}

    # ORR shifted register, including `mov wD, wM` (Rn=WZR, shift=0)
    if (word & 0x7F200000) == 0x2A000000:
        return {"mnemonic": "orr32", "rd": word & 31,
                "rn": (word >> 5) & 31, "rm": (word >> 16) & 31,
                "shift": (word >> 22) & 3, "imm6": (word >> 10) & 0x3F}

    # SUBS (immediate), including CMP Wn, #imm with Rd=WZR.
    if (word & 0x7F800000) == 0x71000000:
        return {"mnemonic": "subs32_imm", "rd": word & 31,
                "rn": (word >> 5) & 31, "imm": (word >> 10) & 0xFFF}

    # SUBS (shifted register), including CMP Wn, Wm.
    if (word & 0x7F200000) == 0x6B000000:
        return {"mnemonic": "subs32_reg", "rd": word & 31,
                "rn": (word >> 5) & 31, "rm": (word >> 16) & 31,
                "shift": (word >> 22) & 3, "imm6": (word >> 10) & 0x3F}

    # AND immediate pattern used by the fixed gate: `and wD, wN, #0xff`.
    if (word & 0xFFFFFC00) == 0x12001C00:
        return {"mnemonic": "and32_ff", "rd": word & 31,
                "rn": (word >> 5) & 31}

    # CBZ/CBNZ
    if (word & 0x7E000000) == 0x34000000:
        imm19 = s32((word >> 5) & 0x7FFFF, 19)
        return {"mnemonic": "cbnz" if ((word >> 24) & 1) else "cbz",
                "sf": (word >> 31) & 1, "rt": word & 31,
                "target": pc + imm19 * 4}

    # B / BL
    if (word & 0xFC000000) in (0x14000000, 0x94000000):
        imm26 = s32(word & 0x03FFFFFF, 26)
        return {"mnemonic": "bl" if (word & 0x80000000) else "b",
                "target": pc + imm26 * 4}

    # B.cond
    if (word & 0xFF000010) == 0x54000000:
        imm19 = s32((word >> 5) & 0x7FFFF, 19)
        return {"mnemonic": "b.cond", "cond": word & 0xF,
                "target": pc + imm19 * 4}

    # RET
    if (word & 0xFFFFFC1F) == 0xD65F0000:
        return {"mnemonic": "ret", "rn": (word >> 5) & 31}

    return None


def decode_at(image: ELFImage, address: int, count: int) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for index in range(count):
        pc = address + index * 4
        word = image.u32(pc)
        decoded = decode_instruction(word, pc)
        result.append({"va": hx(pc), "word": hx(word), "decoded": decoded})
    return result


def _movz_movk_value(words: list[int], rd: int) -> int | None:
    value = 0
    seen_movz = False
    for word in words:
        dec = decode_instruction(word, 0)
        if not dec or dec.get("rd") != rd:
            return None
        if dec["mnemonic"] == "movz32":
            value = dec["imm"]
            seen_movz = True
        elif dec["mnemonic"] == "movk32":
            shift = 16 * dec["hw"]
            mask = 0xFFFF << shift
            value = (value & ~mask) | dec["imm"]
        else:
            return None
    return value if seen_movz else None


def analyze_tz(raw: bytes, *, expected_sha256: str | None = None) -> dict[str, Any]:
    image = ELFImage(raw, "tz.mbn", expected_sha256)
    pair_pattern = struct.pack("<II", TZ_TX_FIFO_ID, TZ_RX_FIFO_ID)
    pair_hits = image.find_pattern(pair_pattern, alignment=4)
    pair = None
    if len(pair_hits) == 1:
        va = pair_hits[0]["va"]
        pointer_va = va - 8
        try:
            string_ptr = image.u64(pointer_va)
            string_value = image.cstring(string_ptr)
        except ValueError:
            string_ptr = None
            string_value = None
        pair = {
            "va": hx(va),
            "file_offset": hx(pair_hits[0]["file_offset"]),
            "wire_bytes_hex": pair_pattern.hex(),
            "first_id": {"name": "tz2r", "value": hx(TZ_TX_FIFO_ID)},
            "second_id": {"name": "r2tz", "value": hx(TZ_RX_FIFO_ID)},
            "preceding_pointer_va": hx(pointer_va),
            "preceding_pointer_value": hx(string_ptr) if string_ptr is not None else None,
            "preceding_string": string_value,
        }

    ap_presence = {
        "ap2r": len(image.word_hits(AP_TX_FIFO_ID, 4)),
        "r2ap": len(image.word_hits(AP_RX_FIFO_ID, 4)),
    }

    toc_slot_value = image.u64(TZ_TOC_SLOT)
    static_region_value = image.u64(TZ_STATIC_PAIR_VA)
    toc_slot = {
        "region_base_slot_va": hx(TZ_STATIC_PAIR_VA),
        "region_base_value": hx(static_region_value),
        "toc_pointer_slot_va": hx(TZ_TOC_SLOT),
        "toc_pointer_value": hx(toc_slot_value),
    }

    # 0x1c0344c0: adrp x8, 0x1c106000; ldr x9,[x8,#0x5c8];
    #             str wzr,[x9]; ret
    clear_words = [image.u32(TZ_CLEAR_FN + i * 4) for i in range(4)]
    clear_dec = [decode_instruction(w, TZ_CLEAR_FN + i * 4) for i, w in enumerate(clear_words)]
    clear_ok = False
    clear_resolved_target = None
    if (len(clear_dec) == 4 and all(clear_dec) and
            clear_dec[0]["mnemonic"] == "adrp" and clear_dec[0]["rd"] == 8 and
            clear_dec[1]["mnemonic"] == "ldr64" and clear_dec[1]["rt"] == 9 and
            clear_dec[1]["rn"] == 8 and clear_dec[1]["imm"] == 0x5C8 and
            clear_dec[2]["mnemonic"] == "str32" and clear_dec[2]["rt"] == 31 and
            clear_dec[2]["rn"] == 9 and clear_dec[2]["imm"] == 0 and
            clear_dec[3]["mnemonic"] == "ret"):
        slot = clear_dec[0]["page"] + clear_dec[1]["imm"]
        clear_resolved_target = image.u64(slot)
        clear_ok = clear_resolved_target == RPM_TOC_BASE

    thunk_word = image.u32(TZ_CLEAR_THUNK)
    thunk_dec = decode_instruction(thunk_word, TZ_CLEAR_THUNK)
    thunk_ok = bool(thunk_dec and thunk_dec["mnemonic"] == "b" and
                    thunk_dec["target"] == TZ_CLEAR_FN)
    clear_callers = image.direct_branch_callers(TZ_CLEAR_THUNK)

    gate_bl = decode_instruction(image.u32(0x1C01B970), 0x1C01B970)
    gate_and = decode_instruction(image.u32(0x1C01B974), 0x1C01B974)
    gate_cbnz = decode_instruction(image.u32(0x1C01B978), 0x1C01B978)
    clear_bl = decode_instruction(image.u32(TZ_CONDITIONAL_CALLSITE), TZ_CONDITIONAL_CALLSITE)
    gate_ok = bool(
        gate_bl and gate_bl["mnemonic"] == "bl" and gate_bl["target"] == 0x1C019A7C and
        gate_and and gate_and["mnemonic"] == "and32_ff" and gate_and["rd"] == 18 and gate_and["rn"] == 0 and
        gate_cbnz and gate_cbnz["mnemonic"] == "cbnz" and gate_cbnz["rt"] == 18 and
        gate_cbnz["target"] == 0x1C01B990 and
        clear_bl and clear_bl["mnemonic"] == "bl" and clear_bl["target"] == TZ_CLEAR_THUNK
    )

    # 0x1c04fadc sets w19=5 and tail-branches to 0x1c095010.  The helper checks
    # w0==5, materializes 0x0015f000 in w8, performs ldr wzr,[x8],
    # mov w0,#1, str wzr,[x8], ret.
    helper_words = [image.u32(TZ_MMIO_HELPER + i * 4) for i in range(8)]
    helper_dec = [decode_instruction(w, TZ_MMIO_HELPER + i * 4) for i, w in enumerate(helper_words)]
    helper_addr = _movz_movk_value(helper_words[2:4], 8)
    helper_complete = bool(
        len(helper_dec) == 8 and all(helper_dec[i] for i in (0, 1, 2, 3, 4, 6, 7)) and
        helper_dec[0]["mnemonic"] == "subs32_imm" and helper_dec[0]["rd"] == 31 and
        helper_dec[0]["rn"] == 0 and helper_dec[0]["imm"] == 5 and
        helper_dec[1]["mnemonic"] == "b.cond" and helper_dec[1]["cond"] == 1 and
        helper_dec[1]["target"] == 0x1C095030 and
        helper_dec[2]["mnemonic"] == "movz32" and helper_dec[2]["rd"] == 8 and
        helper_dec[3]["mnemonic"] == "movk32" and helper_dec[3]["rd"] == 8 and
        helper_addr == TZ_UNKNOWN_MMIO_ADDRESS and
        helper_dec[4]["mnemonic"] == "ldr32" and helper_dec[4]["rt"] == 31 and helper_dec[4]["rn"] == 8 and
        helper_dec[6]["mnemonic"] == "str32" and helper_dec[6]["rt"] == 31 and helper_dec[6]["rn"] == 8 and
        helper_dec[7]["mnemonic"] == "ret"
    )
    caller_far = decode_instruction(image.u32(0x1C04FAE8), 0x1C04FAE8)
    caller_mov = decode_instruction(image.u32(0x1C04FAF8), 0x1C04FAF8)
    caller_tail = decode_instruction(image.u32(0x1C04FB00), 0x1C04FB00)
    helper_caller_ok = bool(
        caller_far and caller_far["mnemonic"] == "movz32" and caller_far["rd"] == 19 and caller_far["imm"] == 5 and
        caller_mov and caller_mov["mnemonic"] == "orr32" and caller_mov["rd"] == 0 and
        caller_mov["rn"] == 31 and caller_mov["rm"] == 19 and caller_mov["imm6"] == 0 and
        caller_tail and caller_tail["mnemonic"] == "b" and caller_tail["target"] == TZ_MMIO_HELPER
    )

    # Surrounding TOC parser evidence (not a full function disassembly).
    parser_adrp = decode_instruction(image.u32(0x1C0340A4), 0x1C0340A4)
    parser_ldr_slot = decode_instruction(image.u32(0x1C0340B0), 0x1C0340B0)
    parser_ldr_magic = decode_instruction(image.u32(0x1C0340BC), 0x1C0340BC)
    parser_magic = _movz_movk_value([image.u32(0x1C0340A8), image.u32(0x1C0340AC)], 9)
    parser_ok = bool(
        parser_adrp and parser_adrp["mnemonic"] == "adrp" and parser_adrp["rd"] == 14 and
        parser_ldr_slot and parser_ldr_slot["mnemonic"] == "ldr64" and
        parser_ldr_slot["rt"] == 27 and parser_ldr_slot["rn"] == 14 and
        parser_ldr_slot["imm"] == 0x5C8 and parser_magic == RPM_TOC_MAGIC and
        parser_ldr_magic and parser_ldr_magic["mnemonic"] == "ldr32" and
        parser_ldr_magic["rt"] == 12 and parser_ldr_magic["rn"] == 27
    )

    checks = {
        "artifact_hash_ok": image.hash_ok,
        "unique_tz_fifo_pair": len(pair_hits) == 1,
        "pair_preceded_by_rpm_string_pointer": bool(pair and pair["preceding_string"] == "rpm"),
        "ap_fifo_ids_absent_as_data_words": ap_presence["ap2r"] == 0 and ap_presence["r2ap"] == 0,
        "toc_pointer_is_0x77ef00": toc_slot_value == RPM_TOC_BASE,
        "toc_clear_sequence_resolves_to_0x77ef00": clear_ok,
        "clear_thunk_targets_clear_fn": thunk_ok,
        "clear_thunk_has_one_direct_caller_at_gate": len(clear_callers) == 1 and
            clear_callers[0]["va"] == hx(TZ_CONDITIONAL_CALLSITE),
        "conditional_gate_inputs_verified": gate_ok,
        "unknown_mmio_helper_sequence_verified": helper_complete,
        "unknown_mmio_helper_caller_sets_w0_5": helper_caller_ok,
        "toc_parser_uses_same_slot_and_magic": parser_ok,
    }
    return {
        "artifact": {"name": "tz.mbn", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": expected_sha256},
        "static_client_record": pair,
        "ap_fifo_id_data_word_counts": ap_presence,
        "toc_pointer": toc_slot,
        "conditional_shared_toc_clear_path": {
            "function_va": hx(TZ_CLEAR_FN),
            "thunk_va": hx(TZ_CLEAR_THUNK),
            "callsite_va": hx(TZ_CONDITIONAL_CALLSITE),
            "gate_branch_va": "0x1c01b978",
            "gate_source_call_va": "0x1c01b970",
            "gate_source_function": "0x1c019a7c",
            "taken_when": "w18 == 0",
            "resolved_write_address": hx(clear_resolved_target) if clear_resolved_target is not None else None,
            "write_width_bytes": 4,
            "write_value": 0,
            "instructions": decode_at(image, TZ_CLEAR_FN, 4),
            "thunk_words": decode_at(image, TZ_CLEAR_THUNK, 1),
            "callsite_words": decode_at(image, 0x1C01B970, 6),
            "runtime_execution_proven": False,
        },
        "unknown_mmio_helper_path": {
            "caller_va": "0x1c04fadc",
            "helper_va": hx(TZ_MMIO_HELPER),
            "resolved_address": hx(helper_addr) if helper_addr is not None else None,
            "address_semantic_name": "unknown",
            "static_effect": "ldr wzr,[x8] then str wzr,[x8] if helper is entered with w0==5",
            "instructions": decode_at(image, TZ_MMIO_HELPER, 8),
            "caller_tail_branch": decode_at(image, 0x1C04FAE8, 7),
            "runtime_execution_proven": False,
        },
        "toc_parser_context": {
            "instructions": decode_at(image, 0x1C0340A4, 8),
            "magic_value": hx(parser_magic) if parser_magic is not None else None,
            "runtime_execution_proven": False,
        },
        "checks": checks,
        "interpretation": {
            "static_own_fifo_pair_observed": bool(
                checks["unique_tz_fifo_pair"] and checks["pair_preceded_by_rpm_string_pointer"]),
            "shared_toc_clear_path_present": bool(
                checks["toc_clear_sequence_resolves_to_0x77ef00"] and
                checks["clear_thunk_targets_clear_fn"] and
                checks["conditional_gate_inputs_verified"]),
            "runtime_path_execution_proven": False,
            "scope_note": "The TZ static record contains the tz/r2tz pair, but executable code also contains a conditional write-zero path to the shared RPM TOC header. Static disassembly cannot prove whether that path ran in any boot.",
        },
    }


def analyze_xbl(raw: bytes, *, expected_sha256: str | None = None) -> dict[str, Any]:
    image = ELFImage(raw, "xbl.elf", expected_sha256)
    records: list[dict[str, Any]] = []
    for va, data in image.file_backed_bytes():
        for off in range(0, max(0, len(data) - 23), 4):
            base, size, name_ptr, file_ptr = struct.unpack_from("<IIQQ", data, off)
            if (base, size) != (RPM_MSGRAM_BASE, RPM_MSGRAM_ACTIVE_SIZE):
                continue
            record_va = va + off
            try:
                name = image.cstring(name_ptr)
                file_name = image.cstring(file_ptr)
            except ValueError:
                continue
            records.append({
                "va": hx(record_va),
                "file_offset": hx(image.va_to_file(record_va)),
                "base": hx(base),
                "size": hx(size),
                "name_pointer": hx(name_ptr),
                "name": name,
                "file_pointer": hx(file_ptr),
                "file_name": file_name,
            })
    addmem = b'0x00778000, 0x00008000, "RPM MSG RAM"'
    addmem_hits = image.find_pattern(addmem)
    addmem_info = [{
        "va": hx(hit["va"]),
        "file_offset": hx(hit["file_offset"]),
        "size": hx(0x8000),
        "runtime_execution_proven": False,
    } for hit in addmem_hits]
    rpm_strings = {
        "RPM Image Loaded": len(image.find_pattern(b"RPM Image Loaded")),
        "rpm_buffer_addr": len(image.find_pattern(b"rpm_buffer_addr")),
    }
    checks = {
        "artifact_hash_ok": image.hash_ok,
        "unique_rpm_msg_region_table_record": len(records) == 1 and
            records[0]["name"] == "RPM MSG RAM region" and
            records[0]["file_name"] == "MSGRAM.BIN",
        "embedded_addmem_template_present": len(addmem_hits) == 1,
    }
    return {
        "artifact": {"name": "xbl.elf", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": expected_sha256},
        "rpm_msg_region_table_records": records,
        "embedded_addmem_templates": addmem_info,
        "table_size_vs_addmem_template_size": {
            "table_record_size": hx(RPM_MSGRAM_ACTIVE_SIZE),
            "addmem_template_size": hx(0x8000),
            "same": False,
        },
        "related_string_counts": rpm_strings,
        "checks": checks,
        "interpretation": {
            "static_rpm_msg_region_descriptor_present": bool(checks["unique_rpm_msg_region_table_record"]),
            "runtime_use_proven": False,
            "scope_note": "The structured record and the embedded AddMem text are static data. They do not record who released or wrote the region.",
        },
    }


def analyze_hyp(raw: bytes, *, expected_sha256: str | None = None) -> dict[str, Any]:
    image = ELFImage(raw, "hyp.mbn", expected_sha256)
    pair_hits = image.find_pattern(struct.pack("<QQ", RPM_MSGRAM_BASE, RPM_MSGRAM_BASE), alignment=8)
    pair_records: list[dict[str, Any]] = []
    for hit in pair_hits:
        va = hit["va"]
        record_va = va - 16
        try:
            words = [image.u64(record_va + i * 8) for i in range(5)]
        except ValueError:
            words = []
        pair_records.append({
            "va": hx(va),
            "file_offset": hx(hit["file_offset"]),
            "record_va": hx(record_va),
            "record_qwords": [hx(x) for x in words],
        })
    suspicious = [
        b"XPU unlock RPM Regions failed!",
        b"Failed to map RPM Msg Region to HLOS using VMMap",
        b"Failed to unmap apps_region buf from HLOS",
        b"Failed to map RPM Code Region to HLOS using VMMap",
        b"Failed to map RPM Data Region to HLOS using VMMap",
    ]
    string_hits = []
    for text in suspicious:
        for hit in image.find_pattern(text):
            string_hits.append({"text": text.decode("ascii"),
                                "va": hx(hit["va"]),
                                "file_offset": hx(hit["file_offset"])})
    checks = {
        "artifact_hash_ok": image.hash_ok,
        "adjacent_rpm_msgram_qword_pair_present": len(pair_hits) == 1,
        "rpm_msg_region_map_string_present": any(
            x["text"] == "Failed to map RPM Msg Region to HLOS using VMMap"
            for x in string_hits),
        "xpu_unlock_rpm_regions_string_present": any(
            x["text"] == "XPU unlock RPM Regions failed!" for x in string_hits),
    }
    return {
        "artifact": {"name": "hyp.mbn", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": expected_sha256},
        "rpm_msgram_qword_pairs": pair_records,
        "related_strings": string_hits,
        "checks": checks,
        "interpretation": {
            "static_rpm_msg_region_data_present": len(pair_hits) > 0,
            "rpm_region_mapping_strings_present": len(string_hits) > 0,
            "runtime_path_proven": False,
            "scope_note": "These are static HYP data/string hits. They show candidate mapping/XPU paths but do not prove execution, target ownership, or release of the AP FIFO.",
        },
    }


def analyze_abl(raw: bytes, *, expected_sha256: str | None = None) -> dict[str, Any]:
    image = ELFImage(raw, "abl.elf", expected_sha256)
    constants = {
        "0x778000": len(image.word_hits(RPM_MSGRAM_BASE, 4)) + len(image.word_hits(RPM_MSGRAM_BASE, 8)),
        "0x77ef00": len(image.word_hits(RPM_TOC_BASE, 4)) + len(image.word_hits(RPM_TOC_BASE, 8)),
        "0x67727430": len(image.word_hits(RPM_TOC_MAGIC, 4)),
        "ap2r": len(image.word_hits(AP_TX_FIFO_ID, 4)),
        "r2ap": len(image.word_hits(AP_RX_FIFO_ID, 4)),
    }
    strings = {
        "RPM MSG RAM": len(image.find_pattern(b"RPM MSG RAM")),
        "RPM Image Loaded": len(image.find_pattern(b"RPM Image Loaded")),
        "rpm_requests": len(image.find_pattern(b"rpm_requests")),
    }
    return {
        "artifact": {"name": "abl.elf", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": expected_sha256},
        "constant_data_word_counts": constants,
        "string_counts": strings,
        "checks": {
            "artifact_hash_ok": image.hash_ok,
            "no_relevant_static_hits": sum(constants.values()) == 0 and sum(strings.values()) == 0,
        },
        "interpretation": {
            "static_absence_only": True,
            "runtime_absence_proven": False,
            "scope_note": "No listed constants or strings were found in this ELF32 image; this is a bounded static search, not proof that ABL cannot touch the region.",
        },
    }


def analyze_rpm(raw: bytes, *, expected_sha256: str | None = None) -> dict[str, Any]:
    image = ELFImage(raw, "rpm.mbn", expected_sha256)
    counts = {
        "toc_magic_0x67727430": len(image.word_hits(RPM_TOC_MAGIC, 4)),
        "ap2r": len(image.word_hits(AP_TX_FIFO_ID, 4)),
        "r2ap": len(image.word_hits(AP_RX_FIFO_ID, 4)),
        "tz2r": len(image.word_hits(TZ_TX_FIFO_ID, 4)),
        "r2tz": len(image.word_hits(TZ_RX_FIFO_ID, 4)),
    }
    return {
        "artifact": {"name": "rpm.mbn", "size": len(raw), "sha256": image.actual_sha256,
                     "expected_sha256": expected_sha256},
        "constant_data_word_counts": counts,
        "checks": {
            "artifact_hash_ok": image.hash_ok,
            "toc_magic_present": counts["toc_magic_0x67727430"] > 0,
            "ap_ids_present": counts["ap2r"] > 0 and counts["r2ap"] > 0,
            "tz_ids_present": counts["tz2r"] > 0 and counts["r2tz"] > 0,
        },
        "interpretation": {
            "allocation_ids_static_only": True,
            "runtime_owner_proven": False,
        },
    }


def read_provenance(artifacts_dir: Path) -> dict[str, Any]:
    extraction = artifacts_dir.parent / "boot-artifact-extraction.json"
    result: dict[str, Any] = {
        "path": str(extraction),
        "present": extraction.is_file(),
        "matches": {},
        "all_match": False,
    }
    if not extraction.is_file():
        return result
    try:
        payload = json.loads(extraction.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    files = {item.get("file"): item for item in payload.get("files", []) if isinstance(item, dict)}
    expected = {
        "tz.mbn": EXPECTED_SHA256["tz.mbn"],
        "xbl.elf": EXPECTED_SHA256["xbl.elf"],
        "hyp.mbn": EXPECTED_SHA256["hyp.mbn"],
        "abl.elf": EXPECTED_SHA256["abl.elf"],
        "rpm.mbn": EXPECTED_SHA256["rpm.mbn"],
    }
    for name, digest in expected.items():
        item = files.get(name, {})
        result["matches"][name] = bool(
            item and item.get("sha256_file") == digest and item.get("match") is True)
    result["source_ops"] = Path(str(payload.get("source_ops", ""))).name
    result["source_looks_200908"] = "200908" in result["source_ops"]
    result["all_match"] = bool(result["matches"] and all(result["matches"].values()) and
                               result["source_looks_200908"])
    return result


def audit_workspace(root: Path, artifacts_rel: Path | str = DEFAULT_ARTIFACTS) -> dict[str, Any]:
    root = root.resolve()
    artifacts_path = Path(artifacts_rel)
    artifacts_dir = (artifacts_path if artifacts_path.is_absolute() else root / artifacts_path).resolve()
    missing = [name for name in EXPECTED_SHA256 if not (artifacts_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"missing local artifacts in {artifacts_dir}: {', '.join(missing)}")
    raw = {name: (artifacts_dir / name).read_bytes() for name in EXPECTED_SHA256}
    report = {
        "schema": "cheeseburger-rpm-r254-owner-audit-v1",
        "scope": "offline_static_firmware_only",
        "artifacts_dir": str(artifacts_dir),
        "provenance": read_provenance(artifacts_dir),
        "tz": analyze_tz(raw["tz.mbn"], expected_sha256=EXPECTED_SHA256["tz.mbn"]),
        "xbl": analyze_xbl(raw["xbl.elf"], expected_sha256=EXPECTED_SHA256["xbl.elf"]),
        "hyp": analyze_hyp(raw["hyp.mbn"], expected_sha256=EXPECTED_SHA256["hyp.mbn"]),
        "abl": analyze_abl(raw["abl.elf"], expected_sha256=EXPECTED_SHA256["abl.elf"]),
        "rpm": analyze_rpm(raw["rpm.mbn"], expected_sha256=EXPECTED_SHA256["rpm.mbn"]),
    }
    checks = []
    for section in ("tz", "xbl", "hyp", "abl", "rpm"):
        checks.extend(report[section]["checks"].values())
    checks.append(report["provenance"]["all_match"])
    report["all_static_checks_ok"] = all(bool(value) for value in checks)
    report["verdict"] = {
        "tz_static_own_fifo_pair_observed": report["tz"]["interpretation"]["static_own_fifo_pair_observed"],
        "tz_conditional_shared_toc_clear_path_present": report["tz"]["interpretation"]["shared_toc_clear_path_present"],
        "tz_unknown_mmio_helper_path_present": report["tz"]["checks"]["unknown_mmio_helper_sequence_verified"],
        "tz_runtime_path_execution_proven": False,
        "xbl_static_rpm_msg_region_descriptor_present": report["xbl"]["interpretation"]["static_rpm_msg_region_descriptor_present"],
        "hyp_static_rpm_region_data_present": report["hyp"]["interpretation"]["static_rpm_msg_region_data_present"],
        "hyp_rpm_region_mapping_strings_present": report["hyp"]["interpretation"]["rpm_region_mapping_strings_present"],
        "predecessor_exit_proven": False,
        "ap_fifo_global_exclusion_proven": False,
        "rpm_remote_reset_proven": False,
        "same_boot_evidence_generated": False,
        "r3_authorized": False,
        "production_enabled": False,
        "scope_note": "Static firmware evidence cannot establish runtime ordering, last writer, predecessor exit, or same-boot ownership. R3/production remain closed.",
    }
    report["next_minimal_external_inputs"] = [
        "A same-boot TZ/XBL/pre-UEFI trace or signed release record that identifies the last writer to the AP FIFO indices and proves the conditional TZ path did not run.",
        "A reviewed UEFI/GlinkDxe runtime record sufficient to distinguish wait cleanup, TX publication, and a matched APSS cleanup/reset response on the same boot.",
        "Platform ownership/access trace or contract covering [0x778000,0x77f000) and every AP-side writer before XNU takes over.",
    ]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--artifacts", type=Path, default=DEFAULT_ARTIFACTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = audit_workspace(args.root, args.artifacts)
    except Exception as exc:
        print(f"R2.54 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    out = args.output if args.output.is_absolute() else args.root / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2 if args.pretty else None, sort_keys=True)
    if args.pretty:
        text += "\n"
    out.write_text(text, encoding="utf-8")
    print(json.dumps({
        "ok": report["all_static_checks_ok"],
        "output": str(out),
        "verdict": report["verdict"],
    }, sort_keys=True))
    return 0 if report["all_static_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
