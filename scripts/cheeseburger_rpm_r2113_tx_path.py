#!/usr/bin/env python3
"""R2.113/R2.114 offline replay of GlinkDxe 0x4d20 -> 0x34b0 -> 0x3d20.

The replay runs the unmodified, hash-pinned GlinkDxe instructions in
Unicorn, including the internal diagnostic logger at 0x2d14.  Its lock hooks
0x4a20/0x4a24 are one-instruction ``ret`` functions in this fixed image; it
does not call UEFI Boot Services.  The transport callback, 0x50c8, 0x4da8,
0x5a60, 0x4ec0, 0x4ed4 read-back, 0x4ef0 logger, 0x4bec notifier, 0x3d20
wait wrapper and 0x5610 predicate all execute real PE code.  The host memory
backing the xport/context/channel/ring is a deliberate synthetic fixture, not
a device capture.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
from typing import Any

import cheeseburger_rpm_r270_glink_replay as base


PE_SHA256 = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
GLINK_BASE = base.GLINK_BASE
STACK_BASE = 0x20000000
STACK_TOP = 0x200F0000
STACK_SIZE = 0x100000
HEAP = 0x30000000
HEAP_SIZE = 0x20000
SENTINEL = 0x3000F000
NOTIFY_PAGE = 0x17910000
NOTIFY_PAGE_SIZE = 0x2000

CHANNEL = HEAP + 0x0000
XPORT = HEAP + 0x0100
CONTEXT = HEAP + 0x0200
ENTRY = HEAP + 0x0300
TX_DESC = HEAP + 0x0400
RX_DESC = HEAP + 0x0500
TX_RING = HEAP + 0x0600
RX_RING = HEAP + 0x0700
LOCK_A = HEAP + 0x0800
LOCK_B = HEAP + 0x0810
MESSAGE = HEAP + 0x1000
CALLBACK_STUB = HEAP + 0xE000
NOTIFY_TARGET = 0x17911008

RVA_TXV = 0x34B0
RVA_TXV_BODY = 0x34C8
RVA_RX_INTENT = 0x3654
RVA_POLL = 0x5150
RVA_PREDICATE = 0x5610
RVA_WAIT_WRAPPER = 0x3D20
RVA_SEND_CMD = 0x4DA8
RVA_XPORT_SEND = 0x50C8
RVA_TX_STORE = 0x4EC0
RVA_TX_READBACK = 0x4ED4
RVA_LOG_PRE_TX = 0x4E54
RVA_LOG_POST_TX = 0x4EF0
RVA_LOGGER = 0x2D14
RVA_LOGGER_LOCK = 0x4A20
RVA_LOGGER_UNLOCK = 0x4A24
RVA_NOTIFY_POINTER = 0xAA08
RVA_NOTIFY_WRITER = 0x4BEC
RVA_NOTIFY_STORE = 0x4BFC
RVA_INIT_MODE = 0x4B78
RVA_INSTALL_CALLBACKS = 0x49E0
RVA_APPLY_CALLBACKS = 0x5C48
RVA_ZERO_CALLBACK = 0x5C9C

RVA_LOGGER_COUNT = 0x9184
RVA_LOGGER_RING = 0x9208
LOGGER_ENTRY_BYTES = 0x30
LOGGER_CAPACITY = 128
RING_SIZE = 0x6F8
RING_TX_BYTES = 0x40
RING_GUARD_BYTES = 8

# Raw little-endian instruction words checked against the fixed PE.  These
# pin the exact branch and store sites used by the replay.
EXPECTED_WORDS: dict[int, int] = {
    0x34B0: 0x2A0403E8,  # mov w8,w4
    0x34C8: 0xA9BA6FFC,  # function body prologue
    0x3500: 0xB40000B4,  # cbz x20 -> invalid-argument path
    0x3504: 0xB4000098,  # cbz x24
    0x3508: 0xB4000079,  # cbz x25
    0x350C: 0xAA1602E8,  # orr x8,x23,x22
    0x3510: 0xB50002A8,  # cbnz x8 -> state validation
    0x3538: 0x321F03F6,  # w22 = 2 on invalid args
    0x3564: 0xF9402688,  # ldr x8,[x20,#0x48] -> xport
    0x3568: 0xB9403289,  # ldr w9,[x20,#0x30] -> channel state
    0x356C: 0xF9405113,  # ldr x19,[x8,#0xa0] -> context
    0x3570: 0x7100093F,  # cmp w9,#2
    0x3574: 0x540005A1,  # b.ne -> return 1
    0x35B8: 0xF9404E6C,  # ldr x12,[x19,#0x98] -> 0x5c9c callback
    0x35BC: 0xD63F0180,  # blr x12
    0x35C8: 0xF94013ED,  # ldr x13,[sp,#0x20]
    0x35CC: 0xB400016D,  # cbz x13 -> return via 35f8
    0x35D0: 0xF9402680,  # ldr x0,[x20,#0x48] -> xport
    0x35D8: 0xB9402A81,  # ldr w1,[x20,#0x28] -> rcid
    0x35DC: 0xF940300E,  # ldr x14,[x0,#0x60] -> 0x50c8
    0x35E0: 0xD63F01C0,  # blr x14 (transport TX)
    0x35EC: 0x710002DF,  # cmp w22,#0
    0x35F0: 0xFA4009E4,  # ccmp x15,#0
    0x35F4: 0x54FFFEE1,  # b.ne 35d0
    0x35F8: 0x90000020,  # logging epilogue after loop
    0x3648: 0x320003F6,  # w22 = 1 on mismatched state
    0x4D0C: 0xF85B03A0,  # ldr x0,[x29,#-0x50] -> channel handle
    0x4D14: 0x321C07E3,  # w3 = 0x30 (cleanup message length)
    0x4D18: 0xAA1F03E1,  # x1 = 0
    0x4D1C: 0x2A1F03E4,  # w4 = 0 (flags)
    0x4D20: 0x97FFF9E4,  # bl 0x34b0
    0x4D24: 0x35FFFF40,  # cbnz w0 -> retry TX
    0x4DA8: 0xA9BB67FA,  # xport_send_cmd prologue
    0x4E20: 0x321E03E0,  # w0 = 4 on insufficient space
    0x4EC0: 0xB9000571,  # str w17,[x11,#4] TX write index
    0x4ED4: 0xB9400583,  # ldr w3,[x12,#4] read-back after 4ec0
    0x4EF0: 0x97FFF789,  # bl 0x2d14 post-store diagnostic logger
    0x4EFC: 0x97FFFF3C,  # bl 0x4bec notification writer
    0x4F08: 0x2A1F03E0,  # w0 = 0 after 4ec0 publication
    0x4F24: 0xD65F03C0,  # ret
    0x4A20: 0xD65F03C0,  # logger lock hook: immediate ret
    0x4A24: 0xD65F03C0,  # logger unlock/tail hook: immediate ret
    0x2D14: 0xA9BB67FA,  # real internal logger prologue
    0x2D54: 0x94000733,  # bl 0x4a20 logger lock hook
    0x2D94: 0xB9018509,  # str w9,[x8,#0x184] wrap index
    0x2DAC: 0x1400071E,  # b 0x4a24 logger unlock/tail hook
    0x4B78: 0xD0000008,  # notification address initializer
    0x4BEC: 0xD0000029,  # notification writer
    0x4BF4: 0xB4000068,  # cbz x8 -> no pointer means no notification store
    0x4BFC: 0xB9000109,  # str w9,[x8] notification store
    0x50C8: 0xA9BF7BFD,  # xport+0x60 target
    0x50F8: 0xF900105F,  # str xzr,[x2,#0x20] clears packet continuation
    0x5100: 0x97FFFF2A,  # bl 0x4da8
    0x510C: 0xD65F03C0,  # ret with 4da8 result
    0x3654: 0xA9BC5FF8,  # separate protocol method prologue
    0x3688: 0x39414268,  # ldrb w8,[x19,#0x50]
    0x368C: 0x37080548,  # tbnz w8,#1 -> early return 1
    0x36C8: 0xF9402008,  # ldr x8,[x0,#0x40] separate method
    0x36CC: 0xD63F0100,  # blr x8 (not 0x50c8)
    0x381C: 0xF940280E,  # ldr x14,[x0,#0x50] separate method
    0x3820: 0xD63F01C0,  # blr x14 (not 0x50c8)
    0x3D20: 0xA9BE4FF4,  # wait wrapper prologue
    0x3D3C: 0xF9404C08,  # ldr x8,[xport,#0x98] -> 0x5610
    0x3D68: 0xD63F0100,  # blr x8
    0x3D70: 0x72001C1F,  # tst w0,#0xff
    0x3D74: 0x1A9F17E0,  # cset w0,eq
    0x5610: 0xF9406008,  # ldr x8,[x0,#0xc0] TX descriptor
    0x5614: 0xB9400509,  # TX write
    0x561C: 0xB9400108,  # TX read
    0x5624: 0xF9406409,  # ldr x9,[x0,#0xc8] RX descriptor
    0x5628: 0xB940052A,  # RX write
    0x5638: 0xB9400128,  # RX read
    0x5640: 0x1A9F17E0,  # all zero -> 1
    0x5C48: 0xF9405008,  # ldr x8,[x0,#0xa0] context
    0x5C58: 0x90000008,  # adrp x8, 0x5000
    0x5C60: 0x91327108,  # add x8,x8,#0xc9c -> 0x5c9c
    0x5C7C: 0xF9004D68,  # str x8,[x11,#0x98]
    0x5C9C: 0x2A1F03E0,  # mov w0,wzr (fixed context callback)
    0x5CA0: 0xD65F03C0,  # ret
    0x49E0: 0xF9405008,  # ldr x8,[x0,#0xa0]
    0x49E4: 0x39414108,  # ldrb w8,[x8,#0x50]
    0x49E8: 0x37080168,  # tbnz w8,#1 -> 0x5c48
    0x4A14: 0x1400048D,  # b 0x5c48
    0x58CC: 0x9000000A,  # adrp x10, 0x5000
    0x58D0: 0x9103214A,  # add x10,x10,#0xc8 -> 0x50c8
    0x5958: 0xF900308A,  # str x10,[x4,#0x60]
}

INTERFACE_TABLE_RVA = 0x9090
R2112_BUNDLE = (base.WORKSPACE / "img/ab-runs/"
                "r2112-return-w0-ondevice-20270102/r2112-bundle.json")
SMEM_PROBE_HEADER = base.ROOT / "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h"
EXPECTED_INTERFACE: dict[int, int] = {
    0x08: 0x1510,
    0x10: 0x1548,
    0x18: 0x1580,
    0x20: 0x15B8,
    0x28: 0x15F0,  # wrapper -> 0x34b0
    0x30: 0x1628,
    0x38: 0x1660,  # wrapper -> 0x3654 (not on 0x4c18 path)
    0x40: 0x1698,
    0x48: 0x16D0,
    0x50: 0x1708,
    0x58: 0x1740,
    0x60: 0x1778,
    0x68: 0x17B0,
}


def _read_qword(sections: dict[int, bytes], rva: int) -> int:
    for va, data in sections.items():
        if va <= rva and rva + 8 <= va + len(data):
            return struct.unpack_from("<Q", data, rva - va)[0]
    raise KeyError(hex(rva))


def _bl_target(word: int, pc: int) -> int:
    if (word & 0xFC000000) != 0x94000000:
        raise ValueError("not a BL instruction")
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return pc + (imm << 2)


def static_contract() -> dict[str, Any]:
    """Validate the fixed PE surface implied by the R2.113 review."""
    raw, sections = base.load_pe()
    digest = base.sha256(raw)
    if digest != PE_SHA256:
        raise ValueError(f"unexpected GlinkDxe hash: {digest}")
    mismatches: dict[str, dict[str, str]] = {}
    for rva, expected in EXPECTED_WORDS.items():
        actual = base.read_rva_word(sections, rva)
        if actual != expected:
            mismatches[f"0x{rva:x}"] = {
                "expected": f"0x{expected:08x}",
                "actual": f"0x{actual:08x}",
            }
    interface: dict[str, int] = {}
    for offset, expected in EXPECTED_INTERFACE.items():
        actual = _read_qword(sections, INTERFACE_TABLE_RVA + offset)
        interface[f"0x{offset:02x}"] = actual
        if actual != expected:
            mismatches[f"interface+0x{offset:02x}"] = {
                "expected": f"0x{expected:08x}",
                "actual": f"0x{actual:08x}",
            }
    branch_checks = {
        "4d20_bl_txv": _bl_target(base.read_rva_word(sections, 0x4D20), 0x4D20),
        "4ef0_bl_logger": _bl_target(base.read_rva_word(sections, 0x4EF0), 0x4EF0),
        "4efc_bl_notify": _bl_target(base.read_rva_word(sections, 0x4EFC), 0x4EFC),
        "2d54_bl_logger_lock": _bl_target(base.read_rva_word(sections, 0x2D54), 0x2D54),
        "15f0_protocol_28_to_txv": _bl_target(base.read_rva_word(sections, 0x1600), 0x1600),
        "1660_protocol_38_to_rxintent": _bl_target(base.read_rva_word(sections, 0x1670), 0x1670),
        "50c8_calls_4da8": _bl_target(base.read_rva_word(sections, 0x5100), 0x5100),
    }
    expected_branches = {
        "4d20_bl_txv": 0x34B0,
        "4ef0_bl_logger": 0x2D14,
        "4efc_bl_notify": 0x4BEC,
        "2d54_bl_logger_lock": 0x4A20,
        "15f0_protocol_28_to_txv": 0x34B0,
        "1660_protocol_38_to_rxintent": 0x3654,
        "50c8_calls_4da8": 0x4DA8,
    }
    if branch_checks != expected_branches:
        mismatches["branches"] = {"expected": str(expected_branches), "actual": str(branch_checks)}
    return {
        "pe_sha256": digest,
        "expected_word_count": len(EXPECTED_WORDS),
        "interface_table_rva": f"0x{INTERFACE_TABLE_RVA:x}",
        "interface": {k: f"0x{v:x}" for k, v in interface.items()},
        "branches": {k: f"0x{v:x}" for k, v in branch_checks.items()},
        "mismatches": mismatches,
        "contract_ok": not mismatches,
    }


def pvt1_mapping_contract() -> dict[str, Any]:
    """Read the fixed PVT1 address/layout assertions from the local XNU probe."""
    text = SMEM_PROBE_HEADER.read_text(encoding="utf-8")
    required = (
        "constexpr uint32_t rpmRamBase = 0x778000, rpmRamBytes = 0x7000;",
        "constexpr uint32_t rpmIrqBase = 0x17911008, rpmIrqMask = 1;",
        "r.tx == 0x200 && r.rx == 0x900 && r.txBytes == 0x6f8 && r.rxBytes == 0x6f8",
    )
    missing = [item for item in required if item not in text]
    return {
        "source": "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h",
        "required_literals_present": not missing,
        "missing": missing,
        "ram_base": "0x778000",
        "tx_descriptor": "0x778200",
        "tx_write_index": "0x778204",
        "rx_descriptor": "0x778900",
        "rx_read_index": "0x778900",
        "ring_bytes": "0x6f8",
        "notification_address": "0x17911008",
    }


def r2112_bundle_context() -> dict[str, Any] | None:
    """Read the existing same-boot AP layout without reinterpreting it as new data."""
    if not R2112_BUNDLE.is_file():
        return None
    payload = json.loads(R2112_BUNDLE.read_text(encoding="utf-8"))
    ap = payload.get("bundle", {}).get("ap", [])
    if not ap:
        return {"present": True, "usable": False, "reason": "missing_bundle_ap"}
    layouts = {
        (int(row["tx_offset"]), int(row["rx_offset"]),
         int(row["tx_bytes"]), int(row["rx_bytes"]))
        for row in ap
    }
    nonces = {int(row["nonce"]) for row in ap}
    expected = {(0x200, 0x900, 0x6F8, 0x6F8)}
    return {
        "present": True,
        "usable": len(layouts) == 1 and layouts == expected and len(nonces) == 1,
        "layout_count": len(layouts),
        "layouts": [
            {"tx_offset": f"0x{a:x}", "rx_offset": f"0x{b:x}",
             "tx_bytes": f"0x{c:x}", "rx_bytes": f"0x{d:x}"}
            for a, b, c, d in sorted(layouts)
        ],
        "boot_nonce": [f"0x{x:016x}" for x in sorted(nonces)],
        "scope": "existing R2.112 same-boot AP read-back only; not proof of current hardware access",
    }


def _put32(uc: Any, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))


def _put64(uc: Any, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


def run_tx_replay(*, channel_state: int = 2, tx_read: int = 0, tx_write: int = 0,
                  ring_size: int = 0x6F8, install_context_callbacks: bool = True,
                  callback_mode: str = "binary", length: int = 0x30,
                  install_notification: bool = True,
                  wait_after_send: bool = False) -> dict[str, Any]:
    """Execute the actual 0x34b0 path against synthetic memory.

    No TX or logger routine is stubbed.  The fixed binary normally installs
    the context callback by executing 0x49e0 -> 0x5c48; this replay executes
    that real code before invoking 0x34b0 unless a deliberate missing-callback
    negative control is requested.  When ``wait_after_send`` is true, the real
    0x3d20/0x5610 predicate runs on the same Unicorn instance and the same
    descriptor words; the write index is never rewritten by the harness.
    """
    import unicorn.arm64_const as ac
    from unicorn import (UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_ALL, Uc)

    raw, sections = base.load_pe()
    if base.sha256(raw) != PE_SHA256:
        raise ValueError("GlinkDxe hash mismatch")
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(GLINK_BASE, 0x10000, UC_PROT_ALL)
    for va, data in sections.items():
        uc.mem_write(GLINK_BASE + va, data)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(HEAP, HEAP_SIZE, UC_PROT_ALL)
    uc.mem_map(NOTIFY_PAGE, NOTIFY_PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(SENTINEL, base.p32(0xD65F03C0))
    uc.reg_write(ac.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    # Synthetic object graph matching the fields consumed by the PE.
    _put32(uc, CHANNEL + 0x28, 0x1234)              # rcid
    _put32(uc, CHANNEL + 0x30, channel_state)
    _put64(uc, CHANNEL + 0x48, XPORT)
    _put64(uc, CHANNEL + 0xA0, XPORT)
    _put64(uc, XPORT + 0x60, GLINK_BASE + RVA_XPORT_SEND)
    _put64(uc, XPORT + 0xA0, CONTEXT)
    _put64(uc, XPORT + 0xB8, ENTRY)
    _put64(uc, XPORT + 0xC0, TX_DESC)
    _put64(uc, XPORT + 0xC8, RX_DESC)
    _put64(uc, XPORT + 0xD0, TX_RING)
    _put64(uc, XPORT + 0xD8, RX_RING)
    _put32(uc, XPORT + 0xE0, ring_size)
    _put32(uc, XPORT + 0xE4, ring_size)
    _put64(uc, XPORT + 0xE8, LOCK_A)
    _put64(uc, XPORT + 0xF0, LOCK_B)
    _put32(uc, ENTRY + 0x10, 1)                     # notification source word
    _put32(uc, TX_DESC, tx_read)
    _put32(uc, TX_DESC + 4, tx_write)
    _put32(uc, RX_DESC, 0)
    _put32(uc, RX_DESC + 4, 0)
    uc.mem_write(MESSAGE, bytes(12) + base.p32(5) + b"apss" + bytes(28))

    trace: list[int] = []
    wait_trace: list[int] = []
    memory_writes: list[dict[str, object]] = []
    logger_calls: list[int] = []
    logger_record_writes: list[dict[str, object]] = []
    readback_events: list[dict[str, object]] = []
    wait_reads: list[str] = []
    wait_phase = False
    refused = False
    refusal_pc: int | None = None

    key_pcs = {
        RVA_APPLY_CALLBACKS, RVA_ZERO_CALLBACK, RVA_TXV, 0x35B8, 0x35BC,
        0x35D0, 0x35E0, RVA_XPORT_SEND, RVA_SEND_CMD, RVA_TX_STORE,
        0x4EF0, 0x4BEC,
    }

    def on_code(uc_obj: Any, address: int, size: int, user: Any) -> None:
        nonlocal refused, refusal_pc
        rva = address - GLINK_BASE
        if rva in key_pcs:
            trace.append(rva)
        if wait_phase and rva in (RVA_WAIT_WRAPPER, 0x3D3C, 0x3D68,
                                  RVA_PREDICATE):
            wait_trace.append(rva)
        if rva == RVA_LOGGER:
            logger_calls.append(rva)
        if address in (GLINK_BASE + 0x1B74, GLINK_BASE + 0x4BD8):
            refused = True
            refusal_pc = rva
            uc_obj.emu_stop()
            return
        if address == SENTINEL:
            uc_obj.emu_stop()

    def on_write(uc_obj: Any, access: int, address: int, size: int,
                 value: int, user: Any) -> None:
        pc = uc_obj.reg_read(ac.UC_ARM64_REG_PC) - GLINK_BASE
        logger_ring = GLINK_BASE + RVA_LOGGER_RING
        if logger_ring <= address < logger_ring + LOGGER_ENTRY_BYTES * LOGGER_CAPACITY:
            logger_record_writes.append({
                "pc_rva": f"0x{pc:x}", "address": f"0x{address:x}",
                "size": size, "value": value & 0xFFFFFFFF,
            })
        if address in (TX_DESC + 4, NOTIFY_TARGET):
            memory_writes.append({
                "pc_rva": f"0x{pc:x}",
                "address": f"0x{address:x}",
                "size": size,
                "value": value & 0xFFFFFFFF,
            })

    def on_read(uc_obj: Any, access: int, address: int, size: int,
                value: int, user: Any) -> None:
        pc = uc_obj.reg_read(ac.UC_ARM64_REG_PC) - GLINK_BASE
        if pc == RVA_TX_READBACK and address == TX_DESC + 4 and size == 4:
            actual = struct.unpack(
                "<I", bytes(uc_obj.mem_read(address, 4)))[0]
            readback_events.append({
                "pc_rva": f"0x{pc:x}", "address": f"0x{address:x}",
                "value": actual,
            })
        if wait_phase and RVA_PREDICATE <= pc < RVA_PREDICATE + 0x38:
            names = {
                TX_DESC: "tx_read", TX_DESC + 4: "tx_write",
                RX_DESC: "rx_read", RX_DESC + 4: "rx_write",
            }
            if address in names and size == 4:
                wait_reads.append(names[address])

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ, on_read)

    def call_rva(rva: int, x0: int = 0, count: int = 100000) -> None:
        uc.reg_write(ac.UC_ARM64_REG_SP, STACK_TOP)
        uc.reg_write(ac.UC_ARM64_REG_X30, SENTINEL)
        uc.reg_write(ac.UC_ARM64_REG_X0, x0)
        uc.emu_start(GLINK_BASE + rva, SENTINEL, count=count)

    # Match the fixed initialization path: mode constant 5 selects the RPM
    # notification address, then the normal xport state path installs the
    # context callback table at +0x98 through 0x49e0 -> 0x5c48.
    call_rva(RVA_INIT_MODE, 0, count=1000)
    if not install_notification:
        _put64(uc, GLINK_BASE + RVA_NOTIFY_POINTER, 0)
    notification_pointer = _read_qword_from_uc(
        uc, GLINK_BASE + RVA_NOTIFY_POINTER)
    context_callback = _read_qword_from_uc(uc, CONTEXT + 0x98)
    if install_context_callbacks:
        _put32(uc, CONTEXT + 0x50, 2)
        call_rva(RVA_INSTALL_CALLBACKS, XPORT, count=10000)
        context_callback = _read_qword_from_uc(uc, CONTEXT + 0x98)
    if callback_mode == "clear_zero":
        # Deliberate non-binary callback: returns zero after clearing the
        # packet continuation word.  This is a test counterexample, not a
        # write to the packaged PE.
        uc.mem_write(CALLBACK_STUB, struct.pack(
            "<III", 0xF900103F, 0x52800000, 0xD65F03C0))
        _put64(uc, CONTEXT + 0x98, CALLBACK_STUB)
        context_callback = CALLBACK_STUB
    elif callback_mode == "return_seven":
        uc.mem_write(CALLBACK_STUB, struct.pack(
            "<II", 0x528000E0, 0xD65F03C0))
        _put64(uc, CONTEXT + 0x98, CALLBACK_STUB)
        context_callback = CALLBACK_STUB
    elif callback_mode not in ("binary",):
        raise ValueError("unknown callback_mode")

    if wait_after_send:
        _put64(uc, XPORT + 0x98, GLINK_BASE + RVA_PREDICATE)

    trace.clear()
    wait_trace.clear()
    memory_writes.clear()
    logger_calls.clear()
    logger_record_writes.clear()
    readback_events.clear()
    wait_reads.clear()
    refused = False
    refusal_pc = None
    error = None
    logger_count_before = struct.unpack(
        "<I", bytes(uc.mem_read(GLINK_BASE + RVA_LOGGER_COUNT, 4)))[0]
    for name, value in (("X0", CHANNEL), ("X1", 0), ("X2", MESSAGE),
                        ("X3", length), ("X4", 0), ("X5", 0)):
        uc.reg_write(getattr(ac, f"UC_ARM64_REG_{name}"), value)
    uc.reg_write(ac.UC_ARM64_REG_SP, STACK_TOP)
    uc.reg_write(ac.UC_ARM64_REG_X30, SENTINEL)
    try:
        uc.emu_start(GLINK_BASE + RVA_TXV, SENTINEL, count=200000)
    except Exception as exc:  # unicorn reports unmapped/null indirect calls here
        error = repr(exc)
    pc = uc.reg_read(ac.UC_ARM64_REG_PC)
    returned = (pc == SENTINEL and not refused and error is None)
    send_return_value = ((uc.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF)
                         if returned else None)
    tx_after_send = list(struct.unpack("<II", bytes(uc.mem_read(TX_DESC, 8))))
    indices_after_send = list(struct.unpack(
        "<IIII", bytes(uc.mem_read(TX_DESC, 4))
        + bytes(uc.mem_read(TX_DESC + 4, 4))
        + bytes(uc.mem_read(RX_DESC, 4))
        + bytes(uc.mem_read(RX_DESC + 4, 4))))

    wait_returned = None
    wait_return_value = None
    wait_error = None
    if wait_after_send and returned:
        wait_phase = True
        uc.reg_write(ac.UC_ARM64_REG_X0, CHANNEL)
        uc.reg_write(ac.UC_ARM64_REG_SP, STACK_TOP)
        uc.reg_write(ac.UC_ARM64_REG_X30, SENTINEL)
        try:
            uc.emu_start(GLINK_BASE + RVA_WAIT_WRAPPER, SENTINEL,
                         count=20000)
        except Exception as exc:
            wait_error = repr(exc)
        wait_returned = (uc.reg_read(ac.UC_ARM64_REG_PC) == SENTINEL and
                         not refused and wait_error is None)
        if wait_returned:
            wait_return_value = uc.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF

    tx_after = list(struct.unpack("<II", bytes(uc.mem_read(TX_DESC, 8))))
    indices_after_wait = list(struct.unpack(
        "<IIII", bytes(uc.mem_read(TX_DESC, 4))
        + bytes(uc.mem_read(TX_DESC + 4, 4))
        + bytes(uc.mem_read(RX_DESC, 4))
        + bytes(uc.mem_read(RX_DESC + 4, 4))))
    ring_prefix = bytes(uc.mem_read(TX_RING, 0x40))
    logger_count_after = struct.unpack(
        "<I", bytes(uc.mem_read(GLINK_BASE + RVA_LOGGER_COUNT, 4)))[0]
    return {
        "schema": 1,
        "synthetic_fixture": True,
        "logger_stubbed_only": False,
        "configuration": {
            "channel_state": channel_state,
            "tx_read_before": tx_read,
            "tx_write_before": tx_write,
            "ring_size": ring_size,
            "install_context_callbacks": install_context_callbacks,
            "callback_mode": callback_mode,
            "length": length,
            "x4_flags": 0,
            "install_notification": install_notification,
            "wait_after_send": wait_after_send,
        },
        "returned": returned,
        "return_value": send_return_value,
        "send_return_value": send_return_value,
        "wait_returned": wait_returned,
        "wait_return_value": wait_return_value,
        "wait_unicorn_error": wait_error,
        "refused": refused,
        "refusal_pc": None if refusal_pc is None else f"0x{refusal_pc:x}",
        "unicorn_error": error,
        "notification_pointer": f"0x{notification_pointer:x}",
        "context_callback": f"0x{context_callback:x}",
        "key_trace": [f"0x{x:x}" for x in trace],
        "wait_trace": [f"0x{x:x}" for x in wait_trace],
        "wait_reads": wait_reads,
        "memory_writes": memory_writes,
        "readback_events": readback_events,
        "logger_calls": [f"0x{x:x}" for x in logger_calls],
        "logger_record_write_ops": len(logger_record_writes),
        "logger_record_write_pcs": sorted({
            str(x["pc_rva"]) for x in logger_record_writes}),
        "logger_count_before": logger_count_before,
        "logger_count_after": logger_count_after,
        "logger_ring_is_ram": True,
        "tx_desc_after": list(tx_after),
        "tx_desc_after_send": tx_after_send,
        "indices_after_send": indices_after_send,
        "indices_after_wait": indices_after_wait,
        "ring_prefix_hex": ring_prefix.hex(),
        "notify_word": struct.unpack("<I", bytes(uc.mem_read(NOTIFY_TARGET, 4)))[0],
        "notification_store_observed": any(
            w["pc_rva"] == "0x4bfc" for w in memory_writes),
    }


def _read_qword_from_uc(uc: Any, address: int) -> int:
    return struct.unpack("<Q", bytes(uc.mem_read(address, 8)))[0]


def ring_send_wait_transition(
        tx_read: int, tx_write: int, rx_read: int = 0, rx_write: int = 0,
        *, ring_size: int = RING_SIZE, tx_bytes: int = RING_TX_BYTES,
        guard_bytes: int = RING_GUARD_BYTES) -> dict[str, Any]:
    """Model the exact space check, write update, and 0x5610 predicate.

    The constants come from 0x4da8/0x5610 in the hash-pinned PE.  This helper
    is arithmetic only; the Unicorn scenarios below exercise the actual code.
    """
    free = (tx_read - tx_write) % ring_size
    if free == 0:
        free = ring_size
    send_success = free >= tx_bytes + guard_bytes
    send_return = 0 if send_success else 4
    write_after = ((tx_write + tx_bytes) % ring_size
                   if send_success else tx_write)
    wait_all_zero = (write_after == 0 and tx_read == 0 and
                     rx_write == 0 and rx_read == 0)
    return {
        "free_bytes": free,
        "send_success": send_success,
        "send_return": send_return,
        "tx_write_after": write_after,
        "wait_predicate_0x5610": 1 if wait_all_zero else 0,
        "wait_wrapper_0x3d20": 0 if wait_all_zero else 1,
    }


def ring_send_wait_proof() -> dict[str, Any]:
    """Exhaustive aligned-state arithmetic plus the R2.114 cross-check.

    The cross-check deliberately evaluates send and wait as separate runs, as
    in the R2.113 review.  The same-memory chain then feeds the send result to
    wait without rewriting any descriptor.  Only the latter matches one
    Unicorn execution; the former explains why a fabricated transition can
    look possible when the two states are not connected.
    """
    steps = list(range(0, RING_SIZE, 8))
    all_pairs: dict[str, int] = {}
    same_memory_wrap_pairs: dict[str, int] = {}
    same_memory_wrap_violations: list[dict[str, Any]] = []
    independent_pairs: dict[str, int] = {}
    violations: list[dict[str, Any]] = []
    write_after_zero = 0
    write_after_zero_with_nonzero_read = 0
    for tx_read in steps:
        for tx_write in steps:
            row = ring_send_wait_transition(tx_read, tx_write)
            key = f'{row["send_return"]}/{row["wait_wrapper_0x3d20"]}'
            all_pairs[key] = all_pairs.get(key, 0) + 1
            if row["send_success"] and row["tx_write_after"] == 0:
                write_after_zero += 1
                if tx_read != 0:
                    write_after_zero_with_nonzero_read += 1
            if row["send_success"] and row["wait_wrapper_0x3d20"] == 0:
                violations.append({
                    "tx_read": tx_read, "tx_write": tx_write, **row,
                })
            if tx_write == RING_SIZE - RING_TX_BYTES:
                same_key = (f'{row["send_return"]}/'
                            f'{row["wait_wrapper_0x3d20"]}')
                same_memory_wrap_pairs[same_key] = (
                    same_memory_wrap_pairs.get(same_key, 0) + 1)
                if row["send_success"] and row["wait_wrapper_0x3d20"] == 0:
                    same_memory_wrap_violations.append({
                        "tx_read": tx_read, "tx_write": tx_write, **row,
                    })
                independent_wait = 0 if tx_read == 0 else 1
                independent_key = f'{row["send_return"]}/{independent_wait}'
                independent_pairs[independent_key] = (
                    independent_pairs.get(independent_key, 0) + 1)
    return {
        "scope": (
            "arithmetic from exact 0x4da8 and 0x5610 instructions; aligned "
            "8-byte indices; fixed layout 0x200/0x6f8 and 0x900/0x6f8"
        ),
        "preconditions": [
            "single AP writer and no concurrent index modification during the transition",
            "no local reset/clear and no peer consumption between save and wait",
            "ring_size == 0x6f8, TX_STORE bytes == 0x40, alignment guard == 8",
            "tx_read and tx_write are valid 8-byte aligned indices",
        ],
        "state_count": len(steps) * len(steps),
        "outcome_counts_send_return/wait_wrapper": all_pairs,
        "same_memory_wrap_start_write_0x6b8": same_memory_wrap_pairs,
        "same_memory_wrap_start_write_0x6b8_violations": same_memory_wrap_violations,
        "independent_replay_pairing_for_wrap_start": independent_pairs,
        "write_after_zero_cases": write_after_zero,
        "write_after_zero_with_nonzero_read": write_after_zero_with_nonzero_read,
        "send_success_and_wait_all_zero_violations": violations,
        "proved_no_send_success_with_same_memory_wait_zero": not violations,
        "interpretation": (
            "Under the stated preconditions, one same-memory send->wait cannot "
            "return send=0 and then observe all four indices zero.  R2.112's "
            "W0=0 therefore requires a later index-changing event (peer advance, "
            "local clear, reset/other writer, or observation of another state); "
            "it does not identify which event occurred."
        ),
    }


def same_memory_wrap_unicorn_scan() -> dict[str, Any]:
    """Run all 223 aligned TX read indices through send->wait in one fixture.

    The initial TX write is the only value that makes the post-send write zero
    (0x6b8).  The harness never rewrites it between the real 0x34b0 and 0x3d20
    calls; each comparison is between actual descriptor memory before and
    after those calls.
    """
    counts: dict[str, int] = {}
    mismatches: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for tx_read in range(0, RING_SIZE, 8):
        row = run_tx_replay(
            tx_read=tx_read, tx_write=RING_SIZE - RING_TX_BYTES,
            ring_size=RING_SIZE, wait_after_send=True)
        if not row["returned"] or row["wait_returned"] is not True:
            mismatches.append({
                "tx_read": tx_read,
                "returned": row["returned"],
                "wait_returned": row["wait_returned"],
                "unicorn_error": row["unicorn_error"],
                "wait_unicorn_error": row["wait_unicorn_error"],
            })
            continue
        key = f'{row["return_value"]}/{row["wait_return_value"]}'
        counts[key] = counts.get(key, 0) + 1
        expected = ring_send_wait_transition(
            tx_read, RING_SIZE - RING_TX_BYTES)
        expected_key = (
            f'{expected["send_return"]}/{expected["wait_wrapper_0x3d20"]}')
        if key != expected_key or row["tx_desc_after_send"] != [
                tx_read, expected["tx_write_after"]]:
            mismatches.append({
                "tx_read": tx_read, "actual_key": key,
                "expected_key": expected_key,
                "tx_desc_after_send": row["tx_desc_after_send"],
            })
        if key == "0/0":
            violations.append({"tx_read": tx_read, "row": row})
    return {
        "scope": (
            "same Unicorn memory for all 223 aligned TX read indices; "
            "initial tx_write=0x6b8; no descriptor rewrite between send and wait"
        ),
        "scanned_states": len(range(0, RING_SIZE, 8)),
        "outcome_counts_send_return/wait_return": counts,
        "mismatches": mismatches,
        "send_success_and_wait_zero_violations": violations,
        "all_match_arithmetic": not mismatches,
        "no_send_success_with_wait_zero": not violations,
    }


def run_wait_replay(*, tx_read: int = 0, tx_write: int = 0,
                    rx_read: int = 0, rx_write: int = 0, direct: bool = False,
                    missing: str = "none") -> dict[str, Any]:
    """Run the exact 0x5610 predicate and 0x3d20 wrapper on synthetic indices.

    ``direct=False`` models the 0x4d20 caller's ``0x3d20(channel)`` path;
    ``direct=True`` invokes 0x5610(xport) directly.  No value is substituted
    for 0x5610: all four index reads execute from fake RAM.
    """
    import unicorn.arm64_const as ac
    from unicorn import (UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_ALL, Uc)

    raw, sections = base.load_pe()
    if base.sha256(raw) != PE_SHA256:
        raise ValueError("GlinkDxe hash mismatch")
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(GLINK_BASE, 0x10000, UC_PROT_ALL)
    for va, data in sections.items():
        uc.mem_write(GLINK_BASE + va, data)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(HEAP, HEAP_SIZE, UC_PROT_ALL)
    uc.mem_write(SENTINEL, base.p32(0xD65F03C0))
    uc.reg_write(ac.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    _put64(uc, CHANNEL + 0x48, XPORT)
    _put64(uc, XPORT + 0xC0, TX_DESC)
    _put64(uc, XPORT + 0xC8, RX_DESC)
    _put64(uc, XPORT + 0x98, GLINK_BASE + RVA_PREDICATE)
    _put32(uc, TX_DESC, tx_read)
    _put32(uc, TX_DESC + 4, tx_write)
    _put32(uc, RX_DESC, rx_read)
    _put32(uc, RX_DESC + 4, rx_write)
    if missing == "channel":
        _put64(uc, CHANNEL + 0x48, 0)
    elif missing == "callback":
        _put64(uc, XPORT + 0x98, 0)
    elif missing not in ("none", "x0"):
        raise ValueError("unknown missing mode")

    refused = False
    refusal_pc: int | None = None
    writes: list[dict[str, object]] = []
    reads: list[str] = []

    def on_code(uc_obj: Any, address: int, size: int, user: Any) -> None:
        nonlocal refused, refusal_pc
        if address in (GLINK_BASE + 0x1B74, GLINK_BASE + 0x4BD8):
            refused = True
            refusal_pc = address - GLINK_BASE
            uc_obj.emu_stop()
        elif address == SENTINEL:
            uc_obj.emu_stop()

    def on_write(uc_obj: Any, access: int, address: int, size: int,
                 value: int, user: Any) -> None:
        if STACK_BASE <= address < STACK_BASE + STACK_SIZE:
            return  # ordinary function prologue/epilogue stack traffic
        writes.append({
            "pc_rva": f"0x{uc_obj.reg_read(ac.UC_ARM64_REG_PC) - GLINK_BASE:x}",
            "address": f"0x{address:x}",
            "size": size,
            "value": value & 0xFFFFFFFF,
        })

    def on_read(uc_obj: Any, access: int, address: int, size: int,
                value: int, user: Any) -> None:
        pc = uc_obj.reg_read(ac.UC_ARM64_REG_PC) - GLINK_BASE
        if not (0x5610 <= pc < 0x5648):
            return
        names = {
            TX_DESC: "tx_read",
            TX_DESC + 4: "tx_write",
            RX_DESC: "rx_read",
            RX_DESC + 4: "rx_write",
        }
        if address in names:
            reads.append(names[address])

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ, on_read)
    uc.reg_write(ac.UC_ARM64_REG_SP, STACK_TOP)
    uc.reg_write(ac.UC_ARM64_REG_X30, SENTINEL)
    uc.reg_write(ac.UC_ARM64_REG_X0, XPORT if direct else (0 if missing == "x0" else CHANNEL))
    error = None
    try:
        start = GLINK_BASE + (RVA_PREDICATE if direct else RVA_WAIT_WRAPPER)
        uc.emu_start(start, SENTINEL, count=20000)
    except Exception as exc:
        error = repr(exc)
    returned = (uc.reg_read(ac.UC_ARM64_REG_PC) == SENTINEL and
                not refused and error is None)
    return {
        "returned": returned,
        "return_value": (uc.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF) if returned else None,
        "refused": refused,
        "refusal_pc": None if refusal_pc is None else f"0x{refusal_pc:x}",
        "unicorn_error": error,
        "memory_writes": writes,
        "reads": reads,
    }


def run_analysis() -> dict[str, Any]:
    contract = static_contract()
    scenarios = {
        "normal_publish": run_tx_replay(),
        "ring_wrap_store_zero": run_tx_replay(
            tx_read=8, tx_write=0x6F8 - 0x40, ring_size=0x6F8),
        "insufficient_space": run_tx_replay(
            tx_read=0, tx_write=0x6F8 - 0x40, ring_size=0x6F8),
        "normal_send_then_wait": run_tx_replay(wait_after_send=True),
        "wrap_send_then_wait": run_tx_replay(
            tx_read=8, tx_write=0x6F8 - 0x40, ring_size=0x6F8,
            wait_after_send=True),
        "wrap_read_zero_send_then_wait": run_tx_replay(
            tx_read=0, tx_write=0x6F8 - 0x40, ring_size=0x6F8,
            wait_after_send=True),
        "notification_not_installed": run_tx_replay(
            install_notification=False),
        "wrong_channel_state": run_tx_replay(channel_state=1),
        "callback_not_installed": run_tx_replay(install_context_callbacks=False),
        "synthetic_callback_clears_packet": run_tx_replay(callback_mode="clear_zero"),
        "synthetic_callback_returns_seven": run_tx_replay(callback_mode="return_seven"),
        "zero_length_rejected": run_tx_replay(length=0),
    }
    wait_truth_table = []
    for mask in range(16):
        values = [1 if mask & (1 << bit) else 0 for bit in range(4)]
        direct = run_wait_replay(
            tx_read=values[0], tx_write=values[1],
            rx_read=values[2], rx_write=values[3], direct=True)
        wrapped = run_wait_replay(
            tx_read=values[0], tx_write=values[1],
            rx_read=values[2], rx_write=values[3], direct=False)
        expected_reads: list[str] = ["tx_write"]
        if values[1] == 0:
            expected_reads.append("tx_read")
        if values[1] == 0 and values[0] == 0:
            expected_reads.append("rx_write")
        if values[1] == 0 and values[0] == 0 and values[3] == 0:
            expected_reads.append("rx_read")
        wait_truth_table.append({
            "indices_tx_read_tx_write_rx_read_rx_write": values,
            "all_zero": not any(values),
            "predicate_0x5610": direct["return_value"],
            "wrapper_0x3d20": wrapped["return_value"],
            "reads": direct["reads"],
            "expected_reads": expected_reads,
            "no_writes": not direct["memory_writes"] and not wrapped["memory_writes"],
        })
    wait_null_paths = {}
    for name, missing in (("null_channel", "x0"), ("null_xport", "channel"),
                          ("null_callback", "callback")):
        wait_null_paths[name] = run_wait_replay(missing=missing)
    actual = scenarios["normal_publish"]
    wrap = scenarios["ring_wrap_store_zero"]
    no_space = scenarios["insufficient_space"]
    not_installed = scenarios["callback_not_installed"]
    wrong_state = scenarios["wrong_channel_state"]
    cleared = scenarios["synthetic_callback_clears_packet"]
    returns_seven = scenarios["synthetic_callback_returns_seven"]
    zero_length = scenarios["zero_length_rejected"]
    composed_normal = scenarios["normal_send_then_wait"]
    composed_wrap = scenarios["wrap_send_then_wait"]
    composed_zero_read = scenarios["wrap_read_zero_send_then_wait"]
    no_notification = scenarios["notification_not_installed"]
    ring_proof = ring_send_wait_proof()
    same_memory_scan = same_memory_wrap_unicorn_scan()
    fixed_pe_implication = (
        contract["contract_ok"]
        and actual["returned"] and actual["return_value"] == 0
        and actual["tx_desc_after"] == [0, 64]
        and actual["logger_stubbed_only"] is False
        and actual["logger_calls"].count("0x2d14") >= 2
        and actual["logger_record_write_ops"] > 0
        and any(r["value"] == 64 for r in actual["readback_events"])
        and actual["notification_store_observed"]
        and any(w["pc_rva"] == "0x4ec0" and w["address"] == f"0x{TX_DESC + 4:x}"
                and w["value"] == 64 for w in actual["memory_writes"])
        and wrap["returned"] and wrap["return_value"] == 0
        and any(w["pc_rva"] == "0x4ec0" and w["value"] == 0
                for w in wrap["memory_writes"])
        and no_space["return_value"] == 4 and not no_space["memory_writes"]
        and wrong_state["return_value"] == 1 and not wrong_state["memory_writes"]
        and not not_installed["returned"] and not not_installed["memory_writes"]
        and cleared["return_value"] == 0
        and not any(x in cleared["key_trace"] for x in ("0x50c8", "0x4da8", "0x4ec0"))
        and returns_seven["return_value"] == 7
        and not returns_seven["memory_writes"]
        and zero_length["return_value"] == 2
        and not zero_length["memory_writes"]
        and composed_normal["return_value"] == 0
        and composed_normal["tx_desc_after_send"] == [0, 64]
        and composed_normal["wait_returned"] is True
        and composed_normal["wait_return_value"] == 1
        and composed_normal["wait_reads"] == ["tx_write"]
        and composed_wrap["return_value"] == 0
        and composed_wrap["tx_desc_after_send"] == [8, 0]
        and composed_wrap["wait_returned"] is True
        and composed_wrap["wait_return_value"] == 1
        and composed_wrap["wait_reads"] == ["tx_write", "tx_read"]
        and composed_zero_read["return_value"] == 4
        and composed_zero_read["tx_desc_after_send"] == [0, 0x6F8 - 0x40]
        and composed_zero_read["wait_returned"] is True
        and composed_zero_read["wait_return_value"] == 1
        and no_notification["return_value"] == 0
        and no_notification["tx_desc_after"] == [0, 64]
        and no_notification["notification_pointer"] == "0x0"
        and no_notification["notification_store_observed"] is False
        and no_notification["notify_word"] == 0
        and ring_proof["proved_no_send_success_with_same_memory_wait_zero"]
        and same_memory_scan["all_match_arithmetic"]
        and same_memory_scan["no_send_success_with_wait_zero"]
    )
    return {
        "schema": 1,
        "scope": "host-only Unicorn replay of exact GlinkDxe PE; synthetic RAM; no hardware access",
        "contract": contract,
        "pvt1_mapping": pvt1_mapping_contract(),
        "r2112_same_boot_context": r2112_bundle_context(),
        "scenarios": scenarios,
        "send_then_wait_same_memory": ring_proof,
        "same_memory_wrap_unicorn_scan": same_memory_scan,
        "diagnostic_logger_contract": {
            "implementation": "real 0x2d14 in-image ring writer",
            "stub_removed": True,
            "lock_and_unlock": "0x4a20 and 0x4a24 are ret in this PE",
            "boot_services_called": False,
            "visible_scope": (
                "synthetic RAM only; proves the exact PE instructions execute. "
                "It is not a device log-recovery capability."
            ),
            "ring_count_semantics": "modulo-128 next-slot index at RVA 0x9184",
            "logger_writes_observed_in_normal": actual["logger_record_write_ops"],
            "readback_4ed4_observed": actual["readback_events"],
            "notification_pointer_installed": actual["notification_pointer"],
            "notification_store_observed": actual["notification_store_observed"],
        },
        "memory_visibility_contract": {
            "source_references": [
                "edk2-msm8998 Platforms/Msm8998FamilyPkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.c: RPM MSG RAM and QTIMER descriptors",
                "edk2-msm8998 Platforms/Msm8998FamilyPkg/Library/ArmMmuLib/AArch64/ArmMmuLibCore.c: NS_DEVICE -> Device memory/XN",
                "tianocore/edk2 MdeModulePkg/Core/Dxe/Mem/Page.c: non-runtime EfiMemoryMappedIO does not become allocatable RAM",
            ],
            "rpm_message_window": {
                "addr": "0x778000", "length": "0x8000",
                "uefi_descriptor": "EFI_RESOURCE_MEMORY_MAPPED_IO / UNCACHEABLE / EfiMemoryMappedIO",
                "arm_attribute": "ARM_MEMORY_REGION_ATTRIBUTE_NONSECURE_DEVICE",
                "runtime_use_in_replay": "synthetic RAM only; no MMIO access",
            },
            "notification_target": {
                "addr": "0x17911008", "window": "0x17900000 + 0x30000 (QTIMER)",
                "uefi_descriptor": "EFI_RESOURCE_MEMORY_MAPPED_IO / UNCACHEABLE / EfiMemoryMappedIO",
                "arm_attribute": "ARM_MEMORY_REGION_ATTRIBUTE_NONSECURE_DEVICE",
                "if_null_pointer": "0x4bf4 skips the store; 4ec0 publication still occurs",
            },
            "ordering": (
                "The fixed PE has no explicit DMB/DSB in 4ec0..4bfc; 0x4a24 is ret, "
                "not a barrier. Static UEFI attributes do not establish XNU mappings "
                "or peer-visible ordering."
            ),
            "lifecycle": (
                "PrePi creates the UEFI MMU mapping before DXE; the 4ec0 store and "
                "4bfc notification are within the UEFI exit callback while that "
                "mapping exists. XNU has its own mapping/attributes and was not "
                "measured by this offline fixture."
            ),
        },
        "wait_path": {
            "truth_table": wait_truth_table,
            "null_paths": wait_null_paths,
            "scope": (
                "Exact 0x5610/0x3d20 code over synthetic descriptor memory. "
                "all-zero is one sequential observation; it cannot identify whether "
                "the peer, a reset, or local code produced the zero state."
            ),
        },
        "fixed_pe_implication": {
            "satisfied": fixed_pe_implication,
            "statement": (
                "For this exact PE and the 0x4d20 call (x3=0x30, x4=0), a normal "
                "return of 0 from 0x34b0 requires at least one execution of "
                "0x35e0 -> 0x50c8 -> 0x4da8 -> 0x4ec0 storing the TX write index."
            ),
            "preconditions": [
                "channel+0x30 == 2",
                "channel+0x48 points to the RPM xport whose +0x60 is 0x50c8",
                "xport+0xa0 points to the initialized context whose +0x98 is 0x5c9c",
                "x3 (request length) is 0x30 and x4 (flags/continuation input) is 0",
            ],
            "not_implied": [
                "stored TX write index is nonzero (ring wrap can store 0)",
                "cache visibility/ordering or peer notification delivery",
                "peer consumption, cleanup completion or a peer ACK",
                "RPM reset, local queue empty, or AP FIFO exclusivity",
            ],
        },
        "side_path_3654": {
            "protocol_method_offset": "0x38",
            "wrapper": "0x1660",
            "function": "0x3654",
            "call_sites": {
                "0x36cc": "indirect [xport+0x40] (not 0x50c8 / 0x4da8)",
                "0x3820": "indirect [xport+0x50] (not 0x50c8 / 0x4da8)",
            },
            "reachable_from_4c18": False,
            "notes": (
                "0x3654 is a separate exported method, not a branch of 0x34b0. "
                "It first checks context+0x50 bit 1 and returns 1 on that path. "
                "The 0x5698 RPM-xport constructor does not initialize xport+0x40/+0x50; "
                "their runtime binding is therefore unknown and they are not part of the cleanup TX proof."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional JSON output path")
    args = parser.parse_args(argv)
    result = run_analysis()
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if result["contract"]["contract_ok"] and result["fixed_pe_implication"]["satisfied"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
