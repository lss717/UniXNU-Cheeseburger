import importlib.util
import json
import lzma
import struct
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "tools/a540/eficlock_fd_pe_audit.py"
SPEC = importlib.util.spec_from_file_location("eficlock_fd_pe_audit", MODULE_PATH)
A = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(A)


def b_word(src, dst, *, link=False):
    delta = (dst - src) // 4
    if not -(1 << 25) <= delta < (1 << 25):
        raise ValueError("branch out of range")
    return (0x94000000 if link else 0x14000000) | (delta & 0x03FFFFFF)


def ldr_x8_from_x9(offset):
    if offset % 8 or offset < 0 or offset >= 0x8000:
        raise ValueError("bad ldr offset")
    return 0xF9400000 | ((offset // 8) << 10) | (9 << 5) | 8


def put32(buf, rva, word):
    struct.pack_into("<I", buf, rva, word & 0xFFFFFFFF)


def make_pe(*, skip_reloc=(), size_of_image=0x20000, publish_patch=None,
            engine_call_target=0x79E0):
    pe = bytearray(0x20000)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0xAA64, 3, 0, 0, 0, 0xF0, 0x2)
    opt = 0x98
    struct.pack_into("<H", pe, opt, 0x20B)
    struct.pack_into("<I", pe, opt + 16, 0x18E0)
    struct.pack_into("<Q", pe, opt + 24, 0)
    struct.pack_into("<I", pe, opt + 32, 0x1000)
    struct.pack_into("<I", pe, opt + 36, 0x1000)
    struct.pack_into("<I", pe, opt + 56, size_of_image)
    struct.pack_into("<I", pe, opt + 60, 0x1000)
    struct.pack_into("<I", pe, opt + 108, 16)
    section_table = opt + 0xF0
    for idx, (name, vs, va, rs, rp, chars) in enumerate((
            (b".text", 0x15000, 0x1000, 0x15000, 0x1000, 0x60000020),
            (b".data", 0x9000, 0x16000, 0x9000, 0x16000, 0xC0000040),
            (b".reloc", 0x1000, 0x1F000, 0x1000, 0x1F000, 0x42000040))):
        off = section_table + idx * 40
        pe[off:off + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", pe, off + 8, vs, va, rs, rp)
        struct.pack_into("<I", pe, off + 36, chars)

    pe[0x16060:0x16070] = A.CLOCK_PROTOCOL_GUID_LE
    struct.pack_into("<Q", pe, 0x16110, A.EXPECTED_PROTOCOL_VERSION)
    for i, slot in enumerate(A.EFI_SLOTS):
        struct.pack_into("<Q", pe, 0x16118 + i * 8, slot["wrapper_rva"])
    struct.pack_into("<Q", pe, A.DAL_DRIVER_INFO_RVA, 0x1960)
    struct.pack_into("<Q", pe, A.DAL_DRIVER_INFO_RVA + 8, 1)
    struct.pack_into("<Q", pe, A.DAL_DRIVER_INFO_RVA + 16, A.CLOCK_DEVICE_ID_RVA)
    struct.pack_into("<I", pe, A.CLOCK_DEVICE_ID_RVA, A.CLOCK_DEVICE_ID_VALUE)
    for i, value in enumerate(A.DAL_CLOCK_VTABLE_EXPECTED + A.DAL_CLOCK_VTABLE_EXTENSION_OBSERVED):
        struct.pack_into("<Q", pe, A.DAL_VTABLE_RVA + i * 8, value)
    for rva, word, _ in (A.PUBLISH_PROBES + A.DAL_ATTACH_PROBES +
                         A.GET_CLOCK_ID_PROBES + A.POWER_DOMAIN_ID_PROBES):
        put32(pe, rva, word)
    for slot in A.EFI_SLOTS:
        start, _ = A._wrapper_ranges()[slot["wrapper_rva"]]
        cursor = start
        if slot["wrapper_pointer_guard"]:
            put32(pe, cursor, 0xB4000122)  # one 64-bit CBZ for guarded wrappers
            cursor += 4
        for word in (0x900000E8, 0xF943C100, 0xF9400409,
                     ldr_x8_from_x9(slot["dal_vtable_index"] * 8), 0xD63F0100):
            put32(pe, cursor, word)
            cursor += 4
        if slot["status_policy"] == "mapped":
            put32(pe, cursor, 0x7100001F)
            cursor += 4
            words = ((0xD2F00013, 0xF2800053, 0x91005A6A, 0x9A8A03F3, 0xAA1303E0)
                     if slot["wrapper_pointer_guard"] else
                     (0xD2F00009, 0xF2800309, 0x9A8903E0))
            for word in words:
                put32(pe, cursor, word)
                cursor += 4
        else:
            for word in (0x39403FE8, 0xAA1F03E0, 0x39000268):
                put32(pe, cursor, word)
                cursor += 4
        bridge_pc = slot["bridge_rva"] + 0x10
        put32(pe, bridge_pc, b_word(bridge_pc, slot["engine_rva"]))
    put32(pe, 0x27D8, b_word(0x27D8, engine_call_target, link=True))
    if publish_patch:
        op, value = publish_patch
        put32(pe, op, value)

    targets = {
        0x107D8, 0x107E8,
        A.DAL_VTABLE_RVA,
        *[A.DAL_VTABLE_RVA + i * 8 for i in range(len(A.DAL_CLOCK_VTABLE_EXPECTED) +
                                                   len(A.DAL_CLOCK_VTABLE_EXTENSION_OBSERVED))],
        *[0x16118 + i * 8 for i in range(len(A.EFI_SLOTS))],
    }
    targets.difference_update(skip_reloc)
    reloc = bytearray()
    by_page = {}
    for target in sorted(targets):
        by_page.setdefault(target & ~0xFFF, []).append(target & 0xFFF)
    for page, offsets in sorted(by_page.items()):
        entries = [0xA000 | off for off in offsets]
        if len(entries) & 1:
            entries.append(0)
        block_size = 8 + 2 * len(entries)
        reloc.extend(struct.pack("<II", page, block_size))
        reloc.extend(b"".join(struct.pack("<H", e) for e in entries))
    struct.pack_into("<II", pe, opt + 112 + 5 * 8, 0x1F000, len(reloc))
    pe[0x1F000:0x1F000 + len(reloc)] = reloc
    return pe


def section_bytes(typ, body):
    size = 4 + len(body)
    out = bytes(size.to_bytes(3, "little")) + bytes([typ]) + body
    return out + b"\0" * ((-len(out)) % 4)


def ffs_file(guid_le, typ, payload, state=0xF8, size_override=None):
    size = 24 + len(payload) if size_override is None else size_override
    header = bytearray(24)
    header[0:16] = guid_le
    header[18] = typ
    header[19] = 1
    header[20:23] = size.to_bytes(3, "little")
    header[23] = state
    return bytes(header) + payload


def make_inner(pe, *, guid_le=None, ffs_state=0xF8, ffs_size_override=None):
    guid_le = A.CLOCK_FFS_GUID_LE if guid_le is None else guid_le
    payload = (section_bytes(0x13, b"\0" * 4) +
               section_bytes(0x10, bytes(pe)) +
               section_bytes(0x15, b"\0" * 14))
    ffs = ffs_file(guid_le, 0x07, payload, state=ffs_state,
                   size_override=ffs_size_override)
    fv_len = 0x48 + ((len(ffs) + 7) // 8) * 8 + 0x40
    inner = bytearray(b"\xff" * (8 + fv_len))
    base = 8
    inner[base + 0x28:base + 0x2C] = b"_FVH"
    struct.pack_into("<Q", inner, base + 0x20, fv_len)
    struct.pack_into("<H", inner, base + 0x30, 0x48)
    inner[base + 0x48:base + 0x48 + len(ffs)] = ffs
    return inner


def pack_fd(inner):
    compressed = lzma.compress(bytes(inner), format=lzma.FORMAT_ALONE)
    sec = bytearray(24)
    size = len(sec) + len(compressed)
    sec[0:3] = size.to_bytes(3, "little")
    sec[3] = 0x02
    sec[4:20] = b"\x11" * 16
    struct.pack_into("<H", sec, 20, 24)
    struct.pack_into("<H", sec, 22, 1)
    comp_payload = bytes(sec) + compressed
    comp_ffs = ffs_file(b"\x22" * 16, 0x0B, comp_payload)
    outer_len = 0x48 + ((len(comp_ffs) + 7) // 8) * 8 + 0x40
    fd = bytearray(b"\xff" * (0x8000 + outer_len))
    base = 0x8000
    fd[base + 0x28:base + 0x2C] = b"_FVH"
    struct.pack_into("<Q", fd, base + 0x20, outer_len)
    struct.pack_into("<H", fd, base + 0x30, 0x48)
    fd[base + 0x48:base + 0x48 + len(comp_ffs)] = comp_ffs
    return bytes(fd)


class EficlockAuditTests(unittest.TestCase):
    def test_synthetic_fd_parses_and_verifies_all_slots_and_dispatch(self):
        report = A.audit_fd(pack_fd(make_inner(make_pe())))
        self.assertEqual("0x10005", report["abi"]["version"]["value"])
        self.assertEqual(18, len(report["abi"]["slots"]))
        self.assertEqual(35, report["abi"]["dal_vtable"]["documented_prefix_count"])
        self.assertEqual(18, len(report["relocations"]["protocol_table_dir64_targets"]))
        by_name = {item["name"]: item for item in report["abi"]["slots"]}
        self.assertEqual("x2", by_name["GetClockID"]["wrapper"]["pointer_guard_registers"][0])
        self.assertEqual("ignored_after_nonnull", by_name["IsClockEnabled"]["wrapper"]["status_policy"])
        self.assertIn("returns EFI_SUCCESS even when", by_name["IsClockEnabled"]["wrapper_observed_status_contract"])
        for name in ("GetClockID", "GetClockPowerDomainID"):
            analysis = report["abi"]["name_lookup_analysis"][name]["engine"]
            self.assertEqual([], analysis["indirect_calls"])
            self.assertEqual(0, analysis["npa_or_rpm_calls"])
            self.assertEqual(0, analysis["hwio_or_mmio_calls"])
            self.assertEqual("0x79e0", analysis["direct_calls"][0]["target"])

    def test_clock_ffs_is_selected_by_header_not_raw_guid_hit(self):
        pe = make_pe()
        inner = make_inner(pe, guid_le=b"\x33" * 16)
        # Put the real GUID inside a file payload, not the FFS header.
        hit = inner.find(b"\x00" * 32)
        self.assertGreaterEqual(hit, 0)
        inner[hit:hit + 16] = A.CLOCK_FFS_GUID_LE
        with self.assertRaisesRegex(A.AuditError, "ClockDxe FFS"):
            A.audit_fd(pack_fd(inner))

    def test_rejects_truncated_fd_and_bad_ffs_length_or_state(self):
        fd = pack_fd(make_inner(make_pe()))
        with self.assertRaises(A.AuditError):
            A.audit_fd(fd[:-1])
        inner = make_inner(make_pe(), ffs_size_override=10)
        with self.assertRaisesRegex(A.AuditError, "FFS file length"):
            A.audit_fd(pack_fd(inner))
        inner = make_inner(make_pe(), ffs_state=0)
        with self.assertRaisesRegex(A.AuditError, "FFS state"):
            A.audit_fd(pack_fd(inner))
        inner = make_inner(make_pe())
        fv = A.parse_fv_volume(bytes(inner), 8)
        off = fv["files"][0]["raw_offset"]
        inner[off + 20:off + 23] = (0xFFFFFF).to_bytes(3, "little")
        with self.assertRaisesRegex(A.AuditError, "extended FFS"):
            A.audit_fd(pack_fd(inner))

    def test_rejects_unknown_version_and_out_of_range_protocol_slot(self):
        pe = make_pe()
        struct.pack_into("<Q", pe, 0x16110, 0x10009)
        with self.assertRaisesRegex(A.AuditError, "unknown Clock protocol version"):
            A.audit_fd(pack_fd(make_inner(pe)))
        pe = make_pe()
        struct.pack_into("<Q", pe, 0x16118, 0x20000)
        with self.assertRaisesRegex(A.AuditError, "table slots"):
            A.audit_fd(pack_fd(make_inner(pe)))

    def test_rejects_bad_pe_size_missing_relocation_and_publish_mutation(self):
        with self.assertRaisesRegex(A.AuditError, "SizeOfImage"):
            A.audit_fd(pack_fd(make_inner(make_pe(size_of_image=0x10000))))
        pe = make_pe(skip_reloc=(0x16118,))
        with self.assertRaisesRegex(A.AuditError, "lacks DIR64"):
            A.audit_fd(pack_fd(make_inner(pe)))
        pe = make_pe(publish_patch=(0x1934, 0x91008263))
        with self.assertRaisesRegex(A.AuditError, "instruction probe mismatch"):
            A.audit_fd(pack_fd(make_inner(pe)))

    def test_rejects_unexpected_call_in_name_lookup(self):
        pe = make_pe(engine_call_target=0x9690)
        with self.assertRaisesRegex(A.AuditError, "changed call graph"):
            A.audit_fd(pack_fd(make_inner(pe)))

    def test_rejects_missing_guard_and_changed_ignored_status_semantics(self):
        pe = make_pe()
        put32(pe, 0x145C, 0xD503201F)
        with self.assertRaisesRegex(A.AuditError, "null/pointer guard"):
            A.audit_fd(pack_fd(make_inner(pe)))
        pe = make_pe()
        put32(pe, 0x1554 + 24, 0x7100001F)
        with self.assertRaisesRegex(A.AuditError, "unexpectedly tests downstream status"):
            A.audit_fd(pack_fd(make_inner(pe)))

    def test_fvmain_args_and_rebs_budget_math(self):
        fv = A.inspect_fvmain_text("EFI_FV_TOTAL_SIZE = 0x1000\nEFI_FV_TAKEN_SIZE = 0x0FF8\n")
        self.assertEqual((0x1000, 0xFF8, 8), (fv["total"], fv["used"], fv["free"]))
        payload = {"kernel_args": "a=1 b=2", "kernel_args_bytes_without_nul": 7,
                   "kernel_args_bytes_with_nul": 8, "kernel_args_limit_bytes": 10}
        result = A._inspect_payload_budget(payload)
        self.assertEqual(7, result["kernel_args_utf8_bytes_without_nul"])
        self.assertEqual(8, result["kernel_args_utf8_bytes_with_nul"])
        self.assertEqual(2, result["kernel_args_free_bytes"])
        with self.assertRaisesRegex(A.AuditError, "inconsistent"):
            A._inspect_payload_budget(dict(payload, kernel_args_bytes_with_nul=7))
        rebs_header = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h").read_text()
        rebs = A.inspect_rebs_capacity(rebs_header)
        self.assertEqual(4608, rebs["record_bytes"])
        self.assertEqual(32, rebs["event_capacity"])
        self.assertEqual(4, rebs["attempt_capacity"])
        self.assertEqual(252, rebs["reserved_tail_bytes"])
        self.assertEqual(0, rebs["reserved_tail_free_bytes"])
        self.assertTrue(rebs["all_tail_bytes_allocated"])

    def test_committed_evidence_records_the_actual_contract(self):
        path = ROOT / "tools/a540/evidence/20g81-eficlock-fd-pe-audit.json"
        if not path.exists():
            self.skipTest("generated evidence has not been committed yet")
        report = json.loads(path.read_text(encoding="utf-8"))
        audit = report["audit"]
        self.assertEqual(A.REFERENCE_R294_FD_SHA256, audit["inputs"]["fd_sha256"])
        self.assertEqual(A.REFERENCE_CLOCKDxe_PE_SHA256, audit["clockd"]["pe_sha256"])
        self.assertEqual("0x10005", audit["abi"]["version"]["value"])
        self.assertEqual(18, len(audit["abi"]["slots"]))
        self.assertFalse(audit["relocations"]["protocol_version_relocated"])
        self.assertFalse(audit["relocations"]["protocol_table_end_relocated"])
        self.assertEqual(18, len(audit["relocations"]["protocol_table_dir64_targets"]))
        self.assertFalse(audit["external_references"]["dinnerabc_0x10009"]["compatible_with_local"])
        self.assertEqual("0x88", audit["external_references"]["dinnerabc_0x10009"]["first_divergence_offset"])
        for name in ("GetClockID", "GetClockPowerDomainID"):
            engine = audit["abi"]["name_lookup_analysis"][name]["engine"]
            self.assertEqual([], engine["indirect_calls"])
            self.assertEqual(0, engine["npa_or_rpm_calls"])
            self.assertEqual(0, engine["hwio_or_mmio_calls"])
        q = report["qualification"]
        self.assertTrue(q["offline_only"])
        self.assertFalse(q["hardware"])
        self.assertFalse(q["runtime_protocol_available_proven"])
        self.assertFalse(q["module_dispatch_side_effects_proven_safe"])
        self.assertFalse(q["clock_or_power_request_sent"])

    def test_post_m0_budget_evidence_pins_current_fd_args_and_esp(self):
        path = ROOT / "tools/a540/evidence/20g81-eficlock-post-m0-build-audit.json"
        if not path.exists():
            self.skipTest("post-M0 budget evidence has not been committed yet")
        report = json.loads(path.read_text(encoding="utf-8"))
        audit = report["audit"]
        self.assertEqual("28c6f83c743197b5257196a23f206090ceb0feda54365276eed6688b50197588",
                         audit["inputs"]["fd_sha256"])
        self.assertEqual(A.REFERENCE_CLOCKDxe_PE_SHA256, audit["clockd"]["pe_sha256"])
        self.assertEqual("0x10005", audit["abi"]["version"]["value"])
        budget = report["budget"]
        self.assertEqual((6694208, 6694200, 8),
                         (budget["fvmain"]["total"], budget["fvmain"]["used"], budget["fvmain"]["free"]))
        self.assertEqual((982, 983, 41),
                         (budget["payload"]["kernel_args_utf8_bytes_without_nul"],
                          budget["payload"]["kernel_args_utf8_bytes_with_nul"],
                          budget["payload"]["kernel_args_free_bytes"]))
        self.assertEqual(79691776, budget["payload"]["esp_volume"]["volume_bytes"])
        self.assertEqual(18567, budget["payload"]["esp_volume"]["free_clusters"])
        self.assertEqual(252, budget["rebs"]["reserved_tail_bytes"])
        self.assertEqual(0, budget["rebs"]["reserved_tail_free_bytes"])
        self.assertTrue(budget["rebs"]["all_tail_bytes_allocated"])


if __name__ == "__main__":
    unittest.main()
