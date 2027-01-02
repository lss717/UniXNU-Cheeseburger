from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/a540"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import eficlock_m1_1_audit as audit  # noqa: E402
import eficlock_m2a_host as m2a  # noqa: E402


class DepExAndStaticBudgetTests(unittest.TestCase):
    def test_depex_decodes_clock_chain_and_rejects_trailing_junk(self):
        clock = bytes.fromhex(
            "0242b937ae7f45914ca196d9669fd347a3"
            "02690476b00c977a48a4b528db7b45cef1"
            "0308")
        decoded = audit.decode_depex(clock)
        self.assertEqual([
            ("push", audit.DALSYS_PROTOCOL),
            ("push", audit.CHIPINFO_PROTOCOL),
            ("and", None),
            ("end", None),
        ], decoded["normalized"])
        with self.assertRaisesRegex(audit.AuditError, "bytes after DEPEX END"):
            audit.decode_depex(clock + b"\x00")
        with self.assertRaisesRegex(audit.AuditError, "truncated DEPEX"):
            audit.decode_depex(b"\x02" + b"\x00" * 15)

    def test_fdf_parser_pins_zero_numblocks_and_fixed_compact_region(self):
        text = """
[FD.MSM8998Pkg_UEFI]
Size = 0x00600000|gArmTokenSpaceGuid.PcdFdSize
BlockSize = 0x00001000
NumBlocks = 0x600
0x00000000|0x00008000
DATA = { 0x00 }
0x00008000|0x005f8000
gArmTokenSpaceGuid.PcdFvBaseAddress|gArmTokenSpaceGuid.PcdFvSize
FV = FVMAIN_COMPACT

[FV.FvMain]
BlockSize = 0x40
NumBlocks = 0
FvAlignment = 8
!include Platforms/Msm8998Binaries/$(PLATFORM_NAME)/APRIORI.inc
!include Platforms/Msm8998Binaries/$(PLATFORM_NAME)/dxe.inc

[FV.FVMAIN_COMPACT]
FvAlignment = 8
"""
        p = audit.parse_fdf_constraints(text)
        self.assertEqual(0x600000, p["fd"]["size"])
        self.assertEqual(0x40, p["fvmain"]["block_size"])
        self.assertEqual(0, p["fvmain"]["num_blocks"])
        self.assertEqual(8, p["fvmain"]["fv_alignment"])
        self.assertTrue(p["fvmain"]["includes_apriori"])
        self.assertEqual(0x8000, p["fvmain_compact"]["region_offset"])
        self.assertEqual(0x5F8000, p["fvmain_compact"]["region_size"])

    def test_genfv_source_establishes_auto_growth_not_a_hard_cap(self):
        text = """
        if (FvInfoPtr->Size == 0) {
          FvInfoPtr->FvBlocks[0].NumBlocks = CurrentOffset / FvInfoPtr->FvBlocks[0].Length +
              ((CurrentOffset % FvInfoPtr->FvBlocks[0].Length)?1:0);
          FvInfoPtr->Size = FvInfoPtr->FvBlocks[0].NumBlocks * FvInfoPtr->FvBlocks[0].Length;
        } else if (FvInfoPtr->Size < CurrentOffset) {
          Error (NULL, 0, 3000, "Invalid", "the required fv image size 0x%x exceeds the set fv image size 0x%x");
        }
        """
        got = audit.inspect_genfv_growth(text)
        self.assertTrue(got["numblocks_zero_branch"])
        self.assertTrue(got["automatic_growth_when_numblocks_zero"])
        self.assertTrue(got["nonzero_existing_size_is_hard_cap"])

    def test_dxecore_source_checks_pin_apriori_and_bds_order(self):
        dispatcher = """
        Status = Fv->ReadSection (Fv, &gAprioriGuid, EFI_SECTION_RAW, 0, ...);
        AprioriEntryCount = SizeOfBuffer / sizeof (EFI_GUID);
        DriverEntry = CR (Link, EFI_CORE_DRIVER_ENTRY, Link, EFI_CORE_DRIVER_ENTRY_SIGNATURE);
        DriverEntry->Dependent = FALSE;
        DriverEntry->Scheduled = TRUE;
        InsertTailList (&mScheduledQueue, &DriverEntry->ScheduledLink);
        while (!IsListEmpty (&mScheduledQueue)) { }
        } while (ReadyToRun);
        """
        dependency = """
        if (DriverEntry->Depex == NULL) {
          Status = CoreAllEfiServicesAvailable ();
          if (EFI_ERROR (Status)) { return FALSE; }
          return TRUE;
        }
        """
        dxemain = "CoreInitializeDispatcher (); CoreDispatcher (); gBds->Entry (gBds);"
        bds = "InstallMultipleProtocolInterfaces (&Handle, &gEfiBdsArchProtocolGuid, &gBds, NULL); EFIAPI BdsEntry ("
        d = audit.inspect_dispatcher_source(dispatcher)
        self.assertTrue(d["apriori_sets_dependent_false"])
        self.assertTrue(d["apriori_appends_scheduled_queue"])
        self.assertTrue(audit.inspect_dependency_source(dependency)["null_depex_is_uefi_2_driver"])
        self.assertTrue(audit.inspect_dxecore_order(dxemain)["dispatcher_precedes_bds_entry"])
        self.assertTrue(audit.inspect_bds_source(bds)["installs_bds_arch_protocol"])


class M2aHostRecordTests(unittest.TestCase):
    def test_positive_record_has_full_u64_version_and_no_pointer_leak(self):
        iface = m2a.MockClockInterface(m2a.EXPECTED_PROTOCOL_VERSION,
                                       pointer_sentinel=0xDEADBEEF00001000)
        fw = m2a.MockFirmware(interface=iface)
        probe = m2a.MockEficlockProbe(fw)
        rec = probe.prepare_once()
        self.assertIsNotNone(rec)
        decoded = m2a.decode_record(rec)
        self.assertTrue(decoded["accepted"])
        self.assertEqual("ok", decoded["outcome"])
        self.assertTrue(m2a.is_m2a_acceptance(rec))
        self.assertEqual(1, decoded["locate_calls"])
        self.assertEqual(0, decoded["method_calls"])
        self.assertEqual(0x0000000000010005, decoded["interface_version"])
        self.assertEqual(1, fw.locate_calls)
        self.assertEqual(1, iface.version_reads)
        self.assertEqual(0, iface.table_method_calls)
        self.assertNotIn(iface.pointer_sentinel.to_bytes(8, "little"), rec)
        line = m2a.format_com_line(rec)
        self.assertEqual(
            f"CB-ECLK result=ok calls=1 flags=3f status=0000000000000000 "
            f"version=0x0000000000010005 method_calls=0 crc={decoded['crc32']:08x}", line)
        self.assertNotIn("deadbeef", line.lower())

    def test_missing_and_null_interface_are_valid_observations_but_not_ok(self):
        missing = m2a.MockEficlockProbe(m2a.MockFirmware(m2a.EFI_NOT_FOUND, None))
        mrec = missing.prepare_once()
        md = m2a.decode_record(mrec)
        self.assertTrue(md["accepted"])
        self.assertEqual("protocol-missing", md["outcome"])
        self.assertFalse(m2a.is_m2a_acceptance(mrec))
        self.assertEqual(m2a.EFI_NOT_FOUND, md["locate_status"])

        empty = m2a.MockEficlockProbe(m2a.MockFirmware(m2a.EFI_SUCCESS, None))
        erec = empty.prepare_once()
        ed = m2a.decode_record(erec)
        self.assertTrue(ed["accepted"])
        self.assertEqual("null-interface", ed["outcome"])
        self.assertFalse(m2a.is_m2a_acceptance(erec))
        self.assertEqual(0, ed["interface_version"])

    def test_version_compare_is_full_uint64_not_low_32_bits(self):
        version = 0x0000000100010005  # low dword equals 0x10005, high dword nonzero
        iface = m2a.MockClockInterface(version)
        probe = m2a.MockEficlockProbe(m2a.MockFirmware(interface=iface))
        rec = probe.prepare_once()
        d = m2a.decode_record(rec)
        self.assertTrue(d["accepted"])
        self.assertEqual("version-mismatch", d["outcome"])
        self.assertEqual(version, d["interface_version"])
        self.assertFalse(m2a.is_m2a_acceptance(rec))

    def test_reentry_and_ebs_retry_never_repeat_locate_or_copy(self):
        iface = m2a.MockClockInterface(m2a.EXPECTED_PROTOCOL_VERSION)
        fw = m2a.MockFirmware(interface=iface)
        probe = m2a.MockEficlockProbe(fw)
        first = probe.prepare_once()
        second = probe.prepare_once()
        self.assertEqual(first, second)
        self.assertEqual(1, fw.locate_calls)
        self.assertEqual(1, probe.reentry_blocks)
        self.assertEqual(1, iface.version_reads)

        adt = bytearray(m2a.RECORD_SIZE)
        self.assertFalse(probe.copy_after_ebs(adt, 0, ebs_attempt=1, ebs_success=False))
        self.assertEqual(bytearray(m2a.RECORD_SIZE), adt)
        self.assertTrue(probe.copy_after_ebs(adt, 0, ebs_attempt=2, ebs_success=True))
        self.assertEqual(first, bytes(adt))
        self.assertFalse(probe.copy_after_ebs(adt, 0, ebs_attempt=3, ebs_success=True))
        self.assertEqual(1, probe.copied_count)
        self.assertEqual(1, fw.locate_calls)

    def test_crc_damage_placeholder_and_structural_negatives_fail_closed(self):
        rec = bytearray(m2a.MockEficlockProbe(m2a.MockFirmware(
            interface=m2a.MockClockInterface(m2a.EXPECTED_PROTOCOL_VERSION))).prepare_once())
        rec[24] ^= 0x01
        self.assertEqual("crc-mismatch", m2a.decode_record(bytes(rec))["outcome"])
        self.assertFalse(m2a.is_m2a_acceptance(bytes(rec)))
        self.assertEqual("wrong-size", m2a.decode_record(bytes(rec[:-1]))["outcome"])
        self.assertEqual("placeholder", m2a.decode_record(b"\0" * m2a.RECORD_SIZE)["outcome"])

        good = bytes(m2a.MockEficlockProbe(m2a.MockFirmware(
            interface=m2a.MockClockInterface(m2a.EXPECTED_PROTOCOL_VERSION))).prepare_once())
        bad = bytearray(good)
        bad[0] ^= 1
        # Recompute CRC so the parser must check semantic fields rather than stop at CRC.
        body = bytes(bad[:m2a._BODY.size])
        bad[m2a._BODY.size:] = m2a._CRC.pack(m2a._crc32(body))
        self.assertEqual("bad-magic", m2a.decode_record(bytes(bad))["outcome"])
        bad_methods = m2a.make_record(flags=m2a.FLAG_ATTEMPTED | m2a.FLAG_LOCATE_CALLED |
                                      m2a.FLAG_LOCATE_SUCCESS,
                                      locate_calls=1, locate_status=0,
                                      interface_version=0, method_calls=1)
        # Non-zero interface on a null-interface record is also caught after method count.
        self.assertEqual("method-called", m2a.decode_record(bad_methods)["outcome"])
        bad_status = m2a.make_record(flags=m2a.FLAG_ATTEMPTED | m2a.FLAG_LOCATE_CALLED,
                                     locate_calls=1, locate_status=0,
                                     interface_version=0)
        self.assertEqual("status-flag-mismatch", m2a.decode_record(bad_status)["outcome"])


class M1_1EvidenceTests(unittest.TestCase):
    def test_committed_evidence_pins_scheduling_and_m2a_contract(self):
        path = TOOLS / "evidence/20g81-eficlock-m1-1-preconditions.json"
        if not path.exists():
            self.skipTest("M1.1 evidence not generated yet")
        report = json.loads(path.read_text(encoding="utf-8"))
        sched = report["scheduling"]
        indices = {x["name"]: x["apriori_index_1_based"] for x in sched["chain"]}
        self.assertEqual({"SmemDxe": 26, "DALSys": 27, "HWIODxeDriver": 28,
                          "ChipInfo": 29, "ClockDxe": 34, "SdccDxe": 38,
                          "PmicDxe": 39, "UsbConfigDxe": 51, "BdsDxe": 56}, indices)
        self.assertTrue(sched["all_dependencies_precede_consumers"])
        self.assertEqual(["I2C", "SPI", "SdccDxe"], sched["clock_protocol_depex_occurrences"])
        self.assertFalse(sched["runtime_same_boot_proven"])
        self.assertTrue(report["dxecore_source_checks"]["dxemain"]["dispatcher_precedes_bds_entry"])
        self.assertTrue(report["dxecore_source_checks"]["dispatcher"]["apriori_sets_dependent_false"])
        self.assertTrue(report["darwinboot_window"]["pre_ebs_window_ordered"])
        self.assertEqual([], report["darwinboot_window"]["runtime_probe_references_in_current_source"])
        fv = report["fv_growth"]
        self.assertEqual(0, fv["fdf"]["fvmain"]["num_blocks"])
        self.assertEqual(64, fv["fvmain"]["block_size"])
        self.assertEqual(8, fv["fvmain"]["reported_free_bytes"])
        self.assertEqual(4961608, fv["fvmain_compact"]["unused_bytes"])
        self.assertTrue(fv["genfv_auto_growth"]["automatic_growth_when_numblocks_zero"])
        self.assertEqual(64, report["record_design"]["record_size"])
        self.assertFalse(report["record_design"]["pointer_fields"])
        self.assertEqual(0, report["record_design"]["allowed_table_method_calls"])
        self.assertFalse(report["r2119_constraints"]["decisions"]["r3_authorized"])
        q = report["qualification"]
        self.assertTrue(q["offline_only"])
        self.assertFalse(q["runtime_probe_implemented"])
        self.assertFalse(q["hardware"])


if __name__ == "__main__":
    unittest.main()
