from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b27_rpm_boot_chain_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b27-rpm-boot-chain-audit.json'
A2B26 = ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h'
DARWIN = ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c'
RPMO = ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h'


class CheeseburgerGpuA2B27Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_boot_chain_uses_payload_adt_not_unixnu_dtb(self):
        c = self.report['boot_chain']
        self.assertEqual(c['guest_loader'], 'firmware')
        self.assertFalse(c['payload_has_entry_dtb'])
        self.assertTrue(c['unixnu_prepare_device_tree_early_return'])
        self.assertTrue(c['unixnu_app_capture_absent'])
        self.assertTrue(c['darwinboot_rejects_request_device_tree'])
        self.assertTrue(c['darwinboot_reads_payload_adt'])
        self.assertEqual(c['board_placeholder_bytes'], 184)
        self.assertTrue(c['board_placeholder_zero'])
        self.assertIn('ExitBootServices', c['capture_point'])

    def test_actual_a2b23_image_lacks_observation_property(self):
        a = self.report['actual_a2b23']
        self.assertTrue(a['verify_adt_matches_source'])
        self.assertTrue(a['verify_payload_matches_source'])
        self.assertFalse(a['payload_adt_has_observation_property'])
        self.assertFalse(a['payload_image_has_observation_property'])
        self.assertFalse(a['payload_image_has_cb_ga2b26'])
        self.assertFalse(a['unixnu_toml_has_driver'])
        self.assertEqual(a['firmware_sha256'],
                         '3098327e0e1970c4e1c7efa9e5a9fd07b92630be609975ff10c5df921d0d97c1')
        self.assertIn('predates A2b27', a['classification'])

    def test_capture_is_darwinboot_final_handoff_and_gated(self):
        darwin = DARWIN.read_text(encoding='utf-8')
        rpmo = RPMO.read_text(encoding='utf-8')
        inject = (ROOT / 'package/UniXNUPkg/Library/UniXNULib/Inject.c').read_text(encoding='utf-8')
        self.assertNotIn('CaptureRpmBootObservation', inject)
        self.assertNotIn('unixnu,rpm-boot-observation-v1', inject)
        self.assertIn('RpmObservationGate (CommandLine)', darwin)
        self.assertIn('if (RpmObservation)', darwin)
        self.assertIn('WriteRpmObservation', darwin)
        self.assertIn('RPM_OBSERVATION_PROPERTY', darwin)
        self.assertIn('RPM_OBSERVATION_SIZE             184u', rpmo)
        self.assertIn('RPM_OBSERVATION_TARGET_SIZE      0x00007000ULL', rpmo)
        self.assertIn('cb-gpu-a2b26=1', rpmo)
        self.assertIn('w1=0', rpmo)
        self.assertIn('cb-gpu-a2b24', rpmo)
        # Capture must run after the final GetMemoryMap and immediately before
        # ExitBootServices, not in the UniXNU application DTB path.
        exit_pos = darwin.rindex('Status = gBS->ExitBootServices (mImage, Key);')
        loop_pos = darwin.rfind('for (Attempt = 0; Attempt < 3; Attempt++) {', 0, exit_pos)
        get_pos = darwin.rfind('Status = gBS->GetMemoryMap (&MapSize, Map, &Key, &Stride, &Version);', loop_pos, exit_pos)
        cap_pos = darwin.index('WriteRpmObservation (RpmObservationRecord, Map, MapSize, Stride, Version);', get_pos, exit_pos)
        copy_pos = darwin.index('CopyMem ((UINT8 *)(UINTN)(TreeAddress + RpmObservationOffset),', exit_pos)
        self.assertLess(get_pos, cap_pos)
        self.assertLess(cap_pos, exit_pos)
        self.assertLess(exit_pos, copy_pos)
        critical = darwin[get_pos:exit_pos]
        self.assertNotIn('gRT->GetTime', critical)
        self.assertNotIn('Print (', critical)
        self.assertIn('RpmObservationRecord', critical)

    def test_pvt1_ring_geometry_and_ap_index_offsets(self):
        ring = self.report['ring']
        self.assertEqual(ring['pvt1_dtb']['reg_ranges'], [[0x778000, 0x7000], [0x17911008, 4]])
        self.assertEqual(ring['pvt1_dtb']['reg_names'], ['msgram', 'irq-reg-base'])
        self.assertEqual(ring['pvt1_dtb']['interrupts'], [0, 0xa8, 1])
        self.assertEqual(ring['pvt1_dtb']['irq_mask'], 1)
        self.assertEqual(ring['pvt1_dtb']['smem_aux_mem1'], [0x778000, 0x7000])
        self.assertEqual(ring['active_window']['active_size'], 0x7000)
        self.assertEqual(ring['active_window']['xbl_uefi_reservation_size'], 0x8000)
        self.assertEqual(ring['active_window']['xbl_extra_range'], [0x77f000, 0x780000])
        self.assertEqual(ring['active_window']['toc_range'], [0x77ef00, 0x77f000])
        f = ring['fifo_layout']
        self.assertEqual(f['tx_descriptor_range'], [0x778200, 0x778208])
        self.assertEqual(f['tx_data_range'], [0x778208, 0x778900])
        self.assertEqual(f['rx_descriptor_range'], [0x778900, 0x778908])
        self.assertEqual(f['rx_data_range'], [0x778908, 0x779000])
        self.assertEqual(f['ap_writes_tx_write_index'], 0x778204)
        self.assertEqual(f['ap_writes_rx_read_index'], 0x778900)
        self.assertEqual(f['peer_tx_read_index'], 0x778200)
        self.assertEqual(f['peer_rx_write_index'], 0x778904)
        scope = self.report['ownership_scope']['same_ap_side_ring_offsets']
        self.assertEqual(scope['toc'], 0x77ef00)
        self.assertEqual(scope['tx_fifo'], [0x778208, 0x778900])
        self.assertEqual(scope['rx_fifo'], [0x778908, 0x779000])

    def test_lineage_and_historical_toc_match_pvt1(self):
        lin = self.report['lineage']
        self.assertTrue(any(item['token'] == '#define RPM_TX_FIFO_ID 0x61703272'
                            for item in lin['verified_facts']))
        self.assertTrue(any(item['token'] == 'einfo->tx_ch_desc->write_index = write_index;'
                            for item in lin['verified_facts']))
        obs = lin['a2b23_toc_observations']
        self.assertTrue(any(o['magic'] == '67727430' and o['count'] == 12 and
                            o['tx'] == 0x200 and o['tx_bytes'] == 0x6f8 and
                            o['rx'] == 0x900 and o['rx_bytes'] == 0x6f8 for o in obs))
        self.assertFalse(lin['same_boot_owner_proof'])

    def test_scope_keeps_both_gates_closed(self):
        self.assertFalse(self.report['ownership_scope']['predecessor_handoff_proven'])
        self.assertFalse(self.report['ownership_scope']['firmware_global_exclusion_proven'])
        self.assertFalse(self.report['tz']['same_ap_side_fifo_pair_proven'])
        self.assertFalse(self.report['tz']['can_prove_same_index_writer'])
        nxt = self.report['next_experiment']
        self.assertEqual(len(nxt['distinguishes']), 2)
        self.assertIn('0x778204', nxt['distinguishes'][0])
        self.assertIn('0x778900', nxt['distinguishes'][0])
        self.assertIn('writer-identity', nxt['required_evidence'])

    def test_audit_rejects_source_drift(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            rpmo = tmp / 'drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h'
            rpmo.write_bytes(rpmo.read_bytes() + b'\n')
            self.assertNotEqual(audit.verify_repo_sources(tmp),
                                self.report['repo_files'])

    def test_board_placeholder_reaches_the_adt_generator_bytes(self):
        scripts = ROOT / 'scripts'
        sys.path.insert(0, str(scripts))
        from unixnu.devicetree import typed_properties
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        chosen = board['adt']['chosen']['bytes']
        generated = dict(typed_properties({'bytes': chosen}))
        self.assertEqual(generated['unixnu,rpm-boot-observation-v1'], bytes(184))
        self.assertFalse(any(generated['unixnu,rpm-boot-observation-v1']))

    def test_adt_placeholder_parser_when_clang_present(self):
        if shutil.which('clang') is None:
            self.skipTest('clang unavailable for DarwinBoot ADT parser harness')
        subprocess.run([sys.executable, str(ROOT / 'drivers/DarwinBoot/Test/test-adt-window.py')],
                       check=True, timeout=60)

    def test_host_core_build_wiring(self):
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_observation_core', 'RpmObservation.h')", build)
        self.assertIn("ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h'", build)
        board = (ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8')
        self.assertIn('"unixnu,rpm-boot-observation-v1" = "' + '0' * 368 + '"', board)


if __name__ == '__main__':
    unittest.main()
