from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b28_rpm_fifo_allocation_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json'


class CheeseburgerGpuA2B28Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_candidate_artifact_hashes_and_versions_are_explicit(self):
        images = self.report['candidate_boot_images']
        self.assertTrue(images['artifact_hashes_ok'])
        self.assertTrue(images['artifact_set_complete'])
        by_label = {item['label']: item for item in images['artifacts']}
        self.assertEqual(len(by_label), 10)
        self.assertTrue(all(item['hash_matches_ops_extraction']
                            for item in by_label.values()))

        def values(label):
            return [item['value'] for item in by_label[label]['version_markers']]

        self.assertIn('BOOT.XF.1.2.2.c1-00034-M8998LZB-2', values('xbl'))
        self.assertIn('TZ.BF.4.0.6-00100', values('xbl'))
        self.assertIn('TZ.BF.4.0.6-00157', values('tz'))
        self.assertIn('TZ.BF.4.0.6-00161', values('hyp'))
        self.assertIn('RPM.BF.1.7-00128', values('rpm'))
        self.assertEqual(values('abl'), [])
        self.assertEqual(values('pmic'), [])

    def test_live_gpt_is_metadata_only_and_does_not_prove_body_identity(self):
        live = self.report['live_device_identity']
        self.assertFalse(live['gpt_audit']['checks']['firmware_body_read'])
        self.assertIsNone(live['live_body_hash_matches_ops'])
        compared = {item['label']: item for item in live['partition_comparison']}
        for label in ('rpm', 'tz', 'hyp', 'pmic', 'abl', 'devcfg'):
            self.assertTrue(compared[label]['live_evidence_available'])
            self.assertTrue(compared[label]['blocks_match'])
            self.assertTrue(compared[label]['start_sector_match'])
            self.assertIsNone(compared[label]['live_body_sha256'])
        self.assertFalse(compared['xbl']['live_evidence_available'])
        self.assertIn('candidates, not a proven match', live['conclusion'])
        self.assertIn('previous MODEM/200908 segment match does not cover', live['conclusion'])

    def test_one_rpm_native_transport_and_explicit_endpoint_writers(self):
        topo = self.report['glink_and_fifo_topology']
        self.assertEqual(topo['rpm_native_node_count'], 1)
        self.assertEqual(topo['non_rpm_smem_native_transport_count'], 3)
        self.assertEqual(topo['pvt1_dtb']['reg_ranges'][0], [0x778000, 0x7000])
        self.assertEqual(topo['fifo_layout']['tx_descriptor_range'], [0x778200, 0x778208])
        self.assertEqual(topo['fifo_layout']['rx_descriptor_range'], [0x778900, 0x778908])
        self.assertEqual(topo['fifo_layout']['ap_writes_tx_write_index'], 0x778204)
        self.assertEqual(topo['fifo_layout']['ap_writes_rx_read_index'], 0x778900)
        self.assertEqual(topo['endpoints']['ap_side']['tx_write_index_writer']['address'], 0x778204)
        self.assertEqual(topo['endpoints']['ap_side']['rx_read_index_writer']['address'], 0x778900)
        self.assertEqual(topo['endpoints']['rpm_peer']['tx_read_index_writer']['address'], 0x778200)
        self.assertEqual(topo['endpoints']['rpm_peer']['rx_write_index_writer']['address'], 0x778904)
        self.assertTrue(any(item['magic'] == '67727430' and item['count'] == 12 and
                            item['tx'] == 0x200 and item['tx_bytes'] == 0x6f8 and
                            item['rx'] == 0x900 and item['rx_bytes'] == 0x6f8
                            for item in topo['live_toc_observations']))
        self.assertIn('rpm_requests', topo['live_logical_channel_names'])
        self.assertIn('glink_ssr', topo['live_logical_channel_names'])

    def test_toc_count_is_fifo_allocations_not_logical_channels(self):
        topo = self.report['glink_and_fifo_topology']
        lp = topo['logical_vs_physical']
        self.assertEqual(lp['toc_count'], 12)
        self.assertEqual(lp['toc_count_meaning'],
                         'FIFO resource entries, not GLINK logical channels')
        self.assertEqual(lp['candidate_link_count'], 6)
        self.assertEqual(lp['candidate_fifo_entry_count'], 12)
        self.assertEqual(lp['candidate_host_ids'], [0, 1, 2, 3, 7, 8])
        self.assertFalse(lp['live_full_toc_dump_available'])
        self.assertIn('rpm_requests', topo['live_logical_channel_names'])
        self.assertIn('not TOC entries', lp['interpretation'])
        serialized = json.dumps(self.report)
        self.assertNotIn('12-entry TOC enumerates GLINK logical channels', serialized)
        self.assertNotIn('12 logical TOC channels', serialized)

    def test_candidate_rpm_has_validated_12_entry_fifo_allocation_table(self):
        topo = self.report['glink_and_fifo_topology']
        table = topo['firmware_fifo_allocation_table']
        rpm_image = next(item for item in self.report['candidate_boot_images']['artifacts']
                         if item['label'] == 'rpm')
        self.assertEqual(table['sha256'], rpm_image['sha256'])
        self.assertEqual(table['elf_image_base'], '0x200000')
        refs = table['reference_pointer_slot']
        self.assertEqual(refs['file_offset'], 0x38d20)
        self.assertEqual(refs['values'], ['0x1fd10', '0x1fdb8'])
        self.assertEqual(table['link_table']['link_count'], 6)
        self.assertEqual(table['fifo_allocation_table']['entry_count'], 12)
        checks = table['checks']
        self.assertTrue(checks['all_checks_pass'])
        self.assertTrue(checks['names_exactly_expected'])
        self.assertTrue(checks['link_ids_unique'])
        self.assertTrue(checks['fifo_ids_unique'])
        self.assertTrue(checks['all_link_ids_accounted_once'])
        self.assertTrue(checks['paired_host_ids_consistent'])
        self.assertTrue(checks['all_fifo_sizes_0x6f8'])
        self.assertTrue(checks['all_fifo_sizes_8byte_aligned'])
        self.assertTrue(checks['all_size_word_occurrences_are_fifo_size_fields'])
        self.assertEqual(checks['size_word_occurrences_in_rpm_image'], 12)
        self.assertFalse(checks['offsets_present_in_static_table'])
        self.assertFalse(checks['runtime_full_toc_dumped'])
        self.assertEqual([link['name'] for link in table['links']],
                         ['apss', 'mpss', 'lpass', 'dsps', 'tz', 'spss'])
        self.assertEqual([link['expected_host_id_from_smem_enum'] for link in table['links']],
                         [0, 1, 2, 3, 7, 8])
        apss = table['links'][0]
        self.assertEqual(apss['id_a_hex'], '0x72326170')
        self.assertEqual(apss['id_b_hex'], '0x61703272')
        self.assertEqual(apss['fifo_size_hex'], '0x6f8')
        size = table['size_meaning']
        self.assertEqual(size['toc_entry_fields'], ['id', 'offset', 'size'])
        self.assertEqual(size['descriptor_bytes'], 8)
        self.assertEqual(size['data_bytes_per_fifo'], 0x6f8)
        self.assertEqual(size['slot_bytes_per_fifo'], 0x700)
        self.assertEqual(size['total_slot_bytes_for_12_entries'], 0x5400)
        self.assertTrue(size['capacity_sum_fits_before_toc'])
        self.assertEqual(size['unallocated_headroom_if_packed_before_toc'], 0x1b00)
        self.assertIn('not a proof', size['note'])
        self.assertEqual(table['live_apss_match']['observed_toc_count'], 12)
        self.assertIn('did not dump the other ten', table['live_apss_match']['interpretation'])

    def test_tz_static_config_contains_paired_tz_ids_without_ap_pair(self):
        scope = self.report['peer_and_tz_static_scope']
        rpm = scope['rpm_peer_image']
        self.assertTrue(rpm['fifo_id_offsets']['toc_id'])
        self.assertTrue(rpm['fifo_id_offsets']['tx_fifo_id'])
        self.assertTrue(rpm['fifo_id_offsets']['rx_fifo_id'])
        self.assertIn('not a runtime writer trace', rpm['interpretation'])

        tz = scope['tz_static_image']
        self.assertTrue(tz['rpm_requests_code_refs'])
        self.assertTrue(tz['rpm_edge_code_refs'])
        self.assertIn(0x11c5c0, tz['msgram_toc_qword_pair']['file_offsets'])
        self.assertFalse(tz['ap_fifo_ids_present'])
        self.assertTrue(tz['tz_fifo_ids_present'])
        self.assertFalse(tz['ap_fifo_index_words_present'])
        offsets = tz['allocation_id_word_offsets']
        self.assertEqual(offsets['tz2r'], [0xea6a8])
        self.assertEqual(offsets['r2tz'], [0xea6ac])
        self.assertEqual(offsets['ap2r'], [])
        self.assertEqual(offsets['r2ap'], [])
        pair = tz['tz_pair']
        self.assertIsNotNone(pair)
        self.assertTrue(pair['adjacent_dword_pair'])
        self.assertEqual(pair['adjacent_order'], 'tz2r_then_r2tz')
        self.assertEqual(pair['context_inline_ascii'], 'RPM')
        self.assertEqual(pair['context_pointer_string'], 'rpm')
        self.assertEqual(pair['nearby_label'], 'RPM->TZ IPC Int')
        self.assertEqual(
            pair['classification'],
            'structured_static_client_config_not_runtime_binding')
        self.assertEqual(tz['classification'], pair['classification'])
        self.assertIn('does not prove runtime binding', pair['interpretation'])

        presence = scope['fifo_identifier_presence_by_candidate_image']
        self.assertGreater(presence['rpm']['allocation_ids']['ap2r'], 0)
        self.assertGreater(presence['rpm']['allocation_ids']['tz2r'], 0)
        self.assertEqual(presence['tz']['allocation_ids']['tz2r'], 1)
        self.assertEqual(presence['tz']['allocation_ids']['r2tz'], 1)
        self.assertEqual(presence['tz']['allocation_ids']['ap2r'], 0)
        self.assertEqual(presence['tz']['allocation_ids']['r2ap'], 0)
        for name in ('xbl', 'hyp', 'abl', 'pmic', 'devcfg',
                     'keymaster', 'cmnlib', 'cmnlib64'):
            self.assertEqual(sum(presence[name]['allocation_ids'].values()), 0)

    def test_201203_ota_has_same_allocation_and_tz_pair_but_different_hashes(self):
        rc = self.report['rpm_release_comparison_201203']
        self.assertTrue(rc['available'])
        archive = rc['ota_archive']
        self.assertTrue(archive['contains_firmware_update_rpm_mbn'])
        self.assertTrue(archive['contains_firmware_update_tz_mbn'])
        self.assertTrue(archive['manifest_bytes_match'])
        self.assertTrue(archive['manifest_sha256_matches_constant'])
        self.assertEqual(archive['sha256_from_manifest'],
                         '6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd')
        self.assertEqual(rc['members']['rpm']['sha256'],
                         '97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb')
        self.assertEqual(rc['members']['tz']['sha256'],
                         'ceea2a0ace5bb80b4791fca74fd4bd24cf4b569a1d6742fa42c3271d2612cc54')
        cmp = rc['comparison_to_200908_ops_candidate']
        self.assertFalse(cmp['rpm_full_sha256_equal_to_200908'])
        self.assertTrue(cmp['rpm_size_equal_to_200908'])
        self.assertTrue(cmp['rpm_version_marker_values_equal'])
        self.assertTrue(cmp['rpm_allocation_tables_equal'])
        self.assertFalse(cmp['tz_full_sha256_equal_to_200908'])
        self.assertTrue(cmp['tz_version_marker_values_equal'])
        self.assertTrue(cmp['tz_pair_config_equal_to_200908'])
        self.assertFalse(cmp['tz_ap_fifo_ids_present'])
        self.assertTrue(cmp['tz_tz_fifo_ids_present'])
        self.assertFalse(rc['live_device_identity_proven'])
        self.assertIn('byte-identical', rc['interpretation'])

        nonhlos = rc['nonhlos_client_configuration']
        self.assertEqual(nonhlos['image_sha256'],
                         '75ff67a0639b4a59dc813873757038d098aab8213da09b38aea6ae80b8cb732d')
        self.assertEqual(nonhlos['files_scanned'], 410)
        self.assertEqual(nonhlos['client_files_by_peer'],
                         {'dsps': ['/IMAGE/SLPI_V1.B04', '/IMAGE/SLPI_V2.B04'],
                          'lpass': ['/IMAGE/ADSP.B05'],
                          'mpss': ['/IMAGE/MODEM.B06']})
        self.assertEqual(nonhlos['unmatched_server_only_peers'], ['spss'])
        clients = {item['path']: item for item in nonhlos['matched_client_files']}
        modem = clients['/IMAGE/MODEM.B06']
        self.assertEqual(modem['sha256'],
                         'f31abef5e0483fba655a9bc431f47396b8c6ebd139636b52f1565e343d281887')
        self.assertEqual(modem['pair']['observed_order'], ['mp2r', 'r2mp'])
        self.assertEqual(modem['pair']['first_offsets'], [0xc])
        self.assertEqual(modem['pair']['second_offsets'], [0x10])
        adsp = clients['/IMAGE/ADSP.B05']
        self.assertEqual(adsp['pair']['observed_order'], ['ad2r', 'r2ad'])
        self.assertEqual(adsp['pair']['first_offsets'], [0x14ce64])
        self.assertEqual(adsp['pair']['second_offsets'], [0x14ce68])
        slpi1 = clients['/IMAGE/SLPI_V1.B04']
        slpi2 = clients['/IMAGE/SLPI_V2.B04']
        self.assertEqual(slpi1['pair']['observed_order'], ['sc2r', 'r2sc'])
        self.assertEqual(slpi2['pair']['observed_order'], ['sc2r', 'r2sc'])
        self.assertEqual(slpi1['pair']['first_offsets'], [0xdfd04])
        self.assertEqual(slpi1['pair']['second_offsets'], [0xdfd08])
        self.assertNotEqual(slpi1['sha256'], slpi2['sha256'])

    def test_client_configuration_consistency_is_graded_and_does_not_overclaim(self):
        cc = self.report['client_configuration_consistency']
        by_peer = {row['peer']: row for row in cc['per_peer']}
        self.assertEqual(set(by_peer), {'apss', 'mpss', 'lpass', 'dsps', 'tz', 'spss'})
        apss = by_peer['apss']
        self.assertEqual(apss['server_fifo_ids_hex'], ['0x61703272', '0x72326170'])
        self.assertTrue(apss['runtime_binding_observed'])
        self.assertEqual(apss['client_side_classification'],
                         'structured_kernel_constants_plus_live_runtime_pair')
        self.assertEqual(apss['grade'], 'A_confirmed')
        tz = by_peer['tz']
        self.assertEqual(tz['server_fifo_ids_hex'], ['0x747a3272', '0x7232747a'])
        self.assertFalse(tz['runtime_binding_observed'])
        self.assertFalse(tz['ap_pair_ids_present_in_tz'])
        self.assertTrue(tz['tz_pair_in_200908_and_201203'])
        self.assertEqual(tz['client_side_classification'],
                         'structured_static_tz_config_without_runtime_binding')
        self.assertEqual(tz['grade'], 'B_static_consistent_not_runtime')
        for name, path in (('mpss', '/IMAGE/MODEM.B06'),
                           ('lpass', '/IMAGE/ADSP.B05'),
                           ('dsps', '/IMAGE/SLPI_V1.B04')):
            row = by_peer[name]
            self.assertEqual(row['client_side_classification'],
                             'structured_static_nonhlos_client_config_not_runtime_binding')
            self.assertIn(path, row['client_files'])
            self.assertFalse(row['runtime_binding_observed'])
            self.assertEqual(row['grade'], 'B_static_consistent_not_runtime')
        self.assertEqual(len(by_peer['dsps']['client_files']), 2)
        spss = by_peer['spss']
        self.assertEqual(spss['client_side_classification'],
                         'server_allocation_only_no_local_client_config')
        self.assertFalse(spss['runtime_binding_observed'])
        self.assertEqual(spss['grade'], 'C_server_allocation_only')
        self.assertFalse(cc['non_apss_runtime_binding_proven'])
        self.assertEqual([item['grade'] for item in cc['graded_conclusions']],
                         ['A_confirmed', 'B_static_consistent_not_runtime',
                          'C_server_allocation_only', 'D_unknown'])
        self.assertIn('MPSS, LPASS and DSPS', cc['headline'])
        self.assertIn('SPSS has server-side allocation only', cc['headline'])

    def test_same_service_does_not_prove_same_ring_and_gates_stay_closed(self):
        conclusion = self.report['channel_allocation_conclusion']
        self.assertFalse(conclusion['predecessor_handoff_proven'])
        self.assertFalse(conclusion['firmware_global_exclusion_proven'])
        self.assertIn('cannot distinguish', conclusion['same_service_vs_same_ring'])
        self.assertIn('Do not re-run memory-map/index snapshots', conclusion['conclusion'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['new_image'])
        self.assertIn('UEFI memory-map coverage snapshots',
                      self.report['next_experiment']['do_not_repeat'])
        ro = self.report['android_read_only_interface_assessment']
        self.assertFalse(ro['can_obtain_full_live_toc_with_supported_read_only_interfaces'])
        self.assertIn('No new device probe requested', ro['decision'])
        self.assertIn('would not identify who wrote', ro['if_full_live_toc_became_available'])

    def test_evidence_is_reproducible_from_reviewed_sources(self):
        external = ROOT.parent / 'img/a7-boot-handoff-20261228/boot-artifact-extraction.json'
        if not external.is_file():
            self.skipTest('external Windows evidence corpus is not present in this checkout')
        rebuilt = audit.build_report(ROOT, ROOT.parent)
        self.assertEqual(rebuilt, self.report)
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])


if __name__ == '__main__':
    unittest.main()
