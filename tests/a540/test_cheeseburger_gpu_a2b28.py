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

    def test_rpm_peer_ids_but_not_direct_tz_fifo_ids(self):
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
        self.assertFalse(tz['direct_fifo_id_words_present'])
        self.assertFalse(tz['fifo_index_word_offsets_present'])
        self.assertIn('does not prove', tz['interpretation'])

        presence = scope['fifo_identifier_presence_by_candidate_image']
        self.assertGreater(presence['rpm']['tx_fifo_id'], 0)
        self.assertEqual(presence['xbl']['tx_fifo_id'], 0)
        self.assertEqual(presence['abl']['tx_fifo_id'], 0)
        self.assertEqual(presence['tz']['tx_fifo_id'], 0)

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

    def test_evidence_is_reproducible_from_reviewed_sources(self):
        external = ROOT.parent / 'img/a7-boot-handoff-20261228/boot-artifact-extraction.json'
        if not external.is_file():
            self.skipTest('external Windows evidence corpus is not present in this checkout')
        rebuilt = audit.build_report(ROOT, ROOT.parent)
        self.assertEqual(rebuilt, self.report)
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])


if __name__ == '__main__':
    unittest.main()
