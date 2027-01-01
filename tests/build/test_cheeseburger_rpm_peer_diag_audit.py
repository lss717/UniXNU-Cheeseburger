from pathlib import Path
import copy
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_rpm_peer_diag_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/rpm-trace-probe/rpm-peer-diagnostics-audit-20261230.json'


class CheeseburgerRpmPeerDiagAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_q10_lineage_kernel_surface_and_config(self):
        for tree in ('q10', 'lineage'):
            for rel, checks in self.report['source_token_checks'][tree].items():
                self.assertTrue(all(checks.values()), f'{tree} {rel}: {checks}')
        cfg = self.report['config']
        self.assertEqual(cfg['raw_sha256'],
                         '683da4a4831c24adea797ae51cb831676b24e70c3ddf4ffc6c50aa38d9854dce')
        self.assertEqual(cfg['gzip_sha256'],
                         '639ced4a667f5e0eb6c8dcf6580fe50e76422f5501025b93f64c3bbf62c9ac6a')
        self.assertTrue(cfg['raw_matches_ops_200908_boot_candidate'])
        self.assertTrue(cfg['raw_matches_ota_201203_boot_reference'])
        for flag in ('CONFIG_MSM_RPM_SMD', 'CONFIG_MSM_RPM_LOG',
                     'CONFIG_MSM_RPM_STATS_LOG', 'CONFIG_MSM_RPM_RBCPR_STATS_V2_LOG',
                     'CONFIG_DEBUG_FS'):
            self.assertEqual(cfg['flags'][flag], 'y')

    def test_pvt1_dtb_exposes_rpm_diagnostic_nodes(self):
        dtb = self.report['dtb']
        nodes = dtb['nodes']
        self.assertEqual(dtb['sha256'],
                         '29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1')
        log = nodes['qcom,rpm-log@200000']
        self.assertEqual(log['regs'], [[0x200000, 0x4000], [0x290018, 4]])
        self.assertEqual(log['qcom,rpm-addr-phys'], [0x200000])
        self.assertEqual(log['qcom,offset-version'], [4])
        self.assertEqual(log['qcom,offset-page-buffer-addr'], [36])
        self.assertEqual(log['qcom,offset-log-len'], [40])
        self.assertEqual(log['qcom,offset-log-len-mask'], [44])
        self.assertEqual(log['qcom,offset-page-indices'], [56])
        master = nodes['qcom,rpm-master-stats@778150']
        self.assertEqual(master['regs'], [[0x778150, 0x5000]])
        self.assertEqual(master['qcom,masters'],
                         ['APSS', 'MPSS', 'ADSP', 'SLPI', 'TZ', 'SPSS'])
        self.assertEqual(master['qcom,master-stats-version'], [2])
        self.assertEqual(master['qcom,master-offset'], [0x1000])
        self.assertIn('qcom,rpm-stats@200000', nodes)
        self.assertIn('qcom,rpm-rail-stats@200000', nodes)
        self.assertIn('qcom,system-stats', nodes)
        self.assertFalse(dtb['rpmrbcpr_node_present'])

    def test_rpm_log_is_read_only_but_not_a_decoded_reset_or_link_event_log(self):
        surfaces = {item['name']: item for item in self.report['surfaces']}
        log = surfaces['rpm_log']
        self.assertTrue(log['config_enabled'])
        self.assertTrue(log['dtb_node_present'])
        self.assertTrue(log['read_only'])
        self.assertTrue(log['no_write_fops_or_mmio_writes'])
        self.assertTrue(log['raw_hex_output'])
        self.assertFalse(log['documented_decoder_in_tree'])
        self.assertFalse(log['peer_boot_tags_added_by_driver'])
        assessment = self.report['rpm_firmware_log_assessment']
        self.assertTrue(assessment['surface_present_in_source'])
        self.assertFalse(assessment['decoded_event_schema_available'])
        self.assertFalse(assessment['can_change_authorization_decision'])
        self.assertFalse(assessment['same_boot_handoff'])
        self.assertEqual(assessment['peer_boot_fields_visible_to_driver'], [])
        self.assertIn('raw hexadecimal', ' '.join(assessment['limits']))

    def test_master_and_sleep_stats_are_not_reset_or_handoff_proof(self):
        surfaces = {item['name']: item for item in self.report['surfaces']}
        master = surfaces['rpm_master_stats']
        for field in ('numshutdowns', 'shutdown_req', 'wakeup_ind',
                      'bringup_req', 'bringup_ack', 'wakeup_reason',
                      'last_sleep_transition_duration', 'active_cores'):
            self.assertIn(field, master['fields'])
        self.assertFalse(master['can_prove_apss_reset'])
        self.assertFalse(master['can_prove_glink_link_down_or_renegotiation'])
        assessment = self.report['rpm_master_stats_assessment']
        self.assertTrue(assessment['statistics_not_event_stream'])
        self.assertFalse(assessment['can_prove_apss_reset'])
        self.assertFalse(assessment['can_prove_glink_link_down_or_renegotiation'])
        self.assertIn('not a sequenced event log', assessment['why_insufficient'])
        for name in ('rpm_stats', 'system_stats', 'rpm_rail_stats', 'rpm_rbcpr'):
            self.assertTrue(surfaces[name]['statistics_not_event_stream'])
        send = surfaces['rpm_send_msg_message']
        self.assertFalse(send['read_only'])
        self.assertFalse(send['safe_for_this_audit'])

    def test_historical_probe_and_saved_debugfs_do_not_upgrade_current_evidence(self):
        hist = self.report['historical_ramoops']
        self.assertIn('4.4.153-blu_spark-CUSTOM', hist['kernel_lines'][0]['text'])
        self.assertEqual(hist['msm_rpm_log_probe_ok_lines'][0]['line'], 617)
        self.assertIn('msm_rpm_log_probe: OK',
                      hist['msm_rpm_log_probe_ok_lines'][0]['text'])
        self.assertFalse(hist['same_boot_as_current'])
        saved = self.report['saved_debugfs_evidence']
        self.assertFalse(saved['contains_rpm_log'])
        self.assertFalse(saved['contains_rpm_master_stats'])
        self.assertFalse(saved['contains_rpm_stats'])

    def test_decision_stops_at_field_boundary_and_records_native_gap(self):
        decision = self.report['decision']
        self.assertEqual(decision['peer_rpm_diagnostic_branch_status'],
                         'stop_at_field_boundary')
        self.assertFalse(decision['minimal_optional_surface_check'][
            'recommended_for_authorization'])
        self.assertEqual(decision['minimal_optional_surface_check']['path'],
                         '/sys/kernel/debug/rpm_log')
        self.assertIn('raw hex', decision['minimal_optional_surface_check'][
            'stop_conditions'][2])
        self.assertIn('same-boot', decision[
            'next_minimum_evidence_that_can_change_decision'])
        gap = self.report['native_integration_gap']
        self.assertTrue(gap['gap_detected'])
        self.assertGreater(gap['native_owner_session_sendFrame_count'], 0)
        self.assertEqual(gap['native_shared_submit_count'], 0)
        self.assertGreater(gap['native_shared_bind_handshake_count'], 0)
        self.assertTrue(gap['shared_entry_submit_requires_resource_submit'])
        self.assertIn('W1Diagnostic policy/role', gap['unfinished_engineering_item'])
        gates = self.report['gates']
        self.assertFalse(gates['predecessor_handoff_proven'])
        self.assertFalse(gates['firmware_global_exclusion_proven'])
        self.assertTrue(gates['r3_paused'])
        self.assertFalse(gates['production_enabled'])

    def test_evidence_is_reproducible_when_external_corpus_is_present(self):
        external = ROOT.parent / 'img/OnePlusOSS-kernel-Q10-21038043'
        if not external.is_dir():
            self.skipTest('external Windows evidence corpus is not present in this checkout')
        rebuilt = copy.deepcopy(audit.build_report(ROOT, ROOT.parent))
        # R2.88 adds a friend-only cold-handshake admission path to this header
        # after the R2.22 historical report was captured.  Keep the historical
        # report immutable, ignore only that one expected source-inventory hash,
        # and still compare every substantive audit field.
        # R2.95 also adds the independent default-off USB diagnostic reader
        # call to NativeCheeseburgerInput.cpp.  Keep the historical report
        # immutable and ignore only those expected source-inventory hashes.
        for rel in (audit.SHARED_REL, audit.NATIVE_REL):
            key = rel.as_posix()
            self.assertIn(key, rebuilt['repo_inputs'])
            rebuilt['repo_inputs'][key] = self.report['repo_inputs'][key]
        self.assertEqual(rebuilt, self.report)


if __name__ == '__main__':
    unittest.main()