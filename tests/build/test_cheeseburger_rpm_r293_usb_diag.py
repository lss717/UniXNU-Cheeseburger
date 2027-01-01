from pathlib import Path
import importlib.util
import json
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/cheeseburger_rpm_r293_usb_diag.py'
SPEC = importlib.util.spec_from_file_location('r295_usb_diag', SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def real_record_inputs():
    pre = MOD._observed_phase_defaults(post=False)
    post = MOD._observed_phase_defaults(post=True, map_valid=True)
    callback = MOD._callback_defaults(returned=True)
    return pre, post, callback


def runtime_source_mask():
    return (MOD.SOURCE_UEFI_PRE_MAP | MOD.SOURCE_UEFI_POST_EBS |
            MOD.SOURCE_REBS_NONCE_LINK | MOD.SOURCE_STATIC_AUDIT |
            MOD.SOURCE_DXE_CALLBACK_BOUNDARY)


class RpmR295UsbDiagTests(unittest.TestCase):
    def test_header_constants_match_wire_layout(self):
        self.assertEqual(MOD.MAGIC, 0x44425355)
        self.assertEqual(MOD.VERSION, 2)
        self.assertEqual(MOD.SIZE, 640)
        self.assertEqual(MOD.PHASE_OFFSETS, (0x40, 0x100))
        self.assertEqual(MOD.CALLBACK_OFFSET, 0x1c0)
        self.assertEqual(MOD.TRAILER_OFFSET, 0x240)
        self.assertEqual(MOD.CRC_OFFSET, 0x27c)

    def test_default_disabled_produces_no_record(self):
        result = MOD.build_record(enabled=False)
        self.assertEqual(result['status'], 'disabled')
        self.assertIsNone(result['record'])
        self.assertFalse(result['hardware_evidence_ready'])

    def test_host_replay_is_diagnostic_only_and_never_handoff(self):
        replay = MOD.host_replay()
        raw = bytes.fromhex(replay['record']['hex'])
        self.assertEqual(len(raw), 640)
        parsed = MOD.parse_record(raw)
        self.assertEqual(parsed['issues'], [])
        self.assertEqual(parsed['handoff_record_valid'], 0)
        self.assertEqual(parsed['handoff_kind'], MOD.HANDOFF_DIAGNOSTIC_ONLY)
        assess = replay['assessment']
        self.assertTrue(assess['format_valid'])
        self.assertTrue(assess['simulation_only'])
        self.assertFalse(assess['hardware_observation_record_valid'])
        self.assertFalse(assess['handshake_admission_allowed'])
        self.assertFalse(assess['r3_authorized'])
        self.assertTrue(assess['observations']['callback_entered'])
        self.assertTrue(assess['observations']['callback_returned'])
        self.assertNotEqual(assess['observations']['event_changed_mask'], 0)

    def test_declared_runtime_record_is_structured_but_not_handshake(self):
        pre, post, callback = real_record_inputs()
        built = MOD.build_record(pre_map=pre, post_ebs=post, callback=callback,
                                 boot_nonce=0x0123456789ABCDEF,
                                 source_mask=runtime_source_mask(),
                                 writer_mask=MOD.ALLOWED_STATIC_WRITER_MASK,
                                 enabled=True)
        self.assertEqual(built['status'], 'host_record_ready')
        parsed = MOD.parse_record(bytes.fromhex(built['record']['hex']))
        self.assertEqual(parsed['issues'], [])
        assess = MOD.assess_record(parsed)
        self.assertTrue(assess['declared_runtime_source'])
        self.assertTrue(assess['hardware_observation_record_valid'])
        self.assertFalse(assess['handoff_record_valid'])
        self.assertFalse(assess['handshake_admission_allowed'])
        self.assertFalse(assess['remote_cleanup_proven'])
        self.assertFalse(assess['global_exclusion_proven'])
        self.assertFalse(assess['r3_authorized'])

    def test_handoff_abi_fields_are_rejected_and_crc_tamper_detected(self):
        pre, post, callback = real_record_inputs()
        blocked = MOD.build_record(pre_map=pre, post_ebs=post, callback=callback,
                                   boot_nonce=1, enabled=True,
                                   source_mask=runtime_source_mask(),
                                   handoff_record_valid=True)
        self.assertEqual(blocked['status'], 'blocked')
        self.assertIn('handoff_record_forbidden_for_usb_diag', blocked['blockers'])

        observed_request = MOD.build_record(
            pre_map=pre, post_ebs=post, callback=callback, boot_nonce=1,
            enabled=True, source_mask=runtime_source_mask(),
            writer_mask=MOD.WRITER_USB_RPM_REQUEST_OBSERVED)
        self.assertEqual(observed_request['status'], 'blocked')
        self.assertIn('writer_mask_observed_request_without_evidence',
                      observed_request['blockers'])

        built = MOD.build_record(pre_map=pre, post_ebs=post, callback=callback,
                                 boot_nonce=1, enabled=True,
                                 source_mask=runtime_source_mask())
        raw = bytearray.fromhex(built['record']['hex'])
        raw[10] ^= 1
        parsed = MOD.parse_record(bytes(raw))
        self.assertIn('crc', parsed['issues'])
        self.assertFalse(MOD.assess_record(parsed)['format_valid'])

    def test_callback_and_phase_missing_conditions_are_explicit(self):
        pre, post, callback = real_record_inputs()
        post_missing = dict(post, state=MOD.STATE_UNOBSERVABLE,
                            failure=MOD.FAIL_MAP_NO_LONGER_COVERS)
        cb_missing = dict(callback, state=MOD.CALLBACK_ENTERED,
                          enter_count=1, return_count=0,
                          event_after=[0, 0, 0, 0])
        built = MOD.build_record(pre_map=pre, post_ebs=post_missing,
                                 callback=cb_missing, boot_nonce=1,
                                 enabled=True, source_mask=runtime_source_mask())
        parsed = MOD.parse_record(bytes.fromhex(built['record']['hex']))
        assess = MOD.assess_record(parsed)
        self.assertFalse(assess['hardware_observation_record_valid'])
        self.assertIn('post_ebs_not_observed', assess['blockers'])
        self.assertIn('dxe_callback_not_observed_complete', assess['blockers'])
        self.assertFalse(assess['observations']['callback_returned'])

        wrong_sha = MOD.build_record(
            pre_map=pre, post_ebs=post, callback=callback, boot_nonce=1,
            enabled=True, source_mask=runtime_source_mask(), usb_sha256='00' * 32)
        assessment = MOD.assess_record(MOD.parse_record(bytes.fromhex(wrong_sha['record']['hex'])))
        self.assertIn('usb_image_identity_mismatch', assessment['blockers'])

        changed_base = dict(post, image_base=post['image_base'] + 0x1000)
        changed = MOD.build_record(
            pre_map=pre, post_ebs=changed_base, callback=callback, boot_nonce=1,
            enabled=True, source_mask=runtime_source_mask())
        assessment = MOD.assess_record(MOD.parse_record(bytes.fromhex(changed['record']['hex'])))
        self.assertIn('image_instance_changed_between_phases', assessment['blockers'])

    def test_console_chunk_reassembly_uses_240_byte_line_window(self):
        replay = MOD.host_replay()
        raw = bytes.fromhex(replay['record']['hex'])
        messages = []
        for off in range(0, 640, 96):
            length = min(96, 640 - off)
            messages.append(f'CB-USBD chunk off={off} len={length} hex={raw[off:off+length].hex()}')
        self.assertEqual(len(messages), 7)
        self.assertTrue(all(len(message) <= 240 for message in messages))
        lines = [f't=12345678901 {message}' for message in messages]
        parsed = MOD.parse_cb_lines('\n'.join(lines))
        self.assertTrue(parsed['complete'])
        self.assertEqual(parsed['bytes'], 640)
        self.assertEqual(parsed['record'], raw)
        self.assertFalse(parsed['assessment']['hardware_observation_record_valid'])

        # 160-byte chunks exceed the real 240-character IOLog line and must not
        # be accepted as complete after the console truncates them.
        truncated = []
        for off in (0, 160, 320, 480):
            message = f'CB-USBD chunk off={off} len=160 hex={raw[off:off+160].hex()}'
            truncated.append(f't=12345678901 {message[:240]}')
        bad = MOD.parse_cb_lines('\n'.join(truncated))
        self.assertFalse(bad['complete'])
        self.assertEqual(bad['bytes'], 0)

        # Real console output can place a standalone tx=<digits> record inside
        # a CB-USBD summary/chunk.  Only that exact external record may be
        # stripped; the 640-byte record and CRC remain fully validated.
        interleaved = []
        for index, message in enumerate(messages):
            if index == 2:
                cut = 40
                message = message[:cut] + 'tx=1110842410\n' + message[cut:]
            interleaved.append(f't=12345678901 {message}')
        recovered = MOD.parse_cb_lines('\n'.join(interleaved))
        self.assertTrue(recovered['complete'])
        self.assertEqual(recovered['record'], raw)
        self.assertFalse(recovered['assessment']['hardware_observation_record_valid'])

        garbage = list(lines)
        garbage[-1] = garbage[-1][:30] + 'tx=nothex' + garbage[-1][30:]
        rejected = MOD.parse_cb_lines('\n'.join(garbage))
        self.assertFalse(rejected['complete'])

    def test_capacity_gate_uses_build_evidence_not_inner_residual_8_bytes(self):
        with tempfile.TemporaryDirectory(prefix='r295-audit-') as td:
            root = Path(td)
            fv = root / 'FVMAIN.Fv.txt'
            fv.write_text('EFI_FV_TOTAL_SIZE = 0x665540\nEFI_FV_TAKEN_SIZE = 0x665538\n',
                          encoding='utf-8')
            build_log = root / 'off-build.log'
            build_log.write_text(
                'FVMAIN [99%Full] 6714696 (0x667548) total, 6714688 (0x667540) used, 8 (0x8) free\n'
                'FVMAIN_COMPACT [20%Full] 6258688 (0x5f8000) total, 1304208 (0x13e690) used, 4954480 (0x4b9970) free\n',
                encoding='utf-8')
            build_audit = root / 'build-audit.json'
            build_audit.write_text(json.dumps({
                'module_count': 81,
                'module_order_equal': True,
                'only_expected_pe_changed': True,
                'inner_fv_growth_bytes': 8192,
                'outer_fd_bytes_same': True,
            }), encoding='utf-8')
            report = MOD.audit_current(ROOT, fvmain_txt=fv, build_log=build_log,
                                       build_audit_json=build_audit)
            self.assertTrue(report['source_wired'])
            self.assertTrue(report['board_has_slot'])
            self.assertEqual(report['fvmain']['bytes'], 8)
            self.assertTrue(report['build_verified'])
            self.assertTrue(report['package_ready_for_build'], report['package_blockers'])
            self.assertFalse(report['hardware_handoff_admission'])
            self.assertFalse(report['r3_authorized'])

    def test_current_tree_without_build_evidence_remains_unknown_not_capacity_false(self):
        actual = MOD.audit_current(ROOT)
        self.assertTrue(actual['source_wired'])
        self.assertTrue(actual['board_has_slot'])
        self.assertFalse(actual['package_ready_for_build'])
        self.assertIn('isolated_build_verification_missing', actual['package_blockers'])
        self.assertNotIn('fvmain_headroom_insufficient_for_new_producer', actual['package_blockers'])


if __name__ == '__main__':
    unittest.main()
