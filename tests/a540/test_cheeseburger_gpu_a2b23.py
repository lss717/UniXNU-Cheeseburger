from pathlib import Path
import json
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B23Tests(unittest.TestCase):
    def test_scope_template_owns_context_and_closes_explicitly(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h').read_text(
            encoding='utf-8')
        for token in ('template <typename IoContext>',
                      'class RpmDiagnosticSessionScope',
                      'IoContext io_;',
                      'bool close()',
                      'session_->unbind();',
                      '(void)close();',
                      'const IoContext &io() const'):
            self.assertIn(token, core)
        start = core.index('class RpmDiagnosticSessionScope')
        end = core.index('}  // namespace cheeseburger_rpm_owner_session', start)
        scope = core[start:end]
        self.assertLess(scope.index('bool close()'), scope.index('~RpmDiagnosticSessionScope()'))
        self.assertIn('if (!active_) return false;', scope)

    def test_native_uses_owned_contexts_and_never_overwrites_static_io(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for forbidden in ('static W1RpmRingIo w1RpmSessionIo',
                          'w1RpmBindSession(',
                          'static W1RpmRingIo',
                          'w1RpmOwnerSession.bind('):
            self.assertNotIn(forbidden, native)
        for token in ('class W1RpmSessionScope',
                      'W1RpmRingIo io_;',
                      'rpmsession::RpmDiagnosticSessionScope<W1RpmRingIo> scope_;',
                      'scope_.close()',
                      'CB-RG op=%s bind=%u unbind=%u gen=%u ep=%u'):
            self.assertIn(token, native)
        self.assertEqual(native.count('W1RpmSessionScope sessionScope('), 3)
        for token in ('W1RpmSessionScope sessionScope(op, reg, irq, 0u, r);',
                      'W1RpmSessionScope sessionScope("poll", reg, irq, 0u, r);',
                      'W1RpmSessionScope sessionScope("request-poll", reg, irq, 0u, r);'):
            self.assertIn(token, native)

    def test_tx_publication_and_local_marks_share_one_live_binding(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        start = native.index('static unsigned w1RpmTxAppend(')
        end = native.index('static void w1RpmOpenPoll(', start)
        helper = native[start:end]
        for token in ('W1RpmSessionScope sessionScope(op, reg, irq, 0u, r);',
                      'w1RpmOwnerSession.sendFrame(words, bytes)',
                      'w1RpmOwnerSession.markVersionRequestSent();',
                      'w1RpmOwnerSession.markLocalOpenSent();',
                      'tx.head_published', 'tx.irq_attempted', 'tx.irq_ok',
                      'CB-RP n=%u op=%s tx=%u pub=%u irqA=%u irqOk=%u mark=%u'):
            self.assertIn(token, helper)
        self.assertIn('w1RpmTxAppend(sample, "version", io.reg, irq,',
                      native)
        self.assertIn('w1RpmTxAppend(sample, "open", io.reg, irq, r,',
                      native)
        self.assertIn('w1RpmSendCorrelatedRequest(\n        sample, "request",', native)
        self.assertIn('w1RpmSendCorrelatedRequest(\n        sample, "vote",', native)
        self.assertEqual(native.count('w1RpmOwnerSession.markLocalOpenSent();'), 1)

    def test_w1_18_is_isolated_to_version_open_and_ring_irq(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for token in ('const bool rpmHandshakeOnly = probe == 18;',
                      'if (probe == 18 && sample >= 2) w1RpmOpen(sample);',
                      'if (probe >= 5 && !rpmHandshakeOnly)',
                      'if (!rpmHandshakeOnly) {',
                      'w1Load(sample);',
                      'if (probe >= 3 && probe != 13 && sample >= 2) w1Smem(sample, probe);',
                      'if (probe >= 5 && probe != 13 && sample >= 2) w1Restart(sample);'):
            self.assertIn(token, native)
        branch = native[native.index('const bool rpmHandshakeOnly = probe == 18;'):
                        native.index('thread_terminate(current_thread());',
                                     native.index('const bool rpmHandshakeOnly = probe == 18;'))]
        for forbidden in ('probe == 19', 'probe == 20', 'probe == 21', 'probe == 22',
                          'probe >= 23', 'probe == 13', 'w1MssMbaStart('):
            # These branches are guarded by their own probe values, not reached
            # when probe is 18; they remain for the other diagnostics.
            self.assertIn(forbidden, branch)
        self.assertIn('const bool rpmHandshakeOnly = probe == 18;', branch)
        self.assertIn('if (!rpmHandshakeOnly) {', branch)

    def test_host_regression_covers_native_boundary_and_cross_poll_handshake(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_owner_session_core.cpp').read_text(
            encoding='utf-8')
        for token in ('struct DiagnosticIo', 'makeDiagnosticOps',
                      'DiagnosticIo source_a{&ring_a}',
                      'DiagnosticIo source_b{&ring_b}',
                      'source_a.ring = &ring_b;',
                      'assert(!inner.ok());',
                      'assert(ring_b.read_calls == 0u && ring_b.write_calls == 0u &&',
                      'const RpmSessionPollResult stopped = session.pollOne();',
                      'assert(stopped.status == RpmSessionPollStatus::Stopped);',
                      'assert(!session.productionTransport().valid());',
                      'Cross-poll VERSION/OPEN handshake',
                      'assert(session.markLocalOpenSent());',
                      'assert(session.openReady());',
                      'assert(fake.raw(fake.layout.rx) == rx_tail_after);',
                      'PASS: GPU-A2b.23 diagnostic scope ownership and handshake regressions'):
            self.assertIn(token, test)

    def test_on_device_evidence_is_a_passed_handshake_without_side_paths(self):
        evidence = json.loads((ROOT / 'tools/a540/evidence/20g81-a2b23-on-device.json').read_text(
            encoding='utf-8'))
        self.assertEqual(evidence['result'], 'pass')
        self.assertTrue(evidence['hardware_tested'])
        self.assertEqual(evidence['image']['sha256'],
                         'ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6')
        a = evidence['a2b23']
        self.assertEqual([(x['op'], x['bind'], x['unbind'], x['gen'], x['ep'])
                          for x in a['scope_bind_pairs']],
                         [('version', 1, 1, 1, 2), ('poll', 1, 1, 1, 4),
                          ('open', 1, 1, 1, 6), ('poll', 1, 1, 1, 8)])
        self.assertEqual([(x['sample'], x['op'], x['tx'], x['pub'],
                           x['irq_attempted'], x['irq_ok'], x['mark'])
                          for x in a['tx_results']],
                         [(2, 'version', 3, 1, 1, 1, 1),
                          (3, 'open', 3, 1, 1, 1, 1)])
        for key in ('peer_version_ack_observed', 'peer_open_ack_observed',
                    'ready_sample4', 'bound_zero_at_done'):
            self.assertTrue(a[key], key)
        self.assertFalse(a['bad_nonzero'])
        self.assertTrue(all(a['unexpected_side_paths_absent'].values()))
        self.assertEqual(set(evidence['fault_counts'].values()), {0})
        self.assertEqual(evidence['stability']['heartbeat_missing'], [6, 687, 1383])
        self.assertEqual(evidence['capture']['usb_gap']['sequence'], 2773)
        self.assertEqual(evidence['capture']['usb_gap']['dropped_bytes'], 180)
        self.assertTrue(evidence['capture']['probe_frames_present'])

    def test_design_records_scope_side_effects_and_stop_conditions(self):
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B23-RPM-HANDSHAKE-PREP.md').read_text(
            encoding='utf-8').split())
        for token in ('static `W1RpmRingIo w1RpmSessionIo`',
                      'scope-owned', 'A2b.23 removes the static context',
                      'single `cheeseburger-input` `inputThread`',
                      'old common loop ran `w1Load', 'OSKextLoadKextWithIdentifier',
                      '0x778000', '0x17911008', 'VERSION_ACK', 'OPEN_ACK',
                      'queue-mutating experiment', 'CB-RG', 'CB-RP',
                      'peerVerAck', 'peerOpenAck', 'bound=0',
                      'Stop immediately', 'RAM-only'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()
