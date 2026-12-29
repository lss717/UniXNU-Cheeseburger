from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


class CheeseburgerGpuA2B25Tests(unittest.TestCase):
    def test_local_owner_claim_and_runner_are_real_code(self):
        session = (INPUT / 'CheeseburgerRpmOwnerSessionCore.h').read_text(encoding='utf-8')
        dispatch = (INPUT / 'CheeseburgerRpmOwnerDispatchCore.h').read_text(encoding='utf-8')
        runner = (INPUT / 'CheeseburgerGpuA2B24Core.h').read_text(encoding='utf-8')
        for token in ('bool claimExclusiveAccess()', 'bool releaseExclusiveAccess()',
                      'bool exclusiveAccessClaimed()', 'accessClaimAttempts()',
                      'accessClaimConflicts()', 'bool versioned() const',
                      'bool remoteOpen() const', 'bool localOpenSent() const',
                      'bool ownOpenAcknowledged() const'):
            self.assertIn(token, session)
        for token in ('bool versioned() const', 'bool remoteOpen() const',
                      'bool localOpenSent() const', 'bool ownOpenAcknowledged() const'):
            self.assertIn(token, dispatch)
        start = runner.index('class RpmHandshakeOnlyRunner')
        end = runner.index('}  // namespace cheeseburger_gpu_a2b24', start)
        body = runner[start:end]
        for token in ('session_.claimExclusiveAccess()',
                      'session_.releaseExclusiveAccess()',
                      'session_.enableProductionHandshakeOnly(true)',
                      'session_.enableProductionHandshakeOnly(false)',
                      'session_.bindProduction(ops_, layout_)',
                      'HandshakeStage::DirtyQueue',
                      'HandshakeStage::TimedOut',
                      'HandshakeStage::Rejected',
                      'HandshakeStage::OwnerBusy',
                      'buildRpmVersionRequest',
                      'buildRpmLocalOpenRequest',
                      'port_.close'):
            self.assertIn(token, body)
        for forbidden in ('MxVoteManager', 'MxBaselineSource', 'buildMxRequest',
                          'productionTransport()', 'receiveReply('):
            self.assertNotIn(forbidden, body)

    def test_gate_separates_handshake_evidence_from_vote_baseline(self):
        gate = (INPUT / 'CheeseburgerGpuA2B24Core.h').read_text(encoding='utf-8')
        for token in ('xnu_single_owner_claim_ready',
                      'predecessor_handoff_proven',
                      'mapping_irq_lifetime_proven',
                      'firmware_global_exclusion_proven',
                      'GateDecision::LocalOwnerUnproven',
                      'GateDecision::PredecessorUnproven',
                      'GateDecision::MappingLifecycleUnproven',
                      'GateDecision::GlobalAccessUnproven'):
            self.assertIn(token, gate)
        for forbidden in ('MxVoteManager', 'MxBaselineSource', 'buildMxRequest',
                          'productionTransport()'):
            self.assertNotIn(forbidden, gate)
        native = (INPUT / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        for token in ('constexpr bool kXnuSingleOwnerClaimReady = true;',
                      'constexpr bool kPredecessorHandoffProven = false;',
                      'constexpr bool kMappingIrqLifetimeProven = true;',
                      'constexpr bool kFirmwareGlobalExclusionProven = false;',
                      'kXnuSingleOwnerClaimReady, kPredecessorHandoffProven',
                      'if (gA2b24GateResult.decision ==',
                      'w1RpmA2b24HandshakeOnce();',
                      'rpmsharedport::RpmProductionHandshakeRunner runner(',
                      'w1RpmA2b24PortOpen',
                      'w1RpmA2b24PortClose'):
            self.assertIn(token, native)
        self.assertNotIn('runtime-binding-unavailable', native)
        start = native.index('static cheeseburger_gpu_a2b24::GateResult evaluateA2b24Gate()')
        end = native.index('class NativeCheeseburgerInput', start)
        gate_fn = native[start:end]
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio',
                          'writeMmio', 'rpmRamBase', 'w1RpmOpen('):
            self.assertNotIn(forbidden, gate_fn)

    def test_native_ring_access_entries_claim_the_one_owner(self):
        import re
        native = (INPUT / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')

        def function_body(name):
            m = re.search(r'static\s+(?:void|bool|unsigned|rpmring::RpmRingOps)\s+' +
                          re.escape(name) + r'\s*\([^)]*\)\s*\{', native)
            self.assertIsNotNone(m, name)
            start = m.end()
            depth = 1
            i = start
            while i < len(native) and depth:
                if native[i] == '{':
                    depth += 1
                elif native[i] == '}':
                    depth -= 1
                i += 1
            return native[start:i - 1]

        for name in ('w1RpmDirectory', 'w1RpmVersion', 'w1RpmOpen',
                     'w1RpmRequest', 'w1RpmVote', 'w1MssClockEnable',
                     'w1MssProxyClockVotes', 'w1MutexTest'):
            body = function_body(name)
            self.assertIn('W1RpmAccessScope access(', body, name)
        self.assertEqual(native.count('static rpmsession::RpmOwnerSessionCore w1RpmOwnerSession;'),
                         1)
        self.assertIn('rpmsharedport::RpmProductionHandshakeRunner runner(\n        gRpmSharedEntry, state.port, 5000000ull)',
                      native)
        self.assertIn('static unsigned w1RpmSendFrame(', native)
        self.assertIn('0x17911008', native)
        self.assertIn('0x778000 + 0x7000 - 256', native)
        for token in ('w1RpmA2b24PortOpen', 'w1RpmA2b24HandshakeOnce'):
            self.assertIn(token, native)

    def test_host_regression_replays_gate_timing_and_failure_edges(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_owner_session_core.cpp').read_text(
            encoding='utf-8')
        for token in ('evaluateGate(gate_inputs)',
                      'RpmHandshakeOnlyRunner runner(',
                      'HandshakeStage::VersionSent',
                      'HandshakeStage::OpenSent',
                      'HandshakeStage::Ready',
                      'HandshakeStage::OwnerBusy',
                      'HandshakeStage::DirtyQueue',
                      'HandshakeStage::TimedOut',
                      'HandshakeStage::Rejected',
                      'session.claimExclusiveAccess()',
                      'session.accessClaimConflicts()',
                      'session.releaseExclusiveAccess()',
                      'consumeTx(fixture.fake)',
                      'buildRpmVersionRequest(peer_version)',
                      'buildRpmVersionAck(peer_version_ack)',
                      'openFrame(3u, "rpm_requests", 13u)',
                      'openFrame(4u, "glink_ssr", 10u)',
                      'buildRpmOpenAck(1u, open_ack)',
                      'fixture.close_calls == 1u',
                      'PASS: GPU-A2b.25 end-to-end handshake scheduler regressions'):
            self.assertIn(token, test)

    def test_document_records_audit_boundary_and_earliest_handoff_sources(self):
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B25-HANDSHAKE-SCHEDULER-AND-RING-OWNER.md').read_text(
            encoding='utf-8').replace('`', '').split())
        for token in ('21163646', 'w1RpmSendFrame', 'w1RpmTxAppend',
                      '0x778000 + 0x7000 - 256', '0x17911008',
                      'W1RpmAccessScope', 'w1MutexTest', 'same w1RpmOwnerSession',
                      'not global', 'XNU-internal', 'predecessor',
                      'Active/Sleep', 'does not block', 'VersionAck',
                      'OpenAck', 'DirtyQueue', 'TimedOut',
                      'Earliest handoff evidence', 'bootloader/TrustZone',
                      'no new image'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()
