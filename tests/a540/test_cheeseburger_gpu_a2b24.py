from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


class CheeseburgerGpuA2B24Tests(unittest.TestCase):
    def test_session_has_generation_blockers_and_handshake_only_role(self):
        core = (INPUT / 'CheeseburgerRpmOwnerSessionCore.h').read_text(encoding='utf-8')
        for token in ('ProductionHandshake', 'RpmGenerationBlocker',
                      'enableProductionHandshakeOnly(',
                      'resourceSubmitEnabled()',
                      'productionTransport()',
                      'generationBlocker(bool include_w1_role)',
                      'RpmGenerationBlocker::UnresolvedRequest',
                      'RpmGenerationBlocker::QueueNonEmpty',
                      'RpmGenerationBlocker::QueueInvalid',
                      'RpmGenerationBlocker::PublishUnknown',
                      'RpmGenerationBlocker::ReassemblyActive',
                      'queue_snapshot_present_', 'queue_snapshot_empty_',
                      'handshakeControlFrameAllowed(',
                      'clearGenerationProtocol()',
                      'return setProductionMode(enabled, false);',
                      'lastTransitionBlocker()'):
            self.assertIn(token, core)
        # The reset is reached only after generationBlocker returns None.
        start = core.index('bool resetForNewOwner()')
        end = core.index('bool productionEnabled()', start)
        reset = core[start:end]
        self.assertLess(reset.index('generationBlocker(false)'),
                        reset.index('clearGenerationProtocol()'))
        self.assertIn('if (blocker != RpmGenerationBlocker::None)', reset)
        # Handshake-only production must not expose a resource transport.
        start = core.index('RpmTransportLease productionTransport()')
        end = core.index('bool leaseValid(', start)
        transport = core[start:end]
        self.assertIn('if (!resourceSubmitEnabled()', transport)

    def test_handshake_allowlist_and_inbound_guard_are_below_callers(self):
        core = (INPUT / 'CheeseburgerRpmOwnerSessionCore.h').read_text(encoding='utf-8')
        start = core.index('static bool handshakeControlFrameAllowed(')
        end = core.index('bool setProductionMode(', start)
        allow = core[start:end]
        for token in ('bytes == 8u', 'bytes == 24u', 'cmd == 0u',
                      'cmd == 4u', 'version != 0u', 'words[1] == 13u',
                      '0x5f6d7072u', '0x75716572u', '0x73747365u'):
            self.assertIn(token, allow)
        self.assertIn('role_ == RpmSessionRole::ProductionHandshake', core)
        self.assertIn('result.reason = RpmTxReason::InvalidArgument;', core)
        self.assertIn('RpmSessionPollStatus::Rejected', core)
        # The dispatch core must not accept ACKs before this generation's
        # corresponding local request/open was marked sent.
        dispatch = (INPUT / 'CheeseburgerRpmOwnerDispatchCore.h').read_text(encoding='utf-8')
        for token in ('if (!version_request_sent_)',
                      'if (!local_open_sent_)',
                      'RpmOwnerDispatchAction::Rejected'):
            self.assertIn(token, dispatch)

    def test_native_a2b24_gate_is_default_off_and_zero_mmio(self):
        native = (INPUT / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        gate_core = (INPUT / 'CheeseburgerGpuA2B24Core.h').read_text(encoding='utf-8')
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio',
                          'writeMmio', 'rpmRamBase', 'fastboot'):
            self.assertNotIn(forbidden, gate_core)
        for token in ('GateDecision::Disabled', 'GateDecision::W1Missing',
                      'GateDecision::W1NonZero', 'GateDecision::ProbeConflict',
                      'GateDecision::LocalOwnerUnproven',
                      'GateDecision::PredecessorUnproven',
                      'GateDecision::MappingLifecycleUnproven',
                      'GateDecision::GlobalAccessUnproven', 'GateDecision::Run'):
            self.assertIn(token, gate_core)
        self.assertIn('#include "CheeseburgerGpuA2B24Core.h"', native)
        for token in ('evaluateA2b24Gate();',
                      'gA2b24ProbePresent = true;',
                      '"cb-gpu-a2b24"',
                      'PE_parse_boot_argn("w1", &w1',
                      'constexpr bool kFirmwareGlobalExclusionProven = false;',
                      'constexpr bool kXnuSingleOwnerClaimReady = true;',
                      'CB-GA2B24 gate=%s', 'CB-GA2B24 stage=done result=skip',
                      'if (!gA2b24ProbePresent && !gA2b26ProbePresent && !gA2b30ProbePresent)',
                      'const bool a2b14_guard_selected = gA2b24ProbePresent ||',
                      'w1=%u'):
            self.assertIn(token, native)
        start = native.index('static cheeseburger_gpu_a2b24::GateResult evaluateA2b24Gate()')
        end = native.index('class NativeCheeseburgerInput', start)
        gate = native[start:end]
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio',
                          'writeMmio', 'rpmRamBase', 'w1RpmOpen('):
            self.assertNotIn(forbidden, gate)
        # Known sibling probes are all rejected by presence.
        for name in ('cb-gpu-a1', 'cb-gpu-a2a', 'cb-gpu-a2a1', 'cb-gpu-a2a2',
                     'cb-gpu-a2a3', 'cb-gpu-a2b', 'cb-gpu-a2b3',
                     'cb-gpu-a2b4', 'cb-gpu-a2b7', 'cb-gpu-a2b14', 'cb-gpu-a2b26', 'cb-gpu-a2b30'):
            self.assertIn('"' + name + '"', gate)

    def test_host_regression_covers_handoff_faults_and_handshake_only(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_owner_session_core.cpp').read_text(
            encoding='utf-8')
        for token in ('RpmGenerationBlocker::UnresolvedRequest',
                      'RpmGenerationBlocker::QueueNonEmpty',
                      'RpmGenerationBlocker::ReplyPending',
                      'RpmGenerationBlocker::ReassemblyActive',
                      'RpmGenerationBlocker::PublishUnknown',
                      'Temporary remap of the same owner generation',
                      'stale_ack', 'stale[2]',
                      'enableProductionHandshakeOnly(true)',
                      'ProductionHandshake',
                      'assert(!session.productionTransport().valid());',
                      'buildMxRequest(3u, MxSet::Active, MxKey::Level, 128u, request)',
                      'assert(fake.write_calls == writes);',
                      'A data/reply frame cannot enter the handshake-only receive path',
                      'evaluateGate(local_unproven)',
                      'evaluateGate(global_unproven)',
                      'PASS: GPU-A2b.24 generation handoff and handshake-only regressions'):
            self.assertIn(token, test)

    def test_design_and_build_wiring(self):
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B24-GENERATION-AND-HANDSHAKE-GATE.md').read_text(
            encoding='utf-8').split())
        for token in ('temporary remap', 'true generation change',
                      'queue non-empty', 'publish_unknown', 'ReplyPending',
                      'ReassemblyActive', 'productionTransport()',
                      'handshakeControlFrameAllowed', 'w1=0',
                      'global-access-unproven', 'reads=0 writes=0',
                      'd33894d1', 'sample 4', 'rxTail=48/48',
                      'No new on-device admission'):
            self.assertIn(token, doc)
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerGpuA2B24Core.h"', components)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerGpuA2B24Core.h'", build_test)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_owner_session_core', 'CheeseburgerRpmOwnerSessionCore.h')",
                      build)


if __name__ == '__main__':
    unittest.main()
