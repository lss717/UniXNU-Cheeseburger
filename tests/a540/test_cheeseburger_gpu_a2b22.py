from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B22Tests(unittest.TestCase):
    def test_session_generation_and_binding_leases_are_enforced(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio(', 'writeMmio(',
                          'rpmRamBase', 'fastboot'):
            self.assertNotIn(forbidden, core)
        for token in ('class RpmTransportLease final : public RpmTransport',
                      'enum class RpmSessionRole',
                      'RpmSessionRole::W1Diagnostic', 'RpmSessionRole::Production',
                      'owner_generation_', 'binding_epoch_', 'bool bind(',
                      'bool bindProduction(', 'void unbind()',
                      'bool resetForNewOwner()', 'bool enableProduction(bool enabled)',
                      'bool leaseValid(', 'bool leaseSubmit(', 'leaseReceive(',
                      'dispatch_.reset()', 'sameLayout(', 'w1_selected_',
                      'if (has_io_) return false;',
                      'if (w1_selected_ || role_ == RpmSessionRole::W1Diagnostic) return false;',
                      'productionTransport()'):
            self.assertIn(token, core)

    def test_native_unbinds_before_map_release_on_all_session_paths(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        # A2b.23 replaced the shared static context with a scope-owned context
        # and the reusable RpmDiagnosticSessionScope template.
        self.assertEqual(native.count('w1RpmOwnerSession.bind('), 0)
        for token in ('class W1RpmSessionScope',
                      'rpmsession::RpmDiagnosticSessionScope<W1RpmRingIo>',
                      'const bool unbound = scope_.close();',
                      'W1RpmSessionScope sessionScope("poll", reg, irq, 0u, r);',
                      'W1RpmSessionScope sessionScope("request-poll", reg, irq, 0u, r);'):
            self.assertIn(token, native)
        for forbidden in ('enableProduction(', 'MxVoteManager',
                          'RpmSingleReaderChannel', 'SharedRpmOwner',
                          'static W1RpmRingIo w1RpmSessionIo',
                          'static rpmring::RpmRingOps w1RpmBindSession'):
            self.assertNotIn(forbidden, native)
        # Native has no raw bind; the scope template owns the IO context and
        # unbinds before its destructor returns to the caller's map lifetime.
        self.assertNotIn('w1RpmBindSession', native)

    def test_host_regression_covers_unbind_reentry_generation_and_w1_conflict(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_owner_session_core.cpp').read_text(
            encoding='utf-8')
        for token in ('RpmTransportLease before', 'session.unbind()',
                      '!before.valid()', 'RpmReceiveStatus::TransportError',
                      'session.bindProduction(', 'session.ownerGeneration()',
                      'session.bindingEpoch()', 'session.resetForNewOwner()',
                      'session.role() == RpmSessionRole::W1Diagnostic',
                      '!session.enableProduction(true)',
                      '!session.bind(fake.ops(), fake.layout)',
                      'PASS: GPU-A2b.22 RPM session lifetime and generation regressions'):
            self.assertIn(token, test)

    def test_design_records_baseline_and_main_merge_constraints(self):
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B22-OWNER-SESSION-LIFETIME.md').read_text(
            encoding='utf-8').split())
        for token in ('235d2084', 'w1` probes `1..36`', 'probe == 36',
                      'a2b14_guard_selected', '`<=34`', 'w1=35/36',
                      'retain the A2b14 mutual-exclusion guard exactly',
                      'local contribution', 'does not report the global aggregate',
                      'binding epoch', 'owner generation',
                      'IRQ write acceptance and remote peer ACK'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()