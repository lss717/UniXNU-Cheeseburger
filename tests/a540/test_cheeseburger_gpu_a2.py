"""Checks for the zero-write GPU-A2a CX GDSC boundary and future state machine."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


class CheeseburgerGpuA2ATests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')

    def test_default_off_debug_only_and_probe_conflicts(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2Core.h', 'CheeseburgerGpuA2.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2', component['runtime_identifiers'])

        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        self.assertNotIn('cb-gpu-a2a=1', board['payload']['kernel_args'])
        self.assertNotIn('w1=', ' '.join(board['payload']['kernel_args']))

        self.assertIn('"cb-gpu-a2a"', self.adapter)
        self.assertIn('if (!requested_present || requested != 1U) return;', self.adapter)
        self.assertIn('"w1"', self.adapter)
        self.assertIn('"cb-gpu-a1"', self.adapter)
        self.assertIn('gpuA2aGate(', self.adapter)
        for token in ('ConflictW1', 'ConflictA1', 'w1-conflict', 'a1-conflict'):
            self.assertIn(token, self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        self.assertIn('boardIdentityMatches', self.adapter)
        self.assertIn('CheeseburgerGpuA2.h', self.native)
        self.assertIn('cheeseburger_gpu_a2_io::runGpuA2AOnce();', self.native)

    def test_kernel_adapter_has_no_mmio_write_path_and_only_reads_cx(self):
        for token in ('writeMmio(', 'write32(', 'writeState', 'kIOMapWrite',
                      'mapReadOnlyWindow(plan.kgsl', 'mapReadOnlyWindow(res.kgsl',
                      '0x05000000', '0x05040001', 'gpu_gx_gdscr',
                      'gpucc_gx_gdscr', 'a540_zap', 'subsystem_get'):
            self.assertNotIn(token, self.core + '\n' + self.adapter)
        self.assertIn('kIOMapReadOnly', self.adapter)
        self.assertEqual(1, self.adapter.count('mapReadOnlyWindow(res.gcc_base'))
        self.assertEqual(1, self.adapter.count('mapReadOnlyWindow(res.gpucc_base'))
        self.assertIn('EvidenceState::Unproven', self.core)
        self.assertIn('kCurrentWriteContract', self.core)
        self.assertIn('evidenceStateName', self.core)
        self.assertIn('admissionName', self.core)
        self.assertIn('evaluateAdmissions', self.core)
        self.assertNotIn('write_path=0', self.adapter)
        self.assertIn('write_path=%s', self.adapter)
        self.assertIn('evidenceStateName(plan.owner)', self.adapter)
        self.assertIn('stage=admission', self.adapter)
        self.assertIn('stage=blockers', self.adapter)
        self.assertIn('holder_basis=register-observation', self.adapter)
        self.assertIn('writes=0', self.adapter)
        self.assertIn('recovery=not-needed', self.adapter)

    def test_contract_is_evidence_not_measured_voltage(self):
        for token in ('enum class EvidenceState', 'Unproven = 0', 'Proven = 1',
                      'Unknown = 2', 'evidenceStateName', 'evidenceStateName(plan.owner)',
                      'unproven=owner_exclusive,vdd_dig,rollback', 'observed_holder_class'):
            self.assertIn(token, self.core + '\n' + self.adapter)
        for token in ('owner=%s vdd_dig=%s rollback=%s core_bus=%s core_bus_ok=%u',
                      'stage=admission gpucc_access=%s bimc_bus=%s cx_op=%s',
                      'admissionName(adm.core_access)'):
            self.assertIn(token, self.adapter)
        self.assertNotIn('vdd_dig=0', self.adapter)
        self.assertNotIn('owner=0', self.adapter)
        self.assertNotIn('rollback=0', self.adapter)
        for token in ('enum class Admission', 'Granted = 0', 'Blocked = 1', 'Unknown = 2',
                      'a.core_access = Admission::Blocked',
                      'a.cx_operation = plan.write_allowed ? Admission::Granted : Admission::Blocked'):
            self.assertIn(token, self.core)
        host = read('tests/macos/cheeseburger_gpu_a2_core.cpp')
        for token in ('evaluateAdmissions', 'Admission::Blocked', 'Admission::Unknown',
                      'Admission::Granted', 'evidenceStateName(EvidenceState::Proven)'):
            self.assertIn(token, host)

    def test_pvt1_cx_base_hw_ctrl_and_disable_contract_are_explicit(self):
        for token in ('0x05066004ULL', '0x05066008ULL',
                      '0x00001004U', '0x00001008U',
                      'kGdsTimeoutPolls = 500U', 'kEnableMaxPolls = 2U * kGdsTimeoutPolls',
                      'kDisableSettleUs = 100U', 'no_status_check_on_disable',
                      'sw_collapse', 'hw_control', 'pwr_on', 'hw_feedback_pwr_on',
                      'vote-released-still-on', 'write-contract-unqualified'):
            self.assertIn(token, self.core)
        self.assertIn('reg=cx_gdscr', self.adapter)
        self.assertIn('reg=cx_hw_ctrl', self.adapter)
        self.assertIn('stage=bus-check', self.adapter)
        self.assertIn('stage=write-contract', self.adapter)
        self.assertIn('core-bus-incomplete', self.core)

    def test_zero_write_model_still_exercises_bounded_rollback_in_host_test(self):
        host = read('tests/macos/cheeseburger_gpu_a2_core.cpp')
        for token in ('kEnableMaxPolls', 'kDisableSettleUs', 'WriteEnable',
                      'PollEnable', 'CheckBeforeDisable', 'WriteDisable',
                      'ReadAfterDisable', 'restored-off', 'vote-released-still-on',
                      'hw-control-raced', 'hw-control-before-restore',
                      'disable-write-not-stuck', 'enable-timeout'):
            self.assertIn(token, host)

    def test_a1_remains_optional_and_a2a_is_ordered_before_it(self):
        self.assertIn('CheeseburgerGpuA1Core.h', read('components.toml'))
        self.assertIn('CheeseburgerGpuA1.h', read('components.toml'))
        self.assertIn('cheeseburger_gpu_a1_io::runGpuA1Once();', self.native)
        a2 = self.native.index('cheeseburger_gpu_a2_io::runGpuA2AOnce();')
        a1 = self.native.index('cheeseburger_gpu_a1_io::runGpuA1Once();')
        self.assertLess(a2, a1)

    def test_document_records_power_owner_and_rollback_limits(self):
        doc = read('tools/a540/A540-GPU-A2A-CX-BOUNDARY.md')
        for token in ('0x05066004', '0x05066008', 'gds-timeout', 'no-status-check-on-disable',
                      'no MMIO write call', 'vdd_dig', 'TZ/HYP', 'vote-released-still-on',
                      'core-bus-incomplete', 'qcom,chipid', 'adreno_identify_gpu',
                      'does not authorize device access'):
            self.assertIn(token, doc)
        readme = read('tools/a540/README.md')
        self.assertIn('A540-GPU-A2A-CX-BOUNDARY.md', readme)

    def test_component_build_runs_a2a_host_regression(self):
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2_core', 'CheeseburgerGpuA2Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2Core.h'", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2.h'", build)


if __name__ == '__main__':
    unittest.main()
