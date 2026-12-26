"""Static safety and wiring checks for the default-off OnePlus 5 GPU-A1 probe."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


def read_text(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


class CheeseburgerGpuA1Tests(unittest.TestCase):
    def setUp(self):
        self.core = read_text('drivers/CheeseburgerInput/CheeseburgerGpuA1Core.h')
        self.adapter = read_text('drivers/CheeseburgerInput/CheeseburgerGpuA1.h')
        self.native = read_text('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')
        self.combined = self.core + '\n' + self.adapter

    def test_default_off_explicit_arg_and_debug_policy(self):
        self.assertIn('gpuA1Requested', self.core)
        self.assertIn('PE_parse_boot_argn(', self.adapter)
        self.assertIn('"cb-gpu-a1"', self.adapter)
        self.assertIn('if (!gpuA1Requested(parsed, requested)) return;', self.adapter)
        self.assertLess(self.adapter.index('if (!gpuA1Requested(parsed, requested)) return;'),
                        self.adapter.index('stage=gate source=bootarg'))
        self.assertIn('parseExactDebugLogPolicy', self.core)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        board = tomllib.loads(read_text('devices/cheeseburger/board.toml'))
        self.assertNotIn('cb-gpu-a1=1', board['payload']['kernel_args'])

    def test_wrong_board_or_resource_mismatch_stops_before_mapping(self):
        self.assertIn('boardIdentityMatches', self.adapter)
        self.assertIn('finishSkip("board", "wrong-board", 0U)', self.adapter)
        self.assertIn('pinnedResourcePlanValid(plan)', self.adapter)
        self.assertIn('finishSkip("resource", "resource-plan-invalid", 0U)', self.adapter)
        self.assertLess(self.adapter.index('boardIdentityMatches'),
                        self.adapter.index('mapReadOnlyWindow(plan.gcc_base'))
        self.assertLess(self.adapter.index('pinnedResourcePlanValid'),
                        self.adapter.index('mapReadOnlyWindow(plan.gcc_base'))

    def test_bus_gate_and_power_unknown_are_conservative_skips(self):
        for token in ('gpuccBusGate', 'gpucc-bus-off', 'gpucc-bus-unknown',
                      'PowerState::Off', 'PowerState::Unknown',
                      'power-off', 'power-unknown', 'clock-off', 'clock-unknown',
                      'a1-deferred-a2'):
            self.assertIn(token, self.combined)
        self.assertLess(self.adapter.index('gpuccBusGate(gcc_observed)'),
                        self.adapter.index('mapReadOnlyWindow(plan.gpucc_base'))
        self.assertIn('if (gate != GpuccBusGate::Allowed)', self.adapter)

    def test_repeated_entry_is_guarded_once(self):
        self.assertIn('struct OnceGate', self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('if (!once.tryEnter()) return;', self.adapter)

    def test_no_power_rpm_smmu_firmware_submission_or_write_side_effects(self):
        for token in ('writeMmio(', 'write32(', 'writeState32', 'kIOMapWrite',
                      'registerService', 'IOService::start(', 'PE_parse_boot_argn("w1"',
                      'w1Rpm', 'w1Smem', 'w1Mss', 'IOSleep(', 'IODelay(',
                      'thread_', 'IOTimerEventSource', 'mapPhysical(',
                      'mapReadOnlyWindow(plan.kgsl_base',
                      'mapReadOnlyWindow(0x05000000', 'a540_zap', 'subsystem_get'):
            self.assertNotIn(token, self.combined)
        self.assertEqual(2, self.adapter.count('mapReadOnlyWindow(plan.'))
        self.assertIn('kIOMapReadOnly', self.adapter)
        self.assertIn('writes=0 services=0', self.adapter)
        self.assertIn('A1 **never maps or reads KGSL**',
                      read_text('tools/a540/A540-QC72-75-WIFI-CROSSCHECK.md'))

    def test_log_contract_and_host_regressions_cover_skip_states(self):
        for token in ('CB-GA1 stage=gate', 'CB-GA1 stage=board',
                      'CB-GA1 stage=resource', 'CB-GA1 stage=gcc-read',
                      'CB-GA1 stage=gpucc-read', 'CB-GA1 stage=core',
                      'CB-GA1 stage=done', 'mmio_reads=%u writes=0 services=0'):
            self.assertIn(token, self.adapter)
        host = read_text('tests/macos/cheeseburger_gpu_a1_core.cpp')
        for token in ('gpuA1Requested', 'OnceGate', 'LogPolicyState::Enabled',
                      'boardIdentityMatches', 'branchClockState', 'rcgClockState',
                      'gpuPowerDomainState', 'gpuccBusGate', 'PowerUnknown',
                      'ClockUnknown', 'CoreBusUnknown', 'a1-deferred-a2'):
            self.assertIn(token, host)

    def test_wiring_and_documentation_separate_gpu_a1_from_wifi_mpss(self):
        components = tomllib.loads(read_text('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        self.assertIn('CheeseburgerGpuA1Core.h', component['source_files'])
        self.assertIn('CheeseburgerGpuA1.h', component['source_files'])
        self.assertIn('CB-GA1', component['runtime_identifiers'])
        self.assertIn('#include "CheeseburgerGpuA1.h"', self.native)
        call = 'cheeseburger_gpu_a1_io::runGpuA1Once();'
        self.assertIn(call, self.native)
        self.assertLess(self.native.index(call), self.native.index('if (gInputStarted) return;'))

        doc = read_text('tools/a540/A540-QC72-75-WIFI-CROSSCHECK.md')
        section3 = doc.split('## 3. GPU-A1 independent board, power-domain and bus boundary', 1)[1].split(
            '## 4. Dependencies for a future first read-only Wi-Fi ID probe', 1)[0]
        self.assertIn('not**\nprerequisites', section3)
        self.assertIn('vdd_dig', section3)
        self.assertIn('vdd_gpucc', section3)
        self.assertIn('gcc_gpu_cfg_ahb_clk', section3)
        self.assertIn('GPU CX/GX GDSC', section3)
        self.assertIn('A1 does not open, read or write RPM', section3)
        self.assertIn('cb-gpu-a1=1', section3)
        self.assertIn('a1-deferred-a2', section3)
        self.assertIn('cb910cfda53960cf2bf9017171cb2e7652a6fabb', doc)
        self.assertIn('0d1a9109a6a15cdc6f3e638720148abcb173bf0e', doc)
        self.assertIn('## 4. Dependencies for a future first read-only Wi-Fi ID probe', doc)
        self.assertIn('no retry, no write', doc)


if __name__ == '__main__':
    unittest.main()
