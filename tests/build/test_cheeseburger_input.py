"""Static wiring checks for the cheeseburger S3320/PM8998 input driver."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerInputWiringTests(unittest.TestCase):
    def test_component_board_and_boot_args(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        self.assertEqual(component['scope'], 'board')
        self.assertEqual(component['path'], 'drivers/CheeseburgerInput')
        self.assertEqual(component['build'], ['build-cheeseburger-input.py'])
        self.assertIn('CheeseburgerInputCore.h', component['source_files'])

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertIn('CheeseburgerInput', board['components']['include'])
        self.assertIn('component:CheeseburgerInput', board['kernel']['archives'])
        args = board['payload']['kernel_args']
        self.assertIn('cheeseburger-touch=1', args)
        self.assertIn('cheeseburger-buttons=1', args)
        command_line = ' '.join(args)
        self.assertLessEqual(len(command_line.encode()) + 1, board['payload']['command_line_length'])

        defconfig = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_CHEESEBURGER_INPUT=y', defconfig)

    def test_kernel_build_links_component_and_calls_entry(self):
        script = (ROOT / 'scripts/build-xnu-4k-baseline.sh').read_text(encoding='utf-8')
        self.assertIn('CHEESEBURGER_INPUT=${XNU_CHEESEBURGER_INPUT:-0}', script)
        self.assertIn('XNU_CHEESEBURGER_INPUT must be 0 or 1', script)
        self.assertIn('-force_load,$CHEESEBURGER_INPUT_ARCHIVE', script)
        self.assertIn('"$CHEESEBURGER_INPUT" "$ROOT/build/cheeseburger-input/libCheeseburgerInput.a"', script)
        probe = (ROOT / 'devices/cheeseburger/package/LegacyDisplayProbe.cpp').read_text(encoding='utf-8')
        self.assertIn('native_cheeseburger_input_start(void) __attribute__((weak_import))', probe)
        self.assertIn('if (&native_cheeseburger_input_start) native_cheeseburger_input_start();', probe)
        self.assertIn('if (!pendingLegacyDisplay) return;', probe)
        self.assertLess(probe.index('native_cheeseburger_input_start();'), probe.index('if (!pendingLegacyDisplay) return;'))

    def test_driver_stays_read_only_for_touch_firmware_and_pmic(self):
        source = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('kQupBase = 0x0c179000ULL', source)
        self.assertIn('kSpmiCore = 0x0800f000ULL', source)
        self.assertIn('kGccQup5I2cCfg = 0x00021020', source)
        self.assertIn('0x000e031cU', source)
        self.assertIn('0x0027034fU', source)
        self.assertNotIn('0x00021024', source)
        self.assertIn('kQupOperationalReset = 0x00000ff0U', source)
        self.assertIn('kQupStatusReset = 0x00fffffcU', source)
        self.assertIn('qupWrite(kQupI2cStatus, kQupStatusReset)', source)
        self.assertIn('kSpmiPmicRead = 1U << 27', source)
        self.assertNotIn('kSpmiPmicWrite', source)
        self.assertNotIn('kSpmiPmicWrite', source)
        self.assertIn('if (status & 0x40U)', source)
        self.assertIn('return false;', source)
        self.assertIn('CB-IN touch cfg', source)
        self.assertIn('CB-IN keys init', source)

    def test_abi_builder_pins_20g81_and_checks_vtable(self):
        script = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn('c0235ada3c3e9f721b31a9aa2ca7c62c63cc088e325b79af6cf9c4b8c41831cf', script)
        self.assertIn('15c986bb04d0abbf87910f24b4260f0b20c8d78249ce7207b39a57caa082cfb7', script)
        self.assertIn('IOHID_SLOTS = 207', script)
        self.assertIn('IOHID_PURE_SLOT = 180', script)
        self.assertIn('original_instance_size', script)
        self.assertIn('run_host_test()', script)

    def test_offline_core_test_covers_required_protocol_cases(self):
        test = (ROOT / 'tests/macos/cheeseburger_input_core.cpp').read_text(encoding='utf-8').lower()
        for token in ('decodetouchframe', 'normalizeaxis', 'sampledebouncedbutton',
                      'sparse', 'short frame', 'failure', 'suppressed'):
            self.assertIn(token, test)


if __name__ == '__main__':
    unittest.main()
