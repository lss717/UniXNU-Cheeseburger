"""Static A0 USB wiring and Apple prelink closure checks."""
from pathlib import Path
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

from unixnu import kernel, profiles


class CheeseburgerUsbA0Tests(unittest.TestCase):
    def test_board_selects_regular_apple_usb_and_component(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertIn('CheeseburgerUsb', board['components']['include'])
        self.assertIn('component:CheeseburgerUsb', board['kernel']['archives'])
        self.assertEqual(board['logging'], {'debug': False, 'sinks': ['usb']})
        args = board['payload']['kernel_args']
        self.assertFalse([arg for arg in args if arg.startswith('cheeseburger-usb')])
        self.assertEqual(args.count('cpus=8'), 1)
        self.assertIn('smp=1', args)
        self.assertEqual(board['payload']['adt']['owned_memory_size'], '0x100000000')
        config = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_CHEESEBURGER_USB=y', config)

    def test_board_prelink_appends_two_roots_without_replacing_profile(self):
        profile = tomllib.loads((ROOT / 'profiles/os/ios-16.6.1-20G81/profile.toml').read_text(encoding='utf-8'))
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        merged = profiles.merge(profile, board)
        base = profile['kernel']['prelink']['roots']
        self.assertEqual(len(base), 28)
        roots = kernel.prelink_roots(merged['kernel']['prelink'])
        self.assertEqual(roots[:len(base)], base)
        self.assertEqual(roots[len(base):], [
            'com.apple.driver.AppleUSBDeviceMux',
            'com.apple.iokit.IOUSBDeviceFamily',
        ])
        self.assertEqual(len(roots), 30)
        self.assertEqual(len(kernel.prelink_roots({'roots': base, 'roots_append': [
            'com.apple.driver.AppleUSBDeviceMux', 'com.apple.iokit.IOUSBDeviceFamily']})), 30)
        with self.assertRaises(Exception):
            kernel.prelink_roots({'roots': base, 'roots_append': ['x', 'x']})

    def test_dts_describes_msm8998_usb2_resources_and_marks_only_adapter_nodes(self):
        dts = (ROOT / 'devices/cheeseburger/dts/cheeseburger.dts').read_text(encoding='utf-8')
        self.assertIn('compatible = "qcom,gcc-msm8998";', dts)
        self.assertIn('reg = <0x100000 0xb0000>;', dts)
        self.assertIn('compatible = "qcom,msm8998-qusb2-phy";', dts)
        self.assertIn('reg = <0xc012000 0x2a8>;', dts)
        self.assertIn('clocks = <&gcc 121>, <&gcc 170>;', dts)
        self.assertIn('resets = <&gcc 106>;', dts)
        self.assertIn('compatible = "qcom,msm8998-dwc3", "snps,dwc3";', dts)
        self.assertIn('reg = <0xa800000 0xcd00>, <0xa8f8800 0x400>;', dts)
        self.assertIn('reg-names = "core", "qscratch";', dts)
        self.assertIn('interrupts = <0 131 4>;', dts)
        self.assertIn('clocks = <&gcc 32>, <&gcc 116>, <&gcc 71>, <&gcc 118>, <&gcc 117>;', dts)
        self.assertIn('unixnu,adt-name = "qusb2phy";', dts)
        self.assertIn('unixnu,adt-name = "dwc3";', dts)
        # The parent glue stays unexported; only the two actual adapter nodes
        # may appear under /arm-io for the DWC3 probe to bind.
        self.assertNotIn('unixnu,adt-name = "usb3";', dts)

    def test_a0_probe_is_read_only_and_checks_preconditions_before_id(self):
        source = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8')
        self.assertIn('kGccCfgNocUsb3Axi = 0x5018', source)
        self.assertIn('kGccUsb30Gdsc = 0xf004', source)
        self.assertIn('kGccUsb30Bcr = 0xf000', source)
        self.assertIn('kGccQusb2PhyPrimBcr = 0x12000', source)
        self.assertIn('kQusb2PllStatus = 0x1a0', source)
        self.assertIn('kDwc3Gsnpsid = 0xc120', source)
        self.assertIn('kDwc3SynopsysIp = 0x55330000U', source)
        self.assertIn('checkGcc()', source)
        self.assertIn('checkQusb()', source)
        self.assertIn('readController()', source)
        self.assertIn('storeU32(&cheeseburger_usb_irq_count, 0)', source)
        self.assertNotIn('write32(', source)
        self.assertNotIn('armcpu_spi_attach', source)
        self.assertNotIn('registerInterrupt', source)
        self.assertNotIn('thread_call_enter', source)
        self.assertNotIn('DMA', source)

    def test_personality_and_link_paths_are_enabled(self):
        persona = (ROOT / 'patches/xnu/native-aes-personality.patch').read_text(encoding='utf-8')
        self.assertIn("'IOClass'         = CheeseburgerUsb;", persona)
        self.assertIn("'IONameMatch'     = 'qcom,msm8998-dwc3';", persona)
        self.assertIn('XNU_CHEESEBURGER_USB', persona)
        script = (ROOT / 'scripts/build-xnu-4k-baseline.sh').read_text(encoding='utf-8')
        self.assertIn('XNU_CHEESEBURGER_USB must be 0 or 1', script)
        self.assertIn('libCheeseburgerUsb.a', script)
        self.assertIn('-force_load,$CHEESEBURGER_USB_ARCHIVE', script)
        self.assertIn('build/cheeseburger-usb/libCheeseburgerUsb.a', script)

    def test_usb_status_page_is_added_after_preserved_24_phases(self):
        observe = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch').read_text(encoding='utf-8')
        self.assertIn('#define CB_OBS_COMPACT_PHASES 25', observe)
        self.assertIn('cb_obs_format_compact_usb', observe)
        self.assertIn('cheeseburger_usb_stage', observe)
        self.assertIn('U1 s%u e%u id%08X', observe)
        self.assertIn('G%03X Q%02X D%u R%u V%u', observe)
        self.assertIn('W3%08X L%u I%u C%u%u', observe)


if __name__ == '__main__':
    unittest.main()
