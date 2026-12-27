from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B18Tests(unittest.TestCase):
    def test_core_is_pure_and_classifies_strictly(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmRxDispatchCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio(', 'readMmio(', 'IOMemoryMap', 'IODeviceMemory',
                          'writeMmio(', 'writeMmio', 'writeMmio('):
            self.assertNotIn(forbidden, core)
        for token in ('classifyRpmRxFrame', 'RpmRxFrameKind::CompleteReply',
                      'RpmRxFrameKind::DataChunk', 'RpmRxFrameKind::OpenRequest',
                      'RpmRxFrameKind::OtherControl', 'parseRpmReply',
                      'out.payload_word_offset = 4u', 'out.left != 0u || out.cmd == 12u'):
            self.assertIn(token, core)

    def test_host_regression_covers_dispatch_boundaries(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_rx_dispatch_core.cpp').read_text(
            encoding='utf-8')
        for token in ('VersionRequest', 'VersionAck', 'OpenRequest', 'OpenAck',
                      'DataChunk', 'CompleteReply', 'OtherControl',
                      'OpenNameMismatch', 'OpenIdInvalid', 'ReplyMalformed',
                      'TruncatedFrame', 'LengthMismatch',
                      'PASS: GPU-A2b.18 RPM RX strict frame dispatch regressions'):
            self.assertIn(token, test)

    def test_build_wiring_without_native_or_reader_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerRpmRxDispatchCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_rx_dispatch_core', 'CheeseburgerRpmRxDispatchCore.h')",
                      build)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerRpmRxDispatchCore.h', native)
        self.assertNotIn('RpmSingleReaderChannel', native)
        self.assertNotIn('SharedRpmOwner', native)

    def test_design_lists_owner_only_tail_and_no_hardware_wiring(self):
        doc = (ROOT / 'tools/a540/A540-GPU-A2B18-RPM-RX-DISPATCH.md').read_text(
            encoding='utf-8')
        for token in ('does not advance `tail/head`', 'never become `CompleteReply`',
                      'only the inner', 'wired into `NativeCheeseburgerInput.cpp`',
                      'mainline owner remains the only code'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()
