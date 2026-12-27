from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B19Tests(unittest.TestCase):
    def test_core_is_side_effect_free_and_owner_facing(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerDispatchCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio(', 'readMmio(', 'IOMemoryMap', 'IODeviceMemory',
                          'rpmRamBase', '0x778000', 'write32', 'read32'):
            self.assertNotIn(forbidden, core)
        for token in ('class RpmOwnerDispatchTransport final : public RpmTransport',
                      'RpmOwnerDispatchAction::SendVersionAck',
                      'RpmOwnerDispatchAction::SendOpenAck',
                      'RpmOwnerDispatchAction::ReplyQueued',
                      'RpmOwnerDispatchAction::DroppedPendingReply',
                      'RpmOwnerDispatchAction::ReplyBeforeOpen',
                      'RpmOwnerDispatchAction::ChunkNotDelivered',
                      'RpmOwnerDispatchAction::OtherControlIgnored',
                      'RpmOwnerDispatchAction::Rejected',
                      'kRpmOwnerReplyCapacityWords = 64u',
                      'if (result.frame.p1 == 0u',
                      'classifyRpmRxFrame(words, word_count)',
                      'isValidOwnerMxRequest(words, word_count)',
                      '!open_ready_ || quarantined_ || reply_pending_',
                      'raw_submit_(context_, words, word_count)'):
            self.assertIn(token, core)

    def test_host_regression_covers_owner_dispatch_boundaries(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_owner_dispatch_core.cpp').read_text(
            encoding='utf-8')
        for token in ('RawOwner', 'handshake(d, 7u)', 'ReplyBeforeOpen',
                      'ChunkNotDelivered', 'OtherControlIgnored',
                      'DroppedPendingReply', 'ReplyQueued', 'Rejected',
                      'foreign[8] = 0x78637772u',
                      'big(70u, 0u)', 'SharedRpmOwner owner(&d)',
                      'MxVoteManager mx(*channel, 1u, 1000u)',
                      'observeBaseline(MxSet::Active, MxKey::Level, 384u',
                      'raw.accept = false',
                      'PASS: GPU-A2b.19 owner RPM dispatch transport regressions'):
            self.assertIn(token, test)

    def test_build_wiring_has_no_native_or_second_reader(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerRpmOwnerDispatchCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_owner_dispatch_core', "
                      "'CheeseburgerRpmOwnerDispatchCore.h')", build)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerRpmOwnerDispatchCore.h', native)
        self.assertNotIn('RpmOwnerDispatchTransport', native)
        self.assertNotIn('SharedRpmOwner', native)

    def test_design_names_mainline_owner_and_unresolved_reassembly(self):
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B19-OWNER-TRANSPORT.md').read_text(
            encoding='utf-8').split())
        for token in ('not wired into', 'does not map RPM RAM or MMIO',
                      'mainline owner remains the only code',
                      'does not implement multi-chunk reassembly',
                      '64-word mailbox', 'single injected raw owner callback',
                      'No hardware write, hardware read, image build, or device test'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()