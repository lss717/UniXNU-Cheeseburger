from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B21Tests(unittest.TestCase):
    def test_ring_boundary_is_pure_and_handles_wrap_and_unknown_publish(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio(', 'writeMmio(',
                          'rpmRamBase', 'fastboot'):
            self.assertNotIn(forbidden, core)
        for token in ('struct RpmRingOps', 'readQueues(', 'readFrameAt(',
                      'appendTxFrame(', 'commitRxTail(',
                      'RpmTxReason::PublishReadbackFailed',
                      'RpmTxReason::PublishedIrqFailed', 'publish_unknown',
                      'out.head_attempted = true', 'out.head_published = true',
                      'out.tail_unknown = true', 'kRpmMaxFrameBytes = 272u'):
            self.assertIn(token, core)

    def test_owner_session_composes_a2b18_to_a2b20_and_keeps_production_off(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('IODeviceMemory', 'IOMemoryMap', 'readMmio(', 'writeMmio(',
                          'rpmRamBase', 'fastboot'):
            self.assertNotIn(forbidden, core)
        for token in ('RpmOwnerDispatchTransport dispatch_',
                      'RpmSessionPollStatus::MailboxBusy',
                      'RpmSessionPollStatus::CommitUnknown',
                      'dispatch_.markVersionAckSent(', 'dispatch_.markOpenAckSent(',
                      'cheeseburger_rpm_ring::commitRxTail', 'productionTransport()',
                      'production_enabled_ = false', 'otherOpen',
                      'if (dispatch_.quarantined())', 'dispatch_.replyPending()'):
            self.assertIn(token, core)

    def test_native_uses_one_boundary_and_no_second_reader(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for forbidden in ('readMmio(reg, r.tx', 'writeMmio(reg, r.tx',
                          'readMmio(reg, r.rx', 'writeMmio(reg, r.rx',
                          'auto pair = [reg]', 'MxVoteManager',
                          'RpmSingleReaderChannel', 'SharedRpmOwner',
                          'enableProduction('):
            self.assertNotIn(forbidden, native)
        self.assertEqual(native.count('static rpmsession::RpmOwnerSessionCore w1RpmOwnerSession;'), 1)
        for token in ('#include "CheeseburgerRpmRingCore.h"',
                      '#include "CheeseburgerRpmOwnerSessionCore.h"',
                      'rpmring::readQueues(', 'rpmring::readFrameAt(',
                      'rpmring::appendTxFrame(',
                      'w1RpmOwnerSession.pollOne()',
                      'w1RpmRequestPoll(sample, reg, irq, r, msgId)',
                      'w1RpmTxAppend('):
            self.assertIn(token, native)

    def test_fake_mmio_and_recorded_log_replay_cover_failure_edges(self):
        ring = (ROOT / 'tests/macos/cheeseburger_rpm_ring_core.cpp').read_text(
            encoding='utf-8')
        session = (ROOT / 'tests/macos/cheeseburger_rpm_owner_session_core.cpp').read_text(
            encoding='utf-8')
        for token in ('FakeRpmRing', '0x6f0u', 'PublishReadbackFailed',
                      'PublishedIrqFailed', 'commitRxTail', 'ReadbackFailed'):
            self.assertIn(token, ring)
        for token in ('wifi-w-persist/com.txt', 'synthetic', 'glink_ssr',
                      'resource does not exist', 'MailboxBusy',
                      'RpmTxReason::PublishedIrqFailed',
                      'RpmSessionPollStatus::CommitUnknown',
                      'productionTransport()', 'wrapOffset',
                      'PASS: GPU-A2b.21 RPM owner session regressions'):
            self.assertIn(token, session)

    def test_build_wiring_and_design_record_main_and_baseline_evidence(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        for name in ('CheeseburgerRpmRingCore.h', 'CheeseburgerRpmOwnerSessionCore.h'):
            self.assertIn('"' + name + '"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        for tuple_text in ("('cheeseburger_rpm_ring_core', 'CheeseburgerRpmRingCore.h')",
                           "('cheeseburger_rpm_owner_session_core', "
                           "'CheeseburgerRpmOwnerSessionCore.h')"):
            self.assertIn(tuple_text, build)
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B21-OWNER-RING-INTEGRATION.md').read_text(
            encoding='utf-8').split())
        for token in ('018ec864', 'cbabb8aca12e915fd5d45043f2f0efe1bd8d62230c18e90cf1235fefdd56817d',
                      'no direct `readMmio(reg, r.tx/rx ...)`',
                      'publish state unknown', 'MailboxBusy', 'synthetic reconstruction',
                      'drivers/regulator/rpm-smd-regulator.c:839-848',
                      'drivers/soc/qcom/rpm-smd.c:1587-1603,1627-1675',
                      'baseline remains explicitly unknown',
                      'productionTransport()'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()