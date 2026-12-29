"""Offline checks for GPU-A2b.2 shared RPM/MX and supply models."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


class CheeseburgerGpuA2B2Tests(unittest.TestCase):
    def setUp(self):
        self.rpm = read('drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h')
        self.rpm_v0 = read('drivers/CheeseburgerInput/CheeseburgerRpmV0Core.h')
        self.supply = read('drivers/CheeseburgerInput/CheeseburgerGpuSupplyCore.h')
        self.rpm_test = read('tests/macos/cheeseburger_rpm_mx_core.cpp')
        self.supply_test = read('tests/macos/cheeseburger_gpu_supply_core.cpp')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')
        self.doc = read('tools/a540/A540-GPU-A2B-GX-FIRST-BLOCKER.md')

    def test_pure_core_sources_are_built_but_not_wired(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerRpmV0Core.h', 'CheeseburgerRpmMxCore.h',
                     'CheeseburgerGpuSupplyCore.h'):
            self.assertIn(name, component['source_files'])
        build = read('scripts/build-cheeseburger-input.py')
        for tuple_text in (
                "('cheeseburger_rpm_v0_core', 'CheeseburgerRpmV0Core.h')",
                "('cheeseburger_rpm_mx_core', 'CheeseburgerRpmMxCore.h')",
                "('cheeseburger_gpu_supply_core', 'CheeseburgerGpuSupplyCore.h')"):
            self.assertIn(tuple_text, build)
        for path in ('CheeseburgerRpmV0Core.h', 'CheeseburgerRpmMxCore.h',
                     'CheeseburgerGpuSupplyCore.h'):
            self.assertIn(f"ROOT / 'drivers/CheeseburgerInput/{path}'", build)
        for dead in ('CheeseburgerRpmMxCore.h', 'CheeseburgerGpuSupplyCore.h',
                     'MxVoteManager', 'RpmSingleReaderChannel', 'assessGpuSupply'):
            self.assertNotIn(dead, self.native)
        for header in (self.rpm, self.supply):
            for hw in ('readMmio(', 'writeMmio(', 'IODeviceMemory', 'IOSleep(',
                       'volatile uint32_t *'):
                self.assertNotIn(hw, header)

    def test_shared_mx_protocol_is_strict_and_single_reader(self):
        for token in ('40u', '32u', '0x786d7772u', 'kMxResourceId = 0u',
                      '0x6c766c76u', '0x6e657773u', 'kRpmRequestWordCount = 14u',
                      'MxSet::Active', 'MxSet::Sleep', 'MxKey::Level', 'MxKey::Enable',
                      'RpmTransport', 'RpmSingleReaderChannel', 'claim(uint32_t owner)',
                      'owner_ != 0u', 'kMxChannelOwnerToken',
                      'using RpmReplyParseStatus',
                      'reply.message_id != pending_.message_id',
                      'state_ = MxState::Unknown', 'ack-timeout',
                      'state_ = MxState::Rejected', 'reply-rejected',
                      'cx_hold_active', 'cx-hold-active',
                      'desiredFor(MxSet set, MxKey key)',
                      'd.value > desired', 'takeMessageId()',
                      'MxBaselineSource', 'OwnerBoot',
                      'OwnerReconciled', 'HistoricalAck', 'SoftwareCache',
                      'VoltageReadback', 'mxBaselineSourceAuthoritative',
                      'MxCellState', 'cellState(', 'baseline-unknown',
                      'request-value-invalid', 'buildMxRequest',
                      'v0::buildRpmV0GlinkRequest', 'v0::parseRpmV0Reply'):
            self.assertIn(token, self.rpm)
        for token in ('0x00010009u', '0x00716572u', '0x2367736du',
                      '0x00727265u', 'kRequestOverheadBytes = 20u',
                      'kFifoAlignmentBytes = 8u', 'kFirstWireMessageId = 2u',
                      'RpmReplyParseStatus::LengthMismatch',
                      'RpmReplyParseStatus::MissingMessageId',
                      'RpmReplyParseStatus::DuplicateMessageId',
                      'buildRpmV0GlinkRequest', 'parseRpmV0Reply',
                      'RpmV0WireIdAllocator', '0xffffffffu'):
            self.assertIn(token, self.rpm_v0)
        for token in ('384U', '128U', 'baseline-unknown', 'WrongMessageIdIgnored',
                      'InvalidReplyIgnored', 'DuplicateAckIgnored', 'LateAckIgnored',
                      'ReplyRejected', 'request-submit-failed', 'cx-hold-active',
                      '0xffffffffU', 'err', 'OwnerBoot', 'OwnerReconciled',
                      'HistoricalAck', 'SoftwareCache', 'VoltageReadback',
                      'multi-key', 'UnknownBaseline', 'NoRequest', 'buildMxRequest'):
            self.assertIn(token, self.rpm_test)
        self.assertNotIn('rwcx =', self.rpm)
        self.assertNotIn('w1RpmRequestAnswered', self.rpm)

    def test_supply_model_pins_dtb_and_keeps_raw_vs_target_distinct(self):
        for token in ('0x00001400ULL', '0x00000100U', '516000U', '1088000U',
                      '500U', '0x05061000ULL', '0x00784000ULL', '0x05065204ULL',
                      '0x001fcf004ULL', '{1U, 0U}', '{1U, 3U, 5U, 8U}',
                      '180000000U', '257000000U', '710000000U',
                      'kInitialPwrLevel = 6U', 'kInitialGfxCorner = 2U',
                      'kInitialMxLevel = 0x80U', 'kCprInitVoltageFields',
                      'kCprFusingRevField', 'computeCpr4RawCalibration',
                      'cpr3ConvertOpenLoopVoltageFuse', 'InvalidFusingRevision',
                      'InvalidFuseValue', 'planPm8005S1Voltage',
                      'encodeGfxMemAccSelector', 'SupplyBlocker::SpmiBusOwnerMissing',
                      'Pm8005S1ProviderMissing', 'Cpr4ControllerOwnerMissing',
                      'Cpr4FuseWordsMissing', 'Cpr4CalibrationOwnerMissing',
                      'Pm8005S1TargetVoltageMissing', 'GfxMemAccProviderMissing',
                      'SharedMxOwnerMissing', 'SharedMxBaselineMissing',
                      'Gfx3dRootClockOwnerMissing', 'GdscProbeOwnerMissing',
                      'GxGdscrWaitUnverified', 'raw CPR open-loop values are not',
                      'not a write permit'):
            self.assertIn(token, self.supply)
        for token in ('366000', '1174000', 'FuseWordsMissing',
                      'ProviderMissing', 'VoltageOutOfRange', 'SelectorOutOfRange',
                      '0x001fcf004ULL', 'spmi-bus-owner-missing', 'PM8005'):
            self.assertIn(token, self.supply_test)

    def test_document_corrects_stale_w_only_rpm_claim(self):
        flat = ' '.join(self.doc.replace(chr(96), '').split())
        for token in ('main 6842d577', 'W1/X', 'w1RpmKvpRequest',
                      'wifi-x-persist/com.txt', 'rwmx', 'vlvl=384',
                      'does **not** prove', 'answered', 'msg_id does not match',
                      'second reader', 'CheeseburgerRpmMxCore.h',
                      'CheeseburgerGpuSupplyCore.h', 'spmi-bus-owner-missing',
                      'raw fuse conversion', 'not wired', 'no real RPM request'):
            self.assertIn(token, flat)
        self.assertNotIn('zzzz/lvlv', self.doc)
        self.assertNotIn('one malformed', self.doc)
        self.assertIn('A2b.2 shared MX and supply offline core', self.doc)
        self.assertIn('A540-GPU-A2B-GX-FIRST-BLOCKER.md', read('tools/a540/README.md'))


if __name__ == '__main__':
    unittest.main()
