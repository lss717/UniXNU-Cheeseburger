"""Static wiring checks for the cheeseburger S3320/PM8998 input driver."""
from pathlib import Path
import re
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT_DIR = ROOT / 'drivers/CheeseburgerInput'


def driver_source():
    ordered = [
        'CheeseburgerMmio.h', 'CheeseburgerQup.h', 'CheeseburgerTouch.h',
        'CheeseburgerPmic.h', 'CheeseburgerBattery.h', 'CheeseburgerHaptics.h',
        'CheeseburgerTorch.h', 'CheeseburgerGpuA1Core.h',
        'CheeseburgerGpuA1.h', 'CheeseburgerGpuA2Core.h',
        'CheeseburgerGpuA2.h', 'NativeCheeseburgerInput.cpp',
    ]
    return '\n'.join((INPUT_DIR / name).read_text(encoding='utf-8') for name in ordered)


class CheeseburgerInputWiringTests(unittest.TestCase):
    def test_component_board_and_boot_args(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        self.assertEqual(component['scope'], 'board')
        self.assertEqual(component['path'], 'drivers/CheeseburgerInput')
        self.assertEqual(component['build'], ['build-cheeseburger-input.py'])
        expected_sources = {
            'NativeCheeseburgerInput.cpp', 'CheeseburgerInputCore.h',
            'CheeseburgerPmicCore.h', 'CheeseburgerMssLoadCore.h',
            'CheeseburgerMssAuthCore.h', 'CheeseburgerMssPlanCore.h',
            'CheeseburgerMssRehearsalCore.h',
            'CheeseburgerRpmSessionArbiter.h',
            '../CheeseburgerUfs/CheeseburgerModemManifest.h',
            'CheeseburgerMmio.h', 'CheeseburgerQup.h',
            'CheeseburgerTouch.h', 'CheeseburgerPmic.h', 'CheeseburgerBattery.h',
            'CheeseburgerHaptics.h', 'CheeseburgerTorch.h',
            'CheeseburgerGpuA1Core.h', 'CheeseburgerGpuA1.h',
            'CheeseburgerGpuA2Core.h', 'CheeseburgerGpuA2.h',
            'CheeseburgerGpuA2A1Core.h', 'CheeseburgerGpuA2A1.h',
            'CheeseburgerGpuA2A2Core.h', 'CheeseburgerGpuA2A2.h',
            'CheeseburgerGpuA2A3Core.h', 'CheeseburgerGpuA2A3.h',
            'CheeseburgerGpuA2BCore.h', 'CheeseburgerGpuA2B.h',
            'CheeseburgerRpmV0Core.h', 'CheeseburgerRpmMxCore.h',
            'CheeseburgerRpmRxDispatchCore.h',
            'CheeseburgerRpmReplyReassemblyCore.h',
            'CheeseburgerRpmRingCore.h', 'CheeseburgerRpmOwnerSessionCore.h',
            'CheeseburgerRpmW1CorrelationCore.h',
            'CheeseburgerRpmW1SendCore.h',
            'CheeseburgerGpuA2B24Core.h',
            'CheeseburgerRpmOwnerDispatchCore.h', 'CheeseburgerRpmSharedEntryCore.h',
            'CheeseburgerRpmProductionPortCore.h',
            'CheeseburgerRpmOwnerCore.h',
            'CheeseburgerSharedRpmOwnerCore.h', 'CheeseburgerGpuProviderResult.h',
            'CheeseburgerGpuSupplyCore.h',
            'CheeseburgerGpuPowerLeaseCore.h',
            'CheeseburgerPmic8005ProviderCore.h',
            'CheeseburgerGpuPmic8005LeaseAdapter.h',
            'CheeseburgerPmic8005SpmiWriteCore.h',
            'CheeseburgerRpmSessionArbiter.h',
            'CheeseburgerRpmSessionSlot.h',
            'CheeseburgerGpuA2B3Core.h', 'CheeseburgerGpuA2B3.h',
            'CheeseburgerGpuA2B4Core.h', 'CheeseburgerGpuA2B4.h',
            'CheeseburgerGpuA2B7Core.h', 'CheeseburgerGpuA2B7.h',
            'CheeseburgerGpuA2B14Core.h', 'CheeseburgerGpuA2B14.h',
            'CheeseburgerGpuA2B15Core.h',
            'CheeseburgerGpuA2B16Core.h',
            'CheeseburgerGpuA2B26Core.h', 'CheeseburgerGpuA2B26.h',
            'CheeseburgerGpuA2B30Core.h', 'CheeseburgerGpuA2B30.h',
        }
        self.assertEqual(set(component['source_files']), expected_sources)

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertIn('CheeseburgerInput', board['components']['include'])
        self.assertIn('component:CheeseburgerInput', board['kernel']['archives'])
        args = board['payload']['kernel_args']
        self.assertIn('cheeseburger-touch=1', args)
        self.assertIn('cheeseburger-buttons=1', args)
        self.assertIn('gpu-addon=1', args)
        self.assertNotIn('sheng-gpu-addon', args)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-haptic'], 2)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-haptic-test-ms'], 0)
        self.assertEqual(board['adt']['root']['string']['target-sub-type'], 'D21AP')
        self.assertEqual(board['adt']['product']['bytes']['product-id'],
                         'ce79170afebeae1f6b7a8ac223b41e8232bb9dc4')
        self.assertEqual(board['adt']['product']['haptics']['u32']['closed-loop'], 1)
        self.assertEqual(board['adt']['product']['haptics']['u32']['supports-3rd-party-haptics'], 1)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-torch'], 2)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery'], 5)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery-recover'], 0)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery-usbin-adc'], 0)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery-apsd-cc'], 0)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery-allow'], 0)
        self.assertEqual(board['adt']['defaults']['u32']['cheeseburger-battery-otg-off'], 1)
        self.assertEqual(board['adt']['product']['camera']['u32']['flash'], 1)
        self.assertNotIn('cb-hap=16', args)
        self.assertFalse([arg for arg in args if re.match(r'^[hH]\d+', arg)],
                         'legacy hxxxx/Hxxxx command-line tokens are forbidden')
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

    def test_responsibility_headers_stay_in_one_delayed_init_translation_unit(self):
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        ordered_includes = [
            '#include "CheeseburgerQup.h"',
            '#include "CheeseburgerTouch.h"',
            '#include "CheeseburgerPmic.h"',
            '#include "CheeseburgerBattery.h"',
            '#include "CheeseburgerHaptics.h"',
            '#include "CheeseburgerTorch.h"',
        ]
        positions = [native.index(token) for token in ordered_includes]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('#include "CheeseburgerMmio.h"', (INPUT_DIR / 'CheeseburgerQup.h').read_text(encoding='utf-8'))
        self.assertIn('class QupI2CBus', (INPUT_DIR / 'CheeseburgerQup.h').read_text(encoding='utf-8'))
        self.assertIn('constexpr QupBusConfig kTouchQupConfig', (INPUT_DIR / 'CheeseburgerTouch.h').read_text(encoding='utf-8'))
        self.assertIn('class SynapticsTouch', (INPUT_DIR / 'CheeseburgerTouch.h').read_text(encoding='utf-8'))
        self.assertIn('class PmicButtons', (INPUT_DIR / 'CheeseburgerPmic.h').read_text(encoding='utf-8'))
        self.assertIn('constexpr QupBusConfig kGaugeQupConfig', (INPUT_DIR / 'CheeseburgerBattery.h').read_text(encoding='utf-8'))
        self.assertIn('class GaugeReader', (INPUT_DIR / 'CheeseburgerBattery.h').read_text(encoding='utf-8'))
        battery = (INPUT_DIR / 'CheeseburgerBattery.h').read_text(encoding='utf-8')
        self.assertIn('class CheeseburgerBattery {', battery)
        self.assertIn('IOPMPowerSource *powerSource_ = nullptr;', battery)
        self.assertIn('IOPMPowerSource::powerSource()', battery)
        self.assertNotIn('class CheeseburgerBattery : public IOPMPowerSource', battery)
        self.assertIn('class CheeseburgerHapticsService : public IOService', (INPUT_DIR / 'CheeseburgerHaptics.h').read_text(encoding='utf-8'))
        self.assertIn('class CheeseburgerHapticsClient : public IOUserClient', (INPUT_DIR / 'CheeseburgerHaptics.h').read_text(encoding='utf-8'))
        self.assertIn('class AppleH6CamIn : public IOService', (INPUT_DIR / 'CheeseburgerTorch.h').read_text(encoding='utf-8'))
        self.assertIn('class CheeseburgerTorchClient : public IOUserClient', (INPUT_DIR / 'CheeseburgerTorch.h').read_text(encoding='utf-8'))
        combined = driver_source()
        self.assertEqual(combined.count('OSDefineMetaClassAndStructors('), 5)

    def test_touch_event_driver_marks_bottom_edge_contacts_only(self):
        source = driver_source()
        self.assertIn('IOHIDFamily-1915.140.3', source)
        self.assertIn('kDriverSlots = 256', source)
        self.assertIn('kDispatchEventSlot = 198', source)
        self.assertIn('kGetTypeSlot = 18', source)
        self.assertIn('kGetIntegerSlot = 23', source)
        self.assertIn('kSetIntegerSlot = 24', source)
        self.assertIn('kGetFixedSlot = 25', source)
        self.assertIn('kFieldEventMask = 0x0b0007U', source)
        self.assertIn('kFromEdgeTip = 1U << 11', source)
        self.assertIn('kBottomEdgePixels = 48U', source)
        self.assertIn('kPanelHeight = 1920U', source)
        self.assertIn('bottom = y >= kBottomMinFixed', source)
        self.assertIn('bottomLatched[index] = bottom ? 1U : 0U;', source)
        self.assertIn('static_cast<int32_t>(mask | kFromEdgeTip)', source)
        self.assertIn('if (!touch || (mask & kMaskCancel) != 0U)', source)
        self.assertIn('bottomLatched[index] = 0U;', source)
        self.assertIn('children->getObject(i)', source)
        self.assertIn('children->getCount()', source)
        self.assertIn('copy[kDispatchEventSlot] = reinterpret_cast<uintptr_t>(&dispatch);', source)
        self.assertIn('strcmp(meta->getClassName(), "IOHIDEventDriver") == 0', source)
        self.assertIn('touch_edge::findEventDriver(this, 4U)', source)
        self.assertIn('maybeInstallTouchEdgeBridge();', source)
        # The edge bit belongs to the dispatched IOHIDEvent mask, never to the raw HID report.
        descriptor_end = source.index('const uint8_t kKeyDescriptor[]')
        self.assertNotIn('kFromEdgeTip', source[source.index('const uint8_t kTouchDescriptor[]'):descriptor_end])

    def test_touch_firmware_remains_read_only_and_pmic_uses_restricted_haptic_writes(self):
        source = driver_source()
        self.assertIn('kQupBase = 0x0c179000ULL', source)
        self.assertIn('kSpmiCore = 0x0800f000ULL', source)
        self.assertIn('kGccQup5I2cCmd = 0x00021020', source)
        self.assertIn('kGccQup5I2cCfg = 0x00021024', source)
        self.assertIn('kGccBlsp1AhbHalt = 0x00017004', source)
        self.assertIn('0x0000035dU', source)
        self.assertIn('0x00000315U', source)
        self.assertIn('parentHz = src == 0U ? 19200000U : src == 1U ? 600000000U', source)
        self.assertIn('rawGccCfg_ = readMmio(gcc_, config_.gccQupCfg)', source)
        self.assertIn('const bool resetOk = bus.resetTouchLine();', source)
        self.assertIn('if (!bus.linesHigh())', source)
        self.assertLess(source.index('const bool resetOk = bus.resetTouchLine();'),
                        source.index('if (scanPdt() && configureFunctions())'))
        self.assertIn('kQupOperationalReset = 0x00000ff0U', source)
        self.assertIn('kQupStatusReset = 0x00fffffcU', source)
        self.assertIn('qupWrite(kQupI2cStatus, kQupStatusReset)', source)
        self.assertIn('spmiExtReadLCommand(offset)', source)
        self.assertIn('spmiExtWriteLCommand(offset, 1U)', source)
        self.assertIn('kSpmiChnls = 0x08400000ULL', source)
        self.assertIn('hapticOffsetWritable(offset)', source)
        self.assertIn('spmiOwnerAllowed(owner)', source)
        self.assertIn('!spmiOwnerAllowed(owner_[3])', source)
        self.assertIn('!mapChannel(i, apid_[i], false)', source)
        self.assertIn('mapChannel(3, apid_[3], mode == static_cast<uint32_t>(HapticMode::Enabled))', source)
        self.assertIn('stopHapticHardware(', source)
        self.assertIn('hapticTick();', source)
        self.assertIn('class CheeseburgerHapticsService : public IOService', source)
        self.assertIn('class CheeseburgerHapticsClient : public IOUserClient', source)
        self.assertIn('AppleSPUHapticsAudioDriver', source)
        self.assertIn('AppleSPUButtonDriver', source)
        self.assertIn('Button Haptics Asset Interface', source)
        self.assertIn('NativeSandboxGrantProcess', source)
        self.assertIn('dict->iterateObjects(&context, applyHapticProperty)', source)
        self.assertIn('return context.ok ? kIOReturnSuccess : kIOReturnError', source)
        self.assertIn('"backboardd,mediaserverd"', source)
        self.assertIn('requestSystemHaptic()', source)
        self.assertIn('requestHomeHaptic()', source)
        self.assertIn('setHomeHapticType(uint64_t type)', source)
        self.assertIn('if (selector == 5U)', source)
        self.assertIn('hapticAmplitudeForHomeType', source)
        self.assertIn('hapticDurationForHomeType', source)
        self.assertIn('requestActuatorWindow(uint64_t peak, uint64_t rms', source)
        self.assertIn('submitActuator(uint64_t peak, uint64_t rms', source)
        self.assertIn('if (selector == 3U)', source)
        self.assertIn('kActuatorMaxWindowUs = 160000U', source)
        self.assertIn('CB-HAP open svc=%s count=%u', source)
        self.assertIn('CB-HAP actuator-call svc=%s peak=%llu rms=%llu', source)
        self.assertIn('if (selector == 4U)', source)
        self.assertIn('CB-HAP hal stage=%u a=%llu b=%llu c=%#llx n=%u', source)
        self.assertIn('hapticAmplitudeForEnvelope', source)
        self.assertIn('hapticExtend', source)
        self.assertIn('hapticTrimDeadline', source)
        self.assertIn('CB-HAP actuator-stop seq=%u reason=%s actual_us=%llu', source)
        self.assertIn('registerHapticServices(&pmic_)', source)
        self.assertIn('kSystemHapticPulseUs = 16000U', source)
        self.assertNotIn('writeRegister', source)
        self.assertIn('if (status & 0x40U)', source)
        self.assertIn('return false;', source)
        self.assertIn('CB-IN touch cfg', source)
        self.assertIn('0x09, 0x40', source)
        self.assertGreater(source.index('0x09, 0x40'), source.index('0x09, 0xea'))
        self.assertNotIn('0x09, 0x23, 0x02', source)
        self.assertIn('0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0xc0', source)
        self.assertIn('updateKeyChordReport(&keyChord_, nextMask,', source)
        self.assertIn('kReportHomeBit', source)
        self.assertIn('keyHomeDownEdges_', source)
        self.assertIn('pmic_.requestHomeHaptic()', source)
        self.assertIn('CB-HAP chord-home accepted=%u', source)
        self.assertIn('CB-IN keys raw=%u phys=%u mask=%u', source)
        self.assertIn('CB-IN keys init', source)
        self.assertIn('data1Offset = 0;', source)
        self.assertIn('direct=1', source)
        self.assertIn('uint8_t records[kMaxTouchSlots * 8U]', source)
        self.assertIn('slotsSupported * 8U);', source)
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerInputCore.h').read_text(encoding='utf-8')
        self.assertIn('length < object_bytes', core)
        self.assertNotIn('length < object_bytes + 1U', core)
        self.assertIn('updateKeyChordReport', core)
        self.assertIn('kReportHomeBit = 1U << 3', core)
        self.assertIn('kReportVolumeMask', core)
        self.assertIn('KeyChordTracker', core)
        self.assertIn('bus.clkCtl_ = bus.clkCtl400_', source)
        self.assertIn('bus.fastClock_ = true', source)
        self.assertIn('setProperty("PhysicalDeviceUniqueID", inputIdentity)', source)
        self.assertIn('"CheeseburgerTouch" : "CheeseburgerKeys"', source)
        self.assertIn('qupBlockBytes', source)
        self.assertIn('kQupInputBlockMode', source)
        self.assertIn('kQupInBlockReadReq', source)
        self.assertIn('kQupMxInputCnt, kQupConfigDuringRun | (2U', source)
        self.assertIn('bus.lastError_ = 0x505', source)
        self.assertIn('cb_input_power_events', source)
        self.assertIn('touch_.probe();', source)

    def test_board_local_prelink_personalities_match_only_our_devices(self):
        import json
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertEqual(board['kernel']['prelink']['extra_personalities'], 'prelink-personalities.json')
        specs = json.loads((ROOT / 'devices/cheeseburger/prelink-personalities.json').read_text(encoding='utf-8'))
        self.assertEqual(len(specs), 3)
        by_marker = {item['personality']['IOPropertyMatch'].get('PhysicalDeviceUniqueID'): item
                     for item in specs if 'PhysicalDeviceUniqueID' in item['personality'].get('IOPropertyMatch', {})}
        self.assertEqual(set(by_marker), {'CheeseburgerKeys', 'CheeseburgerTouch'})
        virtual = [item for item in specs if 'IOPropertyMatch' not in item['personality']]
        self.assertEqual(len(virtual), 1)
        virtual = virtual[0]
        virtual_personality = virtual['personality']
        self.assertEqual(virtual['bundle'], 'com.apple.iokit.IOHIDFamily')
        self.assertEqual(virtual['name'], 'Cheeseburger Consumer Control Fallback')
        self.assertEqual(virtual_personality['CFBundleIdentifier'], 'com.apple.iokit.IOHIDFamily')
        self.assertEqual(virtual_personality['IOClass'], 'IOHIDEventDriver')
        self.assertEqual(virtual_personality['IOProviderClass'], 'IOHIDInterface')
        self.assertEqual(virtual_personality['IOProbeScore'], 59000)
        self.assertEqual(virtual_personality['DeviceUsagePairs'],
                         [{'DeviceUsagePage': 12, 'DeviceUsage': 1}])
        self.assertEqual(virtual_personality['HIDDefaultBehavior'], '')
        self.assertNotIn('IOMatchDefer', virtual_personality)
        self.assertNotIn('Transport', virtual_personality)
        self.assertNotIn('IOPropertyMatch', virtual_personality)
        expected = {
            'CheeseburgerKeys': (12, 1, 'Consumer'),
            'CheeseburgerTouch': (13, 4, 'Touch'),
        }
        for marker, (page, usage, label) in expected.items():
            item = by_marker[marker]
            personality = item['personality']
            self.assertEqual(item['bundle'], 'com.apple.iokit.IOHIDFamily')
            self.assertIn(label, item['name'])
            self.assertEqual(personality['CFBundleIdentifier'], 'com.apple.iokit.IOHIDFamily')
            self.assertEqual(personality['IOClass'], 'IOHIDEventDriver')
            self.assertEqual(personality['IOProviderClass'], 'IOHIDInterface')
            self.assertEqual(personality['IOProbeScore'], 60000)
            self.assertEqual(personality['DeviceUsagePairs'], [{'DeviceUsagePage': page, 'DeviceUsage': usage}])
            self.assertNotIn('IOMatchDefer', personality)
            self.assertNotIn('Transport', personality)
        kernel = (ROOT / 'scripts/unixnu/kernel.py').read_text(encoding='utf-8')
        self.assertIn("spec.get('extra_personalities')", kernel)
        self.assertIn("'--personalities'", kernel)
        emit = (ROOT / 'kits/XnuPrelink/emit_prelink.py').read_text(encoding='utf-8')
        self.assertIn('extra_personalities', emit)
        self.assertIn("report['extra_personalities']", emit)

    def test_actuator_hal_bundle_and_addon_mount(self):
        source = (ROOT / 'scripts/cheeseburger-haptics-hal.c').read_text(encoding='utf-8')
        for uid in ('Speaker', 'Hawking', 'Actuator', 'Codec'):
            self.assertIn(f'CFSTR("{uid}")', source)
        self.assertIn('VirtualAudio enumerates the built-in HAL devices by UID', source)
        self.assertIn('WORD(d->output != 0)', source)
        self.assertIn('IOConnectCallScalarMethod(haptic_connection, 3, inputs, 3', source)
        self.assertIn('IOConnectCallScalarMethod(haptic_connection, 4, inputs, 4', source)
        self.assertIn('SBButtonForceFeel', source)
        self.assertIn('CFPreferencesCopyValue', source)
        self.assertIn('send_home_haptic_type(type)', source)
        self.assertIn('IOConnectCallScalarMethod(haptic_connection, 5, &input, 1', source)
        self.assertIn('watch_home_haptic_type', source)
        self.assertIn('IOServiceNameMatching("AppleSPUHapticsAudioDriver")', source)
        self.assertIn('diag_nonzero_writes', source)
        self.assertIn('diag_threshold_writes', source)
        self.assertIn('report_hal(4, active_writes, audio_frames, diag_pack())', source)
        self.assertIn('report_hal(5, (UInt64)peak, (UInt64)frames', source)
        self.assertNotIn('IOServiceMatching("AppleSPUHapticsAudioDriver")', source)
        self.assertIn('buffer_rms', source)
        self.assertIn('const bool nonzero = peak >= 128;', source)
        self.assertIn('report_routing_diagnostics', source)
        self.assertIn('probe_virtual_actuator', source)
        self.assertIn('query_virtual_actuator_once', source)
        self.assertIn('sleep(8)', source)
        self.assertIn('VirtualAudioDevice_Default', source)
        self.assertIn('report_hal(20, count', source)
        self.assertIn('2166136261U', source)
        self.assertIn("report_hal(16, all_size", source)
        self.assertIn('VirtualAudioDevice_Actuator', source)
        self.assertIn('0x64616370U', source)
        self.assertIn('MGGetBoolAnswer', source)
        self.assertIn('MGGetStringAnswer', source)
        self.assertIn('MGGetProductType', source)
        self.assertIn('report_hal(23', source)
        self.assertIn('report_mg_string(18', source)
        self.assertIn('IOServiceNameMatching', source)
        self.assertIn('CheeseburgerHaptics_Create', source)
        plist = (ROOT / 'scripts/cheeseburger-haptics-hal.plist').read_text(encoding='utf-8')
        self.assertIn('com.cheeseburger.haptics', plist)
        self.assertIn('CheeseburgerHaptics_Create', plist)
        builder = (ROOT / 'scripts/build-cheeseburger-haptics-hal.py').read_text(encoding='utf-8')
        self.assertIn('CheeseburgerHaptics.driver', builder)
        self.assertIn('codesign', builder)
        packer = (ROOT / 'scripts/build-cheeseburger-haptics-addon.py').read_text(encoding='utf-8')
        self.assertIn('System/Library/Audio/Plug-Ins/HAL', packer)
        self.assertIn('H6ISP.mediacapture', packer)
        self.assertIn("'media', media_dir", packer)
        self.assertIn('torch-plugin', packer)
        self.assertIn('trust-append-module.py', packer)
        for patch_name in ('xnu', 'xnu-12377'):
            patch = (ROOT / 'patches' / patch_name / 'zzy-native-gpu-addon-mount.patch').read_text(encoding='utf-8')
            self.assertIn('/private/var/ngpu/audio', patch)
            self.assertIn('/System/Library/Audio/Plug-Ins/HAL', patch)
            self.assertIn('native_gpu_addon4_stage', patch)
            self.assertIn('/private/var/ngpu/media', patch)
            self.assertIn('/System/Library/MediaCapture', patch)
            self.assertIn('native_gpu_addon5_stage', patch)
            self.assertIn('CB-ADDON mount point=%s stage=%d status=%d', patch)

    def test_torch_and_battery_peripherals_are_guarded_and_published(self):
        source = driver_source()
        pmic = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmicCore.h').read_text(encoding='utf-8')
        combined = source + '\n' + pmic
        for token in (
                'kPmicFlashPpid = 0x3d3U',
                'kPmicChgrPpid = 0x210U',
                'kPmicBatifPpid = 0x212U',
                'kPmicUsbinPpid = 0x213U',
                'kPmicMiscPpid = 0x216U',
                'kGaugeQupBase = 0x0c1b5000ULL',
                'kGaugePinsBase = 0x03537000ULL',
                '0x03538000ULL',
                'kGaugeQupConfig',
                'kPmicChannelCount = 9U',
                'kGccBranchClockOff = 1U << 31',
                'ahbHalt & kGccBranchClockOff',
                'qupCbcr & kGccBranchClockOff',
                'batteryBringupTimerFired',
                'startBatteryBringup',
                'stopBatteryBringup',
                'kBatteryBringupDelayMs',
                'kBatteryStageGapMs',
                'batteryConsoleReady',
                'mode >= 5U',
                'batteryConsoleReady(mode_)',
                'cheeseburger_usb_console_tx_ready',
                'kBatteryConsoleWaitMs',
                'consoleFallback_',
                'com-ready timeout_ms=%u fallback=1',
                'class GaugeReader',
                'class BatteryBringup',
                'stage=1-smb2',
                'stage=2a-gcc',
                'stage=2b-gpio',
                'stage=2c-qup',
                'stage=3-bq-type',
                'stage=4-bq-values',
                'stage=5-snapshot',
                'stage=6-publish',
                'torchOffsetWritable(offset)',
                'torchCurrentCodeForLevel(level)',
                'spmiMirrorReadValid(mirrorRead, rev2, mirrored)',
                'forceTorchOffHardware(',
                'kTorchAutoOffMs = 300000U',
                'class AppleH6CamIn : public IOService',
                'class CheeseburgerTorchClient : public IOUserClient',
                'strcmp(process, "mediaserverd")',
                'NativeSandboxGrantProcess',
                'class CheeseburgerBattery {',
                'IOPMPowerSource *powerSource_ = nullptr;',
                'IOPMPowerSource::powerSource()',
                'powerSource_->setProperty(',
                'readGauge16(kGaugeStateOfCharge',
                'kGaugeExpectedType = 0x0421U',
                'parseChargerSignals(',
                'powerSource_->registerService();',
                'messageClients(kIOPMMessageBatteryStatusHasChanged);',
                'CB-TORCH on ',
                'CB-BATT sample=',
                'CB-BATT pmic slot=',
                'publish=%u',
                'kTypecPbsEnabled',
                'kTypecUfpEnableCmd',
                'spmiWriteAtLocked(',
                'spmiSecureWriteAtRaw(',
                'kPmicSecureAccess',
                'kPmicSecureAccessKey',
                'kPmicSecureOffsetMin',
                'batteryRecoveryEnabled()',
                'rearmUsbTypeC()',
                'CB-BATT typec-rearm',
                'pbs_write=%d pbs_read=%d pbs_ok=%d role_write=%d',
                'sw_ok=%d ok=%d rb=%d/%d/%d',
                'typec-error action=',
                'cheeseburger-battery-recover',
                'batteryRecover',
                'kBatteryFastMs',
                'kBatteryFastTicks',
                'usbRecoveryAttempted_',
                'usbRecoveryArmed_',
                'CB-BATT rawe',
                'CB-BATT tl n=',
                'CB-BATT usbin raw=',
                'kPmicRradcPpid = 0x245U',
                'kRradcRrAdcCtl',
                'kRradcAdcCtlContinuous',
                'kRradcUsbInVTrigger',
                'kRradcUsbInVEveryCycle',
                'kRradcUsbInVStatus',
                'kRradcUsbInVLsb',
                'kRradcUsbInVMsb',
                'kRradcVoltScaleNum = 20000U',
                'kRradcVoltScaleDen = 1024U',
                'rradcUpdate(',
                'readUsbInVoltage()',
                'usbinAdcEnabled()',
                'cheeseburger-battery-usbin-adc',
                'cheeseburger-battery-apsd-cc',
                'kUsbinApsdStartOnCcBit = 0x80U',
                'kUsbinTaperTimerSelCfg',
                'kUsbinLoadCfg',
                'kMiscCfg = 0x52U',
                'clearApsdStartOnCc()',
                'apsdCcFixEnabled()',
                'CB-BATT typec-ccfix',
                'cheeseburger-battery-allow',
                'kUsbinAdapterAllowMask = 0x0fU',
                'kUsbinAdapterAllowVendorRemoval = 0x07U',
                'setUsbinAdapterAllow(',
                'adapterAllowFixEnabled()',
                'CB-BATT typec-allow',
                'kPmicOtgPpid = 0x211U',
                'kOtgStatusReg = 0x09U',
                'kOtgCmdReg = 0x40U',
                'kOtgCfgReg = 0x53U',
                'readOtgState()',
                'otgBoostOn()',
                'cheeseburger-battery-otg-off',
                'otgOffFixEnabled()',
                'disableOtgBoost()',
                'CB-BATT typec-otg keep-off',
                'amperageMa = static_cast<int32_t>(currentRawMa_)',
                'adapterAllowAttempted_',
                'kUsbinPresentMv = 4300U',
                'kUsbinTypeCStatus1',
                'kUsbinTypeCStatus5',
                'kMiscAiclStatus',
                'kUsbinOptions1Cfg',
                'kUsbinIclOptions',
                'kUsbinAdapterAllowCfg',
                'kUsbinAiclOptionsCfg',
                'absolutetime_to_nanoseconds'):
            self.assertIn(token, combined)
        self.assertNotIn('data-reset', source)
        self.assertNotIn('otgOffAttempted_', source)
        self.assertNotIn('otgOffInitDone_', source)
        self.assertIn('cheeseburger-torch', source)
        self.assertIn('cheeseburger-battery', source)
        self.assertIn('cheeseburger-battery-recover', source)
        self.assertIn('cheeseburger-battery-usbin-adc', source)
        # The RRADC probe must not gate usbin_v on the charger's own present
        # answer, and must not touch SMB2 while reading the ADC.
        pmic_h_all = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic.h').read_text(encoding='utf-8')
        adc_section = pmic_h_all[pmic_h_all.index('bool readUsbInVoltage()'):pmic_h_all.index('bool usbinAdcEnabled()')]
        self.assertIn('rradcUpdate(kRradcUsbInVTrigger', adc_section)
        self.assertIn('rradcUpdate(kRradcRrAdcCtl', adc_section)
        self.assertNotIn('chargerUsbinInt_', adc_section)
        self.assertNotIn('rearmUsbTypeC', adc_section)
        # The new diagnostic bytes and the RRADC result must appear in the
        # 100 ms timeline / raw extended line.
        battery_h = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerBattery.h').read_text(encoding='utf-8')
        self.assertIn('kUsbinOptions2Cfg', battery_h)
        self.assertIn('kUsbinAicl5vThreshold', battery_h)
        self.assertIn('kChgrStatus2', battery_h)
        self.assertIn('kUsbinTaperTimerSelCfg', battery_h)
        self.assertIn('kMiscCfg', battery_h)
        # The APSD_START_ON_CC experiment must only touch TYPE_C_CFG bit7,
        # read back, and restore the captured value on failure.
        ccfix = pmic_h_all[pmic_h_all.index('bool clearApsdStartOnCc()'):pmic_h_all.index('bool updateFlash(')]
        self.assertIn('kUsbinTypeCCfg', ccfix)
        self.assertIn('kUsbinApsdStartOnCcBit', ccfix)
        self.assertNotIn('kUsbinTypeCSwCtrl', ccfix)
        self.assertNotIn('kMiscPbsSelect', ccfix)
        self.assertIn('restore=', ccfix)
        allowfix = pmic_h_all[pmic_h_all.index('bool setUsbinAdapterAllow('):pmic_h_all.index('bool clearApsdStartOnCc()')]
        self.assertIn('kUsbinAdapterAllowCfg', allowfix)
        self.assertIn('kUsbinAdapterAllowMask', allowfix)
        self.assertNotIn('kUsbinTypeCSwCtrl', allowfix)
        self.assertNotIn('kUsbinTypeCCfg', allowfix)
        self.assertIn('restore=', allowfix)
        self.assertIn('adc=%u/%umV/%d/%x', battery_h)
        # The Type-C rearm must go through the locked secure-access pair and
        # verify PBS before changing the role; the experiment switch gates it.
        pmic_h = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic.h').read_text(encoding='utf-8')
        rearm = pmic_h[pmic_h.index('bool rearmUsbTypeC()'):pmic_h.index('bool updateFlash(')]
        self.assertIn('if (!batteryRecoveryEnabled())', rearm)
        self.assertIn('spmiSecureWriteAtRaw(rwChannel_[kMiscChannel]', rearm)
        self.assertLess(rearm.index('spmiSecureWriteAtRaw(rwChannel_[kMiscChannel]'),
                        rearm.index('spmiWriteAtRaw(rwChannel_[kUsbinChannel]'))
        self.assertIn('pbsZero = pbsRead && pbsAfter == 0U', rearm)
        self.assertIn('if (pbsZero)', rearm)
        self.assertIn('rollbackSw', rearm)
        self.assertIn('rollbackPbs', rearm)
        self.assertNotIn('spmiWriteAtRaw(rwChannel_[kMiscChannel]', rearm)
        # Battery work must not run in the synchronous key/touch init path.
        init_start = source.index('bool init(uint32_t hapticMode')
        init_end = source.index('bool systemHapticAvailable()', init_start)
        self.assertNotIn('probeChargerRead(', source[init_start:init_end])
        start_section = source[source.index('bool start(IOService *provider) override\n    {'):source.index('void stop(IOService *provider) override', source.index('bool start(IOService *provider) override\n    {'))]
        self.assertNotIn('startBatteryService(', start_section)
        self.assertIn('startBatteryBringup(this, &pmic_, pmic_.batteryMode_, workLoop_)', start_section)
        self.assertNotIn('IOTimerEventSource *batteryTimer_', source)
        self.assertNotIn('BatteryBringup batteryBringup_', source)
        self.assertNotIn('ChargerSignals chargerSignals_', source)
        usb_console = (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBConsole.cpp').read_text(encoding='utf-8')
        self.assertIn('cheeseburger_usb_console_tx_ready', usb_console)
        self.assertIn('session==current && dtr()', usb_console)
        self.assertIn('__atomic_load_n(&cheeseburger_usb_cdc_requested', source)
        self.assertIn('(session & 1U) != 0U && ready == session', source)
        self.assertIn('consoleWaitTicks_ * kBatteryStageGapMs >= kBatteryConsoleWaitMs', source)
        boot_section = source[source.index('bool tick()'):source.index('void release()', source.index('bool tick()'))]
        self.assertIn('mode_ == 1U', boot_section)
        self.assertIn('mode_ == 2U', boot_section)
        self.assertIn('mode_ == 3U', boot_section)
        self.assertIn('mode_ == 4U', boot_section)
        self.assertIn('if (!startBatteryService(pmic_, owned, charger_, snapshot))', boot_section)

        build = (ROOT / 'scripts/build-cheeseburger-torch-plugin.py').read_text(encoding='utf-8')
        for token in ('arm64-apple-ios16.0', '/System/Library/MediaCapture/',
                      "NAME = 'H6ISP.mediacapture'", 'CaptureDeviceCreate',
                      'codesign', 'CDHash'):
            self.assertIn(token, build)
        plugin = (ROOT / 'scripts/cheeseburger-torch-plugin.m').read_text(encoding='utf-8')
        for token in ('BWFigCaptureDeviceVendor', 'FigFlashlight', 'TorchLevel',
                      'AppleH6CamIn', 'mediaserverd', 'copyStreamForFlashlightWithPosition',
                      'HighCurrentTorchEnabled', 'initWithDeviceCreateFunction:',
                      'takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:',
                      'activeDeviceEquals:', 'unregisterCallbacksForClient:',
                      'torch_placeholder_create', 'gDeviceCreateFunctionOffset'):
            self.assertIn(token, plugin)
        self.assertNotIn('activeDefaultDeviceEquals:', plugin)
        self.assertNotIn('prefersDeviceInvalidatedImmediately:', plugin)
        self.assertNotIn('unregisterClient:', plugin)

    def test_abi_builder_pins_20g81_and_checks_vtable(self):
        script = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn('c0235ada3c3e9f721b31a9aa2ca7c62c63cc088e325b79af6cf9c4b8c41831cf', script)
        self.assertIn('15c986bb04d0abbf87910f24b4260f0b20c8d78249ce7207b39a57caa082cfb7', script)
        self.assertIn('IOHID_SLOTS = 207', script)
        self.assertIn('IOHID_PURE_SLOT = 180', script)
        self.assertIn('original_instance_size', script)
        self.assertIn('run_host_test()', script)
        for name in ('CheeseburgerBattery.h', 'CheeseburgerHaptics.h', 'CheeseburgerTorch.h'):
            self.assertIn(name, script)

    def test_uefi_npa_touch_power_request_and_handoff(self):
        dxe = (ROOT / 'package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c').read_text(encoding='utf-8')
        for token in ('/pmic/client/touch_screen', '0x79d6c870', 'CreateSyncClientEx',
                      '1U << 6', 'ScalarRequest', 'UNIXNU_TOUCH_POWER_ACTIVE    2U',
                      'UNIXNU_TOUCH_POWER_VARIABLE', 'NpaProtocolReady',
                      'gBS->RegisterProtocolNotify'):
            self.assertIn(token, dxe)
        inf = (ROOT / 'package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.inf').read_text(encoding='utf-8')
        self.assertIn('gUniXNUVariableGuid', inf)
        boot = (ROOT / 'package/UniXNUPkg/Library/UniXNULib/Boot.c').read_text(encoding='utf-8')
        for token in ('UNIXNU_TOUCH_POWER_VARIABLE', 'cb-tp=%08x cb-ts=%08x',
                      'Entry->Args = TouchArgs', 'Entry->Args = (CHAR16 *)OriginalArgs'):
            self.assertIn(token, boot)
        libinf = (ROOT / 'package/UniXNUPkg/Library/UniXNULib/UniXNULib.inf').read_text(encoding='utf-8')
        self.assertIn('gUniXNUVariableGuid', libinf)
        driver = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cb-tp"', driver)
        self.assertIn('PE_parse_boot_argn("cb-ts"', driver)

    def test_pmic_offline_core_test_covers_policy_and_stop_cases(self):
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn('cheeseburger_pmic_core', build)
        self.assertIn('CheeseburgerPmicCore.h', build)
        test = (ROOT / 'tests/macos/cheeseburger_pmic_core.cpp').read_text(encoding='utf-8')
        for token in ('spmiClassifyStatus', 'spmiLaneTimeout', 'spmiOwnerAllowed',
                      'hapticConservativeWriteValue', 'HapticAction::StopDeadline',
                      'HapticAction::StopFault', 'HapticPhase::Locked',
                      'HapticAction::StopCancel'):
            self.assertIn(token, test)

    def test_mss_scm_core_covers_multi_vm_layout_and_isolation(self):
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn('cheeseburger_mss_load_core', build)
        self.assertIn('CheeseburgerMssLoadCore.h', build)
        header = (INPUT_DIR / 'CheeseburgerMssLoadCore.h').read_text(encoding='utf-8')
        test = (ROOT / 'tests/macos/cheeseburger_mss_load_core.cpp').read_text(encoding='utf-8')
        for token in ('ShareHlosAndMss', 'ReturnSharedToHlos', 'ReturnMssToHlos',
                      'HandoffSharedToMss', 'MbaReturnPending', 'ModemReturnPending',
                      'ScmOwnership::Unknown', 'OwnershipEvidence',
                      'validateOwnershipEvidence', 'MissingSource',
                      'PartialCoverage', 'DifferentBoot', 'Stale',
                      'OwnershipMismatch', 'ScmOwnership::HlosOnly',
                      'onAuthTimeout'):
            self.assertIn(token, header)
        for token in ('ShareReclaimFlow', 'MssLoadFlow', 'SharedRollbackPending',
                      'CompleteAuthFailedReturned', 'CompleteMssOwned',
                      'MbaReturnResult', 'onAuthAmbiguous', 'validEvidence',
                      'missingSource', 'partial', 'conflict', 'stale',
                      'differentBoot', 'wrongOwner'):
            self.assertIn(token, test)
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerMssLoadCore.h"', source)
        self.assertIn('cbScmMemProtInPage', source)

    def test_offline_core_test_covers_required_protocol_cases(self):
        test = (ROOT / 'tests/macos/cheeseburger_input_core.cpp').read_text(encoding='utf-8').lower()
        for token in ('decodetouchframe', 'normalizeaxis', 'sampledebouncedbutton',
                      'sparse', 'short frame', 'failure', 'suppressed'):
            self.assertIn(token, test)

    def test_w1_rpm_version_probe_is_bounded_and_logged(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        header = (INPUT_DIR / 'CheeseburgerSmemProbe.h').read_text(encoding='utf-8')
        self.assertIn('probe >= 1 && probe <= 36', source)
        self.assertIn('if (probe == 17 && sample >= 2) w1RpmVersion(sample);', source)
        for token in ('CB-WU n=%u rc=', 'CB-WU n=2 gate=', 'CB-WU n=%u ackSend=',
                      'w1RpmSendFrame(', 'w1RpmIrqMap()'):
            self.assertIn(token, source)
        for token in ('rpmGate(', 'rpmHeader(0, 1)', 'rpmHeader(1, 1)',
                      'rpmDecodeFrame(', 'rpmFrameBytes(', 'rpmIrqMask = 1'):
            self.assertIn(token, source + header)
        self.assertIn('w1RpmScan(', source)
        self.assertIn('openReq=', source)
        self.assertIn('received > 128', source)

    def test_w1_rpm_open_probe_is_bounded_and_logged(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('probe >= 1 && probe <= 36', source)
        self.assertIn('if (probe == 18 && sample >= 2) w1RpmOpen(sample);', source)
        for token in ('CB-WV', 'w1RpmTxAppend(', 'w1RpmOpenPoll(',
                      'w1RpmReadToc(', 'openSend=', 'localOpenAck=',
                      'rpm_requests', '0x5f6d7072u', '0x75716572u', '0x73747365u'):
            self.assertIn(token, source)
        self.assertIn('afterTx.tail == afterTx.head', source)

    def test_w1_rpm_request_probe_is_bounded_and_safe(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('if (probe == 19 && sample >= 2) w1RpmOpen(sample);', source)
        self.assertIn('if (probe == 19 && sample == 4) w1RpmRequest(sample);', source)
        for token in ('CB-WX', 'w1RpmRequest(', 'w1RpmRequestPoll(',
                      'w1RpmParseAnswer(', 'RpmW1RequestCorrelator',
                      'observeReplyExpected', '0x00716572u',
                      '0x7a7a7a7au', '0x6c766c76u', 'msgId = 1'):
            self.assertIn(token, source)
        self.assertIn('ms <= 2000', source)
        self.assertIn('w1RpmRequestSent', source)

    def test_gpu_a1_is_default_off_debug_only_read_only_and_wired(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA1Core.h', 'CheeseburgerGpuA1.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA1', component['runtime_identifiers'])

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertNotIn('cb-gpu-a1=1', board['payload']['kernel_args'])
        self.assertIn('gpu-addon=1', board['payload']['kernel_args'])

        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerGpuA1.h"', native)
        call = 'cheeseburger_gpu_a1_io::runGpuA1Once();'
        self.assertIn(call, native)
        self.assertLess(native.index(call), native.index('if (gInputStarted) return;'))

        adapter = (INPUT_DIR / 'CheeseburgerGpuA1.h').read_text(encoding='utf-8')
        core = (INPUT_DIR / 'CheeseburgerGpuA1Core.h').read_text(encoding='utf-8')
        combined = core + '\n' + adapter
        self.assertIn('PE_parse_boot_argn(', adapter)
        self.assertIn('"cb-gpu-a1"', adapter)
        self.assertIn('if (!gpuA1Requested(parsed, requested)) return;', adapter)
        self.assertLess(adapter.index('if (!gpuA1Requested(parsed, requested)) return;'),
                        adapter.index('IOLog("CB-GA1 stage=gate source=bootarg'))
        self.assertIn('once.tryEnter()', adapter)
        self.assertIn('LogPolicyState::Enabled', adapter)
        self.assertIn('boardIdentityMatches', adapter)
        self.assertIn('finishSkip("board", "wrong-board", 0U)', adapter)
        self.assertIn('kIOMapReadOnly', adapter)
        self.assertIn('pinnedResourcePlanValid(plan)', adapter)
        self.assertLess(adapter.index('gpuccBusGate(gcc_observed)'),
                        adapter.index('mapReadOnlyWindow(plan.gpucc_base'))
        self.assertIn('mmio_reads=%u writes=0 services=0', adapter)
        self.assertIn('stage=gcc-read', adapter)
        self.assertIn('stage=gpucc-read', adapter)
        self.assertIn('stage=core', adapter)
        for token in ('writeMmio(', 'write32(', 'writeState32', 'registerService',
                      'IOService::start(',
                      'w1Rpm',
                      'w1Smem', 'IOSleep(', 'IODelay(', 'mapReadOnlyWindow(plan.kgsl_base',
                      'mapReadOnlyWindow(0x05000000'):
            self.assertNotIn(token, combined)
        self.assertNotIn('CFBundleIdentifier', adapter)

        core_test = (ROOT / 'tests/macos/cheeseburger_gpu_a1_core.cpp').read_text(encoding='utf-8')
        for token in ('gpuA1Requested', 'OnceGate', 'LogPolicyState::Enabled',
                      'boardIdentityMatches', 'branchClockState', 'rcgClockState',
                      'gpuPowerDomainState', 'gpuccBusGate', 'PowerUnknown',
                      'ClockUnknown', 'CoreBusUnknown', 'a1-deferred-a2'):
            self.assertIn(token, core_test)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a1_core', 'CheeseburgerGpuA1Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA1.h'", build)

    def test_gpu_a2a_is_zero_write_contract_gated_and_wired(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2Core.h', 'CheeseburgerGpuA2.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2', component['runtime_identifiers'])

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertNotIn('cb-gpu-a2a=1', board['payload']['kernel_args'])
        self.assertNotIn('w1=', ' '.join(board['payload']['kernel_args']))
        self.assertIn('gpu-addon=1', board['payload']['kernel_args'])

        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerGpuA2.h"', native)
        call = 'cheeseburger_gpu_a2_io::runGpuA2AOnce();'
        self.assertIn(call, native)
        self.assertLess(native.index(call), native.index('cheeseburger_gpu_a1_io::runGpuA1Once();'))

        core = (INPUT_DIR / 'CheeseburgerGpuA2Core.h').read_text(encoding='utf-8')
        adapter = (INPUT_DIR / 'CheeseburgerGpuA2.h').read_text(encoding='utf-8')
        combined = core + '\n' + adapter
        self.assertIn('"cb-gpu-a2a"', adapter)
        self.assertIn('"w1"', adapter)
        self.assertIn('"cb-gpu-a1"', adapter)
        self.assertIn('gpuA2aGate(', adapter)
        self.assertIn('EvidenceState::Unproven', core)
        self.assertIn('kCurrentWriteContract', core)
        self.assertIn('evaluateAdmissions', core)
        self.assertIn('stage=admission', adapter)
        self.assertIn('evidenceStateName(plan.owner)', adapter)
        self.assertIn('kGpuCxGdscBase = 0x05066004ULL', core)
        self.assertIn('kGpuCxGdscHwCtrl = 0x05066008ULL', core)
        self.assertIn('kGdsTimeoutPolls = 500U', core)
        self.assertIn('kDisableSettleUs = 100U', core)
        self.assertIn('no_status_check_on_disable', core)
        self.assertIn('core-bus-incomplete', core)
        self.assertIn('vote-released-still-on', core)
        self.assertIn('write-contract-unqualified', core)
        self.assertIn('reg=cx_hw_ctrl', adapter)
        self.assertIn('stage=cx-state', adapter)
        self.assertIn('stage=bus-check', adapter)
        self.assertIn('stage=write-contract', adapter)
        self.assertIn('recovery=not-needed first_error=%s', adapter)
        self.assertIn('kIOMapReadOnly', adapter)
        for token in ('writeMmio(', 'write32(', 'writeState32', 'kIOMapWrite',
                      'registerService', 'IOService::start(',
                      'w1Rpm', 'w1Smem', 'IOSleep(', 'IODelay(', 'thread_',
                      'mapReadOnlyWindow(plan.kgsl', 'mapReadOnlyWindow(0x05000000',
                      'a540_zap', 'subsystem_get', 'gpu_gx_gdscr',
                      'gpucc_gx_gdscr'):
            self.assertNotIn(token, combined)
        self.assertNotIn('0x05040001', combined.lower())

        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2_core.cpp').read_text(encoding='utf-8')
        for token in ('gpuA2aGate', 'kEnableMaxPolls', 'kDisableSettleUs',
                      'OffCollapsed', 'HwControl', 'FeedbackConflict',
                      'ExternalOrPending', 'vote-released-still-on',
                      'hw-control-raced', 'enable-timeout', 'disable-write-not-stuck',
                      'WriteEnable', 'WriteDisable', 'writes == 2U'):
            self.assertIn(token, host)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2_core', 'CheeseburgerGpuA2Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2.h'", build)
    def test_gpu_a2a1_is_bounded_bimc_gfx_only_and_wired(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2A1Core.h', 'CheeseburgerGpuA2A1.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA21', component['runtime_identifiers'])

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertNotIn('cb-gpu-a2a1=1', board['payload']['kernel_args'])
        self.assertNotIn('cb-gpu-a2a=1', board['payload']['kernel_args'])

        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerGpuA2A1.h"', native)
        call = 'cheeseburger_gpu_a2a1_io::runGpuA2A1Once();'
        self.assertIn(call, native)
        self.assertLess(native.index(call),
                        native.index('cheeseburger_gpu_a2_io::runGpuA2AOnce();'))

        core = (INPUT_DIR / 'CheeseburgerGpuA2A1Core.h').read_text(encoding='utf-8')
        adapter = (INPUT_DIR / 'CheeseburgerGpuA2A1.h').read_text(encoding='utf-8')
        code = '\n'.join(line for line in adapter.splitlines()
                          if not line.lstrip().startswith('//'))
        self.assertIn('kGccBimcGfxOffset = 0x00046040U', core)
        self.assertIn('kEnablePreDelayUs = 5U', core)
        self.assertIn('kPollDelayUs = 1U', core)
        self.assertIn('kMaxEnablePolls = 500U', core)
        self.assertIn('kMaxReleasePolls = 500U', core)
        self.assertIn('"cb-gpu-a2a1"', adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"'):
            self.assertIn(token, adapter)
        self.assertIn('a2a1Gate(', adapter)
        self.assertEqual(code.count('IODeviceMemory::withRange('), 1)
        self.assertNotIn('kIOMapReadOnly', code)
        self.assertEqual(code.count('writeGccState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('readGccState32(gcc, res.bimc_gfx_offset)'), 4)
        for forbidden in ('0x0506', '0x0504', '0x71004', '0x71010',
                          'rpm', 'kgsl', 'smmu', 'zap', 'gfx3d', 'gdsc'):
            self.assertNotIn(forbidden, code.lower())

        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2a1_core.cpp').read_text(encoding='utf-8')
        for token in ('ReadBaseline', 'WriteEnable', 'PollEnable', 'ReadRelease',
                      'WriteRelease', 'PollRelease', 'already-held',
                      'baseline-conflict-on', 'baseline-unknown', 'enable-timeout',
                      'release-write-not-stuck', 'released-still-on',
                      'm.release_value != m.baseline_raw'):
            self.assertIn(token, host)

        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2a1_core', 'CheeseburgerGpuA2A1Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A1.h'", build)

    def test_gpu_a2a2_is_read_only_cx_and_wired(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2A2Core.h', 'CheeseburgerGpuA2A2.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA22', component['runtime_identifiers'])

        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertNotIn('cb-gpu-a2a2=1', board['payload']['kernel_args'])

        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerGpuA2A2.h"', native)
        self.assertIn('cheeseburger_gpu_a2a2_io::runGpuA2A2Once();', native)
        self.assertLess(native.index('cheeseburger_gpu_a2a2_io::runGpuA2A2Once();'),
                        native.index('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();'))

        core = (INPUT_DIR / 'CheeseburgerGpuA2A2Core.h').read_text(encoding='utf-8')
        adapter = (INPUT_DIR / 'CheeseburgerGpuA2A2.h').read_text(encoding='utf-8')
        code = '\n'.join(line for line in adapter.splitlines()
                          if not line.lstrip().startswith('//'))
        self.assertIn('kGccBimcGfxOffset = 0x00046040U', core)
        self.assertIn('kGccGpuCfgAhbOffset = 0x00071004U', core)
        self.assertIn('kGccGpuBimcGfxOffset = 0x00071010U', core)
        self.assertIn('kGpuccCxGdscrOffset = 0x00001004U', core)
        self.assertIn('kGpuccCxHwCtrlOffset = 0x00001008U', core)
        self.assertIn('evaluateCxPrereq', core)
        self.assertIn('CxRequestMachine', core)
        self.assertIn('"cb-gpu-a2a2"', adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"', '"cb-gpu-a2a1"'):
            self.assertIn(token, adapter)
        self.assertEqual(code.count('writeState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertNotIn('writeState32(gpucc', code)
        self.assertIn('mach_absolute_time()', code)
        self.assertIn('stage=summary', code)
        self.assertIn('elapsed_us=%llu', code)

        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2a2_core.cpp').read_text(encoding='utf-8')
        for token in ('evaluateCxPrereq', 'cx-hw-control', 'cx-enable-timeout',
                      'cx-withdraw-not-stuck', 'released-still-on', 'cxReqClockReleaseAllowed'):
            self.assertIn(token, host)

        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2a2_core', 'CheeseburgerGpuA2A2Core.h')", build)

    def test_w1_rpm_voltage_vote_probe_is_bounded_and_gated(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('probe >= 1 && probe <= 36', source)
        self.assertIn('if (probe == 20 && sample >= 2) w1RpmOpen(sample);', source)
        self.assertIn('if (probe == 20 && sample == 4) w1RpmVote(sample);', source)
        for token in ('w1RpmVote(', 'w1RpmVoteRequest(', 'w1RpmVoteSent',
                      'vote blocked openReady=0', '0x78637772u', '0x786d7772u',
                      '384u', '0x6c766c76u', 'cxOk', 'mxOk',
                      'vote done cx=1 mx=%u', 'ms <= 2000'):
            self.assertIn(token, source)
        self.assertIn('if (!cxOk)', source)
        self.assertLess(source.index('if (!cxOk)'), source.index('0x786d7772u'))
        self.assertLess(source.index('0x78637772u'), source.index('0x786d7772u'))

    def test_w1_mss_clock_enable_probe_is_gated_and_bounded(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('if (probe == 21 && sample >= 2) w1RpmOpen(sample);', source)
        self.assertIn('if (probe == 21 && sample == 4) w1RpmVote(sample);', source)
        self.assertIn('if (probe == 21 && sample == 4) w1MssClockEnable(sample);', source)
        start = source.index('static void w1MssClockEnable')
        end = source.index('static void w1MssClocks', start)
        function = source[start:end]
        for token in ('CB-WY', 'w1RpmVoteCxOk', 'w1RpmVoteMxOk',
                      '0x78637772u', '0x786d7772u', '0x6e657773u',
                      '0x8a000', '0x8a004', '0x8a03c', '0x8a040',
                      '0x4401c', '0x38004', '0x38000', '0x52004',
                      '0x5200c', '0x79000', 'clocks blocked',
                      'swen cx', 'swen mx', 'clocks done',
                      '0x0000616du', '100u', 'cxload'):
            self.assertIn(token, function)
        self.assertIn('static bool w1MssClockOn(', source)
        self.assertIn('state == 0u || state == 0x20000000u', source)
        self.assertIn('if (w1MssClockOn(after)) return true;', source)
        self.assertIn('for (unsigned i = 0; i < 100; ++i)', source)
        self.assertNotIn('writeMmio(gcc, kRestart', function)
        self.assertIn('w1MssClocksOk', source)

    def test_w1_mss_proxy_clock_votes_are_bounded_and_gated(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('if (probe == 22 && sample >= 2) w1RpmOpen(sample);', source)
        self.assertIn('if (probe == 22 && sample == 4) w1RpmVote(sample);', source)
        self.assertIn('if (probe == 22 && sample == 4) w1MssClockEnable(sample);', source)
        self.assertIn('if (probe == 22 && sample == 4) w1MssProxyClockVotes(sample);', source)
        start = source.index('static void w1MssProxyClockVotes')
        end = source.index('static void w1MssMdtAuth', start)
        function = source[start:end]
        for token in ('CB-WZ', 'proxy blocked', 'w1MssClocksOk', 'w1RpmKvpRequest',
                      '0x306b6c63u', '0x62616e45u', '0x54415453u', '2147484u',
                      'sendOne(6, 0u, 0u, 0x62616e45u, 1u)',
                      'sendOne(7, 1u, 0u, 0x62616e45u, 1u)',
                      'sendOne(8, 0u, 1u, 0x54415453u, 2147484u)',
                      'sendOne(9, 1u, 1u, 0x54415453u, 2147484u)',
                      'proxy done'):
            self.assertIn(token, function)
        self.assertNotIn('writeMmio', function)
        self.assertLess(function.index('sendOne(6,'), function.index('sendOne(7,'))
        self.assertLess(function.index('sendOne(7,'), function.index('sendOne(8,'))
        self.assertLess(function.index('sendOne(8,'), function.index('sendOne(9,'))
        self.assertIn('uint32_t state, uint32_t type, uint32_t id', source)

    def test_w1_mss_mba_start_is_gated_and_bounded(self):
        source = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        auth_core = (INPUT_DIR / 'CheeseburgerMssAuthCore.h').read_text(encoding='utf-8')
        builder = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn('#include <libkern/crypto/sha2.h>', source)
        self.assertIn('#include "CheeseburgerMssAuthCore.h"', source)
        self.assertIn('const bool mbaStartMode = probe >= 23 && probe <= 35;', source)
        self.assertIn('#include "CheeseburgerMssPlanCore.h"', source)
        plan_core = (INPUT_DIR / 'CheeseburgerMssPlanCore.h').read_text(encoding='utf-8')
        for token in ('compileLoadPlan', 'validateMemoryEvidence', 'kTargetBase',
                      'OutsideFull', 'OutsideOverlap', 'PayloadOverlap', 'XnuOverlap',
                      'kBoardReserved', 'CheeseburgerModemManifest.h'):
            self.assertIn(token, plan_core)
        self.assertIn('if (mbaStartMode && sample >= 2) w1RpmOpen(sample);', source)
        self.assertIn('if (mbaStartMode && sample == 4) w1RpmVote(sample);', source)
        self.assertIn('if (mbaStartMode && sample == 4) w1MssClockEnable(sample);', source)
        self.assertIn('if (mbaStartMode && sample == 4) w1MssProxyClockVotes(sample);', source)
        self.assertIn('if (!a2b14_guard_selected &&', source)
        self.assertIn('PE_parse_boot_argn("w1", &probe, sizeof(probe)) && (probe >= 1 && probe <= 36)', source)
        self.assertIn('const bool rpmHandshakeOnly = probe == 18;', source)
        self.assertIn('if (probe == 36) {', source)
        self.assertIn('w1MssPlanPreflight();', source)
        self.assertIn('CB-MP n=1 done ok=1 reason=ok', source)
        for token in ('const unsigned mdtAuthProfile = probe == 34 ? 1u :',
                      '(probe == 35 ? 2u : 0u);',
                      'probe == 28 || (probe >= 31 && probe <= 35),',
                      'probe >= 31 && probe <= 35,',
                      'probe >= 32 && probe <= 35,',
                      'probe == 33 || probe == 34 || probe == 35,',
                      'mdtAuthProfile);'):
            self.assertIn(token, source)
        start = source.index('static void w1MssMbaStart')
        end = source.index('static void w1MssClocks', start)
        function = source[start:end]
        for token in ('CB-AA', 'mba blocked clocks=', 'mba unavailable',
                      'mba bad-size=', 'mba bad-magic=', 'mba blocked overlap=',
                      'mbaImage', 'mbaImageEnd', '0x464c457fu',
                      '0x04080000ULL', '0x04180000ULL', '0x00179000ULL',
                      '0x94500000ULL', 'kMbaBytes = 0x200000U',
                      'pre q6 reset=', 'pre rmb image=', 'copy=%u',
                      'readMmio(q6, 0x14)', 'readMmio(q6, 0x30)', 'readMmio(q6, 0x34)', 'readMmio(q6, 0xc4)',
                      'bhs62=%x ok=%u', 'mempwr=%x', 'pbl=%x',
                      'mba status=%x proto=%x meta=%x debug=%x ok=%u',
                      'done mba=1 modem=0', 'w1MssClocksOk', 'w1MssProxyOk',
                      'if (holdReset)', 'CB-AA n=4 hold reset=%x gfmux=%x pwr=%x mem=%x',
                      'steppedRelease', 'CB-AC n=4 release', 'CB-AC n=4 clock-pre',
                      'CB-AC n=4 clock-post', 'lowScm', 'CB-AD n=4 scm page',
                      'CB-AD n=4 scm roundtrip', 'cbScmAssignMbaInPage',
                      'splitRelease', 'CB-AG n=4 core-release', 'CB-AG n=4 clock-stopped',
                      'CB-AG n=4 exec-release', 'abDiag', 'haltTest', 'CB-AP n=4 halt', 'CB-AP n=4 q6 rst_evb', 'CB-AP n=4 imem',
                      'CB-AQ n=4 halt-modem', 'earlyRmb', 'CB-AJ n=4 s0', 'CB-AJ n=4 s%u',
                      'lateRmb', 'CB-AK n=4 s%u', 'CB-AK n=4 rmb-done', 'IOSleep(1)',
                      'postReady', 'CB-AL n=4 ready', 'CB-AL n=4 alive', 'CB-AL n=4 chg',
                      'CB-AL n=4 obs-done', '%s n=4 not-ready',
                      'mdtAuthProfile', 'profile200908', 'authTag', 'aliveTag',
                      'w1MssAuthImagesValid(profile200908',
                      'CB-AN n=4 auth profile=200908',
                      '%s n=4 ready', 'w1MssMdtAuth(rmb, profile200908)',
                      'cb_mba_200908_image', 'cb_modem_mdt_200908_image',
                      'us >= static_cast<uint64_t>(lateMs[next]) * 1000u',
                      'kMbaBase + 0x100000ULL', 'staticPhys'):
            self.assertIn(token, function)
        # The MODEM.MDT branch must return before the old Q6 read path.
        mdt_branch = function.index('} else if (mdtAuth) {')
        mdt_call = function.index('w1MssMdtAuth(rmb, profile200908);', mdt_branch)
        mdt_return = function.index('return;', mdt_call)
        old_exec = function.index('CB-AG n=4 exec-release', mdt_return)
        self.assertLess(mdt_return, old_exec)
        # The authentication helper is RMB-only and selects the same-version blob pair.
        helper_start = source.index('static void w1MssMdtAuth')
        helper_end = source.index('}  // namespace', helper_start)
        helper = source[helper_start:helper_end]
        for token in ('const char *tag = use200908 ? "CB-AN" : "CB-AM";',
                      'cb_modem_mdt_200908_image', 'cb_modem_mdt_200908_image_end',
                      'cb_modem_mdt_image', 'cb_modem_mdt_image_end',
                      '8412u', '0x94600000ULL', '0x3000ULL', '0x100000ULL',
                      '0x200000ULL', 'argsOverlap', 'low32',
                      'mssauth::kFirmware200908Profile', 'mssauth::kLegacy201203Profile',
                      'mssauth::validateMdtLayout',
                      'n=4 mdt unavailable', 'n=4 mdt bytes=%u magic=%x ph=%u/%u/%u entry=%x ok=%u',
                      'n=4 copy', 'cbScmAssignMba(kMdtBase, kMdtTransferBytes)',
                      'cbScmAssignMssToHlos(kMdtBase, kMdtTransferBytes)',
                      'writeMmio(rmb, 0x18u, 0u)',
                      'writeMmio(rmb, 0x10u, static_cast<uint32_t>(kMdtBase))',
                      'writeMmio(rmb, 0x08u, 0x01u)', 'readMmio(rmb, 0x0cu)',
                      'status == 0x03u', 'timedOut', 'n=4 done'):
            self.assertIn(token, helper)
        self.assertNotIn('readMmio(q6', helper)
        self.assertNotIn('writeMmio(q6', helper)
        self.assertNotIn('CB-AG', helper)
        late_ms = (72, 80, 88, 96, 104, 112, 120, 128)
        def next_late(us, nxt):
            while nxt < len(late_ms) and us >= late_ms[nxt] * 1000:
                nxt += 1
            return nxt
        self.assertEqual(next_late(72_254, 1), 1)
        self.assertEqual(next_late(79_999, 1), 1)
        self.assertEqual(next_late(80_000, 1), 2)
        self.assertEqual(next_late(127_999, 7), 7)
        self.assertEqual(next_late(128_000, 7), 8)
        self.assertNotIn('0x8d000000', function)
        self.assertIn('cbScmAssignMba(kMbaBase, 0x100000ULL)', function)
        self.assertLess(function.index('copy=%u'), function.index('cbScmAssignMba'))
        self.assertLess(function.index('cbScmAssignMba'), function.index('writeMmio(restart, 0, 0u)'))
        hold_at = function.index('if (holdReset)')
        self.assertLess(function.index('CB-AA n=4 hold', hold_at), function.index('writeMmio(q6, 0x14, reset);', hold_at))
        release_at = function.index('writeMmio(q6, 0x14, reset);', hold_at)
        release_log = function.index('CB-AC n=4 release', release_at)
        pre_log = function.index('CB-AC n=4 clock-pre', release_log)
        gfmux_write = function.index('writeMmio(q6, 0x20, gfmux);', pre_log)
        post_log = function.index('CB-AC n=4 clock-post', gfmux_write)
        self.assertLess(pre_log, gfmux_write)
        self.assertLess(gfmux_write, post_log)
        helpers_start = source.index('constexpr uint32_t kScmSipBase', source.index('Qualcomm TZ SCM interface'))
        core = (INPUT_DIR / 'CheeseburgerMssLoadCore.h').read_text(encoding='utf-8')
        helpers = source[helpers_start:start] + '\n' + core
        for token in ('civac', 'smc #0', '0x1117u', 'kScmVmidHlos = 0x03u',
                      'kScmVmidMssMsa = 0x0fu', 'kScmPermRead = 0x04u',
                      'kScmPermWrite = 0x02u', 'kScmPermExec = 0x01u', '0x02000000u',
                      'cbScmAssignMssToHlos', 'w1MssMdtAuth', 'w1MssAuthImagesValid',
                      'SHA256_Init', 'SHA256_Update', 'SHA256_Final',
                      'mssauth::classifyPair', 'mssauth::validateMdtLayout'):
            self.assertIn(token, helpers)
        for token in ('kFirmware200908Profile', 'kLegacy201203Profile',
                      'Mixed', 'Firmware200908', 'Legacy201203',
                      'validateMdtLayout', 'sumFilesz', 'spanEnd'):
            self.assertIn(token, auth_core)
        for token in ('CHEESEBURGER_MBA_IMAGE', 'CHEESEBURGER_MODEM_MDT',
                      'CHEESEBURGER_MBA_200908_IMAGE', 'CHEESEBURGER_MODEM_MDT_200908',
                      'CHEESEBURGER_MODEM_B00_200908', 'CHEESEBURGER_MODEM_B01_200908',
                      'mixed firmware profiles are mutually exclusive in one image',
                      'cheeseburger_mss_auth_profile', 'validate_bundle',
                      '.incbin', 'CheeseburgerMbaImage', 'CheeseburgerModemMdtImage',
                      'CheeseburgerMba200908Image', 'CheeseburgerModemMdt200908Image',
                      'extra_objects', 'mba_image_embedded', 'modem_mdt_image_embedded',
                      'mba_200908_image_embedded', 'modem_mdt_200908_image_embedded',
                      'mss_auth_profile', 'mss_auth_profile_verified',
                      'mss_auth_profile_report', 'mss_auth_embedded_blobs'):
            self.assertIn(token, builder)

    def test_mss_auth_profiles_reject_mixed_versions(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import cheeseburger_mss_auth_profile as profiles
        old = profiles.PROFILES['201203']
        new = profiles.PROFILES['200908']
        self.assertEqual(profiles.identify_bundle(old['mba_sha256'], old['mdt_sha256'],
                                                  old['b00_sha256'], old['b01_sha256']), '201203')
        self.assertEqual(profiles.identify_bundle(new['mba_sha256'], new['mdt_sha256'],
                                                  new['b00_sha256'], new['b01_sha256']), '200908')
        for mba, mdt, b00, b01 in (
                (old['mba_sha256'], new['mdt_sha256'], None, None),
                (new['mba_sha256'], old['mdt_sha256'], None, None),
                (new['mba_sha256'], new['mdt_sha256'], old['b00_sha256'], new['b01_sha256']),
                (old['mba_sha256'], old['mdt_sha256'], new['b00_sha256'], old['b01_sha256'])):
            with self.assertRaises(profiles.ProfileError) as caught:
                profiles.identify_bundle(mba, mdt, b00, b01)
            self.assertEqual(caught.exception.code, 'mixed-version')
        self.assertEqual(new['sum_filesz'], 56674141)
        self.assertEqual(new['sum_memsz'], 116483561)
        self.assertEqual(old['sum_filesz'], 56674085)
        self.assertNotEqual(new['mba_sha256'], old['mba_sha256'])
        self.assertNotEqual(new['mdt_sha256'], old['mdt_sha256'])

    def test_mss_auth_profiles_validate_real_rescue_inputs_when_present(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import cheeseburger_mss_auth_profile as profiles
        new_dir = (ROOT.parent /
                   'img/ab-runs/a3-inspect-923d3616-20261227-1715/'
                   'offline-rescue-200908/extracted-200908')
        if not new_dir.is_dir():
            self.skipTest('external 200908 rescue inputs are not present on this host')
        read = lambda name: (new_dir / name).read_bytes()
        report = profiles.validate_bundle(
            '200908', read('MBA.MBN'), read('MODEM.MDT'),
            read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        self.assertTrue(report['split_mdt']['b00_b01_equals_mdt'])
        self.assertEqual(report['layout']['loadable_segments'], 28)
        self.assertEqual(report['layout']['file_segments'], 25)
        self.assertEqual(report['layout']['span_start'], 0x8d000000)
        self.assertEqual(report['layout']['span_end'], 0x94000000)
        with self.assertRaises(profiles.ProfileError) as caught:
            profiles.validate_bundle(
                '200908', read('MBA.MBN'), (ROOT.parent / 'img/wifi-fpd/nonhlos/MODEM.MDT').read_bytes(),
                read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        self.assertEqual(caught.exception.code, 'mixed-version')

    def test_gpu_a2b19_owner_dispatch_is_pure_and_wired_for_host_only(self):
        core = (INPUT_DIR / 'CheeseburgerRpmOwnerDispatchCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio', 'readMmio', 'IOMemoryMap', 'IODeviceMemory',
                          'rpmRamBase', '0x778000'):
            self.assertNotIn(forbidden, core)
        for token in ('class RpmOwnerDispatchTransport final : public RpmTransport',
                      'RpmOwnerDispatchAction::SendVersionAck',
                      'RpmOwnerDispatchAction::SendOpenAck',
                      'RpmOwnerDispatchAction::ReplyQueued',
                      'RpmOwnerDispatchAction::DroppedPendingReply',
                      'RpmOwnerDispatchAction::ReplyBeforeOpen',
                      'kRpmOwnerReplyCapacityWords = 64u',
                      'if (result.frame.p1 == 0u',
                      'classifyRpmRxFrame(words, word_count)',
                      'isValidOwnerMxRequest(words, word_count)',
                      '!open_ready_ || quarantined_ || reply_pending_'):
            self.assertIn(token, core)
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertNotIn('CheeseburgerRpmOwnerDispatchCore.h', native)
        self.assertNotIn('RpmOwnerDispatchTransport', native)
        component = next(item for item in tomllib.loads(
            (ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
            if item['id'] == 'CheeseburgerInput')
        self.assertIn('CheeseburgerRpmOwnerDispatchCore.h', component['source_files'])
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_owner_dispatch_core', "
                      "'CheeseburgerRpmOwnerDispatchCore.h')", build)
        host = (ROOT / 'tests/macos/cheeseburger_rpm_owner_dispatch_core.cpp').read_text(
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
            self.assertIn(token, host)


    def test_gpu_a2b20_reply_reassembly_is_bounded_and_opt_in(self):
        core = (INPUT_DIR / 'CheeseburgerRpmReplyReassemblyCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio', 'readMmio', 'IOMemoryMap', 'IODeviceMemory',
                          'rpmRamBase', '0x778000'):
            self.assertNotIn(forbidden, core)
        for token in ('kRpmReassemblyMaxBytes', 'frame.cmd != 9u', 'frame.cmd != 12u',
                      'frame.left != remaining_bytes_ - frame.chunk',
                      'parseRpmReply(words_, words)', 'RpmReassemblyReject::Overflow',
                      'RpmReassemblyReject::FinalMalformed'):
            self.assertIn(token, core)
        owner = (INPUT_DIR / 'CheeseburgerRpmOwnerDispatchCore.h').read_text(
            encoding='utf-8')
        for token in ('bool enable_reassembly = false', 'reassembly_enabled_',
                      'RpmOwnerDispatchAction::ChunkAccepted',
                      'reassembler_.ingestFrame(', 'reassembler_.active()',
                      'queueReplyPayload('):
            self.assertIn(token, owner)
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertNotIn('CheeseburgerRpmReplyReassemblyCore.h', native)
        self.assertNotIn('RpmReplyReassembler', native)
        component = next(item for item in tomllib.loads(
            (ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
            if item['id'] == 'CheeseburgerInput')
        self.assertIn('CheeseburgerRpmReplyReassemblyCore.h', component['source_files'])
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_reply_reassembly_core', "
                      "'CheeseburgerRpmReplyReassemblyCore.h')", build)
        host = (ROOT / 'tests/macos/cheeseburger_rpm_reply_reassembly_core.cpp').read_text(
            encoding='utf-8')
        for token in ('innerReply', 'chunkFrame', 'UnexpectedContinuation',
                      'MissingContinuation', 'IdentityMismatch',
                      'DroppedPendingReply', '&RawOwner::submit, &raw, true',
                      'PASS: GPU-A2b.20 RPM reply chunk reassembly regressions'):
            self.assertIn(token, host)

    def test_gpu_a2b21_owner_ring_boundary_is_single_and_default_disabled(self):
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        for forbidden in ('readMmio(reg, r.tx', 'writeMmio(reg, r.tx',
                          'readMmio(reg, r.rx', 'writeMmio(reg, r.rx',
                          'auto pair = [reg]', 'MxVoteManager',
                          'RpmSingleReaderChannel', 'SharedRpmOwner',
                          'enableProduction('):
            self.assertNotIn(forbidden, native)
        for token in ('#include "CheeseburgerRpmRingCore.h"',
                      '#include "CheeseburgerRpmOwnerSessionCore.h"',
                      'static rpmsession::RpmOwnerSessionCore w1RpmOwnerSession;',
                      'rpmring::readFrameAt(', 'rpmring::appendTxFrame(',
                      'w1RpmOwnerSession.pollOne()'):
            self.assertIn(token, native)
        component = next(item for item in tomllib.loads(
            (ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
            if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerRpmRingCore.h', 'CheeseburgerRpmOwnerSessionCore.h'):
            self.assertIn(name, component['source_files'])
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        for token in ("('cheeseburger_rpm_ring_core', 'CheeseburgerRpmRingCore.h')",
                      "('cheeseburger_rpm_owner_session_core', "
                      "'CheeseburgerRpmOwnerSessionCore.h')"):
            self.assertIn(token, build)
    def test_r2_24_w1_legacy_correlation_is_non_production(self):
        core = (INPUT_DIR / 'CheeseburgerRpmW1CorrelationCore.h').read_text(
            encoding='utf-8')
        for token in ('RpmW1RequestCorrelator', 'isLegacyW1WireMessageId',
                      'kLegacyWireMessageIdFirst = 1u',
                      'kLegacyWireMessageIdLast = 9u',
                      'kInternalLedgerKeyFirst = 0x80000000u',
                      'RpmV0WireLedger', 'reserveFresh', 'RpmSessionRole::W1Diagnostic',
                      'UnresolvedRequestPresent', 'LegacyWireMessageIdAlreadyUsed',
                      'LateOrDuplicateReply', 'BindingEpochRegressed'):
            self.assertIn(token, core)
        for forbidden in ('writeMmio', 'readMmio', 'IODeviceMemory', 'IOMemoryMap',
                          'submitV0WithPolicy', 'resourceSubmitEnabled',
                          'isValidOwnerMxRequest', 'fastboot', 'subprocess'):
            self.assertNotIn(forbidden, core)
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for token in ('#include "CheeseburgerRpmW1CorrelationCore.h"',
                      'static cheeseburger_rpm_w1::RpmW1RequestCorrelator gW1RpmRequestCorrelator;',
                      'w1RpmSendCorrelatedRequest', 'w1RpmRecordWaitEnd',
                      'sendW1ProbeRequest(', 'gW1RpmRequestCorrelator',
                      'gW1RpmRequestCorrelator.observeReplyExpected('):
            self.assertIn(token, native)
        component = next(item for item in tomllib.loads(
            (ROOT / 'components.toml').read_text(encoding='utf-8'))['component']
            if item['id'] == 'CheeseburgerInput')
        self.assertIn('CheeseburgerRpmW1CorrelationCore.h', component['source_files'])
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_w1_correlation_core', "
                      "'CheeseburgerRpmW1CorrelationCore.h')", build)
        host = (ROOT / 'tests/macos/cheeseburger_rpm_w1_correlation_core.cpp').read_text(
            encoding='utf-8')
        for token in ('w1RequestProbeFrame', 'w1LegacyFrame',
                      'observeReplyExpected', 'BindingEpochRegressed',
                      'ReplyForUncertainRequest', 'LateOrDuplicateReply',
                      'RpmSessionRole::Production', 'PASS: R2.24'):
            self.assertIn(token, host)


    def test_r2_25_restricted_w1_send_is_frame_bound_and_non_production(self):
        core = (INPUT_DIR / 'CheeseburgerRpmW1SendCore.h').read_text(
            encoding='utf-8')
        for token in ('validateW1RequestFrame', 'RpmW1ProbeSpec',
                      'sendW1ProbeRequest', 'RpmDiagnosticSessionScope',
                      'txPublished(', 'txHeadPossiblyPublished(',
                      'PublishedUncorrelated', 'PossiblyPublished',
                      'RoleConflict', 'BindingChanged',
                      'RpmW1RequestCorrelator', 'RpmSessionSlot'):
            self.assertIn(token, core)
        for forbidden in ('writeMmio', 'readMmio', 'IODeviceMemory', 'IOMemoryMap',
                          'submitV0WithPolicy', 'resourceSubmitEnabled',
                          'isValidOwnerMxRequest', 'fastboot', 'subprocess'):
            self.assertNotIn(forbidden, core)
        native = (INPUT_DIR / 'NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for token in ('#include "CheeseburgerRpmW1SendCore.h"',
                      'sendW1ProbeRequest(', 'gW1RpmRequestCorrelator',
                      'gRpmSessionSlot', 'w1RpmOwnerSession'):
            self.assertIn(token, native)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_w1_send_core', "
                      "'CheeseburgerRpmW1SendCore.h')", build)
        host = (ROOT / 'tests/macos/cheeseburger_rpm_w1_send_core.cpp').read_text(
            encoding='utf-8')
        for token in ('validateW1RequestFrame', 'sendW1ProbeRequest',
                      'MessageIdMismatch', 'WrongByteLength',
                      'PublishedUncorrelated', 'PossiblyPublished',
                      'PASS: R2.25'):
            self.assertIn(token, host)

    def test_r2_37_rpm_ebs_capture_core_is_pure_and_wired_to_host_build(self):
        header = (ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h').read_text(
            encoding='utf-8')
        for token in ('RPM_EBS_CAPTURE_SIZE                     4608u',
                      'RPM_EBS_CAPTURE_COUNT_UNKNOWN            0xffffffffu',
                      'RpmEbsCaptureNormalizeSnapshot',
                      'RpmEbsCaptureRecordBoundary',
                      'RpmEbsCaptureAssess',
                      'NpaDrainProven = 0u',
                      'RemoteResetProven = 0u',
                      'GlobalExclusionProven = 0u',
                      'Assessment->NpaDrainProven = 0u'):
            self.assertIn(token, header)
        for forbidden in ('readMmio', 'writeMmio', 'IODeviceMemory', 'IOMemoryMap',
                          'submitV0WithPolicy', 'resourceSubmitEnabled', 'fastboot'):
            self.assertNotIn(forbidden, header)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_ebs_capture_core', 'RpmEbsCapture.h')", build)
        host = (ROOT / 'tests/macos/cheeseburger_rpm_ebs_capture_core.cpp').read_text(
            encoding='utf-8')
        for token in ('test_empty_queue_observation_and_order',
                      'test_pending_states_are_separate_raw_counts',
                      'test_snapshot_failures_never_become_zero',
                      'test_missing_corrupt_cross_boot_and_retry',
                      'test_order_duplicates_identity_and_monotonic',
                      'PASS: R2.37'):
            self.assertIn(token, host)

if __name__ == '__main__':
    unittest.main()
