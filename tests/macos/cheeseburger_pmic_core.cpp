// Host regression for the restricted SPMI and PMI8998 haptic helpers.
#include <cassert>
#include <cstdio>
#include "CheeseburgerPmicCore.h"

using namespace cheeseburger_pmic;

int main()
{
    // v3 EXT_READL/EXT_WRITEL command encoding at an 8-bit peripheral offset.
    assert(spmiExtReadLCommand(0x46U) == 0x08000460U);
    assert(spmiExtReadLCommandBytes(0x46U, 1U) == 0x08000460U);
    assert(spmiExtReadLCommandBytes(0x40U, 2U) == 0x08000401U);
    assert(spmiExtReadLCommandBytes(0x68U, 2U) == 0x08000681U);
    assert(spmiExtReadLCommandBytes(0x40U, 0U) == 0U);
    assert(spmiExtReadLCommandBytes(0x40U, 5U) == 0U);
    assert(spmiExtWriteLCommand(0x46U, 1U) == 0x00000460U);
    assert(spmiApidAllowed(0U) && spmiApidAllowed(4U) && spmiApidAllowed(218U));
    assert(!spmiApidAllowed(kSpmiReservedApid) && !spmiApidAllowed(kSpmiMaxChannels));
    assert(spmiMappingMatches(0x0013c000U, kPmicHapticPpid));
    assert(spmiMappingMatches(0x0003c000U, kPmicHapticPpid));
    assert(!spmiMappingMatches(0U, kPmicHapticPpid));
    assert(!spmiMappingMatches(0x0003c100U, kPmicHapticPpid));
    assert(spmiOwnerAllowed(0U) && !spmiOwnerAllowed(1U) && !spmiOwnerAllowed(7U));

    // Status is terminal only on DONE.  Error flags have distinct outcomes.
    assert(spmiClassifyStatus(0U) == SpmiResult::Pending);
    assert(spmiClassifyStatus(kSpmiStatusErrorMask) == SpmiResult::Pending);
    assert(spmiClassifyStatus(kSpmiStatusDone) == SpmiResult::Done);
    assert(spmiClassifyStatus(kSpmiStatusDone | kSpmiStatusFailure) == SpmiResult::Failure);
    assert(spmiClassifyStatus(kSpmiStatusDone | kSpmiStatusDenied) == SpmiResult::Denied);
    assert(spmiClassifyStatus(kSpmiStatusDone | kSpmiStatusDropped) == SpmiResult::Dropped);

    // A timed-out lane is poisoned; a late callback cannot close a newer one.
    SpmiLane lane = {};
    assert(spmiLaneBegin(&lane));
    const uint32_t first = lane.generation;
    assert(spmiLaneComplete(&lane, first));
    assert(spmiLaneBegin(&lane));
    const uint32_t second = lane.generation;
    assert(!spmiLaneComplete(&lane, first));
    assert(lane.active);
    assert(spmiLaneComplete(&lane, second));
    assert(spmiLaneBegin(&lane));
    const uint32_t third = lane.generation;
    assert(spmiLaneTimeout(&lane, third));
    assert(lane.poisoned && !lane.active);
    assert(!spmiLaneBegin(&lane));
    assert(!spmiLaneComplete(&lane, third));

    // Only audited haptic registers are reachable.  Secure access and PMIC
    // ownership registers are not in the write whitelist.
    assert(hapticOffsetReadable(kHapRevision2));
    assert(hapticOffsetReadable(kHapStatus));
    assert(hapticOffsetReadable(kHapPlay));
    assert(hapticOffsetReadable(kHapWaveSampleBase + 7U));
    assert(!hapticOffsetReadable(kHapSecAccess));
    assert(!hapticOffsetReadable(0xffU));
    assert(hapticOffsetWritable(kHapEnable));
    assert(hapticOffsetWritable(kHapPlay));
    assert(hapticOffsetWritable(kHapVmax));
    assert(hapticOffsetWritable(kHapWaveSampleBase + 7U));
    assert(!hapticOffsetWritable(kHapRevision2));
    assert(!hapticOffsetWritable(kHapSecAccess));
    assert(!hapticOffsetWritable(kHapStatus));

    // Conservative profile: LRA + sine + buffer + ZXD_EOP/period32,
    // 2088 mV normal PVT1 limit, 400 mA, 505 kHz, stock 4255 us rate and 0x28 samples.
    uint8_t out = 0;
    assert(hapticConservativeWriteValue(kHapActuatorType, 0xffU, &out) && out == 0xfeU);
    assert(hapticConservativeWriteValue(kHapWaveShape, 0xffU, &out) && out == 0xfeU);
    assert(hapticConservativeWriteValue(kHapPlayMode, 0x01U, &out) && out == 0x11U);
    assert(hapticConservativeWriteValue(kHapLraAutoRes, 0x7fU, &out) && out == 0x43U);
    assert(hapticConservativeWriteValue(kHapLraAutoRes, 0xffU, &out) && out == 0xc3U);
    assert(hapticConservativeWriteValue(kHapVmax, 0x00U, &out) && out == 0x24U);
    assert(hapticConservativeWriteValue(kHapIlim, 0xffU, &out) && out == 0xfeU);
    assert(hapticConservativeWriteValue(kHapScDebounce, 0x07U, &out) && out == 0x01U);
    assert(hapticConservativeWriteValue(kHapRateCfg1, 0U, &out) && out == 0x53U);
    assert(hapticConservativeWriteValue(kHapRateCfg2, 0x05U, &out) && out == 0x03U);
    assert(hapticConservativeWriteValue(kHapIntPwm, 0xffU, &out) && out == 0xfdU);
    assert(hapticConservativeWriteValue(kHapPwmCap, 0xffU, &out) && out == 0xfdU);
    assert(hapticConservativeWriteValue(kHapWaveRepeat, 0x77U, &out) && out == 0x04U);
    for (uint8_t i = 0; i < 8U; ++i) {
        assert(hapticConservativeWriteValue(kHapWaveSampleBase + i, 0xffU, &out));
        assert(out == kHapNormalAmplitude);
    }
    assert(!hapticConservativeWriteValue(kHapSecAccess, 0U, &out));
    assert(hapticEnableValue(0x01U, true) == 0x81U);
    assert(hapticEnableValue(0x81U, false) == 0x01U);
    assert(hapticPlayValue(0x05U, true) == 0x85U);
    assert(hapticPlayValue(0x85U, false) == 0x05U);
    assert(hapticStatusFaulty(kHapStatusShortCircuit));
    assert(hapticStatusShortCircuit(kHapStatusShortCircuit));
    assert(hapticStatusAutoResError(kHapStatusAutoResError));
    assert(!hapticStatusFaulty(kHapStatusAutoResError));
    assert(!hapticStatusFaulty(kHapStatusBusy));
    assert(hapticStartConfirmed(0x80U, 0x80U, 0x02U));
    assert(hapticStartConfirmed(0x80U, 0x00U, 0x82U));
    assert(!hapticStartConfirmed(0x00U, 0x00U, 0x02U));
    assert(!hapticStartConfirmed(0x80U, 0x00U, 0x00U));
    assert(hapticAmplitudeForEnvelope(128U, 0U) == kHapActuatorLowAmplitude);
    assert(hapticAmplitudeForEnvelope(512U, 300U) == kHapActuatorMidAmplitude);
    assert(hapticAmplitudeForEnvelope(2048U, 768U) == kHapNormalAmplitude);
    assert(hapticHomeTypeValid(1U) && hapticHomeTypeValid(2U) && hapticHomeTypeValid(3U));
    assert(!hapticHomeTypeValid(0U) && !hapticHomeTypeValid(4U));
    assert(hapticAmplitudeForHomeType(1U) == kHapActuatorLowAmplitude);
    assert(hapticAmplitudeForHomeType(2U) == kHapActuatorMidAmplitude);
    assert(hapticAmplitudeForHomeType(3U) == kHapNormalAmplitude);
    assert(hapticAmplitudeForHomeType(0U) == kHapNormalAmplitude);
    assert(hapticDurationForHomeType(1U) == 10000U);
    assert(hapticDurationForHomeType(2U) == 18000U);
    assert(hapticDurationForHomeType(3U) == 28000U);
    assert(hapticDurationForHomeType(0U) == 28000U);
    assert(hapticDurationValid(hapticDurationForHomeType(1U)));
    assert(hapticDurationValid(hapticDurationForHomeType(2U)));
    assert(hapticDurationValid(hapticDurationForHomeType(3U)));

    // Startup never produces a pulse unless an explicit valid request exists.
    HapticMachine m = {};
    bool armed = true;
    hapticInitialize(&m, static_cast<uint32_t>(HapticMode::Enabled), 1000U,
                     0U, kHapDefaultArmDelayUs, &armed);
    assert(!armed && m.phase == HapticPhase::Idle);
    assert(hapticTick(&m, 100000000000ULL, false) == HapticAction::None);
    assert(hapticRequest(&m, 1000U, kHapMinimumPulseUs - 1U, 0U) == false);
    assert(hapticRequest(&m, 1000U, kHapMaximumPulseUs + 1U, 0U) == false);
    assert(m.phase == HapticPhase::Idle);
    assert(hapticRequest(&m, 1000U, 16000U, 800000U));
    assert(m.phase == HapticPhase::Armed);
    assert(hapticTick(&m, 800000999U, false) == HapticAction::None);
    assert(hapticTick(&m, 800001000U, false) == HapticAction::Start);
    hapticStarted(&m, 800002000U);
    assert(m.phase == HapticPhase::Playing);
    assert(hapticTick(&m, 816001999U, false) == HapticAction::None);
    assert(hapticTick(&m, 816002000U, false) == HapticAction::StopDeadline);
    hapticStopped(&m, true);
    assert(m.phase == HapticPhase::Idle);

    // Continuous frames extend one bounded pulse rather than restarting it.
    // The extension is capped by the actuator window and a trailing silence
    // block may trim the deadline without changing the hard limit.
    constexpr uint32_t kTestActuatorLimitUs = 160000U;
    HapticMachine e = {};
    hapticInitialize(&e, static_cast<uint32_t>(HapticMode::Enabled), 0U, 0U, 0U, nullptr);
    assert(hapticRequest(&e, 1000U, 5333U, 8000U));
    e.actuator = true;
    e.hardLimitUs = kTestActuatorLimitUs;
    assert(hapticExtend(&e, 5333U, kTestActuatorLimitUs));
    assert(e.durationUs == 10666U);
    assert(hapticTick(&e, 8000999U, false) == HapticAction::None);
    assert(hapticTick(&e, 8001000U, false) == HapticAction::Start);
    hapticStarted(&e, 8001000U);
    assert(hapticExtend(&e, 1000000U, kTestActuatorLimitUs));
    assert(e.durationUs == kTestActuatorLimitUs);
    assert(e.deadlineNs == 8001000U +
           static_cast<uint64_t>(kTestActuatorLimitUs) * 1000ULL);
    hapticTrimDeadline(&e, 20000000U);
    assert(e.deadlineNs == 20000000U);
    assert(hapticTick(&e, 20000000U, false) == HapticAction::StopDeadline);
    hapticStopped(&e, true);
    assert(e.phase == HapticPhase::Idle);

    // Status fault and hard deadline both force an immediate stop.  A failed
    // stop confirmation permanently locks the output for this boot.
    assert(hapticRequest(&m, 2000U, 20000U, 0U));
    assert(hapticTick(&m, 2000U, false) == HapticAction::Start);
    hapticStarted(&m, 3000U);
    assert(hapticTick(&m, 3100U, true) == HapticAction::StopFault);
    hapticStopped(&m, true);
    assert(hapticRequest(&m, 4000U, 20000U, 0U));
    assert(hapticTick(&m, 4000U, false) == HapticAction::Start);
    hapticStarted(&m, 5000U);
    assert(hapticTick(&m, 5000U + kHapHardDeadlineUs * 1000ULL, false) ==
           HapticAction::StopFault);
    hapticStopped(&m, false);
    assert(m.phase == HapticPhase::Locked);
    assert(!hapticRequest(&m, 6000U, 16000U, 0U));

    // Cancel before start is silent; cancel during play requests a stop.
    HapticMachine c = {};
    hapticInitialize(&c, static_cast<uint32_t>(HapticMode::Enabled), 0U, 0U, 0U, nullptr);
    assert(hapticRequest(&c, 1000U, 16000U, 100000U));
    assert(hapticCancel(&c, 2000U) == HapticAction::StopCancel);
    assert(c.phase == HapticPhase::Idle);
    assert(c.sequence == 1U);
    assert(hapticRequest(&c, 3000U, 16000U, 0U));
    assert(c.sequence == 2U);
    assert(hapticTick(&c, 3000U, false) == HapticAction::Start);
    hapticStarted(&c, 4000U);
    assert(hapticCancel(&c, 5000U) == HapticAction::StopCancel);
    assert(c.phase == HapticPhase::Stopping);
    hapticStopped(&c, true);
    assert(c.phase == HapticPhase::Idle);

    // Torch writes stay on the verified PMI8998 flash block offsets, and
    // level 1..1000 maps to one..twenty 12.5 mA steps (code 0..19).
    assert(torchOffsetWritable(kFlashLedEnable));
    assert(torchOffsetWritable(kFlashLedModuleCtrl));
    assert(torchOffsetWritable(kFlashLedIres));
    assert(torchOffsetWritable(kFlashLedCurrentBase));
    assert(torchOffsetWritable(kFlashLedCurrentBase + 1U));
    assert(!torchOffsetWritable(kFlashLedStatus1));
    assert(!torchOffsetWritable(0xffU));
    assert(torchCurrentCodeForLevel(0U) == 0U);
    assert(torchCurrentCodeForLevel(1U) == 0U);
    assert(torchCurrentCodeForLevel(50U) == 0U);
    assert(torchCurrentCodeForLevel(51U) == 1U);
    assert(torchCurrentCodeForLevel(1000U) == 19U);
    assert(!torchStatusFault(0U, 0U));
    assert(torchStatusFault(1U, 0U));
    assert(torchStatusFault(0U, kFlashLedVphDroopFault));
    assert(!torchStatusFault(0U, 0x0fU));
    assert(spmiMirrorReadValid(true, 0x34U, 0x34U));
    assert(!spmiMirrorReadValid(true, 0x34U, 0x35U));
    assert(!spmiMirrorReadValid(false, 0U, 0U));
    assert(kPmicChgrPpid == 0x210U && kPmicBatifPpid == 0x212U);
    assert(kPmicUsbinPpid == 0x213U && kPmicMiscPpid == 0x216U);

    // SMB2 charger state is read-only and distinguishes external power,
    // valid input, charging, and charger-confirmed termination.
    ChargerSignals charging = parseChargerSignals(2U, 0x80U, 0U, 0x10U, 0x11U);
    assert(charging.batteryPresent && charging.vbusPresent && charging.usbOnline);
    assert(charging.externalConnected && charging.validInput);
    assert(charging.externalChargeCapable && charging.charging && !charging.fullyCharged);
    assert(charging.chargeState == 2U);
    ChargerSignals full = parseChargerSignals(5U, 0x80U, 0U, 0x10U, 0x11U);
    assert(full.externalConnected && full.validInput && !full.charging && full.fullyCharged);
    ChargerSignals paused = parseChargerSignals(6U, 0x80U, 0U, 0x10U, 0x11U);
    assert(paused.externalConnected && paused.externalChargeCapable && !paused.charging);
    ChargerSignals unplugged = parseChargerSignals(0U, 0U, 0U, 0U, 0U);
    assert(!unplugged.externalConnected && !unplugged.charging && !unplugged.fullyCharged);
    ChargerSignals missing = parseChargerSignals(0U, 0x80U, 0x10U, 0x10U, 0x11U);
    assert(!missing.batteryPresent && !missing.charging && !missing.fullyCharged);

    std::puts("PASS: cheeseburger PMIC/SPMI core regressions");
    return 0;
}
