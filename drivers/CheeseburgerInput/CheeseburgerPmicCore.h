// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure SPMI v3 transaction and PMI8998 haptic policy helpers.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace cheeseburger_pmic {

constexpr uint32_t kSpmiMaxChannels = 512U;
constexpr uint32_t kSpmiReservedApid = 0x1ffU;
constexpr uint32_t kSpmiApidMapOffset = 0x0800U;
constexpr uint32_t kSpmiOwnershipOffset = 0x0700U;
constexpr uint32_t kSpmiOwnerMask = 0x7U;
constexpr uint32_t kSpmiCmdOffset = 0x00U;
constexpr uint32_t kSpmiStatusOffset = 0x08U;
constexpr uint32_t kSpmiWdata0Offset = 0x10U;
constexpr uint32_t kSpmiRdata0Offset = 0x18U;
constexpr uint32_t kSpmiStatusDone = 1U << 0;
constexpr uint32_t kSpmiStatusFailure = 1U << 1;
constexpr uint32_t kSpmiStatusDenied = 1U << 2;
constexpr uint32_t kSpmiStatusDropped = 1U << 3;
constexpr uint32_t kSpmiStatusErrorMask =
    kSpmiStatusFailure | kSpmiStatusDenied | kSpmiStatusDropped;
constexpr uint32_t kSpmiOpExtWriteL = 0U << 27;
constexpr uint32_t kSpmiOpExtReadL = 1U << 27;

constexpr uint16_t kPmicHapticPpid = 0x3c0U;
constexpr uint32_t kHapticChannelOffset = 0x0800U;
constexpr uint32_t kHapticRegisterBytes = 0x100U;

constexpr uint8_t kHapRevision1 = 0x00U;
constexpr uint8_t kHapRevision2 = 0x01U;
constexpr uint8_t kHapStatus = 0x0aU;
constexpr uint8_t kHapLraAutoResLo = 0x0bU;
constexpr uint8_t kHapLraAutoResHi = 0x0cU;
constexpr uint8_t kHapEnable = 0x46U;
constexpr uint8_t kHapEnable2 = 0x48U;
constexpr uint8_t kHapActuatorType = 0x4cU;
constexpr uint8_t kHapWaveShape = 0x4dU;
constexpr uint8_t kHapPlayMode = 0x4eU;
constexpr uint8_t kHapLraAutoRes = 0x4fU;
constexpr uint8_t kHapVmax = 0x51U;
constexpr uint8_t kHapIlim = 0x52U;
constexpr uint8_t kHapScDebounce = 0x53U;
constexpr uint8_t kHapRateCfg1 = 0x54U;
constexpr uint8_t kHapRateCfg2 = 0x55U;
constexpr uint8_t kHapIntPwm = 0x56U;
constexpr uint8_t kHapPwmCap = 0x58U;
constexpr uint8_t kHapWaveRepeat = 0x5eU;
constexpr uint8_t kHapWaveSampleBase = 0x60U;
constexpr uint8_t kHapPlay = 0x70U;
constexpr uint8_t kHapSecAccess = 0xd0U;

constexpr uint8_t kHapEnableBit = 0x80U;
constexpr uint8_t kHapPlayBit = 0x80U;
constexpr uint8_t kHapStatusBusy = 0x02U;
constexpr uint8_t kHapStatusAutoResError = 0x10U;
constexpr uint8_t kHapStatusShortCircuit = 0x08U;

// The PVT1 node names 4255 us as its LRA period.  The haptic block uses a
// 5 us rate step, so this is the exact value from the matching reference
// driver rather than an experimentally raised rate.
constexpr uint32_t kHapPlayRateUs = 4255U;
constexpr uint32_t kHapRateStepUs = 5U;
constexpr uint32_t kHapRateCode = kHapPlayRateUs / kHapRateStepUs;

// PVT1 normal drive: the stock 2088 mV limit and 0x28 sine samples, with
// no overdrive.  The 400 mA current limit stays at the reference minimum.
constexpr uint32_t kHapNormalVmaxMv = 2088U;
constexpr uint8_t kHapNormalVmaxCode =
    static_cast<uint8_t>(kHapNormalVmaxMv / 116U);
constexpr uint8_t kHapNormalAmplitude = 0x28U;
// Actuator audio may only lower the verified 0x28 sample amplitude.  The
// envelope levels stay within the already verified drive voltage/current.
constexpr uint8_t kHapActuatorLowAmplitude = 0x20U;
constexpr uint8_t kHapActuatorMidAmplitude = 0x24U;

// SpringBoard persists the Home Button Haptic choice as 1, 2 or 3.  Keep the
// verified 0x28 waveform sample for the default/strong level; softer choices
// lower that sample and use a shorter pulse within the verified PMIC limits.
constexpr uint32_t kHomeHapticTypeMin = 1U;
constexpr uint32_t kHomeHapticTypeDefault = 3U;
constexpr uint32_t kHomeHapticTypeMax = 3U;
static inline bool hapticHomeTypeValid(uint32_t type)
{
    return type >= kHomeHapticTypeMin && type <= kHomeHapticTypeMax;
}
static inline uint8_t hapticAmplitudeForHomeType(uint32_t type)
{
    if (type == 1U) return kHapActuatorLowAmplitude;
    if (type == 2U) return kHapActuatorMidAmplitude;
    return kHapNormalAmplitude;
}
// Sample-amplitude steps alone were not perceptibly distinct on the LRA.
// Keep one Home click per press but spread the verified pulse lengths as well.
static inline uint32_t hapticDurationForHomeType(uint32_t type)
{
    if (type == 1U) return 10000U;
    if (type == 2U) return 18000U;
    return 28000U;
}

constexpr uint32_t kHapMinimumPulseUs = 4000U;
constexpr uint32_t kHapMaximumPulseUs = 40000U;
constexpr uint32_t kHapHardDeadlineUs = 50000U;
constexpr uint32_t kHapDefaultArmDelayUs = 800000U;

enum class SpmiResult : uint8_t {
    Pending = 0,
    Done = 1,
    Failure = 2,
    Denied = 3,
    Dropped = 4,
    Invalid = 5,
};

struct SpmiLane {
    uint32_t generation;
    bool active;
    bool poisoned;
};

// A timed-out lane is never reused for the rest of this boot.  A stale
// completion carries an older generation and is ignored.
static inline bool spmiLaneBegin(SpmiLane *lane)
{
    if (lane == nullptr || lane->active || lane->poisoned) return false;
    ++lane->generation;
    if (lane->generation == 0U) ++lane->generation;
    lane->active = true;
    return true;
}

static inline bool spmiLaneComplete(SpmiLane *lane, uint32_t generation)
{
    if (lane == nullptr || !lane->active || generation != lane->generation) return false;
    lane->active = false;
    return true;
}

static inline bool spmiLaneTimeout(SpmiLane *lane, uint32_t generation)
{
    if (lane == nullptr || !lane->active || generation != lane->generation) return false;
    lane->active = false;
    lane->poisoned = true;
    return true;
}

static inline bool spmiApidAllowed(uint32_t apid)
{
    return apid < kSpmiMaxChannels && apid != kSpmiReservedApid;
}

static inline bool spmiMappingMatches(uint32_t map, uint16_t ppid)
{
    return map != 0U && ((map >> 8) & 0xfffU) == ppid;
}

static inline bool spmiOwnerAllowed(uint32_t owner)
{
    return (owner & kSpmiOwnerMask) == 0U;
}

static inline SpmiResult spmiClassifyStatus(uint32_t status)
{
    if ((status & kSpmiStatusDone) == 0U) return SpmiResult::Pending;
    if ((status & kSpmiStatusDenied) != 0U) return SpmiResult::Denied;
    if ((status & kSpmiStatusFailure) != 0U) return SpmiResult::Failure;
    if ((status & kSpmiStatusDropped) != 0U) return SpmiResult::Dropped;
    return SpmiResult::Done;
}

static inline uint32_t spmiExtReadLCommandBytes(uint8_t offset, uint8_t length)
{
    if (length == 0U || length > 4U) return 0U;
    return kSpmiOpExtReadL | (static_cast<uint32_t>(offset) << 4) |
           static_cast<uint32_t>(length - 1U);
}

static inline uint32_t spmiExtReadLCommand(uint8_t offset)
{
    return spmiExtReadLCommandBytes(offset, 1U);
}

static inline uint32_t spmiExtWriteLCommand(uint8_t offset, uint8_t length)
{
    return kSpmiOpExtWriteL | (static_cast<uint32_t>(offset) << 4) |
           static_cast<uint32_t>((length - 1U) & 0x7U);
}

static inline bool hapticOffsetReadable(uint8_t offset)
{
    if (offset == kHapRevision1 || offset == kHapRevision2 ||
        offset == kHapStatus || offset == kHapLraAutoResLo ||
        offset == kHapLraAutoResHi || offset == kHapEnable ||
        offset == kHapEnable2 || offset == kHapPlay ||
        (offset >= kHapActuatorType && offset <= kHapPwmCap) ||
        offset == kHapWaveRepeat ||
        (offset >= kHapWaveSampleBase && offset < kHapWaveSampleBase + 8U)) {
        return true;
    }
    return false;
}

static inline bool hapticOffsetWritable(uint8_t offset)
{
    if (offset == kHapEnable || offset == kHapPlay || offset == kHapEnable2) return true;
    switch (offset) {
    case kHapActuatorType:
    case kHapWaveShape:
    case kHapPlayMode:
    case kHapLraAutoRes:
    case kHapVmax:
    case kHapIlim:
    case kHapScDebounce:
    case kHapRateCfg1:
    case kHapRateCfg2:
    case kHapIntPwm:
    case kHapPwmCap:
    case kHapWaveRepeat:
        return true;
    default:
        return offset >= kHapWaveSampleBase && offset < kHapWaveSampleBase + 8U;
    }
}

// Read-modify-write values used before one diagnostic pulse.  The caller must
// have read the original byte from the haptic block first.  A false return
// means this offset is not part of the conservative profile.
static inline bool hapticConservativeWriteValue(uint8_t offset, uint8_t original,
                                                uint8_t *value)
{
    if (value == nullptr) return false;
    switch (offset) {
    case kHapEnable2:
        *value = static_cast<uint8_t>(original & 0xfeU);  // brake disabled
        return true;
    case kHapActuatorType:
        *value = static_cast<uint8_t>(original & 0xfeU);  // LRA
        return true;
    case kHapWaveShape:
        *value = static_cast<uint8_t>(original & 0xfeU);  // sine
        return true;
    case kHapPlayMode:
        *value = static_cast<uint8_t>((original & 0xcfU) | 0x10U);  // buffer
        return true;
    case kHapLraAutoRes:
        *value = static_cast<uint8_t>((original & 0x80U) | 0x43U);  // ZXD_EOP, period 32
        return true;
    case kHapVmax:
        *value = static_cast<uint8_t>((original & 0xc1U) |
                                     (kHapNormalVmaxCode << 1));
        return true;
    case kHapIlim:
        *value = static_cast<uint8_t>(original & 0xfeU);  // 400 mA
        return true;
    case kHapScDebounce:
        *value = static_cast<uint8_t>((original & 0xf8U) | 0x01U);
        return true;
    case kHapRateCfg1:
        *value = static_cast<uint8_t>(kHapRateCode & 0xffU);
        return true;
    case kHapRateCfg2:
        *value = static_cast<uint8_t>((original & 0xf0U) |
                                     (kHapRateCode >> 8));
        return true;
    case kHapIntPwm:
    case kHapPwmCap:
        *value = static_cast<uint8_t>((original & 0xfcU) | 0x01U);  // 505 kHz
        return true;
    case kHapWaveRepeat:
        *value = static_cast<uint8_t>(original & 0x8cU);  // one wave, one sample
        return true;
    default:
        if (offset >= kHapWaveSampleBase && offset < kHapWaveSampleBase + 8U) {
            *value = kHapNormalAmplitude;
            return true;
        }
        return false;
    }
}

static inline uint8_t hapticEnableValue(uint8_t original, bool enable)
{
    return enable ? static_cast<uint8_t>(original | kHapEnableBit)
                  : static_cast<uint8_t>(original & ~kHapEnableBit);
}

static inline uint8_t hapticPlayValue(uint8_t original, bool enable)
{
    return enable ? static_cast<uint8_t>(original | kHapPlayBit)
                  : static_cast<uint8_t>(original & ~kHapPlayBit);
}

static inline bool hapticStatusShortCircuit(uint8_t status)
{
    return (status & kHapStatusShortCircuit) != 0U;
}

static inline bool hapticStatusAutoResError(uint8_t status)
{
    return (status & kHapStatusAutoResError) != 0U;
}

// Only short-circuit is a physical fault that must abort immediately.  The
// stock qpnp driver treats auto-resonance error as a calibration notice and
// normally starts an update timer while playback continues.
static inline bool hapticStatusFaulty(uint8_t status)
{
    return hapticStatusShortCircuit(status);
}

// PLAY is a start strobe on PMI8998: it may clear as soon as the engine
// starts while STATUS.BUSY remains asserted.  Accept either the still-set
// strobe or BUSY as proof that the requested pulse actually started.
static inline bool hapticStartConfirmed(uint8_t enable, uint8_t play, uint8_t status)
{
    if ((enable & kHapEnableBit) == 0U) return false;
    return (play & kHapPlayBit) != 0U || (status & kHapStatusBusy) != 0U;
}

enum class HapticMode : uint32_t {
    Disabled = 0,
    ReadOnly = 1,
    Enabled = 2,
};

enum class HapticPhase : uint8_t {
    Disabled = 0,
    Idle = 1,
    Armed = 2,
    Playing = 3,
    Stopping = 4,
    Locked = 5,
};

enum class HapticAction : uint8_t {
    None = 0,
    Start = 1,
    StopDeadline = 2,
    StopCancel = 3,
    StopFault = 4,
};

struct HapticMachine {
    HapticPhase phase;
    uint32_t sequence;
    uint32_t activeSequence;
    uint32_t durationUs;
    uint32_t hardLimitUs;
    uint64_t startAfterNs;
    uint64_t deadlineNs;
    uint64_t hardDeadlineNs;
    uint64_t startedNs;
    uint8_t amplitude;
    bool cancelled;
    bool actuator;
};

static inline uint8_t hapticAmplitudeForEnvelope(uint64_t peak, uint64_t rms)
{
    const uint64_t metric = rms != 0U ? rms : peak / 2U;
    if (metric >= 384U) return kHapNormalAmplitude;
    if (metric >= 256U) return kHapActuatorMidAmplitude;
    return kHapActuatorLowAmplitude;
}

static inline bool hapticDurationValid(uint32_t durationUs)
{
    return durationUs >= kHapMinimumPulseUs && durationUs <= kHapMaximumPulseUs;
}

static inline bool hapticModeValid(uint32_t mode)
{
    return mode <= static_cast<uint32_t>(HapticMode::Enabled);
}

static inline void hapticInitialize(HapticMachine *machine, uint32_t mode,
                                    uint64_t nowNs, uint32_t requestedUs,
                                    uint32_t armDelayUs, bool *armed)
{
    if (armed != nullptr) *armed = false;
    if (machine == nullptr) return;
    *machine = HapticMachine{};
    machine->hardLimitUs = kHapHardDeadlineUs;
    machine->amplitude = kHapNormalAmplitude;
    if (!hapticModeValid(mode) || mode == static_cast<uint32_t>(HapticMode::Disabled)) {
        machine->phase = HapticPhase::Disabled;
        return;
    }
    machine->phase = mode == static_cast<uint32_t>(HapticMode::ReadOnly)
                         ? HapticPhase::Idle
                         : HapticPhase::Idle;
    if (mode == static_cast<uint32_t>(HapticMode::Enabled) &&
        requestedUs != 0U && hapticDurationValid(requestedUs)) {
        machine->sequence = 1U;
        machine->activeSequence = 1U;
        machine->durationUs = requestedUs;
        machine->startAfterNs = nowNs + static_cast<uint64_t>(armDelayUs) * 1000ULL;
        machine->phase = HapticPhase::Armed;
        if (armed != nullptr) *armed = true;
    }
}

static inline bool hapticRequest(HapticMachine *machine, uint64_t nowNs,
                                  uint32_t durationUs, uint32_t armDelayUs)
{
    if (machine == nullptr || machine->phase != HapticPhase::Idle ||
        !hapticDurationValid(durationUs)) {
        return false;
    }
    ++machine->sequence;
    if (machine->sequence == 0U) ++machine->sequence;
    machine->activeSequence = machine->sequence;
    machine->durationUs = durationUs;
    machine->startAfterNs = nowNs + static_cast<uint64_t>(armDelayUs) * 1000ULL;
    machine->deadlineNs = 0;
    machine->hardDeadlineNs = 0;
    machine->startedNs = 0;
    machine->hardLimitUs = kHapHardDeadlineUs;
    machine->amplitude = kHapNormalAmplitude;
    machine->cancelled = false;
    machine->actuator = false;
    machine->phase = HapticPhase::Armed;
    return true;
}

static inline HapticAction hapticTick(HapticMachine *machine, uint64_t nowNs,
                                      bool statusFault)
{
    if (machine == nullptr) return HapticAction::None;
    if (machine->phase == HapticPhase::Armed && nowNs >= machine->startAfterNs) {
        return HapticAction::Start;
    }
    if (machine->phase == HapticPhase::Playing) {
        if (statusFault || nowNs >= machine->hardDeadlineNs) return HapticAction::StopFault;
        if (nowNs >= machine->deadlineNs) return HapticAction::StopDeadline;
    }
    return HapticAction::None;
}

static inline void hapticStarted(HapticMachine *machine, uint64_t nowNs)
{
    if (machine == nullptr) return;
    machine->phase = HapticPhase::Playing;
    machine->startedNs = nowNs;
    machine->deadlineNs = nowNs +
                          static_cast<uint64_t>(machine->durationUs) * 1000ULL;
    machine->hardDeadlineNs = nowNs +
                              static_cast<uint64_t>(machine->hardLimitUs) * 1000ULL;
}

// Extend an already-armed or playing pulse without writing the wave sample
// registers while the actuator is running.  The caller enforces the
// cumulative 160 ms actuator window; this helper makes the single-pulse hard
// deadline explicit and never lets a stale extension exceed hardLimitUs.
static inline bool hapticExtend(HapticMachine *machine, uint32_t extensionUs,
                                uint32_t limitUs)
{
    if (machine == nullptr || extensionUs == 0U ||
        (machine->phase != HapticPhase::Armed &&
         machine->phase != HapticPhase::Playing) || machine->cancelled) {
        return false;
    }
    const uint64_t cappedLimit = limitUs > machine->hardLimitUs
                                     ? machine->hardLimitUs : limitUs;
    const uint64_t next = static_cast<uint64_t>(machine->durationUs) + extensionUs;
    const uint32_t duration = static_cast<uint32_t>(
        next > cappedLimit ? cappedLimit : next);
    if (duration <= machine->durationUs) return false;
    machine->durationUs = duration;
    if (machine->phase == HapticPhase::Playing) {
        const uint64_t end = machine->startedNs +
                             static_cast<uint64_t>(duration) * 1000ULL;
        if (end > machine->deadlineNs) machine->deadlineNs = end;
        const uint64_t hardEnd = machine->startedNs +
                                 static_cast<uint64_t>(machine->hardLimitUs) * 1000ULL;
        if (hardEnd > machine->hardDeadlineNs) machine->hardDeadlineNs = hardEnd;
    }
    return true;
}

static inline void hapticTrimDeadline(HapticMachine *machine, uint64_t nowNs)
{
    if (machine != nullptr && machine->phase == HapticPhase::Playing &&
        machine->deadlineNs > nowNs) {
        machine->deadlineNs = nowNs;
    }
}

static inline HapticAction hapticCancel(HapticMachine *machine, uint64_t nowNs)
{
    (void)nowNs;
    if (machine == nullptr) return HapticAction::None;
    if (machine->phase == HapticPhase::Armed) {
        machine->phase = HapticPhase::Idle;
        return HapticAction::StopCancel;
    }
    if (machine->phase == HapticPhase::Playing) {
        machine->phase = HapticPhase::Stopping;
        machine->cancelled = true;
        return HapticAction::StopCancel;
    }
    return HapticAction::None;
}

static inline void hapticStopped(HapticMachine *machine, bool stopConfirmed)
{
    if (machine == nullptr) return;
    machine->phase = stopConfirmed ? HapticPhase::Idle : HapticPhase::Locked;
}

static inline void hapticLock(HapticMachine *machine)
{
    if (machine != nullptr) machine->phase = HapticPhase::Locked;
}


// PMI8998 flash and SMB2 charger blocks share the same SPMI arbiter as the
// haptic and button blocks.  The flash block is on SID 3 (PPID 0x3d3); the
// SMB2 charger is on PMI8998 SID 2 and is split across CHGR/BATIF/USBIN/MISC
// PPIDs 0x210/0x212/0x213/0x216.  These helpers cover only verified offsets
// and the read-only charger state interpretation.
constexpr uint16_t kPmicFlashPpid = 0x3d3U;
constexpr uint16_t kPmicChgrPpid = 0x210U;
constexpr uint16_t kPmicBatifPpid = 0x212U;
constexpr uint16_t kPmicUsbinPpid = 0x213U;
constexpr uint16_t kPmicMiscPpid = 0x216U;

constexpr uint8_t kFlashLedStatus1 = 0x08U;
constexpr uint8_t kFlashLedStatus2 = 0x09U;
constexpr uint8_t kFlashLedSafetyBase = 0x40U;
constexpr uint8_t kFlashLedCurrentBase = 0x43U;
constexpr uint8_t kFlashLedModuleCtrl = 0x46U;
constexpr uint8_t kFlashLedIres = 0x47U;
constexpr uint8_t kFlashLedStrobeBase = 0x49U;
constexpr uint8_t kFlashLedEnable = 0x4cU;
constexpr uint8_t kFlashLedSafetyDisabled = 0x13U;
constexpr uint8_t kFlashLedVphDroopFault = 1U << 4;
constexpr uint32_t kTorchLevelMax = 1000U;
constexpr uint32_t kTorchCurrentSteps = 20U;       // 12.5 mA .. 250 mA per channel
constexpr uint32_t kTorchAutoOffMs = 300000U;
constexpr uint8_t kFlashChannelsMask = 0x03U;

constexpr uint8_t kChgrStatus1 = 0x06U;
constexpr uint8_t kChgrStatus5 = 0x0bU;
constexpr uint8_t kBatIfaceIntRtSts = 0x10U;
constexpr uint8_t kUsbinIntRtSts = 0x10U;
constexpr uint8_t kPowerPathStatus = 0x0bU;
constexpr uint8_t kChgrChargingEnableCmd = 0x42U;
constexpr uint8_t kChgrCfg2 = 0x51U;
constexpr uint8_t kUsbinCmdIl = 0x40U;
constexpr uint8_t kUsbinCmdApsd = 0x41U;
constexpr uint8_t kUsbinInputStatus = 0x06U;
constexpr uint8_t kUsbinTypeCStatus1 = 0x0bU;
constexpr uint8_t kUsbinTypeCStatus5 = 0x0fU;
constexpr uint8_t kUsbinTypeCCfg = 0x58U;
constexpr uint8_t kUsbinTypeCCfg2 = 0x59U;
constexpr uint8_t kUsbinTypeCCfg3 = 0x5aU;
constexpr uint8_t kUsbinAdapterAllowCfg = 0x60U;
constexpr uint8_t kUsbinAdapterAllowMask = 0x0fU;
constexpr uint8_t kUsbinAdapterAllowVendorRemoval = 0x07U;  // 5V_OR_9V_TO_12V
constexpr uint8_t kUsbinOptions1Cfg = 0x62U;
constexpr uint8_t kUsbinOptions2Cfg = 0x63U;
constexpr uint8_t kUsbinTaperTimerSelCfg = 0x64U;
constexpr uint8_t kUsbinLoadCfg = 0x65U;
constexpr uint8_t kUsbinApsdStartOnCcBit = 0x80U;  // TYPE_C_CFG bit7
constexpr uint8_t kUsbinIclOptions = 0x66U;
constexpr uint8_t kUsbinTypeCIntrEn = 0x67U;
constexpr uint8_t kUsbinTypeCSwCtrl = 0x68U;
constexpr uint8_t kUsbinCurrentLimitCfg = 0x70U;
constexpr uint8_t kUsbinAiclOptionsCfg = 0x80U;
constexpr uint8_t kUsbinAicl5vThreshold = 0x81U;
constexpr uint8_t kUsbinAicl9vThreshold = 0x82U;
constexpr uint8_t kUsbinAicl12vThreshold = 0x83U;
constexpr uint8_t kUsbinAiclContThreshold = 0x84U;
constexpr uint8_t kMiscAiclStatus = 0x0aU;
constexpr uint8_t kChgrStatus2 = 0x07U;
constexpr uint8_t kMiscCfg = 0x52U;
constexpr uint8_t kMiscPbsSelect = 0xe9U;
// PMI8998 RRADC (SID 2, USID/PID 0x45, base 0x4500).  The stock OnePlus
// devicetree maps pmi8998_charger/io-channel-names "usbin_v" to RRADC channel
// 4 (RR_ADC_USBIN_V), which qcom-rradc.c serves from LSB 0x94 / MSB 0x95 with
// status 0x92 bits[1:0]==0x3; the trigger is 0x91 bit7 and continuous mode is
// RR_ADC_CTL 0x52 bit3.  Voltage = code * 8 * 2500 mV / 1024 (10-bit ADC).
constexpr uint16_t kPmicRradcPpid = 0x245U;
// SMB2 OTG block (USID/PID 0x11 -> PPID 0x211): read-only diagnostic of
// whether the boost is enabled (CMD_OTG bit0 / OTG_STATUS state).
constexpr uint16_t kPmicOtgPpid = 0x211U;
constexpr uint8_t kOtgStatusReg = 0x09U;
constexpr uint8_t kOtgCmdReg = 0x40U;
constexpr uint8_t kOtgCfgReg = 0x53U;
constexpr uint8_t kOtgStateMask = 0x07U;
constexpr uint8_t kOtgStateEnabled = 0x02U;
constexpr uint8_t kOtgEnBit = 0x01U;
constexpr uint8_t kRradcRrAdcCtl = 0x52U;
constexpr uint8_t kRradcAdcCtlContinuous = 0x08U;
constexpr uint8_t kRradcUsbInVTrigger = 0x91U;
constexpr uint8_t kRradcUsbInVEveryCycle = 0x80U;
constexpr uint8_t kRradcUsbInVStatus = 0x92U;
constexpr uint8_t kRradcUsbInVLsb = 0x94U;
constexpr uint8_t kRradcUsbInVMsb = 0x95U;
constexpr uint8_t kRradcStatusMask = 0x03U;
constexpr uint8_t kRradcStatusReady = 0x03U;
constexpr uint32_t kRradcStatusPollLoops = 40U;
constexpr uint32_t kRradcStatusPollDelayUs = 3000U;
constexpr uint32_t kRradcVoltScaleNum = 20000U;   // 8 * 2500 mV full scale
constexpr uint32_t kRradcVoltScaleDen = 1024U;    // 10-bit ADC

// SMB2 secure registers (offset >= 0xA0) require SEC_ACCESS 0xD0=0xA5
// immediately before the target write, in the same transaction.  See
// smblib_write()/is_secure() in the 20G81 reference charger driver.
constexpr uint8_t kPmicSecureOffsetMin = 0xa0U;
constexpr uint8_t kPmicSecureAccess = 0xd0U;
constexpr uint8_t kPmicSecureAccessKey = 0xa5U;
constexpr uint8_t kTypecRoleMask = 0x07U;
constexpr uint8_t kTypecDisableCmd = 0x01U;
constexpr uint8_t kTypecRoleAuto = 0x00U;
constexpr uint8_t kTypecUfpEnableCmd = 0x04U;
constexpr uint8_t kTypecTrySink = 0x04U;
constexpr uint8_t kTypecPbsEnabled = 0xa5U;
constexpr uint8_t kTypecVbusError = 0x20U;
constexpr uint8_t kTypecAttached = 0x01U;

static inline bool torchOffsetWritable(uint8_t offset)
{
    switch (offset) {
    case kFlashLedSafetyBase:
    case kFlashLedSafetyBase + 1U:
    case kFlashLedCurrentBase:
    case kFlashLedCurrentBase + 1U:
    case kFlashLedModuleCtrl:
    case kFlashLedIres:
    case kFlashLedStrobeBase:
    case kFlashLedStrobeBase + 1U:
    case kFlashLedEnable:
        return true;
    default:
        return false;
    }
}

// Two rear torch channels are driven together.  Levels 1..1000 quantize to
// the module's 20 verified 12.5 mA steps (12.5 mA at level 1, 250 mA at
// level 1000 per channel), and code 0 still produces one step.
static inline uint8_t torchCurrentCodeForLevel(uint32_t level)
{
    if (level == 0U) return 0U;
    if (level > kTorchLevelMax) level = kTorchLevelMax;
    uint32_t steps = (level * kTorchCurrentSteps + kTorchLevelMax - 1U) /
                     kTorchLevelMax;
    if (steps == 0U) steps = 1U;
    if (steps > kTorchCurrentSteps) steps = kTorchCurrentSteps;
    return static_cast<uint8_t>(steps - 1U);
}

static inline bool torchStatusFault(uint8_t status1, uint8_t status2)
{
    return status1 != 0U || (status2 & kFlashLedVphDroopFault) != 0U;
}

// A write-path mirror check is valid only when both the observer read and the
// mirrored read-path read completed and returned the same byte.  Keeping the
// read success bit explicit prevents a failed read with a zero-initialized
// destination from being mistaken for a matching zero revision.
static inline bool spmiMirrorReadValid(bool readOk, uint8_t observed,
                                        uint8_t mirrored)
{
    return readOk && observed == mirrored;
}

struct ChargerSignals {
    bool batteryPresent;
    bool vbusPresent;
    bool usbOnline;
    bool externalConnected;
    bool validInput;
    bool externalChargeCapable;
    bool charging;
    bool fullyCharged;
    uint8_t chargeState;
};

static inline ChargerSignals parseChargerSignals(uint8_t chgrStatus1,
                                                  uint8_t chgrStatus5,
                                                  uint8_t batifInt,
                                                  uint8_t usbinInt,
                                                  uint8_t powerPath)
{
    ChargerSignals out = {};
    out.chargeState = static_cast<uint8_t>(chgrStatus1 & 0x07U);
    out.batteryPresent = (batifInt & 0x30U) == 0U;
    out.vbusPresent = (usbinInt & 0x10U) != 0U;
    out.usbOnline = (powerPath & 0x11U) == 0x11U;
    out.externalConnected = out.vbusPresent || out.usbOnline;
    out.validInput = (chgrStatus5 & 0x80U) != 0U;
    out.externalChargeCapable = out.externalConnected && out.validInput;
    out.charging = out.batteryPresent && out.externalChargeCapable &&
                   out.chargeState <= 4U;
    out.fullyCharged = out.batteryPresent && out.externalChargeCapable &&
                       out.chargeState == 5U;
    return out;
}

}  // namespace cheeseburger_pmic
