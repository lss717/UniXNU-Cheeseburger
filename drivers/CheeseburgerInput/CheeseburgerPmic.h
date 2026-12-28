// SPDX-License-Identifier: BSD-2-Clause-Patent
// Shared MSM8998 SPMI/PMIC ownership, mappings, locks and restricted access.
// Haptic, torch and charger hardware methods remain members of PmicButtons so
// there is only one PMIC transaction owner and no layout or ABI change.
#pragma once

#include "CheeseburgerMmio.h"
#include "CheeseburgerPmicCore.h"
#include <IOKit/IOLib.h>
#include <string.h>

namespace {

using namespace cheeseburger_pmic;

constexpr uint64_t kSpmiCore = 0x0800f000ULL;
constexpr uint32_t kSpmiCoreBytes = 0x1000U;
constexpr uint64_t kSpmiCnfg = 0x0800a000ULL;
constexpr uint32_t kSpmiCnfgBytes = 0x3000U;
constexpr uint64_t kSpmiChnls = 0x08400000ULL;
constexpr uint64_t kSpmiObs = 0x09400000ULL;
constexpr uint32_t kSpmiChannelBytes = 0x1000U;
constexpr uint32_t kSpmiChannels = kSpmiMaxChannels;
constexpr uint32_t kSpmiStatusPollLoops = 400U;
constexpr uint16_t kPmicPonPpid = 0x008U;
constexpr uint16_t kPmicGpio5Ppid = 0x0c4U;
constexpr uint16_t kPmicGpio6Ppid = 0x0c5U;
constexpr uint32_t kPonRtSts = 0x10U;
constexpr uint32_t kGpioStatus1 = 0x08U;
constexpr uint32_t kButtonPower = 1U << 0;
constexpr uint32_t kButtonVolumeUp = 1U << 1;
constexpr uint32_t kButtonVolumeDown = 1U << 2;
constexpr uint32_t kSystemHapticPulseUs = 16000U;
constexpr uint32_t kActuatorPeakThreshold = 128U;
constexpr uint32_t kActuatorMaxWindowUs = 160000U;
constexpr uint32_t kActuatorSilenceGapUs = 25000U;
// Collect a short RMS envelope before the first PMIC write.  This lets one
// continuous burst start at the right amplitude without changing the sample
// registers while PLAY is active.  Short single-block events are flushed as
// soon as the trailing silence block arrives.
constexpr uint32_t kActuatorEnvelopeLeadUs = 8000U;
constexpr uint32_t kPmicChannelCount = 9U;
enum PmicChannel : uint32_t {
    kPonChannel = 0U,
    kGpio5Channel = 1U,
    kGpio6Channel = 2U,
    kHapticChannel = 3U,
    kFlashChannel = 4U,
    kChgrChannel = 5U,
    kBatifChannel = 6U,
    kUsbinChannel = 7U,
    kMiscChannel = 8U,
};

class PmicButtons {
public:
    IOMemoryMap *coreMap_ = nullptr;
    IOMemoryMap *cnfgMap_ = nullptr;
    IOMemoryMap *obsMap_[kPmicChannelCount] = {};
    IOMemoryMap *rwMap_[kPmicChannelCount] = {};
    IOLock *lock_ = nullptr;
    IOLock *hapticStateLock_ = nullptr;
    IOLock *torchStateLock_ = nullptr;
    uintptr_t core_ = 0;
    uintptr_t cnfg_ = 0;
    uintptr_t channel_[kPmicChannelCount] = {};
    uintptr_t rwChannel_[kPmicChannelCount] = {};
    int32_t apid_[kPmicChannelCount] = {-1, -1, -1, -1, -1, -1, -1, -1, -1};
    uint32_t owner_[kPmicChannelCount] = {};
    uint32_t mapWord_[kPmicChannelCount] = {};
    uint32_t version_ = 0;
    uint32_t features_ = 0;
    uint32_t rawPon_ = 0;
    uint32_t rawGpio5_ = 0;
    uint32_t rawGpio6_ = 0;
    uint32_t lastError_ = 0;
    SpmiLane hapticLane_ = {};
    HapticMachine haptic_ = {};
    uint32_t hapticMode_ = 0;
    uint32_t homeHapticType_ = kHomeHapticTypeDefault;
    uint8_t hapticRev1_ = 0;
    uint8_t hapticRev2_ = 0;
    uint8_t hapticStatus_ = 0;
    uint8_t hapticEnable_ = 0;
    uint8_t hapticPlay_ = 0;
    uint32_t hapticStarts_ = 0;
    uint32_t hapticStops_ = 0;
    uint32_t hapticFaults_ = 0;
    uint32_t hapticCancels_ = 0;
    bool hapticReady_ = false;
    bool hapticWritePath_ = false;
    bool hapticFaulted_ = false;
    bool hapticLoggedFault_ = false;
    bool actuatorWindowOpen_ = false;
    bool actuatorLimitLogged_ = false;
    uint64_t actuatorLastNonzeroNs_ = 0;
    uint32_t actuatorWindowUs_ = 0;
    uint32_t actuatorRequests_ = 0;
    uint32_t actuatorMergeBlocks_ = 0;
    uint32_t actuatorArmedUs_ = 0;
    uint64_t actuatorBurstPeak_ = 0;
    uint64_t actuatorBurstRms_ = 0;

    SpmiLane torchLane_ = {};
    SpmiLane chargerLane_ = {};
    uint32_t torchMode_ = 0;
    uint32_t torchLevel_ = 0;
    uint8_t torchStatus1_ = 0;
    uint8_t torchStatus2_ = 0;
    uint32_t torchStarts_ = 0;
    uint32_t torchStops_ = 0;
    uint32_t torchFaults_ = 0;
    uint32_t torchAutoOffs_ = 0;
    uint32_t torchErrors_ = 0;
    uint64_t torchDeadlineNs_ = 0;
    uint64_t torchNextStatusNs_ = 0;
    bool torchReady_ = false;
    bool torchWritePath_ = false;
    bool torchFaulted_ = false;
    bool torchLoggedFault_ = false;
    bool torchActive_ = false;
    bool chargerReady_ = false;
    uint8_t chargerChgrStatus1_ = 0;
    uint8_t chargerChgrStatus5_ = 0;
    uint8_t chargerBatifInt_ = 0;
    uint8_t chargerUsbinInt_ = 0;
    uint8_t chargerPowerPath_ = 0;
    uint32_t chargerReads_ = 0;
    uint32_t chargerErrors_ = 0;
    uint32_t batteryMode_ = 0;
    uint32_t batteryRecover_ = 0;  // explicit experiment: 1 enables forced-sink rearm
    uint32_t usbinAdc_ = 0;        // explicit experiment: 1 enables RRADC usbin_v probe
    uint32_t apsdCcFix_ = 0;       // explicit experiment: 1 clears TYPE_C_CFG.APSD_START_ON_CC once per replug
    uint32_t adapterAllowFix_ = 0; // explicit experiment: 1 writes USBIN_ADAPTER_ALLOW=0x07 once per replug
    uint32_t otgOffFix_ = 0;       // explicit experiment: 1 clears CMD_OTG.OTG_EN when boost on + UV
    int32_t rradcApid_ = -1;
    uint32_t rradcOwner_ = 0;
    uint32_t rradcMapWord_ = 0;
    IOMemoryMap *rradcObsMap_ = nullptr;
    IOMemoryMap *rradcRwMap_ = nullptr;
    uintptr_t rradcObs_ = 0;
    uintptr_t rradcRw_ = 0;
    uint32_t usbinAdcReads_ = 0;
    uint32_t usbinAdcErrors_ = 0;
    int32_t otgApid_ = -1;
    uint32_t otgOwner_ = 0;
    uint32_t otgMapWord_ = 0;
    IOMemoryMap *otgObsMap_ = nullptr;
    IOMemoryMap *otgRwMap_ = nullptr;
    uintptr_t otgObs_ = 0;
    uintptr_t otgRw_ = 0;
    uint8_t otgCmd_ = 0U;
    uint8_t otgStatus_ = 0U;
    uint8_t otgCfg_ = 0U;
    bool otgValid_ = false;
    uint16_t usbinAdcRaw_ = 0;
    uint32_t usbinAdcMv_ = 0;
    uint8_t usbinAdcStatus_ = 0;
    uint32_t usbinAdcErr_ = 0;
    bool usbinAdcValid_ = false;

    void releaseMaps()
    {
        for (uint32_t i = 0; i < kPmicChannelCount; ++i) {
            if (obsMap_[i]) { obsMap_[i]->release(); obsMap_[i] = nullptr; }
            if (rwMap_[i]) { rwMap_[i]->release(); rwMap_[i] = nullptr; }
            channel_[i] = rwChannel_[i] = 0;
            apid_[i] = -1;
            owner_[i] = 0;
            mapWord_[i] = 0;
        }
        if (rradcObsMap_) { rradcObsMap_->release(); rradcObsMap_ = nullptr; }
        if (rradcRwMap_) { rradcRwMap_->release(); rradcRwMap_ = nullptr; }
        rradcApid_ = -1;
        rradcOwner_ = 0;
        rradcMapWord_ = 0;
        rradcObs_ = 0;
        rradcRw_ = 0;
        if (otgObsMap_) { otgObsMap_->release(); otgObsMap_ = nullptr; }
        if (otgRwMap_) { otgRwMap_->release(); otgRwMap_ = nullptr; }
        otgApid_ = -1;
        otgOwner_ = 0;
        otgMapWord_ = 0;
        otgObs_ = 0;
        otgRw_ = 0;
        otgValid_ = false;
    }

    bool mapCore()
    {
        if (lock_ == nullptr) lock_ = IOLockAlloc();
        if (hapticStateLock_ == nullptr) hapticStateLock_ = IOLockAlloc();
        if (torchStateLock_ == nullptr) torchStateLock_ = IOLockAlloc();
        if (lock_ == nullptr || hapticStateLock_ == nullptr ||
            torchStateLock_ == nullptr) return false;
        if (coreMap_ == nullptr) coreMap_ = mapPhysical(kSpmiCore, kSpmiCoreBytes);
        if (cnfgMap_ == nullptr) cnfgMap_ = mapPhysical(kSpmiCnfg, kSpmiCnfgBytes);
        if (coreMap_ == nullptr || cnfgMap_ == nullptr) return false;
        core_ = static_cast<uintptr_t>(coreMap_->getVirtualAddress());
        cnfg_ = static_cast<uintptr_t>(cnfgMap_->getVirtualAddress());
        return core_ != 0 && cnfg_ != 0;
    }

    int32_t findApid(uint16_t ppid) const
    {
        int32_t fallback = -1;
        for (uint32_t apid = 0; apid < kSpmiChannels; ++apid) {
            if (!spmiApidAllowed(apid)) continue;
            const uint32_t map = readMmio(core_, kSpmiApidMapOffset + 4U * apid);
            if (!spmiMappingMatches(map, ppid)) continue;
            const uint32_t owner =
                readMmio(cnfg_, kSpmiOwnershipOffset + 4U * apid) & kSpmiOwnerMask;
            if (spmiOwnerAllowed(owner)) return static_cast<int32_t>(apid);
            if (fallback < 0) fallback = static_cast<int32_t>(apid);
        }
        return fallback;
    }

    bool ensureWritePath(uint32_t index)
    {
        if (index >= kPmicChannelCount || apid_[index] < 0) return false;
        if (rwMap_[index] == nullptr) {
            const uint64_t offset = static_cast<uint64_t>(apid_[index]) * 0x8000ULL;
            rwMap_[index] = mapPhysical(kSpmiChnls + offset, kSpmiChannelBytes);
            if (rwMap_[index] == nullptr) return false;
        }
        rwChannel_[index] = static_cast<uintptr_t>(rwMap_[index]->getVirtualAddress());
        return rwChannel_[index] != 0U;
    }

    bool mapChannel(uint32_t index, int32_t apid, bool needWritePath)
    {
        if (index >= kPmicChannelCount || apid < 0) return false;
        const uint64_t offset = static_cast<uint64_t>(apid) * 0x8000ULL;
        obsMap_[index] = mapPhysical(kSpmiObs + offset, kSpmiChannelBytes);
        if (obsMap_[index] == nullptr) return false;
        channel_[index] = static_cast<uintptr_t>(obsMap_[index]->getVirtualAddress());
        if (needWritePath) {
            rwMap_[index] = mapPhysical(kSpmiChnls + offset, kSpmiChannelBytes);
            if (rwMap_[index] == nullptr) return false;
            rwChannel_[index] = static_cast<uintptr_t>(rwMap_[index]->getVirtualAddress());
        }
        return channel_[index] != 0 && (!needWritePath || rwChannel_[index] != 0);
    }

    bool startLane(SpmiLane *lane, uint32_t *generation)
    {
        if (lane != nullptr) {
            if (!spmiLaneBegin(lane)) {
                lastError_ = 0x100U;
                return false;
            }
            *generation = lane->generation;
        } else {
            *generation = 0U;
        }
        return true;
    }

    bool finishLane(SpmiLane *lane, uint32_t generation, bool success,
                    bool timeout = false)
    {
        if (lane == nullptr) return true;
        if (timeout) {
            if (!spmiLaneTimeout(lane, generation)) return false;
            lastError_ = 0x101U;
            return false;
        }
        (void)spmiLaneComplete(lane, generation);
        return success;
    }

    bool spmiReadAt(uintptr_t base, uint8_t offset, SpmiLane *lane, uint8_t *value)
    {
        if (base == 0U || value == nullptr) return false;
        uint32_t generation = 0U;
        if (!startLane(lane, &generation)) return false;
        IOLockLock(lock_);
        writeMmio(base, kSpmiCmdOffset, spmiExtReadLCommand(offset));
        SpmiResult result = SpmiResult::Pending;
        uint32_t rawStatus = 0U;
        for (uint32_t i = 0; i < kSpmiStatusPollLoops; ++i) {
            rawStatus = readMmio(base, kSpmiStatusOffset);
            result = spmiClassifyStatus(rawStatus);
            if (result != SpmiResult::Pending) break;
            IODelay(1);
        }
        bool ok = false;
        if (result == SpmiResult::Done) {
            *value = static_cast<uint8_t>(readMmio(base, kSpmiRdata0Offset) & 0xffU);
            ok = true;
        } else if (result == SpmiResult::Pending) {
            lastError_ = 0x102U;
            IOLockUnlock(lock_);
            finishLane(lane, generation, false, true);
            return false;
        } else {
            lastError_ = 0x100U | static_cast<uint32_t>(result);
        }
        IOLockUnlock(lock_);
        finishLane(lane, generation, ok);
        return ok;
    }

    // Strict two-byte observer read used only by the PM8005 snapshot probe.
    // It issues one EXT_READL command with byte-count=2 and reads both little
    // endian result bytes from RDATA0.  The existing one-byte spmiReadAt()
    // path is left unchanged.
    bool spmiReadPairAt(uintptr_t base, uint8_t offset, SpmiLane *lane,
                        uint8_t *low, uint8_t *high)
    {
        if (base == 0U || low == nullptr || high == nullptr) return false;
        uint32_t generation = 0U;
        if (!startLane(lane, &generation)) return false;
        IOLockLock(lock_);
        writeMmio(base, kSpmiCmdOffset,
                  spmiExtReadLCommandBytes(offset, 2U));
        SpmiResult result = SpmiResult::Pending;
        for (uint32_t i = 0; i < kSpmiStatusPollLoops; ++i) {
            result = spmiClassifyStatus(readMmio(base, kSpmiStatusOffset));
            if (result != SpmiResult::Pending) break;
            IODelay(1);
        }
        bool ok = false;
        if (result == SpmiResult::Done) {
            const uint32_t raw = readMmio(base, kSpmiRdata0Offset);
            *low = static_cast<uint8_t>(raw & 0xffU);
            *high = static_cast<uint8_t>((raw >> 8U) & 0xffU);
            ok = true;
        } else if (result == SpmiResult::Pending) {
            lastError_ = 0x102U;
            IOLockUnlock(lock_);
            finishLane(lane, generation, false, true);
            return false;
        } else {
            lastError_ = 0x100U | static_cast<uint32_t>(result);
        }
        IOLockUnlock(lock_);
        finishLane(lane, generation, ok);
        return ok;
    }
    // One SPMI extended write.  The caller must hold lock_ and must not enter
    // any other spmi helper until this returns.  This is the shared primitive
    // for both the plain and the secure-access write paths.
    bool spmiWriteAtLocked(uintptr_t base, uint8_t offset, uint8_t value,
                           bool *timedOut)
    {
        if (timedOut != nullptr) *timedOut = false;
        if (base == 0U) return false;
        writeMmio(base, kSpmiWdata0Offset, value);
        writeMmio(base, kSpmiCmdOffset, spmiExtWriteLCommand(offset, 1U));
        SpmiResult result = SpmiResult::Pending;
        for (uint32_t i = 0; i < kSpmiStatusPollLoops; ++i) {
            const uint32_t rawStatus = readMmio(base, kSpmiStatusOffset);
            result = spmiClassifyStatus(rawStatus);
            if (result != SpmiResult::Pending) break;
            IODelay(1);
        }
        if (result == SpmiResult::Done) return true;
        if (result == SpmiResult::Pending) {
            lastError_ = 0x103U;
            if (timedOut != nullptr) *timedOut = true;
            return false;
        }
        lastError_ = 0x120U | static_cast<uint32_t>(result);
        return false;
    }

    bool spmiWriteAtRaw(uintptr_t base, uint8_t offset, uint8_t value, SpmiLane *lane)
    {
        if (base == 0U) return false;
        uint32_t generation = 0U;
        if (!startLane(lane, &generation)) return false;
        IOLockLock(lock_);
        bool timedOut = false;
        const bool ok = spmiWriteAtLocked(base, offset, value, &timedOut);
        IOLockUnlock(lock_);
        finishLane(lane, generation, ok, timedOut);
        return ok;
    }

    // SMB2 secure register write: offsets >= 0xA0 on a peripheral require
    // SEC_ACCESS(0xD0)=0xA5 immediately before the target write, inside the
    // same lock so another owner cannot interleave.  Mirrors smblib_write().
    bool spmiSecureWriteAtRaw(uintptr_t base, uint8_t offset, uint8_t value,
                              SpmiLane *lane)
    {
        if (base == 0U) return false;
        uint32_t generation = 0U;
        if (!startLane(lane, &generation)) return false;
        IOLockLock(lock_);
        bool timedOut = false;
        bool ok = true;
        if ((offset & 0xffU) >= kPmicSecureOffsetMin) {
            ok = spmiWriteAtLocked(base, kPmicSecureAccess, kPmicSecureAccessKey,
                                   &timedOut);
        }
        if (ok) {
            ok = spmiWriteAtLocked(base, offset, value, &timedOut);
        }
        IOLockUnlock(lock_);
        finishLane(lane, generation, ok, timedOut);
        return ok;
    }

    bool hapticRead(uint8_t offset, uint8_t *value)
    {
        if (!hapticOffsetReadable(offset)) return false;
        return spmiReadAt(channel_[3], offset, &hapticLane_, value);
    }

    bool hapticWrite(uint8_t offset, uint8_t value)
    {
        if (!hapticReady_ || !hapticWritePath_ || hapticFaulted_ ||
            !hapticOffsetWritable(offset)) return false;
        return spmiWriteAtRaw(rwChannel_[kHapticChannel], offset, value, &hapticLane_);
    }

    bool flashRead(uint8_t offset, uint8_t *value)
    {
        if (!torchReady_ || channel_[kFlashChannel] == 0U || value == nullptr) return false;
        return spmiReadAt(channel_[kFlashChannel], offset, &torchLane_, value);
    }

    bool flashWriteDirect(uint8_t offset, uint8_t value)
    {
        if (!torchReady_ || !torchWritePath_ || rwChannel_[kFlashChannel] == 0U ||
            !torchOffsetWritable(offset)) return false;
        return spmiWriteAtRaw(rwChannel_[kFlashChannel], offset, value, &torchLane_);
    }

    bool flashWrite(uint8_t offset, uint8_t value)
    {
        if (torchFaulted_) return false;
        return flashWriteDirect(offset, value);
    }

    bool chargerRead(uint32_t channel, uint8_t offset, uint8_t *value)
    {
        if (!chargerReady_ || channel >= kPmicChannelCount ||
            channel_[channel] == 0U || value == nullptr) return false;
        return spmiReadAt(channel_[channel], offset, &chargerLane_, value);
    }

    bool readChargerState(ChargerSignals *signals)
    {
        if (signals == nullptr || !chargerReady_) return false;
        uint8_t chgr1 = 0, chgr5 = 0, batif = 0, usbin = 0, power = 0;
        const bool ok = chargerRead(kChgrChannel, kChgrStatus1, &chgr1) &&
                        chargerRead(kChgrChannel, kChgrStatus5, &chgr5) &&
                        chargerRead(kBatifChannel, kBatIfaceIntRtSts, &batif) &&
                        chargerRead(kUsbinChannel, kUsbinIntRtSts, &usbin) &&
                        chargerRead(kMiscChannel, kPowerPathStatus, &power);
        ++chargerReads_;
        if (!ok) {
            ++chargerErrors_;
            return false;
        }
        chargerChgrStatus1_ = chgr1;
        chargerChgrStatus5_ = chgr5;
        chargerBatifInt_ = batif;
        chargerUsbinInt_ = usbin;
        chargerPowerPath_ = power;
        *signals = parseChargerSignals(chgr1, chgr5, batif, usbin, power);
        return true;
    }

    // Recover the PMI8998 Type-C state machine after a physical replug has
    // left it in VBUS_ERROR.  This follows the Linux smb2 forced-sink path:
    // disable the PBS workaround through the secure access window and only
    // after PBS reads back 0 request the UFP (sink) role.  Original values are
    // captured before any write; a partial failure restores both registers and
    // reads them back.  Charge limits, voltage/current policy and charger
    // configuration are never touched.  Enabled only by the explicit
    // cheeseburger-battery-recover experiment switch.
    bool rearmUsbTypeC()
    {
        if (!batteryRecoveryEnabled()) {
            lastError_ = 0x60fU;
            return false;
        }
        if (!chargerReady_ || !ensureWritePath(kUsbinChannel) ||
            !ensureWritePath(kMiscChannel)) {
            lastError_ = 0x610U;
            return false;
        }
        uint8_t swBefore = 0U, pbsBefore = 0U;
        if (!chargerRead(kUsbinChannel, kUsbinTypeCSwCtrl, &swBefore) ||
            !chargerRead(kMiscChannel, kMiscPbsSelect, &pbsBefore)) {
            lastError_ = 0x611U;
            return false;
        }
        if (pbsBefore != kTypecPbsEnabled && pbsBefore != 0U) {
            lastError_ = 0x612U;
            return false;
        }
        const uint8_t preserved = static_cast<uint8_t>(swBefore & ~kTypecRoleMask);
        const uint8_t sinkRole = static_cast<uint8_t>(preserved | kTypecUfpEnableCmd);

        // Step 1: TM_IO_DTEST4_SEL (PBS workaround) = 0.  Offset 0xE9 is
        // secure, so SEC_ACCESS(0xD0)=0xA5 is written first in the same lock.
        const bool pbsWrite = spmiSecureWriteAtRaw(rwChannel_[kMiscChannel],
                                                    kMiscPbsSelect, 0U,
                                                    &chargerLane_);
        bool pbsRead = false;
        bool pbsZero = false;
        uint8_t pbsAfter = pbsBefore;
        if (pbsWrite) {
            IODelay(2000U);
            pbsRead = chargerRead(kMiscChannel, kMiscPbsSelect, &pbsAfter);
            pbsZero = pbsRead && pbsAfter == 0U;
        }

        // Step 2: only after PBS is confirmed zero may the role change.
        bool roleWrite = false;
        bool swRead = false;
        bool swMatch = false;
        uint8_t swAfter = swBefore;
        if (pbsZero) {
            IODelay(5000U);
            roleWrite = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                       kUsbinTypeCSwCtrl, sinkRole,
                                       &chargerLane_);
            if (roleWrite) {
                IODelay(10000U);
                swRead = chargerRead(kUsbinChannel, kUsbinTypeCSwCtrl, &swAfter);
                swMatch = swRead && ((swAfter & kTypecRoleMask) == kTypecUfpEnableCmd);
            }
        }

        const bool verified = pbsZero && roleWrite && swMatch;
        bool rollbackPbs = false, rollbackSw = false, rollbackRead = false;
        if (!verified) {
            // Restore in reverse order; both writes are idempotent so a
            // failed second write still gets the original value restored.
            if (roleWrite) {
                rollbackSw = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                            kUsbinTypeCSwCtrl, swBefore,
                                            &chargerLane_);
            }
            if (pbsWrite) {
                rollbackPbs = spmiSecureWriteAtRaw(rwChannel_[kMiscChannel],
                                                   kMiscPbsSelect, pbsBefore,
                                                   &chargerLane_);
            }
            if (roleWrite || pbsWrite) {
                uint8_t pbsRb = 0xffU, swRb = 0U;
                rollbackRead = chargerRead(kMiscChannel, kMiscPbsSelect, &pbsRb) &&
                               chargerRead(kUsbinChannel, kUsbinTypeCSwCtrl, &swRb);
            }
        }

        IOLog("CB-BATT typec-rearm sw=%02x->%02x pbs=%02x->%02x "
              "pbs_write=%d pbs_read=%d pbs_ok=%d role_write=%d sw_read=%d "
              "sw_ok=%d ok=%d rb=%d/%d/%d err=%x\n",
              swBefore, swAfter, pbsBefore, pbsAfter,
              pbsWrite ? 1 : 0, pbsRead ? 1 : 0, pbsZero ? 1 : 0,
              roleWrite ? 1 : 0, swRead ? 1 : 0, swMatch ? 1 : 0,
              verified ? 1 : 0, rollbackPbs ? 1 : 0, rollbackSw ? 1 : 0,
              rollbackRead ? 1 : 0, verified ? 0U : 0x613U);
        lastError_ = verified ? 0U : 0x613U;
        return verified;
    }

    // ---------------------------------------------------------------------
    // PMI8998 RRADC "usbin_v" diagnostic probe (read-mostly).
    //
    // The stock OnePlus devicetree routes pmi8998_charger io-channel "usbin_v"
    // to pmi8998_rradc (qcom,rradc, SID2 USID/PID 0x45) channel index 4
    // (RR_ADC_USBIN_V).  qcom-rradc.c converts the 10-bit code as
    //   uV = code * 8 * 2500 mV * 1000 / 1024
    // and smblib_get_prop_usb_voltage_now() divides by 1000.  Unlike
    // RR_ADC_USBIN_I / CHG_TEMP, RR_ADC_USBIN_V is NOT gated on "usb present"
    // in rradc_check_status_ready_with_retry(), so this is a real measurement
    // even while the charger reports UV.
    //
    // Conversion requires only the RRADC trigger (0x91 bit7) and continuous
    // select (0x52 bit3), restored to 0 afterwards.  Nothing in the SMB2
    // charger block is written.  Only enabled by cheeseburger-battery-usbin-adc.
    // ---------------------------------------------------------------------
    bool ensureRradcPath()
    {
        if (rradcObs_ != 0U && rradcRw_ != 0U) return true;
        if (rradcApid_ < 0) {
            rradcApid_ = findApid(kPmicRradcPpid);
            if (rradcApid_ < 0) {
                lastError_ = 0x620U;
                return false;
            }
            const uint32_t apid = static_cast<uint32_t>(rradcApid_);
            rradcOwner_ = readMmio(cnfg_, kSpmiOwnershipOffset + 4U * apid) & kSpmiOwnerMask;
            rradcMapWord_ = readMmio(core_, kSpmiApidMapOffset + 4U * apid);
        }
        const uint64_t offset = static_cast<uint64_t>(rradcApid_) * 0x8000ULL;
        if (rradcObsMap_ == nullptr) {
            rradcObsMap_ = mapPhysical(kSpmiObs + offset, kSpmiChannelBytes);
        }
        if (rradcRwMap_ == nullptr) {
            rradcRwMap_ = mapPhysical(kSpmiChnls + offset, kSpmiChannelBytes);
        }
        if (rradcObsMap_ == nullptr || rradcRwMap_ == nullptr) {
            lastError_ = 0x621U;
            return false;
        }
        rradcObs_ = static_cast<uintptr_t>(rradcObsMap_->getVirtualAddress());
        rradcRw_ = static_cast<uintptr_t>(rradcRwMap_->getVirtualAddress());
        return rradcObs_ != 0U && rradcRw_ != 0U;
    }

    // Masked RRADC update that skips the write when the bits already match.
    bool rradcUpdate(uint8_t offset, uint8_t mask, uint8_t value)
    {
        uint8_t old = 0U;
        if (!spmiReadAt(rradcObs_, offset, &chargerLane_, &old)) return false;
        const uint8_t next = static_cast<uint8_t>((old & ~mask) | (value & mask));
        if (next == old) return true;
        return spmiWriteAtRaw(rradcRw_, offset, next, &chargerLane_);
    }

    bool readUsbInVoltage()
    {
        ++usbinAdcReads_;
        usbinAdcValid_ = false;
        if (usbinAdc_ == 0U) {
            usbinAdcErr_ = 0x622U;
            return false;
        }
        if (!ensureRradcPath()) {
            ++usbinAdcErrors_;
            usbinAdcErr_ = lastError_ != 0U ? lastError_ : 0x623U;
            return false;
        }
        if (!spmiOwnerAllowed(rradcOwner_) ||
            !spmiMappingMatches(rradcMapWord_, kPmicRradcPpid)) {
            ++usbinAdcErrors_;
            usbinAdcErr_ = 0x624U;
            lastError_ = 0x624U;
            return false;
        }

        // Mirror qcom-rradc.c rradc_do_conversion(RR_ADC_USBIN_V):
        // force every-cycle trigger, switch the block to continuous mode,
        // poll STATUS[1:0]==0x3, then clear continuous and restore trigger.
        bool ok = rradcUpdate(kRradcUsbInVTrigger, kRradcUsbInVEveryCycle,
                              kRradcUsbInVEveryCycle);
        if (ok) {
            ok = rradcUpdate(kRradcRrAdcCtl, kRradcAdcCtlContinuous,
                             kRradcAdcCtlContinuous);
        }
        uint8_t status = 0U;
        bool ready = false;
        if (ok) {
            for (uint32_t i = 0; i < kRradcStatusPollLoops; ++i) {
                if (!spmiReadAt(rradcObs_, kRradcUsbInVStatus, &chargerLane_, &status)) {
                    ok = false;
                    break;
                }
                if ((status & kRradcStatusMask) == kRradcStatusReady) {
                    ready = true;
                    break;
                }
                IODelay(kRradcStatusPollDelayUs);
            }
        }
        (void)rradcUpdate(kRradcRrAdcCtl, kRradcAdcCtlContinuous, 0U);
        (void)rradcUpdate(kRradcUsbInVTrigger, kRradcUsbInVEveryCycle, 0U);
        usbinAdcStatus_ = status;
        if (!ok || !ready) {
            ++usbinAdcErrors_;
            usbinAdcErr_ = ready ? (lastError_ != 0U ? lastError_ : 0x625U)
                                 : (ok ? 0x626U : (lastError_ != 0U ? lastError_ : 0x627U));
            return false;
        }
        uint8_t lsb = 0U, msb = 0U;
        if (!spmiReadAt(rradcObs_, kRradcUsbInVLsb, &chargerLane_, &lsb) ||
            !spmiReadAt(rradcObs_, kRradcUsbInVMsb, &chargerLane_, &msb)) {
            ++usbinAdcErrors_;
            usbinAdcErr_ = 0x628U;
            return false;
        }
        usbinAdcRaw_ = static_cast<uint16_t>(((static_cast<uint32_t>(msb) << 8) | lsb) & 0x03ffU);
        usbinAdcMv_ = (static_cast<uint32_t>(usbinAdcRaw_) * kRradcVoltScaleNum) /
                      kRradcVoltScaleDen;
        usbinAdcValid_ = true;
        usbinAdcErr_ = 0U;
        return true;
    }

    bool usbinAdcEnabled() const { return usbinAdc_ != 0U; }

    // Read-only OTG/VBUS source state (LOG only, never writes).
    bool readOtgState()
    {
        otgValid_ = false;
        if (otgObs_ == 0U) {
            if (otgApid_ < 0) {
                otgApid_ = findApid(kPmicOtgPpid);
                if (otgApid_ < 0) { lastError_ = 0x660U; return false; }
                const uint32_t apid = static_cast<uint32_t>(otgApid_);
                otgOwner_ = readMmio(cnfg_, kSpmiOwnershipOffset + 4U * apid) & kSpmiOwnerMask;
                otgMapWord_ = readMmio(core_, kSpmiApidMapOffset + 4U * apid);
            }
            const uint64_t offset = static_cast<uint64_t>(otgApid_) * 0x8000ULL;
            if (otgObsMap_ == nullptr) {
                otgObsMap_ = mapPhysical(kSpmiObs + offset, kSpmiChannelBytes);
            }
            if (otgObsMap_ == nullptr) { lastError_ = 0x661U; return false; }
            otgObs_ = static_cast<uintptr_t>(otgObsMap_->getVirtualAddress());
        }
        if (otgObs_ == 0U || !spmiOwnerAllowed(otgOwner_) ||
            !spmiMappingMatches(otgMapWord_, kPmicOtgPpid)) {
            lastError_ = 0x662U;
            return false;
        }
        uint8_t cmd = 0U, sts = 0U, cfg = 0U;
        if (!spmiReadAt(otgObs_, kOtgCmdReg, &chargerLane_, &cmd) ||
            !spmiReadAt(otgObs_, kOtgStatusReg, &chargerLane_, &sts) ||
            !spmiReadAt(otgObs_, kOtgCfgReg, &chargerLane_, &cfg)) {
            lastError_ = 0x663U;
            return false;
        }
        otgCmd_ = cmd;
        otgStatus_ = sts;
        otgCfg_ = cfg;
        otgValid_ = true;
        return true;
    }
    bool otgStateValid() const { return otgValid_; }
    bool otgBoostOn() const
    {
        return otgValid_ && ((otgCmd_ & kOtgEnBit) != 0U ||
                             (otgStatus_ & kOtgStateMask) == kOtgStateEnabled);
    }

    bool otgOffFixEnabled() const { return otgOffFix_ != 0U; }

    // Vendor _smblib_vbus_regulator_disable(): write CMD_OTG = 0 to stop the
    // boost.  Single-variable experiment: only CMD_OTG(0x40), read back and
    // restore the captured byte on failure.  OTG rw window is mapped lazily.
    bool disableOtgBoost()
    {
        if (otgOffFix_ == 0U) { lastError_ = 0x670U; return false; }
        if (otgObs_ == 0U && !readOtgState()) return false;
        if (!spmiOwnerAllowed(otgOwner_) || !spmiMappingMatches(otgMapWord_, kPmicOtgPpid)) {
            lastError_ = 0x671U;
            return false;
        }
        if (otgRwMap_ == nullptr) {
            const uint64_t offset = static_cast<uint64_t>(otgApid_) * 0x8000ULL;
            otgRwMap_ = mapPhysical(kSpmiChnls + offset, kSpmiChannelBytes);
            if (otgRwMap_ == nullptr) { lastError_ = 0x672U; return false; }
            otgRw_ = static_cast<uintptr_t>(otgRwMap_->getVirtualAddress());
        }
        if (otgRw_ == 0U) { lastError_ = 0x672U; return false; }
        uint8_t beforeCmd = 0U, beforeSts = 0U;
        if (!spmiReadAt(otgObs_, kOtgCmdReg, &chargerLane_, &beforeCmd) ||
            !spmiReadAt(otgObs_, kOtgStatusReg, &chargerLane_, &beforeSts)) {
            lastError_ = 0x673U;
            return false;
        }
        if ((beforeCmd & kOtgEnBit) == 0U &&
            (beforeSts & kOtgStateMask) != kOtgStateEnabled) {
            IOLog("CB-BATT typec-otg before=%02x/%02x after=%02x/%02x already=1 err=0\n",
                  beforeCmd, beforeSts, beforeCmd, beforeSts);
            lastError_ = 0U;
            return true;
        }
        const bool writeOk = spmiWriteAtRaw(otgRw_, kOtgCmdReg, 0U, &chargerLane_);
        uint8_t afterCmd = 0xffU, afterSts = 0xffU;
        const bool readOk =
            spmiReadAt(otgObs_, kOtgCmdReg, &chargerLane_, &afterCmd) &&
            spmiReadAt(otgObs_, kOtgStatusReg, &chargerLane_, &afterSts);
        const bool ok = writeOk && readOk && ((afterCmd & kOtgEnBit) == 0U) &&
                        ((afterSts & kOtgStateMask) != kOtgStateEnabled);
        bool restored = false;
        uint8_t rbvCmd = afterCmd, rbvSts = afterSts;
        if (!ok) {
            restored = spmiWriteAtRaw(otgRw_, kOtgCmdReg, beforeCmd, &chargerLane_);
            (void)spmiReadAt(otgObs_, kOtgCmdReg, &chargerLane_, &rbvCmd);
            (void)spmiReadAt(otgObs_, kOtgStatusReg, &chargerLane_, &rbvSts);
        }
        otgCmd_ = afterCmd;
        otgStatus_ = afterSts;
        otgValid_ = readOk;
        IOLog("CB-BATT typec-otg before=%02x/%02x after=%02x/%02x "
              "write=%d read=%d ok=%d restore=%d rbv=%02x/%02x err=%x\n",
              beforeCmd, beforeSts, afterCmd, afterSts,
              writeOk ? 1 : 0, readOk ? 1 : 0, ok ? 1 : 0,
              restored ? 1 : 0, rbvCmd, rbvSts, ok ? 0U : 0x674U);
        lastError_ = ok ? 0U : 0x674U;
        return ok;
    }

    // Vendor smblib_handle_typec_insertion() clears TYPE_C_CFG(0x58) bit7
    // APSD_START_ON_CC once the cable is attached.  We measured the bit still
    // set (0xca) after replug while the charger reported VBUS_ERROR/UV with
    // ~5.06 V present at USBIN.  Experimental single-variable step: clear
    // only that bit, read back, and restore the captured byte on failure.
    bool apsdCcFixEnabled() const { return apsdCcFix_ != 0U; }

    // Vendor smblib_handle_typec_removal() writes
    // USBIN_ADAPTER_ALLOW = USBIN_ADAPTER_ALLOW_5V_OR_9V_TO_12V (0x07).
    // Our post-replug state always showed 0x08 (5V_TO_9V).  Single-variable
    // experiment: write only the low nibble to 0x07, read back, restore the
    // captured byte on failure.
    bool adapterAllowFixEnabled() const { return adapterAllowFix_ != 0U; }

    bool setUsbinAdapterAllow(uint8_t value)
    {
        if (adapterAllowFix_ == 0U) {
            lastError_ = 0x650U;
            return false;
        }
        if (!chargerReady_ || !ensureWritePath(kUsbinChannel)) {
            lastError_ = 0x651U;
            return false;
        }
        uint8_t before = 0U;
        if (!chargerRead(kUsbinChannel, kUsbinAdapterAllowCfg, &before)) {
            lastError_ = 0x652U;
            return false;
        }
        const uint8_t want = static_cast<uint8_t>((before & ~kUsbinAdapterAllowMask) |
                                                   (value & kUsbinAdapterAllowMask));
        if (want == before) {
            IOLog("CB-BATT typec-allow before=%02x after=%02x already=1 err=0\n",
                  before, before);
            lastError_ = 0U;
            return true;
        }
        const bool writeOk = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                            kUsbinAdapterAllowCfg, want,
                                            &chargerLane_);
        uint8_t after = 0xffU;
        const bool readOk = chargerRead(kUsbinChannel, kUsbinAdapterAllowCfg, &after);
        const bool ok = writeOk && readOk &&
                        ((after & kUsbinAdapterAllowMask) ==
                         (value & kUsbinAdapterAllowMask));
        bool restored = false;
        uint8_t restoredValue = after;
        if (!ok) {
            restored = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                      kUsbinAdapterAllowCfg, before,
                                      &chargerLane_);
            (void)chargerRead(kUsbinChannel, kUsbinAdapterAllowCfg, &restoredValue);
        }
        IOLog("CB-BATT typec-allow before=%02x after=%02x write=%d read=%d "
              "ok=%d restore=%d rbv=%02x err=%x\n",
              before, after, writeOk ? 1 : 0, readOk ? 1 : 0, ok ? 1 : 0,
              restored ? 1 : 0, restoredValue, ok ? 0U : 0x653U);
        lastError_ = ok ? 0U : 0x653U;
        return ok;
    }

    bool clearApsdStartOnCc()
    {
        if (apsdCcFix_ == 0U) {
            lastError_ = 0x640U;
            return false;
        }
        if (!chargerReady_ || !ensureWritePath(kUsbinChannel)) {
            lastError_ = 0x641U;
            return false;
        }
        uint8_t before = 0U;
        if (!chargerRead(kUsbinChannel, kUsbinTypeCCfg, &before)) {
            lastError_ = 0x642U;
            return false;
        }
        if ((before & kUsbinApsdStartOnCcBit) == 0U) {
            // Already clear: avoid a redundant write (per vendor driver).
            IOLog("CB-BATT typec-ccfix before=%02x after=%02x already=1 err=0\n",
                  before, before);
            lastError_ = 0U;
            return true;
        }
        const uint8_t next = static_cast<uint8_t>(before & ~kUsbinApsdStartOnCcBit);
        const bool writeOk = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                            kUsbinTypeCCfg, next, &chargerLane_);
        uint8_t after = 0xffU;
        const bool readOk = chargerRead(kUsbinChannel, kUsbinTypeCCfg, &after);
        const bool ok = writeOk && readOk &&
                        ((after & kUsbinApsdStartOnCcBit) == 0U);
        bool restored = false;
        uint8_t restoredValue = after;
        if (!ok) {
            restored = spmiWriteAtRaw(rwChannel_[kUsbinChannel],
                                      kUsbinTypeCCfg, before, &chargerLane_);
            (void)chargerRead(kUsbinChannel, kUsbinTypeCCfg, &restoredValue);
        }
        IOLog("CB-BATT typec-ccfix before=%02x after=%02x write=%d read=%d "
              "ok=%d restore=%d rbv=%02x err=%x\n",
              before, after, writeOk ? 1 : 0, readOk ? 1 : 0, ok ? 1 : 0,
              restored ? 1 : 0, restoredValue, ok ? 0U : 0x643U);
        lastError_ = ok ? 0U : 0x643U;
        return ok;
    }

    bool updateFlash(uint8_t offset, uint8_t mask, uint8_t value,
                     bool allowFaulted)
    {
        uint8_t old = 0;
        if (!flashRead(offset, &old)) return false;
        const uint8_t next = static_cast<uint8_t>((old & ~mask) | (value & mask));
        return allowFaulted ? flashWriteDirect(offset, next) : flashWrite(offset, next);
    }

    void torchLogFaultLocked(const char *reason)
    {
        if (torchLoggedFault_) return;
        torchLoggedFault_ = true;
        IOLog("CB-TORCH locked reason=%s level=%u err=%x status=%02x/%02x\n",
              reason, torchLevel_, lastError_, torchStatus1_, torchStatus2_);
    }

    // Force both rear torch channels and the shared module off.  Every write
    // is attempted even if an earlier one fails, and the result is read back.
    // This routine intentionally bypasses torchFaulted_ so it is always usable
    // on the emergency path after a fault has latched.
    bool forceTorchOffHardware(const char *reason, bool countStop)
    {
        if (!torchReady_ || !torchWritePath_ || rwChannel_[kFlashChannel] == 0U) {
            return false;
        }
        bool writesOk = true;
        uint8_t en = 0, mod = 0, cur0 = 0, cur1 = 0;
        if (flashRead(kFlashLedEnable, &en)) {
            if (!flashWriteDirect(kFlashLedEnable,
                                  static_cast<uint8_t>(en & ~kFlashChannelsMask))) {
                writesOk = false;
            }
        } else {
            writesOk = false;
            (void)flashWriteDirect(kFlashLedEnable, 0U);
        }
        if (flashRead(kFlashLedModuleCtrl, &mod)) {
            if (!flashWriteDirect(kFlashLedModuleCtrl,
                                  static_cast<uint8_t>(mod & ~0x80U))) {
                writesOk = false;
            }
        } else {
            writesOk = false;
            (void)flashWriteDirect(kFlashLedModuleCtrl, 0U);
        }
        if (flashRead(kFlashLedCurrentBase, &cur0)) {
            if (!flashWriteDirect(kFlashLedCurrentBase,
                                  static_cast<uint8_t>(cur0 & ~0x7fU))) {
                writesOk = false;
            }
        } else {
            writesOk = false;
            (void)flashWriteDirect(kFlashLedCurrentBase, 0U);
        }
        if (flashRead(kFlashLedCurrentBase + 1U, &cur1)) {
            if (!flashWriteDirect(kFlashLedCurrentBase + 1U,
                                  static_cast<uint8_t>(cur1 & ~0x7fU))) {
                writesOk = false;
            }
        } else {
            writesOk = false;
            (void)flashWriteDirect(kFlashLedCurrentBase + 1U, 0U);
        }

        uint8_t verifyEn = 0xffU, verifyMod = 0xffU;
        uint8_t verifyCur0 = 0xffU, verifyCur1 = 0xffU;
        const bool verifyRead = flashRead(kFlashLedEnable, &verifyEn) &&
                                flashRead(kFlashLedModuleCtrl, &verifyMod) &&
                                flashRead(kFlashLedCurrentBase, &verifyCur0) &&
                                flashRead(kFlashLedCurrentBase + 1U, &verifyCur1);
        const bool offConfirmed = verifyRead &&
                                  (verifyEn & kFlashChannelsMask) == 0U &&
                                  (verifyMod & 0x80U) == 0U &&
                                  (verifyCur0 & 0x7fU) == 0U &&
                                  (verifyCur1 & 0x7fU) == 0U;
        if (!writesOk || !offConfirmed) {
            ++torchErrors_;
            if (!torchLoggedFault_) {
                IOLog("CB-TORCH off-failed reason=%s err=%x en=%02x mod=%02x cur=%02x/%02x\n",
                      reason, lastError_, verifyEn, verifyMod, verifyCur0, verifyCur1);
            }
            return false;
        }
        if (countStop && torchActive_) {
            ++torchStops_;
            IOLog("CB-TORCH stopped reason=%s level=%u\n", reason, torchLevel_);
        }
        torchLevel_ = 0U;
        torchActive_ = false;
        torchDeadlineNs_ = 0U;
        torchNextStatusNs_ = 0U;
        return true;
    }

    bool probeTorch(uint32_t mode)
    {
        torchMode_ = 0U;
        torchReady_ = false;
        torchWritePath_ = false;
        torchFaulted_ = false;
        torchLoggedFault_ = false;
        torchActive_ = false;
        torchLevel_ = 0U;
        torchLane_ = SpmiLane{};
        if (mode == 0U) return false;
        if (mode != 1U && mode != 2U) mode = 0U;
        if (mode == 0U) return false;
        apid_[kFlashChannel] = findApid(kPmicFlashPpid);
        if (apid_[kFlashChannel] < 0) {
            lastError_ = 0x501U;
            return false;
        }
        const uint32_t apid = static_cast<uint32_t>(apid_[kFlashChannel]);
        owner_[kFlashChannel] =
            readMmio(cnfg_, kSpmiOwnershipOffset + 4U * apid) & kSpmiOwnerMask;
        mapWord_[kFlashChannel] =
            readMmio(core_, kSpmiApidMapOffset + 4U * apid);
        if (!spmiOwnerAllowed(owner_[kFlashChannel]) ||
            !spmiMappingMatches(mapWord_[kFlashChannel], kPmicFlashPpid)) {
            lastError_ = 0x502U;
            return false;
        }
        const bool needWrite = mode == 2U;
        if (!mapChannel(kFlashChannel, apid_[kFlashChannel], needWrite)) {
            lastError_ = 0x503U;
            return false;
        }
        torchReady_ = true;
        torchWritePath_ = needWrite;
        uint8_t rev2 = 0, mirrored = 0;
        if (!flashRead(0x01U, &rev2)) {
            lastError_ = 0x504U;
            torchReady_ = false;
            return false;
        }
        if (needWrite) {
            const bool mirrorRead = rwChannel_[kFlashChannel] != 0U &&
                spmiReadAt(rwChannel_[kFlashChannel], 0x01U, &torchLane_, &mirrored);
            const bool mirrorValid = spmiMirrorReadValid(mirrorRead, rev2, mirrored);
            IOLog("CB-TORCH mirror read=%d observed=%02x mirrored=%02x valid=%d err=%x\n",
                  mirrorRead ? 1 : 0, rev2, mirrored, mirrorValid ? 1 : 0, lastError_);
            if (!mirrorValid) {
                lastError_ = 0x505U;
                torchReady_ = false;
                torchWritePath_ = false;
                return false;
            }
            if (!forceTorchOffHardware("probe", false)) {
                lastError_ = 0x506U;
                torchReady_ = false;
                torchWritePath_ = false;
                return false;
            }
        }
        if (!flashRead(kFlashLedStatus1, &torchStatus1_) ||
            !flashRead(kFlashLedStatus2, &torchStatus2_)) {
            lastError_ = 0x507U;
            torchReady_ = false;
            return false;
        }
        if (torchStatusFault(torchStatus1_, torchStatus2_)) {
            torchFaulted_ = true;
            ++torchFaults_;
            torchLogFaultLocked("probe-status");
        }
        torchMode_ = mode;
        return true;
    }

    bool probeChargerRead(uint32_t mode)
    {
        chargerReady_ = false;
        chargerChgrStatus1_ = chargerChgrStatus5_ = 0U;
        chargerBatifInt_ = chargerUsbinInt_ = chargerPowerPath_ = 0U;
        chargerLane_ = SpmiLane{};
        if (mode < 1U || mode > 5U) {
            batteryMode_ = 0U;
            return false;
        }
        batteryMode_ = mode;
        IOLog("CB-BATT stage=smb2-begin mode=%u\n", mode);
        static const uint16_t ppids[4] = {
            kPmicChgrPpid, kPmicBatifPpid, kPmicUsbinPpid, kPmicMiscPpid,
        };
        static const uint8_t sample_offsets[4] = {
            kChgrStatus1, kBatIfaceIntRtSts, kUsbinIntRtSts, kPowerPathStatus,
        };
        bool allMapped = true;
        uint32_t firstFailedSlot = 0xffffffffU;
        uint32_t firstFailure = 0U;
        for (uint32_t i = 0; i < 4U; ++i) {
            const uint32_t channel = kChgrChannel + i;
            IOLog("CB-BATT stage=smb2-slot slot=%u ppid=%03x begin\n", i, ppids[i]);
            apid_[channel] = findApid(ppids[i]);
            uint8_t sample = 0;
            bool sampleRead = false;
            bool mapped = false;
            bool matches = false;
            if (apid_[channel] >= 0) {
                const uint32_t apid = static_cast<uint32_t>(apid_[channel]);
                owner_[channel] =
                    readMmio(cnfg_, kSpmiOwnershipOffset + 4U * apid) & kSpmiOwnerMask;
                mapWord_[channel] = readMmio(core_, kSpmiApidMapOffset + 4U * apid);
                matches = spmiOwnerAllowed(owner_[channel]) &&
                          spmiMappingMatches(mapWord_[channel], ppids[i]);
                if (matches) {
                    mapped = mapChannel(channel, apid_[channel], false);
                    if (mapped) {
                        sampleRead = spmiReadAt(channel_[channel], sample_offsets[i],
                                                nullptr, &sample);
                    }
                }
            }
            uint32_t slotError = 0U;
            if (!matches) slotError = 0x604U | i;
            else if (!mapped) slotError = 0x608U | i;
            else if (!sampleRead) slotError = 0x60cU;
            IOLog("CB-BATT pmic slot=%u sid=%u pid=%02x ppid=%03x apid=%d own=%u map=%x "
                  "match=%d mapped=%d off=%02x val=%02x rok=%d err=%x\n",
                  i, ppids[i] >> 8, ppids[i] & 0xffU, ppids[i], apid_[channel],
                  owner_[channel], mapWord_[channel], matches ? 1 : 0,
                  mapped ? 1 : 0, sample_offsets[i], sample,
                  sampleRead ? 1 : 0, slotError);
            if (slotError != 0U) {
                allMapped = false;
                if (firstFailedSlot == 0xffffffffU) {
                    firstFailedSlot = i;
                    firstFailure = slotError;
                }
            }
        }
        if (!allMapped) {
            lastError_ = firstFailure;
            IOLog("CB-BATT stage=smb2-fail first_slot=%u err=%x\n",
                  firstFailedSlot, firstFailure);
            return false;
        }
        chargerReady_ = true;
        ChargerSignals signals = {};
        if (!readChargerState(&signals)) {
            lastError_ = 0x60cU;
            chargerReady_ = false;
            IOLog("CB-BATT stage=smb2-fail first_slot=read-state err=%x\n", lastError_);
            return false;
        }
        IOLog("CB-BATT stage=smb2-ok mode=%u flags=%x state=%u reads=%u\n",
              mode,
              (signals.batteryPresent ? 1U : 0U) |
                  (signals.externalConnected ? 2U : 0U) |
                  (signals.charging ? 4U : 0U) |
                  (signals.fullyCharged ? 8U : 0U) |
                  (signals.validInput ? 16U : 0U),
              signals.chargeState, chargerReads_);
        return true;
    }

    bool setTorchLevelLocked(uint32_t level)
    {
        if (level > kTorchLevelMax || !torchReady_ || !torchWritePath_) {
            return false;
        }
        if (level == 0U) {
            if (torchFaulted_) return false;
            return forceTorchOffHardware("request", true);
        }
        if (torchFaulted_) return false;
        if (torchActive_ && !forceTorchOffHardware("reprogram", false)) {
            torchFaulted_ = true;
            ++torchFaults_;
            torchLogFaultLocked("reprogram-off");
            return false;
        }

        const uint8_t code = torchCurrentCodeForLevel(level);
        bool ok = true;
        uint8_t ires = 0;
        if (flashRead(kFlashLedIres, &ires)) {
            ok = flashWrite(kFlashLedIres,
                            static_cast<uint8_t>(ires & ~0x0fU)) && ok;
        } else {
            ok = false;
        }
        for (uint32_t ch = 0; ch < 2U; ++ch) {
            uint8_t strobe = 0;
            if (flashRead(static_cast<uint8_t>(kFlashLedStrobeBase + ch), &strobe)) {
                ok = flashWrite(static_cast<uint8_t>(kFlashLedStrobeBase + ch),
                                static_cast<uint8_t>(strobe & ~0x04U)) && ok;
            } else {
                ok = false;
            }
        }
        for (uint32_t ch = 0; ch < 2U; ++ch) {
            uint8_t current = 0;
            if (flashRead(static_cast<uint8_t>(kFlashLedCurrentBase + ch), &current)) {
                const uint8_t next = static_cast<uint8_t>((current & 0x80U) | code);
                ok = flashWrite(static_cast<uint8_t>(kFlashLedCurrentBase + ch), next) && ok;
            } else {
                ok = false;
            }
        }
        for (uint32_t ch = 0; ch < 2U; ++ch) {
            ok = flashWrite(static_cast<uint8_t>(kFlashLedSafetyBase + ch),
                            kFlashLedSafetyDisabled) && ok;
        }
        uint8_t mod = 0;
        if (flashRead(kFlashLedModuleCtrl, &mod)) {
            ok = flashWrite(kFlashLedModuleCtrl,
                            static_cast<uint8_t>(mod | 0x80U)) && ok;
        } else {
            ok = false;
        }
        uint8_t en = 0;
        if (flashRead(kFlashLedEnable, &en)) {
            ok = flashWrite(kFlashLedEnable,
                            static_cast<uint8_t>(en | kFlashChannelsMask)) && ok;
        } else {
            ok = false;
        }
        if (!ok) {
            (void)forceTorchOffHardware("apply-failed", false);
            torchFaulted_ = true;
            ++torchFaults_;
            torchLogFaultLocked("apply-failed");
            return false;
        }

        uint8_t verifyEn = 0, verifyMod = 0, verifyCur0 = 0, verifyCur1 = 0;
        uint8_t status1 = 0, status2 = 0;
        const bool verify = flashRead(kFlashLedEnable, &verifyEn) &&
                            flashRead(kFlashLedModuleCtrl, &verifyMod) &&
                            flashRead(kFlashLedCurrentBase, &verifyCur0) &&
                            flashRead(kFlashLedCurrentBase + 1U, &verifyCur1) &&
                            flashRead(kFlashLedStatus1, &status1) &&
                            flashRead(kFlashLedStatus2, &status2);
        torchStatus1_ = status1;
        torchStatus2_ = status2;
        if (!verify || (verifyEn & kFlashChannelsMask) != kFlashChannelsMask ||
            (verifyMod & 0x80U) == 0U ||
            (verifyCur0 & 0x7fU) != code || (verifyCur1 & 0x7fU) != code ||
            torchStatusFault(status1, status2)) {
            (void)forceTorchOffHardware("verify-failed", false);
            torchFaulted_ = true;
            ++torchFaults_;
            torchLogFaultLocked("verify-failed");
            return false;
        }

        uint64_t nowNs = 0;
        (void)hapticNowNs(&nowNs);
        torchLevel_ = level;
        torchActive_ = true;
        torchDeadlineNs_ = nowNs + static_cast<uint64_t>(kTorchAutoOffMs) * 1000000ULL;
        torchNextStatusNs_ = nowNs + 100000000ULL;
        ++torchStarts_;
        IOLog("CB-TORCH on seq=%u level=%u code=%u total_ma=%u en=%02x mod=%02x status=%02x/%02x\n",
              torchStarts_, level, code, (code + 1U) * 25U,
              verifyEn, verifyMod, status1, status2);
        return true;
    }

    bool setTorchLevel(uint32_t level)
    {
        if (torchStateLock_ == nullptr) return false;
        IOLockLock(torchStateLock_);
        const bool ok = setTorchLevelLocked(level);
        IOLockUnlock(torchStateLock_);
        return ok;
    }

    void torchTick()
    {
        if (torchStateLock_ == nullptr) return;
        IOLockLock(torchStateLock_);
        if (!torchActive_ || !torchReady_ || torchFaulted_) {
            IOLockUnlock(torchStateLock_);
            return;
        }
        uint64_t nowNs = 0;
        if (!hapticNowNs(&nowNs)) {
            IOLockUnlock(torchStateLock_);
            return;
        }
        if (nowNs >= torchDeadlineNs_) {
            if (forceTorchOffHardware("auto-off", true)) ++torchAutoOffs_;
            else {
                torchFaulted_ = true;
                ++torchFaults_;
                torchLogFaultLocked("auto-off-failed");
            }
            IOLockUnlock(torchStateLock_);
            return;
        }
        if (nowNs >= torchNextStatusNs_) {
            torchNextStatusNs_ = nowNs + 100000000ULL;
            uint8_t status1 = 0, status2 = 0;
            if (!flashRead(kFlashLedStatus1, &status1) ||
                !flashRead(kFlashLedStatus2, &status2)) {
                ++torchFaults_;
                (void)forceTorchOffHardware("status-read-failed", true);
                torchFaulted_ = true;
                torchLogFaultLocked("status-read-failed");
            } else {
                torchStatus1_ = status1;
                torchStatus2_ = status2;
                if (torchStatusFault(status1, status2)) {
                    ++torchFaults_;
                    (void)forceTorchOffHardware("hardware-fault", true);
                    torchFaulted_ = true;
                    torchLogFaultLocked("hardware-fault");
                }
            }
        }
        IOLockUnlock(torchStateLock_);
    }

    bool readRegister(uint32_t index, uint32_t offset, uint32_t *value)
    {
        if (index >= 3U || channel_[index] == 0 || value == nullptr) return false;
        uint8_t byte = 0;
        if (!spmiReadAt(channel_[index], static_cast<uint8_t>(offset & 0xffU),
                        nullptr, &byte)) {
            return false;
        }
        *value = byte;
        return true;
    }

    bool probeHaptic(uint32_t mode)
    {
        hapticLane_ = SpmiLane{};
        hapticReady_ = false;
        hapticWritePath_ = false;
        hapticFaulted_ = false;
        hapticLoggedFault_ = false;
        if (mode == 0U) return false;
        apid_[3] = findApid(kPmicHapticPpid);
        if (apid_[3] < 0) {
            lastError_ = 0x301U;
            return false;
        }
        owner_[3] = readMmio(cnfg_, kSpmiOwnershipOffset +
                           4U * static_cast<uint32_t>(apid_[3])) & kSpmiOwnerMask;
        mapWord_[3] = readMmio(core_, kSpmiApidMapOffset +
                              4U * static_cast<uint32_t>(apid_[3]));
        if (!spmiOwnerAllowed(owner_[3]) || !spmiMappingMatches(mapWord_[3], kPmicHapticPpid)) {
            lastError_ = 0x302U;
            return false;
        }
        if (!mapChannel(3, apid_[3], mode == static_cast<uint32_t>(HapticMode::Enabled))) {
            lastError_ = 0x303U;
            return false;
        }
        if (!hapticOffsetReadable(kHapRevision1) ||
            !hapticRead(kHapRevision1, &hapticRev1_) ||
            !hapticRead(kHapRevision2, &hapticRev2_) ||
            !hapticRead(kHapStatus, &hapticStatus_) ||
            !hapticRead(kHapEnable, &hapticEnable_) ||
            !hapticRead(kHapPlay, &hapticPlay_)) {
            lastError_ = 0x304U;
            return false;
        }
        if (mode == static_cast<uint32_t>(HapticMode::Enabled)) {
            uint8_t mirrored = 0;
            if (rwChannel_[3] == 0U ||
                !spmiReadAt(rwChannel_[3], kHapRevision2, &hapticLane_, &mirrored) ||
                mirrored != hapticRev2_) {
                lastError_ = 0x305U;
                return false;
            }
            hapticWritePath_ = true;
        }
        hapticReady_ = true;
        return true;
    }

    bool stopHapticHardware(const char *reason)
    {
        if (!hapticReady_) return false;
        bool playRead = false;
        bool enableRead = false;
        uint8_t play = 0;
        uint8_t enable = 0;
        playRead = hapticRead(kHapPlay, &play);
        enableRead = hapticRead(kHapEnable, &enable);
        const bool wasActive = (playRead && (play & kHapPlayBit) != 0U) ||
                               (enableRead && (enable & kHapEnableBit) != 0U);

        // PLAY is a start strobe and may already read back zero while the
        // engine is busy.  Stop is therefore idempotent: always issue the
        // latched zero writes, as qpnp-haptic does, never conditionally skip
        // them based on the current readable bit.
        const uint8_t playOff = playRead
            ? hapticPlayValue(play, false) : static_cast<uint8_t>(0U);
        const uint8_t enableOff = enableRead
            ? hapticEnableValue(enable, false) : static_cast<uint8_t>(0U);
        const bool playOk = hapticWrite(kHapPlay, playOff);
        const bool enableOk = hapticWrite(kHapEnable, enableOff);

        uint8_t finalPlay = 0xffU;
        uint8_t finalEnable = 0xffU;
        uint8_t status = 0xffU;
        bool verify = false;
        for (uint32_t attempt = 0; attempt < 25U; ++attempt) {
            const bool readPlay = hapticRead(kHapPlay, &finalPlay);
            const bool readEnable = hapticRead(kHapEnable, &finalEnable);
            const bool readStatus = hapticRead(kHapStatus, &status);
            verify = readPlay && readEnable && readStatus;
            if (verify && (finalPlay & kHapPlayBit) == 0U &&
                (finalEnable & kHapEnableBit) == 0U &&
                (status & kHapStatusBusy) == 0U) {
                break;
            }
            verify = false;
            IODelay(1000);
        }
        const bool allOk = playRead && enableRead && playOk && enableOk && verify;
        if (!allOk) {
            hapticFaulted_ = true;
            ++hapticFaults_;
            hapticLock(&haptic_);
            IOLog("CB-HAP locked reason=%s err=%x en=%02x play=%02x status=%02x\n",
                  reason, lastError_, finalEnable, finalPlay, status);
            return false;
        }
        hapticPlay_ = finalPlay;
        hapticEnable_ = finalEnable;
        hapticStatus_ = status;
        if (wasActive) {
            ++hapticStops_;
            if (haptic_.actuator && haptic_.startedNs != 0U &&
                haptic_.phase == HapticPhase::Playing) {
                uint64_t nowNs = 0;
                const uint64_t actualUs = hapticNowNs(&nowNs) && nowNs >= haptic_.startedNs
                    ? (nowNs - haptic_.startedNs) / 1000ULL : 0ULL;
                IOLog("CB-HAP actuator-stop seq=%u reason=%s actual_us=%llu planned_us=%u amp=%02x merged=%u budget_us=%u peak=%llu rms=%llu\n",
                      haptic_.activeSequence, reason,
                      static_cast<unsigned long long>(actualUs),
                      haptic_.durationUs, haptic_.amplitude,
                      actuatorMergeBlocks_, actuatorWindowUs_,
                      static_cast<unsigned long long>(actuatorBurstPeak_),
                      static_cast<unsigned long long>(actuatorBurstRms_));
            } else {
                IOLog("CB-HAP stopped seq=%u reason=%s en=%02x play=%02x status=%02x\n",
                      haptic_.activeSequence, reason, finalEnable, finalPlay, status);
            }
        }
        return true;
    }

    bool configureHapticConservative(uint8_t amplitude)
    {
        static const uint8_t kConfigOffsets[] = {
            kHapEnable2, kHapActuatorType, kHapWaveShape, kHapPlayMode,
            kHapLraAutoRes, kHapVmax, kHapIlim, kHapScDebounce, kHapRateCfg1,
            kHapRateCfg2, kHapIntPwm, kHapPwmCap, kHapWaveRepeat,
            kHapWaveSampleBase, kHapWaveSampleBase + 1U, kHapWaveSampleBase + 2U,
            kHapWaveSampleBase + 3U, kHapWaveSampleBase + 4U,
            kHapWaveSampleBase + 5U, kHapWaveSampleBase + 6U,
            kHapWaveSampleBase + 7U
        };
        if (amplitude < kHapActuatorLowAmplitude) amplitude = kHapActuatorLowAmplitude;
        if (amplitude > kHapNormalAmplitude) amplitude = kHapNormalAmplitude;
        uint8_t values[sizeof(kConfigOffsets)] = {};
        for (uint32_t i = 0; i < sizeof(kConfigOffsets); ++i) {
            uint8_t original = 0;
            if (!hapticRead(kConfigOffsets[i], &original)) return false;
            if (!hapticConservativeWriteValue(kConfigOffsets[i], original, &values[i])) {
                return false;
            }
            if (kConfigOffsets[i] >= kHapWaveSampleBase &&
                kConfigOffsets[i] < kHapWaveSampleBase + 8U) {
                values[i] = amplitude;
            }
        }
        for (uint32_t i = 0; i < sizeof(kConfigOffsets); ++i) {
            if (!hapticWrite(kConfigOffsets[i], values[i])) return false;
            uint8_t readback = 0;
            if (!hapticRead(kConfigOffsets[i], &readback) || readback != values[i]) {
                return false;
            }
        }
        uint8_t status = 0;
        if (!hapticRead(kHapStatus, &status) || hapticStatusFaulty(status) ||
            (status & kHapStatusBusy) != 0U) {
            return false;
        }
        hapticStatus_ = status;
        return true;
    }

    bool startHapticPulse(bool preStop = true)
    {
        if (!hapticReady_ || !hapticWritePath_ || hapticFaulted_ ||
            haptic_.phase != HapticPhase::Armed) {
            return false;
        }
        if (preStop && !stopHapticHardware("pre-play-check")) return false;
        if (!configureHapticConservative(haptic_.amplitude)) {
            hapticFaulted_ = true;
            ++hapticFaults_;
            hapticLock(&haptic_);
            IOLog("CB-HAP config-failed seq=%u err=%x\n",
                  haptic_.activeSequence, lastError_);
            stopHapticHardware("config-failed");
            return false;
        }
        uint8_t enable = 0, play = 0;
        if (!hapticRead(kHapEnable, &enable) || !hapticRead(kHapPlay, &play)) {
            stopHapticHardware("read-before-play");
            return false;
        }
        enable = hapticEnableValue(enable, true);
        play = hapticPlayValue(play, true);
        if (!hapticWrite(kHapEnable, enable)) {
            stopHapticHardware("enable-failed");
            return false;
        }
        if (!hapticWrite(kHapPlay, play)) {
            stopHapticHardware("play-failed");
            return false;
        }
        uint8_t verifyEnable = 0, verifyPlay = 0, status = 0;
        const bool verifyRead = hapticRead(kHapEnable, &verifyEnable) &&
                                hapticRead(kHapPlay, &verifyPlay) &&
                                hapticRead(kHapStatus, &status);
        IOLog("CB-HAP verify seq=%u read=%d en=%02x play=%02x status=%02x err=%x\n",
              haptic_.activeSequence, verifyRead ? 1 : 0, verifyEnable, verifyPlay,
              status, lastError_);
        if (!verifyRead ||
            !hapticStartConfirmed(verifyEnable, verifyPlay, status) ||
            hapticStatusShortCircuit(status)) {
            stopHapticHardware("verify-failed");
            return false;
        }
        if (hapticStatusAutoResError(status)) {
            IOLog("CB-HAP auto-res-notice seq=%u status=%02x\n",
                  haptic_.activeSequence, status);
        }
        hapticEnable_ = verifyEnable;
        hapticPlay_ = verifyPlay;
        hapticStatus_ = status;
        return true;
    }

    bool hapticNowNs(uint64_t *outNs)
    {
        if (outNs == nullptr) return false;
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
        *outNs = ns;
        return true;
    }

    // Called on the same PMIC work loop as key sampling.  All SPMI accesses
    // are serialized by lock_, and the pulse has an independent hard deadline.
    void hapticTickLocked()
    {
        if (haptic_.phase == HapticPhase::Disabled ||
            haptic_.phase == HapticPhase::Idle ||
            haptic_.phase == HapticPhase::Locked) {
            return;
        }
        uint64_t nowNs = 0;
        if (!hapticNowNs(&nowNs)) return;
        bool statusFault = false;
        if (haptic_.phase == HapticPhase::Playing) {
            uint8_t status = 0;
            if (!hapticRead(kHapStatus, &status)) {
                statusFault = true;
            } else {
                hapticStatus_ = status;
                if (hapticStatusFaulty(status)) statusFault = true;
            }
        }
        const HapticAction action = cheeseburger_pmic::hapticTick(&haptic_, nowNs, statusFault);
        if (action == HapticAction::Start) {
            const uint32_t seq = haptic_.activeSequence;
            const uint64_t preStart = nowNs;
            if (haptic_.actuator) {
                const uint32_t remaining = actuatorWindowUs_ >= kActuatorMaxWindowUs
                    ? 0U : kActuatorMaxWindowUs - actuatorWindowUs_;
                if (haptic_.durationUs > remaining) haptic_.durationUs = remaining;
                if (haptic_.durationUs < kHapMinimumPulseUs) {
                    haptic_.phase = HapticPhase::Idle;
                    actuatorArmedUs_ = 0U;
                    return;
                }
            }
            if (startHapticPulse()) {
                ++hapticStarts_;
                uint64_t afterNs = 0;
                if (!hapticNowNs(&afterNs)) afterNs = preStart;
                hapticStarted(&haptic_, afterNs);
                if (haptic_.actuator) {
                    actuatorWindowUs_ += haptic_.durationUs;
                    actuatorArmedUs_ = 0U;
                }
                IOLog("CB-HAP start seq=%u dur_us=%u vmax_mv=%u amp=%02x enable=%02x play=%02x status=%02x kind=%s merged=%u budget_us=%u\n",
                      seq, haptic_.durationUs, kHapNormalVmaxMv,
                      haptic_.amplitude, hapticEnable_, hapticPlay_, hapticStatus_,
                      haptic_.actuator ? "actuator" : "button",
                      actuatorMergeBlocks_, actuatorWindowUs_);
            } else {
                hapticFaulted_ = true;
                ++hapticFaults_;
                if (!hapticLoggedFault_) {
                    hapticLoggedFault_ = true;
                    IOLog("CB-HAP start-failed seq=%u err=%x\n", seq, lastError_);
                }
                hapticLock(&haptic_);
            }
            return;
        }
        if (action == HapticAction::StopDeadline || action == HapticAction::StopFault) {
            const char *reason = action == HapticAction::StopDeadline ? "deadline" : "fault";
            if (stopHapticHardware(reason)) {
                hapticStopped(&haptic_, true);
            } else {
                hapticLock(&haptic_);
            }
        }
    }

    void hapticTick()
    {
        if (hapticStateLock_ == nullptr) return;
        IOLockLock(hapticStateLock_);
        hapticTickLocked();
        IOLockUnlock(hapticStateLock_);
    }

    bool requestSystemHaptic()
    {
        if (hapticStateLock_ == nullptr) return false;
        IOLockLock(hapticStateLock_);
        const bool ready = hapticReady_ && !hapticFaulted_ &&
            hapticMode_ == static_cast<uint32_t>(HapticMode::Enabled) &&
            haptic_.phase == HapticPhase::Idle;
        bool accepted = false;
        if (ready) {
            uint64_t nowNs = 0;
            if (hapticNowNs(&nowNs)) {
                accepted = hapticRequest(&haptic_, nowNs,
                                         kSystemHapticPulseUs, 0U);
                if (accepted) actuatorMergeBlocks_ = 0U;
            }
        }
        IOLockUnlock(hapticStateLock_);
        return accepted;
    }

    void setHomeHapticType(uint32_t type)
    {
        if (hapticStateLock_ == nullptr) return;
        if (!hapticHomeTypeValid(type)) type = kHomeHapticTypeDefault;
        IOLockLock(hapticStateLock_);
        homeHapticType_ = type;
        IOLockUnlock(hapticStateLock_);
    }

    // The physical Home button is absent on this handset.  Its virtual Home
    // chord uses the strength selected in Settings > Home Button Haptic.
    bool requestHomeHaptic()
    {
        if (hapticStateLock_ == nullptr) return false;
        IOLockLock(hapticStateLock_);
        const uint32_t type = hapticHomeTypeValid(homeHapticType_)
                                  ? homeHapticType_ : kHomeHapticTypeDefault;
        const bool ready = hapticReady_ && !hapticFaulted_ &&
            hapticMode_ == static_cast<uint32_t>(HapticMode::Enabled) &&
            haptic_.phase == HapticPhase::Idle;
        bool accepted = false;
        if (ready) {
            uint64_t nowNs = 0;
            if (hapticNowNs(&nowNs)) {
                accepted = hapticRequest(&haptic_, nowNs,
                                         hapticDurationForHomeType(type), 0U);
                if (accepted) {
                    haptic_.amplitude = hapticAmplitudeForHomeType(type);
                    actuatorMergeBlocks_ = 0U;
                }
            }
        }
        IOLockUnlock(hapticStateLock_);
        return accepted;
    }

    // AudioServerPlugIn's Actuator endpoint submits one mono PCM buffer at a
    // time. Nonzero energy is latched into a bounded window of short PMIC
    // pulses: silence closes the window, and one continuous nonzero stream can
    // never hold the motor beyond kActuatorMaxWindowUs.
    bool requestActuatorWindow(uint64_t peak, uint64_t rms, uint64_t frames,
                               uint64_t sampleRate)
    {
        if (hapticStateLock_ == nullptr || frames == 0U || frames > 32768U ||
            sampleRate < 8000U || sampleRate > 192000U ||
            peak > 0xffffffffULL || rms > 0xffffffffULL) {
            return false;
        }
        const uint64_t blockUs64 =
            (frames * 1000000ULL + sampleRate / 2U) / sampleRate;
        if (blockUs64 == 0U || blockUs64 > kActuatorMaxWindowUs) return false;
        const uint32_t blockUs = static_cast<uint32_t>(blockUs64);
        uint64_t nowNs = 0;
        if (!hapticNowNs(&nowNs)) return false;
        IOLockLock(hapticStateLock_);
        if (!hapticReady_ || hapticFaulted_ ||
            hapticMode_ != static_cast<uint32_t>(HapticMode::Enabled)) {
            IOLockUnlock(hapticStateLock_);
            return false;
        }
        const uint64_t gapNs = static_cast<uint64_t>(kActuatorSilenceGapUs) * 1000ULL;
        if (actuatorLastNonzeroNs_ != 0U && nowNs > actuatorLastNonzeroNs_ &&
            nowNs - actuatorLastNonzeroNs_ > gapNs) {
            actuatorWindowOpen_ = false;
            actuatorWindowUs_ = 0U;
            actuatorLimitLogged_ = false;
        }
        if (peak < kActuatorPeakThreshold) {
            // The HAL forwards the first all-zero block after a waveform.
            // Stop the current edge without adding an artificial 16 ms tail;
            // short sub-window gaps still keep actuatorWindowUs_ until the
            // 25 ms silence protection expires.
            bool flush = false;
            if (haptic_.actuator && haptic_.phase == HapticPhase::Armed) {
                const uint32_t remaining = actuatorWindowUs_ >= kActuatorMaxWindowUs
                    ? 0U : kActuatorMaxWindowUs - actuatorWindowUs_;
                uint32_t flushUs = actuatorArmedUs_;
                if (flushUs < kHapMinimumPulseUs) flushUs = kHapMinimumPulseUs;
                if (flushUs > remaining) flushUs = remaining;
                if (flushUs >= kHapMinimumPulseUs) {
                    haptic_.durationUs = flushUs;
                    haptic_.startAfterNs = nowNs;
                    flush = true;
                } else {
                    haptic_.phase = HapticPhase::Idle;
                    actuatorArmedUs_ = 0U;
                }
            } else if (haptic_.actuator && haptic_.phase == HapticPhase::Playing) {
                hapticTrimDeadline(&haptic_, nowNs);
            }
            IOLockUnlock(hapticStateLock_);
            return flush;
        }
        actuatorLastNonzeroNs_ = nowNs;
        if (!actuatorWindowOpen_) {
            actuatorWindowOpen_ = true;
            actuatorWindowUs_ = 0U;
            actuatorLimitLogged_ = false;
        }
        const uint8_t amplitude = hapticAmplitudeForEnvelope(peak, rms);
        if (haptic_.phase == HapticPhase::Idle) {
            const uint32_t pulseUs = blockUs < kHapMinimumPulseUs
                                         ? kHapMinimumPulseUs : blockUs;
            if (actuatorWindowUs_ + pulseUs > kActuatorMaxWindowUs) {
                if (!actuatorLimitLogged_) {
                    actuatorLimitLogged_ = true;
                    IOLog("CB-HAP actuator window-limited us=%u requests=%u\n",
                          actuatorWindowUs_, actuatorRequests_);
                }
                IOLockUnlock(hapticStateLock_);
                return false;
            }
            if (!hapticRequest(&haptic_, nowNs, pulseUs, kActuatorEnvelopeLeadUs)) {
                IOLockUnlock(hapticStateLock_);
                return false;
            }
            haptic_.hardLimitUs = kActuatorMaxWindowUs;
            haptic_.amplitude = amplitude;
            haptic_.actuator = true;
            actuatorArmedUs_ = blockUs;
            actuatorMergeBlocks_ = 1U;
            actuatorBurstPeak_ = peak;
            actuatorBurstRms_ = rms;
            ++actuatorRequests_;
            if (actuatorRequests_ <= 32U) {
                IOLog("CB-HAP actuator-merge begin seq=%u blocks=1 us=%u peak=%llu rms=%llu amp=%02x budget_us=%u\n",
                      haptic_.activeSequence, pulseUs,
                      static_cast<unsigned long long>(peak),
                      static_cast<unsigned long long>(rms), amplitude,
                      actuatorWindowUs_);
            }
            IOLockUnlock(hapticStateLock_);
            return true;
        }
        if (haptic_.phase == HapticPhase::Armed && haptic_.actuator) {
            if (amplitude > haptic_.amplitude) haptic_.amplitude = amplitude;
            actuatorArmedUs_ += blockUs;
            ++actuatorMergeBlocks_;
            if (peak > actuatorBurstPeak_) actuatorBurstPeak_ = peak;
            if (rms > actuatorBurstRms_) actuatorBurstRms_ = rms;
            // The finite lead-in is used only to measure the envelope and to
            // choose one safe amplitude at this pulse boundary.  No new PMIC
            // writes happen while the actuator is armed.
            IOLockUnlock(hapticStateLock_);
            return true;
        }
        if (haptic_.phase == HapticPhase::Playing && haptic_.actuator) {
            const uint32_t remaining = actuatorWindowUs_ >= kActuatorMaxWindowUs
                ? 0U : kActuatorMaxWindowUs - actuatorWindowUs_;
            if (remaining < blockUs) {
                if (!actuatorLimitLogged_) {
                    actuatorLimitLogged_ = true;
                    IOLog("CB-HAP actuator window-limited us=%u requests=%u\n",
                          actuatorWindowUs_, actuatorRequests_);
                }
                hapticTrimDeadline(&haptic_, nowNs);
                IOLockUnlock(hapticStateLock_);
                return false;
            }
            if (!hapticExtend(&haptic_, blockUs, kActuatorMaxWindowUs)) {
                IOLockUnlock(hapticStateLock_);
                return false;
            }
            actuatorWindowUs_ += blockUs;
            ++actuatorMergeBlocks_;
            if (peak > actuatorBurstPeak_) actuatorBurstPeak_ = peak;
            if (rms > actuatorBurstRms_) actuatorBurstRms_ = rms;
            IOLockUnlock(hapticStateLock_);
            return true;
        }
        IOLockUnlock(hapticStateLock_);
        return false;
    }

    bool requestHaptic(uint32_t durationUs, uint32_t delayUs)
    {
        if (!hapticReady_ || hapticMode_ != static_cast<uint32_t>(HapticMode::Enabled) ||
            haptic_.phase != HapticPhase::Idle || !hapticDurationValid(durationUs)) {
            return false;
        }
        uint64_t nowNs = 0;
        if (!hapticNowNs(&nowNs)) return false;
        return hapticRequest(&haptic_, nowNs, durationUs, delayUs);
    }

    void cancelHaptic()
    {
        uint64_t nowNs = 0;
        if (!hapticNowNs(&nowNs)) return;
        const HapticAction action = hapticCancel(&haptic_, nowNs);
        if (action == HapticAction::StopCancel) {
            if (haptic_.phase == HapticPhase::Armed) {
                ++hapticCancels_;
                hapticStopped(&haptic_, true);
            } else if (hapticReady_) {
                ++hapticCancels_;
                const bool stopped = stopHapticHardware("cancel");
                hapticStopped(&haptic_, stopped);
            }
        }
    }

    void releaseHaptic()
    {
        if (hapticStateLock_ == nullptr) return;
        IOLockLock(hapticStateLock_);
        cancelHaptic();
        if (hapticReady_ && haptic_.phase == HapticPhase::Playing) {
            stopHapticHardware("release");
        }
        hapticReady_ = false;
        IOLockUnlock(hapticStateLock_);
    }

    bool init(uint32_t hapticMode = 0U, uint32_t hapticRequestMs = 0U,
              uint32_t torchMode = 0U, uint32_t batteryMode = 0U,
              uint32_t batteryRecover = 0U, uint32_t usbinAdc = 0U,
              uint32_t apsdCcFix = 0U, uint32_t adapterAllowFix = 0U,
              uint32_t otgOffFix = 0U)
    {
        releaseMaps();
        hapticMode_ = hapticMode;
        hapticReady_ = false;
        hapticWritePath_ = false;
        hapticFaulted_ = false;
        hapticLoggedFault_ = false;
        haptic_ = HapticMachine{};
        homeHapticType_ = kHomeHapticTypeDefault;
        actuatorWindowOpen_ = false;
        actuatorLimitLogged_ = false;
        actuatorLastNonzeroNs_ = 0U;
        actuatorWindowUs_ = 0U;
        actuatorRequests_ = 0U;
        actuatorMergeBlocks_ = 0U;
        actuatorArmedUs_ = 0U;
        actuatorBurstPeak_ = 0U;
        actuatorBurstRms_ = 0U;
        torchMode_ = 0U;
        torchReady_ = false;
        torchWritePath_ = false;
        torchFaulted_ = false;
        torchLoggedFault_ = false;
        torchActive_ = false;
        torchLevel_ = 0U;
        chargerReady_ = false;
        batteryMode_ = batteryMode <= 5U ? batteryMode : 0U;
        batteryRecover_ = (batteryMode_ != 0U && batteryRecover != 0U) ? 1U : 0U;
        usbinAdc_ = (batteryMode_ != 0U && usbinAdc != 0U) ? 1U : 0U;
        apsdCcFix_ = (batteryMode_ != 0U && apsdCcFix != 0U) ? 1U : 0U;
        adapterAllowFix_ = (batteryMode_ != 0U && adapterAllowFix != 0U) ? 1U : 0U;
        otgOffFix_ = (batteryMode_ != 0U && otgOffFix != 0U) ? 1U : 0U;
        usbinAdcReads_ = 0U;
        usbinAdcErrors_ = 0U;
        usbinAdcRaw_ = 0U;
        usbinAdcMv_ = 0U;
        usbinAdcStatus_ = 0U;
        usbinAdcErr_ = 0U;
        usbinAdcValid_ = false;
        if (!mapCore()) return false;
        version_ = readMmio(core_, 0);
        features_ = readMmio(core_, 4);
        // MSM8998's PMIC arbiter reports v3 (0x30000000).  Only v3 register
        // mapping is accepted here.
        if (version_ < 0x30000000U || version_ >= 0x50000000U) return false;
        const uint16_t ppid[3] = {kPmicPonPpid, kPmicGpio5Ppid, kPmicGpio6Ppid};
        for (uint32_t i = 0; i < 3U; ++i) {
            apid_[i] = findApid(ppid[i]);
            if (apid_[i] < 0) return false;
            owner_[i] = readMmio(cnfg_, kSpmiOwnershipOffset + 4U * static_cast<uint32_t>(apid_[i])) & kSpmiOwnerMask;
            if (!mapChannel(i, apid_[i], false)) return false;
        }
        if (!readRegister(0, kPonRtSts, &rawPon_)) return false;
        if (!readRegister(1, kGpioStatus1, &rawGpio5_)) return false;
        if (!readRegister(2, kGpioStatus1, &rawGpio6_)) return false;

        if (torchMode != 0U) {
            (void)probeTorch(torchMode);
            IOLog("CB-TORCH probe mode=%u ppid=%x apid=%d own=%u map=%x "
                  "ready=%d rw=%d fault=%d status=%02x/%02x err=%x\n",
                  torchMode, kPmicFlashPpid, apid_[kFlashChannel],
                  owner_[kFlashChannel], mapWord_[kFlashChannel],
                  torchReady_ ? 1 : 0, torchWritePath_ ? 1 : 0,
                  torchFaulted_ ? 1 : 0, torchStatus1_, torchStatus2_, lastError_);
        }
        if (hapticMode != 0U && hapticMode != static_cast<uint32_t>(HapticMode::ReadOnly) &&
            hapticMode != static_cast<uint32_t>(HapticMode::Enabled)) {
            hapticMode = 0U;
        }
        if (hapticMode != 0U) {
            hapticMode_ = hapticMode;
            if (probeHaptic(hapticMode)) {
                uint64_t nowNs = 0;
                hapticNowNs(&nowNs);
                bool armed = false;
                uint32_t requestedUs = 0;
                if (hapticMode == static_cast<uint32_t>(HapticMode::Enabled) &&
                    hapticRequestMs >= kHapMinimumPulseUs / 1000U &&
                    hapticRequestMs <= kHapMaximumPulseUs / 1000U) {
                    requestedUs = hapticRequestMs * 1000U;
                } else if (hapticRequestMs != 0U) {
                    IOLog("CB-HAP diagnostic-us rejected=%u range=%u..%u\n",
                          hapticRequestMs * 1000U, kHapMinimumPulseUs,
                          kHapMaximumPulseUs);
                }
                hapticInitialize(&haptic_, hapticMode, nowNs, requestedUs,
                                 kHapDefaultArmDelayUs, &armed);
                if (armed) haptic_.activeSequence = haptic_.sequence;
                IOLog("CB-HAP probe mode=%u ppid=%x apid=%d own=%u map=%x rev=%02x/%02x "
                      "status=%02x en=%02x play=%02x rw=%d armed=%u\n",
                      hapticMode, kPmicHapticPpid, apid_[3], owner_[3], mapWord_[3],
                      hapticRev1_, hapticRev2_, hapticStatus_, hapticEnable_, hapticPlay_,
                      hapticWritePath_ ? 1 : 0, armed ? 1 : 0);
            } else {
                hapticMode_ = 0U;
                haptic_.phase = HapticPhase::Disabled;
                IOLog("CB-HAP unavailable mode=%u ppid=%x err=%x own=%u rw=%d\n",
                      hapticMode, kPmicHapticPpid, lastError_, owner_[3],
                      hapticWritePath_ ? 1 : 0);
            }
        } else {
            hapticMode_ = 0U;
            haptic_.phase = HapticPhase::Disabled;
        }
        return true;
    }

    bool systemHapticAvailable() const
    {
        return hapticReady_ && !hapticFaulted_ &&
               hapticMode_ == static_cast<uint32_t>(HapticMode::Enabled);
    }

    bool systemTorchAvailable() const
    {
        return torchReady_ && torchWritePath_ && !torchFaulted_ &&
               torchMode_ == 2U;
    }

    bool chargerReadAvailable() const { return chargerReady_; }
    bool batteryConfigured() const { return batteryMode_ != 0U; }
    bool batteryRecoveryEnabled() const { return batteryRecover_ != 0U; }

    // Returns a mask in which bit0 is a valid power sample, bit1 is a valid
    // volume-up sample, bit2 is a valid volume-down sample.  pressed contains
    // active-high values for each valid key.
    uint32_t sample(uint32_t *pressed)
    {
        uint32_t valid = 0U;
        uint32_t mask = 0U;
        uint32_t raw = 0U;
        if (readRegister(0, kPonRtSts, &raw)) {
            rawPon_ = raw;
            valid |= 1U;
            if (raw & 0x01U) mask |= kButtonPower;
        }
        if (readRegister(1, kGpioStatus1, &raw)) {
            rawGpio5_ = raw;
            valid |= 2U;
            if ((raw & 0x01U) == 0U) mask |= kButtonVolumeDown;
        }
        if (readRegister(2, kGpioStatus1, &raw)) {
            rawGpio6_ = raw;
            valid |= 4U;
            if ((raw & 0x01U) == 0U) mask |= kButtonVolumeUp;
        }
        *pressed = mask;
        return valid;
    }

    void release()
    {
        if (torchStateLock_) IOLockLock(torchStateLock_);
        if (torchReady_ && torchWritePath_) {
            (void)forceTorchOffHardware("release", torchActive_);
        }
        torchReady_ = false;
        torchWritePath_ = false;
        torchActive_ = false;
        torchMode_ = 0U;
        if (torchStateLock_) IOLockUnlock(torchStateLock_);
        releaseHaptic();
        releaseMaps();
        if (coreMap_) { coreMap_->release(); coreMap_ = nullptr; }
        if (cnfgMap_) { cnfgMap_->release(); cnfgMap_ = nullptr; }
        if (lock_) { IOLockFree(lock_); lock_ = nullptr; }
        if (hapticStateLock_) {
            IOLockFree(hapticStateLock_);
            hapticStateLock_ = nullptr;
        }
        if (torchStateLock_) {
            IOLockFree(torchStateLock_);
            torchStateLock_ = nullptr;
        }
        core_ = cnfg_ = 0;
        hapticMode_ = 0U;
        haptic_.phase = HapticPhase::Disabled;
        chargerReady_ = false;
        batteryMode_ = 0U;
    }
};

}  // namespace
