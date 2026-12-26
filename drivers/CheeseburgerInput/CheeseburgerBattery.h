// SPDX-License-Identifier: BSD-2-Clause-Patent
// BQ27411 gauge access, SMB2 charger snapshots, staged battery bring-up and
// IOPMPowerSource publication.  The PMIC mapping/lock remains owned by
// PmicButtons; this unit only supplies its independent gauge QUP configuration.
#pragma once

#include "CheeseburgerPmic.h"
#include "CheeseburgerQup.h"
#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <kern/clock.h>
#include <string.h>

constexpr uint64_t kGaugeQupBase = 0x0c1b5000ULL;
constexpr uint64_t kGaugePinsBase = 0x03537000ULL;  // TLMM WEST GPIO55
constexpr uint32_t kGaugePinsBytes = 0x3000U;
static_assert(kGaugePinsBase == 0x03400000ULL + 0x100000ULL + 55ULL * 0x1000ULL,
              "BQ27411 SDA must use TLMM WEST GPIO55");
static_assert(kGaugePinsBase + 0x1000ULL == 0x03538000ULL,
              "BQ27411 SCL must use TLMM WEST GPIO56");
constexpr uint32_t kGccBlsp2AhbEnable = 0x00052004U;
constexpr uint32_t kGccBlsp2AhbHalt = 0x00025004U;
constexpr uint32_t kGccBlsp2AhbMask = 1U << 15;
constexpr uint32_t kGccBlsp2Qup1I2cEnable = 0x00026008U;
constexpr uint32_t kGccBlsp2Qup1I2cCmd = 0x00026020U;
constexpr uint32_t kGccBlsp2Qup1I2cCfg = 0x00026024U;
constexpr QupBusConfig kGaugeQupConfig = {
    kGaugeQupBase, kQupBytes, kGaugePinsBase, kGaugePinsBytes, 55U, 55U, 56U, true,
    kGccBlsp2AhbEnable, kGccBlsp2AhbHalt, kGccBlsp2AhbMask,
    kGccBlsp2Qup1I2cEnable, kGccBlsp2Qup1I2cCmd, kGccBlsp2Qup1I2cCfg,
};

constexpr uint8_t kGaugeI2CAddress = 0x55U;
constexpr uint8_t kGaugeControl = 0x00U;
constexpr uint8_t kGaugeTemperature = 0x02U;
constexpr uint8_t kGaugeVoltage = 0x04U;
constexpr uint8_t kGaugeRemainingCapacity = 0x0cU;
constexpr uint8_t kGaugeAverageCurrent = 0x10U;
constexpr uint8_t kGaugeStateOfCharge = 0x1cU;
constexpr uint16_t kGaugeExpectedType = 0x0421U;
constexpr uint32_t kBatteryRefreshMs = 2000U;
constexpr uint32_t kUsbinPresentMv = 4300U;  // ~5 V VBUS present at USBIN
constexpr uint32_t kBatteryFastMs = 100U;
constexpr uint32_t kBatteryFastWindowMs = 3000U;
constexpr uint32_t kBatteryFastTicks = kBatteryFastWindowMs / kBatteryFastMs;
constexpr uint32_t kBatterySlowEvery = 30U;  // gauge at 60 s, charger at 2 s
constexpr uint32_t kBatteryStageGapMs = 300U;
constexpr uint32_t kBatteryBringupDelayMs = 300U;
constexpr uint32_t kBatteryConsoleWaitMs = 30000U;
constexpr uint32_t kUsbConsoleDiagPortState = 12U;

// Diagnostic battery modes 1..4 prefer USB CDC so bring-up is visible on the
// host console. Wait for the current host session to assert DTR and complete
// its first log frame, but do not permanently disable the battery/power-source
// service if no console attaches: after the bounded timeout, fall back to
// local bring-up. Mode 5 is the production snapshot/publish path and is never
// gated on the debug transport, even when serial logging is requested.
static inline bool batteryConsoleReady(uint32_t mode)
{
    if (mode >= 5U ||
        __atomic_load_n(&cheeseburger_usb_cdc_requested, __ATOMIC_ACQUIRE) == 0U) {
        return true;
    }
    const uint32_t session = __atomic_load_n(
        &cheeseburger_usb_console_diag[kUsbConsoleDiagPortState], __ATOMIC_ACQUIRE);
    const uint32_t ready = __atomic_load_n(
        &cheeseburger_usb_console_tx_ready, __ATOMIC_ACQUIRE);
    return (session & 1U) != 0U && ready == session;
}

struct GaugeSnapshot {
    uint16_t type = 0U;
    uint16_t tempRaw = 0U;
    uint16_t voltageMv = 0U;
    uint16_t remainingMah = 0U;
    int16_t currentRawMa = 0;
    uint8_t soc = 0U;
    bool valid = false;
};

// Diagnostic/read-only BQ27411 access.  The first phase only brings up GCC;
// pins and QUP are separate calls so COM can identify the exact first failure
// before any transfer reaches the gauge.
class GaugeReader {
public:
    QupI2CBus bus;
    uint16_t gaugeType = 0U;
    bool busReady = false;
    bool typeReady = false;
    GaugeSnapshot snapshot;

    ~GaugeReader() { bus.release(); }

    bool beginGcc()
    {
        bus.configure(kGaugeQupConfig);
        const bool ok = bus.beginGcc();
        IOLog("CB-BATT gauge stage=gcc result=%d err=%x phase=%x\n",
              ok ? 1 : 0, bus.lastError_, bus.lastPhase_);
        return ok;
    }

    bool beginPins()
    {
        const bool ok = bus.beginPins();
        IOLog("CB-BATT gauge stage=gpio result=%d pin55=%08x/%08x pin56=%08x/%08x err=%x phase=%x\n",
              ok ? 1 : 0,
              bus.pinCtl(55U), bus.pinIo(55U), bus.pinCtl(56U), bus.pinIo(56U),
              bus.lastError_, bus.lastPhase_);
        return ok;
    }

    bool beginQup()
    {
        IOLog("CB-BATT gauge stage=qup-begin base=%llx\n",
              static_cast<unsigned long long>(kGaugeQupBase));
        const bool ok = bus.beginQup();
        if (ok) {
            busReady = true;
            IOLog("CB-BATT gauge stage=qup-ok clk=%u reset=%x\n",
                  bus.qupClockHz_, bus.lastPhase_);
        } else {
            IOLog("CB-BATT gauge stage=qup-fail err=%x phase=%x clk=%u\n",
                  bus.lastError_, bus.lastPhase_, bus.qupClockHz_);
        }
        return ok;
    }

    bool readGauge16(uint8_t reg, uint16_t *value)
    {
        if (value == nullptr || !busReady) return false;
        uint8_t bytes[2] = {};
        if (!bus.readRegister(kGaugeI2CAddress, reg, bytes, 2U)) return false;
        *value = static_cast<uint16_t>(bytes[0] |
                                       (static_cast<uint16_t>(bytes[1]) << 8));
        return true;
    }

    bool probeType()
    {
        if (!busReady) return false;
        typeReady = false;
        gaugeType = 0U;
        IOLog("CB-BATT gauge stage=type-write begin\n");
        // BQ27411 device type: write subcommand 0x0001 to control 0x00.
        const uint8_t command[3] = {kGaugeControl, 0x01U, 0x00U};
        if (!bus.writeTransaction(kGaugeI2CAddress, command, 3U)) {
            IOLog("CB-BATT gauge stage=type-write-fail err=%x phase=%x\n",
                  bus.lastError_, bus.lastPhase_);
            return false;
        }
        IOLog("CB-BATT gauge stage=type-write-ok wait_us=70\n");
        IODelay(70);
        uint16_t type = 0U;
        if (!readGauge16(kGaugeControl, &type)) {
            IOLog("CB-BATT gauge stage=type-read-fail err=%x phase=%x\n",
                  bus.lastError_, bus.lastPhase_);
            return false;
        }
        gaugeType = type;
        if (gaugeType != kGaugeExpectedType) {
            IOLog("CB-BATT gauge stage=type-mismatch type=%04x expected=%04x err=%x phase=%x\n",
                  gaugeType, kGaugeExpectedType, bus.lastError_, bus.lastPhase_);
            return false;
        }
        typeReady = true;
        snapshot.type = gaugeType;
        IOLog("CB-BATT gauge stage=type-ok type=%04x clk=%u phase=%x\n",
              gaugeType, bus.qupClockHz_, bus.lastPhase_);
        return true;
    }

    bool readValues()
    {
        if (!typeReady || gaugeType != kGaugeExpectedType) return false;
        IOLog("CB-BATT gauge stage=values-begin type=%04x\n", gaugeType);
        uint16_t temp = 0U, voltage = 0U, remaining = 0U, current = 0U, soc = 0U;
        if (!readGauge16(kGaugeTemperature, &temp) ||
            !readGauge16(kGaugeVoltage, &voltage) ||
            !readGauge16(kGaugeRemainingCapacity, &remaining) ||
            !readGauge16(kGaugeAverageCurrent, &current) ||
            !readGauge16(kGaugeStateOfCharge, &soc)) {
            IOLog("CB-BATT gauge stage=values-fail err=%x phase=%x\n",
                  bus.lastError_, bus.lastPhase_);
            return false;
        }
        if (soc > 100U || voltage < 2500U || voltage > 4600U ||
            temp < 2000U || temp > 4500U || remaining > 10000U) {
            IOLog("CB-BATT gauge stage=values-invalid soc=%u mv=%u temp=%u rm=%u\n",
                  soc, voltage, temp, remaining);
            return false;
        }
        snapshot.tempRaw = temp;
        snapshot.voltageMv = voltage;
        snapshot.remainingMah = remaining;
        snapshot.currentRawMa = static_cast<int16_t>(current);
        snapshot.soc = static_cast<uint8_t>(soc);
        snapshot.valid = true;
        IOLog("CB-BATT gauge stage=values-ok type=%04x soc=%u rm=%u mv=%u ma=%d temp=%d\n",
              gaugeType, soc, remaining, voltage,
              static_cast<int32_t>(snapshot.currentRawMa),
              static_cast<int32_t>(temp) - 2731);
        return true;
    }
};

class CheeseburgerBattery;
CheeseburgerBattery *gBatteryService = nullptr;

// Keep IOPMPowerSource's already-published runtime class and vtable intact.
// A second polymorphic IOPMPowerSource subclass in this prelinked image makes
// startup fail; this controller owns a base IOPMPowerSource object and updates
// its registry properties directly while keeping the GC lifecycle intact.
class CheeseburgerBattery {
    IOPMPowerSource *powerSource_ = nullptr;
    GaugeReader *gauge_ = nullptr;
    PmicButtons *pmic_ = nullptr;
    IOWorkLoop *workLoop_ = nullptr;
    IOTimerEventSource *timer_ = nullptr;
    uint16_t gaugeType_ = 0U;
    uint16_t tempRaw_ = 0U;
    uint16_t voltageMv_ = 0U;
    uint16_t remainingMah_ = 0U;
    int16_t currentRawMa_ = 0;
    uint8_t soc_ = 0U;
    bool haveGaugeSnapshot_ = false;
    bool published_ = false;
    uint32_t ticks_ = 0U;
    uint32_t samples_ = 0U;
    uint32_t publishes_ = 0U;
    uint32_t invalidSamples_ = 0U;
    uint32_t lastSoc_ = 0xffffffffU;
    uint32_t lastFlags_ = 0xffffffffU;
    int32_t lastVoltage_ = -1;
    int32_t lastAmperage_ = 0x7fffffff;
    int32_t lastTemperature_ = 0x7fffffff;
    uint8_t lastRaw_[10] = {};
    uint8_t lastRawExtra_[10] = {};
    bool haveRaw_ = false;
    bool haveRawExtra_ = false;
    uint32_t slowTicks_ = 0U;
    uint32_t fastRemaining_ = 0U;
    uint64_t fastStartNs_ = 0U;
    uint32_t timelineCount_ = 0U;
    bool prevVbusError_ = false;
    bool prevUv_ = false;
    bool prevUsbPresent_ = false;
    bool usbRecoveryArmed_ = false;
    bool usbRecoveryAttempted_ = false;
    uint8_t lastRawExt_[24] = {};
    bool haveRawExt_ = false;
    uint32_t usbinAdcTick_ = 0U;
    uint32_t lastUsbinAdcRaw_ = 0xffffffffU;
    bool lastUsbinAdcValid_ = false;
    uint32_t lastUsbinAdcErr_ = 0U;
    bool apsdCcFixAttempted_ = false;
    bool adapterAllowAttempted_ = false;
    bool otgOffAttempted_ = false;
    bool otgOffInitDone_ = false;
    ChargerSignals pendingCharger_ = {};
    bool havePendingCharger_ = false;

    bool readGaugeValues()
    {
        if (gauge_ == nullptr || !gauge_->readValues()) return false;
        const GaugeSnapshot &snapshot = gauge_->snapshot;
        gaugeType_ = snapshot.type;
        tempRaw_ = snapshot.tempRaw;
        voltageMv_ = snapshot.voltageMv;
        remainingMah_ = snapshot.remainingMah;
        currentRawMa_ = snapshot.currentRawMa;
        soc_ = snapshot.soc;
        haveGaugeSnapshot_ = true;
        return true;
    }

    void numberProperty(const char *key, uint64_t value)
    {
        if (powerSource_ != nullptr) {
            (void)powerSource_->setProperty(key, value, 32U);
        }
    }

    void booleanProperty(const char *key, bool value)
    {
        if (powerSource_ != nullptr) {
            (void)powerSource_->setProperty(key, value);
        }
    }

    bool publishSnapshot(bool forceLog, bool usePending = false,
                         bool refreshGauge = true)
    {
        ++ticks_;
        const bool fastSample = fastRemaining_ > 0U;
        if (!fastSample) ++slowTicks_;
        ChargerSignals charger = {};
        bool haveCharger = false;
        if (usePending && havePendingCharger_) {
            charger = pendingCharger_;
            havePendingCharger_ = false;
            haveCharger = true;
        }
        if (!haveCharger &&
            (pmic_ == nullptr || !pmic_->readChargerState(&charger))) {
            ++invalidSamples_;
            return false;
        }
        if (!haveGaugeSnapshot_ ||
            (refreshGauge && (slowTicks_ % kBatterySlowEvery) == 0U)) {
            if (!refreshGauge || !readGaugeValues()) {
                ++invalidSamples_;
                if (invalidSamples_ <= 8U) {
                    IOLog("CB-BATT invalid gauge sample=%u err=%x phase=%x\n",
                          invalidSamples_, gauge_ ? gauge_->bus.lastError_ : 0U,
                          gauge_ ? gauge_->bus.lastPhase_ : 0U);
                }
                return false;
            }
        }
        uint8_t typeC0 = 0U, typeC1 = 0U, typeC2 = 0U;
        uint8_t apsdStatus = 0U, apsdResult = 0U;
        const bool extraOk = pmic_ != nullptr &&
            pmic_->chargerRead(kUsbinChannel, 0x0cU, &typeC0) &&
            pmic_->chargerRead(kUsbinChannel, 0x0dU, &typeC1) &&
            pmic_->chargerRead(kUsbinChannel, 0x0eU, &typeC2) &&
            pmic_->chargerRead(kUsbinChannel, 0x07U, &apsdStatus) &&
            pmic_->chargerRead(kUsbinChannel, 0x08U, &apsdResult);
        uint8_t swCtrl = 0U, typeCCfg = 0U, typeCCfg2 = 0U, typeCCfg3 = 0U;
        uint8_t usbinCmd = 0U, apsdCmd = 0U, chgCmd = 0U, chgrCfg2 = 0U;
        uint8_t intrEn = 0U, pbs = 0U;
        uint8_t usbInStatus = 0U, typeCSt1 = 0U, typeCSt5 = 0U;
        uint8_t adapterAllow = 0U, usbinOpt1 = 0U, usbinOpt2 = 0U, usbinIclOpt = 0U;
        uint8_t usbinAiclOpt = 0U, usbinIlim = 0U, aiclStatus = 0U;
        uint8_t aicl5v = 0U, aicl9v = 0U, aicl12v = 0U, aiclCont = 0U;
        uint8_t chgrStatus2 = 0U, taperTimerSel = 0U, usbinLoad = 0U, miscCfg = 0U;
        bool extOk = false;
        if (pmic_ != nullptr) {
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinTypeCSwCtrl, &swCtrl);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinTypeCCfg, &typeCCfg);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinTypeCCfg2, &typeCCfg2);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinTypeCCfg3, &typeCCfg3);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinCmdIl, &usbinCmd);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinCmdApsd, &apsdCmd);
            (void)pmic_->chargerRead(kChgrChannel, kChgrChargingEnableCmd, &chgCmd);
            (void)pmic_->chargerRead(kChgrChannel, kChgrCfg2, &chgrCfg2);
            (void)pmic_->chargerRead(kUsbinChannel, kUsbinTypeCIntrEn, &intrEn);
            (void)pmic_->chargerRead(kMiscChannel, kMiscPbsSelect, &pbs);
            extOk = pmic_->chargerRead(kUsbinChannel, kUsbinInputStatus, &usbInStatus) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinTypeCStatus1, &typeCSt1) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinTypeCStatus5, &typeCSt5) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAdapterAllowCfg, &adapterAllow) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinOptions1Cfg, &usbinOpt1) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinOptions2Cfg, &usbinOpt2) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinIclOptions, &usbinIclOpt) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAiclOptionsCfg, &usbinAiclOpt) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAicl5vThreshold, &aicl5v) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAicl9vThreshold, &aicl9v) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAicl12vThreshold, &aicl12v) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinAiclContThreshold, &aiclCont) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinCurrentLimitCfg, &usbinIlim) &&
                    pmic_->chargerRead(kMiscChannel, kMiscAiclStatus, &aiclStatus) &&
                    pmic_->chargerRead(kChgrChannel, kChgrStatus2, &chgrStatus2) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinTaperTimerSelCfg, &taperTimerSel) &&
                    pmic_->chargerRead(kUsbinChannel, kUsbinLoadCfg, &usbinLoad) &&
                    pmic_->chargerRead(kMiscChannel, kMiscCfg, &miscCfg);
        }
        // USBIN voltage via the PMI8998 RRADC "usbin_v" probe (usbin_v is
        // NOT gated on usb-present in the reference driver).  Sample at each
        // slow 2 s tick and about once per second while the 100 ms transition
        // timeline is active.
        if (pmic_ != nullptr && pmic_->usbinAdcEnabled()) {
            if (!fastSample || (ticks_ - usbinAdcTick_) >= 10U) {
                usbinAdcTick_ = ticks_;
                (void)pmic_->readUsbInVoltage();
            }
        }
        if (pmic_ != nullptr && (pmic_->usbinAdcEnabled() || pmic_->otgOffFixEnabled())) {
            (void)pmic_->readOtgState();
        }
        // Explicit experiment: clear CMD_OTG.OTG_EN once at startup, before
        // any unplug, so the DRP FSM cannot start the boost during its
        // unattached DFP phase (measured: boost enabled after replug caused a
        // VBUS conflict / VBUS_ERROR and prevented charging).
        if (pmic_ != nullptr && pmic_->otgOffFixEnabled() && !otgOffInitDone_) {
            otgOffInitDone_ = true;
            if (pmic_->otgStateValid() && (pmic_->otgCmd_ & 0x01U) != 0U) {
                const bool ok = pmic_->disableOtgBoost();
                IOLog("CB-BATT typec-otg init action=%s tick=%u cmd=%02x sts=%02x\n",
                      ok ? "off" : "failed", ticks_,
                      pmic_->otgCmd_, pmic_->otgStatus_);
            }
        }
        const uint8_t raw[10] = {
            static_cast<uint8_t>(pmic_ ? pmic_->chargerChgrStatus1_ : 0U),
            static_cast<uint8_t>(pmic_ ? pmic_->chargerChgrStatus5_ : 0U),
            static_cast<uint8_t>(pmic_ ? pmic_->chargerBatifInt_ : 0U),
            static_cast<uint8_t>(pmic_ ? pmic_->chargerUsbinInt_ : 0U),
            static_cast<uint8_t>(pmic_ ? pmic_->chargerPowerPath_ : 0U),
            typeC0, typeC1, typeC2, apsdStatus, apsdResult,
        };
        const uint8_t rawExtra[10] = {
            swCtrl, typeCCfg, typeCCfg2, typeCCfg3, usbinCmd, apsdCmd,
            chgCmd, chgrCfg2, intrEn, pbs,
        };
        const uint8_t rawExt[24] = {
            usbInStatus, typeCSt1, typeCSt5, adapterAllow, usbinOpt1,
            usbinOpt2, usbinIclOpt, usbinAiclOpt, usbinIlim, aiclStatus,
            aicl5v, aicl9v, aicl12v, aiclCont, chgrStatus2,
            taperTimerSel, usbinLoad, miscCfg,
            static_cast<uint8_t>(pmic_ && pmic_->otgStateValid() ? pmic_->otgCmd_ : 0U),
            static_cast<uint8_t>(pmic_ && pmic_->otgStateValid() ? pmic_->otgStatus_ : 0U),
            static_cast<uint8_t>(pmic_ && pmic_->otgStateValid() ? pmic_->otgCfg_ : 0U),
            0U, 0U, 0U,
        };
        const bool hadBaseline = haveRaw_ && haveRawExtra_ && haveRawExt_;
        const bool coreRawChanged = !haveRaw_ ||
            memcmp(lastRaw_, raw, sizeof(raw)) != 0;
        const bool extraRawChanged = !haveRawExtra_ ||
            memcmp(lastRawExtra_, rawExtra, sizeof(rawExtra)) != 0;
        const bool extRawChanged = !haveRawExt_ ||
            memcmp(lastRawExt_, rawExt, sizeof(rawExt)) != 0;
        const bool rawChanged = coreRawChanged || extraRawChanged || extRawChanged;

        const bool typecAttached = (typeC2 & kTypecAttached) != 0U;
        const bool typecVbusError = (typeC2 & kTypecVbusError) != 0U;
        const bool usbinUv = pmic_ != nullptr && (pmic_->chargerUsbinInt_ & 0x04U) != 0U;
        const bool usbinPlugin = pmic_ != nullptr && (pmic_->chargerUsbinInt_ & 0x10U) != 0U;
        const bool powerPathValid = pmic_ != nullptr &&
            (pmic_->chargerPowerPath_ & 0x01U) != 0U;
        const bool usbPresent = typecAttached || usbinPlugin || powerPathValid ||
                                charger.externalConnected;

        // Each confirmed new insertion/VBUS-error cycle gets at most one
        // forced-sink rearm.  A persistent UV/VBUS_ERROR never retriggers.
        const bool newCycle = (typecVbusError && !prevVbusError_) ||
                              (usbinUv && !prevUv_) ||
                              (usbPresent && !prevUsbPresent_);
        if (newCycle) {
            usbRecoveryArmed_ = true;
            usbRecoveryAttempted_ = false;
            apsdCcFixAttempted_ = false;
            adapterAllowAttempted_ = false;
            otgOffAttempted_ = false;
        }
        if (typecAttached) {
            usbRecoveryArmed_ = false;
            usbRecoveryAttempted_ = false;
            apsdCcFixAttempted_ = false;
            adapterAllowAttempted_ = false;
            otgOffAttempted_ = false;
        }
        prevVbusError_ = typecVbusError;
        prevUv_ = usbinUv;
        prevUsbPresent_ = usbPresent;
        if (pmic_ != nullptr && pmic_->batteryRecoveryEnabled() &&
            usbRecoveryArmed_ && !usbRecoveryAttempted_ &&
            typecVbusError && !typecAttached) {
            usbRecoveryAttempted_ = true;
            const bool ok = pmic_->rearmUsbTypeC();
            IOLog("CB-BATT typec-error action=%s armed=1 attempted=1 tick=%u\n",
                  ok ? "rearmed" : "failed", ticks_);
        }

        // Experimental single-variable step: once per confirmed plug-in
        // cycle, when the RRADC proves ~5 V at USBIN but the charger still
        // reports UV (and Type-C is not attached / is in VBUS_ERROR), clear
        // only TYPE_C_CFG.APSD_START_ON_CC like the vendor insertion handler.
        if (pmic_ != nullptr && pmic_->apsdCcFixEnabled() &&
            usbinUv && (typecVbusError || !typecAttached) &&
            !apsdCcFixAttempted_ && pmic_->usbinAdcValid_ &&
            pmic_->usbinAdcMv_ >= kUsbinPresentMv) {
            apsdCcFixAttempted_ = true;
            const bool ok = pmic_->clearApsdStartOnCc();
            IOLog("CB-BATT typec-ccfix action=%s tick=%u adc=%u/%umV\n",
                  ok ? "cleared" : "failed", ticks_,
                  pmic_->usbinAdcRaw_, pmic_->usbinAdcMv_);
        }
        if (pmic_ != nullptr && pmic_->adapterAllowFixEnabled() &&
            usbinUv && (typecVbusError || !typecAttached) &&
            !adapterAllowAttempted_ && pmic_->usbinAdcValid_ &&
            pmic_->usbinAdcMv_ >= kUsbinPresentMv) {
            adapterAllowAttempted_ = true;
            const bool ok = pmic_->setUsbinAdapterAllow(kUsbinAdapterAllowVendorRemoval);
            IOLog("CB-BATT typec-allow action=%s tick=%u adc=%u/%umV\n",
                  ok ? "set07" : "failed", ticks_,
                  pmic_->usbinAdcRaw_, pmic_->usbinAdcMv_);
        }
        if (pmic_ != nullptr && pmic_->otgOffFixEnabled() &&
            usbinUv && (typecVbusError || !typecAttached) &&
            !otgOffAttempted_ && pmic_->usbinAdcValid_ &&
            pmic_->usbinAdcMv_ >= kUsbinPresentMv && pmic_->otgBoostOn()) {
            otgOffAttempted_ = true;
            const bool ok = pmic_->disableOtgBoost();
            IOLog("CB-BATT typec-otg action=%s tick=%u adc=%u/%umV\n",
                  ok ? "off" : "failed", ticks_,
                  pmic_->usbinAdcRaw_, pmic_->usbinAdcMv_);
        }

        // Start (or extend) a 100 ms x 3 s transition timeline whenever any
        // observed charger/Type-C byte changes.  The per-line t= prefix and
        // the bounded log ring preserve ordering and replay across a USB
        // reconnect; ms= is elapsed since the window opened.
        uint64_t nowNs = 0U;
        (void)absolutetime_to_nanoseconds(mach_absolute_time(), &nowNs);
        if (rawChanged && hadBaseline) {
            if (fastRemaining_ == 0U) {
                fastStartNs_ = nowNs;
                timelineCount_ = 0U;
            }
            fastRemaining_ = kBatteryFastTicks;
        }
        if (extraRawChanged || ((samples_ + 1U) % 30U) == 0U) {
            IOLog("CB-BATT rawx sw=%02x cfg=%02x/%02x/%02x cmd=%02x/%02x "
                  "chg=%02x/%02x intr=%02x pbs=%02x\n",
                  rawExtra[0], rawExtra[1], rawExtra[2], rawExtra[3],
                  rawExtra[4], rawExtra[5], rawExtra[6], rawExtra[7],
                  rawExtra[8], rawExtra[9]);
        }
        if (extRawChanged || ((samples_ + 1U) % 30U) == 0U) {
            IOLog("CB-BATT rawe in=%02x tc1=%02x tc5=%02x allow=%02x "
                  "opt1=%02x opt2=%02x icl=%02x aiclopt=%02x ilim=%02x aicl=%02x "
                  "a5=%02x a9=%02x a12=%02x ac=%02x chg2=%02x taper=%02x "
                  "load=%02x misc=%02x otg=%02x/%02x/%02x ok=%d\n",
                  usbInStatus, typeCSt1, typeCSt5, adapterAllow, usbinOpt1,
                  usbinOpt2, usbinIclOpt, usbinAiclOpt, usbinIlim, aiclStatus,
                  aicl5v, aicl9v, aicl12v, aiclCont, chgrStatus2,
                  taperTimerSel, usbinLoad, miscCfg,
                  rawExt[18], rawExt[19], rawExt[20], extOk ? 1 : 0);
        }
        if (fastSample || (rawChanged && hadBaseline)) {
            const uint32_t elapsedMs = (fastStartNs_ != 0U && nowNs >= fastStartNs_)
                ? static_cast<uint32_t>((nowNs - fastStartNs_) / 1000000ULL) : 0U;
            IOLog("CB-BATT tl n=%u ms=%u tc=%02x/%02x/%02x/%02x/%02x "
                  "int=%02x pp=%02x apsd=%02x/%02x aicl=%02x uv=%d plug=%d "
                  "ext=%d ok=%d in=%02x adc=%u/%umV/%d/%x\n",
                  timelineCount_++, elapsedMs, typeCSt1, typeC0, typeC1, typeC2,
                  typeCSt5,
                  static_cast<uint8_t>(pmic_ ? pmic_->chargerUsbinInt_ : 0U),
                  static_cast<uint8_t>(pmic_ ? pmic_->chargerPowerPath_ : 0U),
                  apsdStatus, apsdResult, aiclStatus,
                  usbinUv ? 1 : 0, usbPresent ? 1 : 0,
                  charger.externalConnected ? 1 : 0, extOk ? 1 : 0,
                  usbInStatus,
                  pmic_ ? pmic_->usbinAdcMv_ : 0U,
                  pmic_ ? pmic_->usbinAdcRaw_ : 0U,
                  (pmic_ && pmic_->usbinAdcValid_) ? 1 : 0,
                  pmic_ ? pmic_->usbinAdcErr_ : 0U);
        }
        const uint64_t flags = (charger.batteryPresent ? 1ULL : 0ULL) |
                               (charger.externalConnected ? 2ULL : 0ULL) |
                               (charger.charging ? 4ULL : 0ULL) |
                               (charger.fullyCharged ? 8ULL : 0ULL) |
                               (charger.validInput ? 16ULL : 0ULL);
        const int32_t temperatureTenths =
            static_cast<int32_t>(tempRaw_) - 2731;
        // BQ27411 AverageCurrent is positive while charging (TI gauge
        // convention), which already matches IOPMPowerSource: positive
        // charging, negative discharging.  (Formerly negated here, which made
        // charging read negative against the SOC/remaining-capacity trend.)
        const int32_t amperageMa = static_cast<int32_t>(currentRawMa_);
        if (powerSource_ == nullptr) return false;
        (void)powerSource_->setProperty(kIOPMPSBatteryInstalledKey, charger.batteryPresent);
        (void)powerSource_->setProperty(kIOPMPSExternalConnectedKey, charger.externalConnected);
        (void)powerSource_->setProperty(kIOPMPSExternalChargeCapableKey, charger.externalChargeCapable);
        (void)powerSource_->setProperty(kIOPMPSIsChargingKey, charger.charging);
        if (charger.batteryPresent) {
            (void)powerSource_->setProperty(kIOPMPSCurrentCapacityKey,
                static_cast<unsigned long long>(soc_), 32U);
            (void)powerSource_->setProperty(kIOPMPSMaxCapacityKey, 100ULL, 32U);
            (void)powerSource_->setProperty(kIOPMPSVoltageKey,
                static_cast<unsigned long long>(voltageMv_), 32U);
            (void)powerSource_->setProperty(kIOPMPSAmperageKey,
                static_cast<unsigned long long>(static_cast<int64_t>(amperageMa)), 32U);
            (void)powerSource_->setProperty(kIOPMPSAtWarnLevelKey, soc_ <= 20U);
            (void)powerSource_->setProperty(kIOPMPSAtCriticalLevelKey, soc_ <= 5U);
            (void)powerSource_->setProperty(kIOPMPSTimeRemainingKey, 0xffffULL, 32U);
        }
        booleanProperty(kIOPMFullyChargedKey, charger.fullyCharged);
        numberProperty("InstantAmperage", static_cast<uint64_t>(static_cast<int64_t>(amperageMa)));
        numberProperty("Temperature", static_cast<uint64_t>(static_cast<int64_t>(temperatureTenths)));
        numberProperty("AppleRawCurrentCapacity", remainingMah_);
        numberProperty("AppleRawBatteryVoltage", voltageMv_);
        if (!published_) {
            IOLog("CB-BATT service stage=register begin\n");
            powerSource_->registerService();
            published_ = true;
            IOLog("CB-BATT service stage=register ok\n");
        }
        (void)powerSource_->messageClients(kIOPMMessageBatteryStatusHasChanged);
        ++samples_;
        ++publishes_;

        const bool changed = lastSoc_ != soc_ || lastFlags_ != flags ||
                             lastVoltage_ != voltageMv_ ||
                             lastAmperage_ != amperageMa ||
                             lastTemperature_ != temperatureTenths || rawChanged;
        if (forceLog || changed || (samples_ % 30U) == 0U) {
            IOLog("CB-BATT sample=%u type=%04x soc=%u rm=%u mv=%u ma=%d temp=%d "
                  "chgr=%u flags=%llx raw=%02x/%02x/%02x/%02x/%02x "
                  "tc=%02x/%02x/%02x apsd=%02x/%02x ex=%d rd=%u ce=%u "
                  "p=%u ok=%u bad=%u publish=%u\n",
                  samples_, gaugeType_, soc_, remainingMah_, voltageMv_, amperageMa,
                  temperatureTenths, charger.chargeState,
                  static_cast<unsigned long long>(flags),
                  raw[0], raw[1], raw[2], raw[3], raw[4],
                  raw[5], raw[6], raw[7], raw[8], raw[9], extraOk ? 1 : 0,
                  pmic_ ? pmic_->chargerReads_ : 0U,
                  pmic_ ? pmic_->chargerErrors_ : 0U,
                  published_ ? 1U : 0U, samples_, invalidSamples_, publishes_);
        }
        if (pmic_ != nullptr && pmic_->usbinAdcEnabled() &&
            (forceLog || changed || pmic_->usbinAdcRaw_ != lastUsbinAdcRaw_ ||
             pmic_->usbinAdcValid_ != lastUsbinAdcValid_ ||
             pmic_->usbinAdcErr_ != lastUsbinAdcErr_)) {
            IOLog("CB-BATT usbin raw=%u mv=%u valid=%d sts=%02x err=%x "
                  "reads=%u errors=%u\n",
                  pmic_->usbinAdcRaw_, pmic_->usbinAdcMv_,
                  pmic_->usbinAdcValid_ ? 1 : 0, pmic_->usbinAdcStatus_,
                  pmic_->usbinAdcErr_, pmic_->usbinAdcReads_,
                  pmic_->usbinAdcErrors_);
        }
        lastUsbinAdcRaw_ = pmic_ ? pmic_->usbinAdcRaw_ : 0U;
        lastUsbinAdcValid_ = pmic_ && pmic_->usbinAdcValid_;
        lastUsbinAdcErr_ = pmic_ ? pmic_->usbinAdcErr_ : 0U;
        memcpy(lastRaw_, raw, sizeof(raw));
        memcpy(lastRawExtra_, rawExtra, sizeof(rawExtra));
        memcpy(lastRawExt_, rawExt, sizeof(rawExt));
        haveRaw_ = true;
        haveRawExtra_ = true;
        haveRawExt_ = true;
        if (fastRemaining_ > 0U) --fastRemaining_;
        lastSoc_ = soc_;
        lastFlags_ = static_cast<uint32_t>(flags);
        lastVoltage_ = voltageMv_;
        lastAmperage_ = amperageMa;
        lastTemperature_ = temperatureTenths;
        return true;
    }

    uint32_t nextIntervalMs() const
    {
        return fastRemaining_ > 0U ? kBatteryFastMs : kBatteryRefreshMs;
    }

    static void timerFired(OSObject *owner, IOTimerEventSource *source)
    {
        CheeseburgerBattery *self = gBatteryService;
        if (owner == nullptr || self == nullptr || source == nullptr) return;
        (void)self->publishSnapshot(false);
        source->setTimeoutMS(self->nextIntervalMs());
    }

public:
    uint16_t gaugeType() const { return gaugeType_; }

    void bindPowerSource(IOPMPowerSource *source) { powerSource_ = source; }

    bool startPolling(PmicButtons *pmic, GaugeReader *gauge,
                      const ChargerSignals &initialCharger,
                      const GaugeSnapshot &initialSnapshot)
    {
        gauge_ = gauge;
        if (powerSource_ == nullptr || pmic == nullptr || gauge_ == nullptr ||
            !gauge_->typeReady || !initialSnapshot.valid) {
            return false;
        }
        pmic_ = pmic;
        gaugeType_ = initialSnapshot.type;
        tempRaw_ = initialSnapshot.tempRaw;
        voltageMv_ = initialSnapshot.voltageMv;
        remainingMah_ = initialSnapshot.remainingMah;
        currentRawMa_ = initialSnapshot.currentRawMa;
        soc_ = initialSnapshot.soc;
        haveGaugeSnapshot_ = true;
        pendingCharger_ = initialCharger;
        havePendingCharger_ = true;
        workLoop_ = IOWorkLoop::workLoop();
        if (workLoop_ == nullptr) return false;
        timer_ = IOTimerEventSource::timerEventSource(powerSource_, timerFired);
        if (timer_ == nullptr || workLoop_->addEventSource(timer_) != kIOReturnSuccess) {
            return false;
        }
        if (!publishSnapshot(true, true, false)) return false;
        timer_->setTimeoutMS(kBatteryRefreshMs);
        return true;
    }

    ~CheeseburgerBattery()
    {
        if (timer_) {
            timer_->cancelTimeout();
            if (workLoop_) workLoop_->removeEventSource(timer_);
            timer_->release();
            timer_ = nullptr;
        }
        if (workLoop_) { workLoop_->release(); workLoop_ = nullptr; }
        delete gauge_;
        gauge_ = nullptr;
        if (powerSource_) {
            powerSource_->release();
            powerSource_ = nullptr;
        }
    }
};

// This function is called only after mode 5 has collected both a valid SMB2
// charger snapshot and a valid BQ27411 snapshot.  Lower diagnostic modes never
// allocate an IOPMPowerSource object.  It takes ownership of gauge on both
// success and failure paths.
bool startBatteryService(PmicButtons *pmic, GaugeReader *gauge,
                         const ChargerSignals &charger,
                         const GaugeSnapshot &snapshot)
{
    if (gBatteryService != nullptr || pmic == nullptr || gauge == nullptr ||
        !snapshot.valid || !gauge->typeReady) {
        delete gauge;
        IOLog("CB-BATT service unavailable already=%d pmic=%d gauge=%d valid=%d\n",
              gBatteryService ? 1 : 0, pmic ? 1 : 0, gauge ? 1 : 0,
              snapshot.valid ? 1 : 0);
        return false;
    }
    IOLog("CB-BATT service stage=init begin\n");
    IOPMPowerSource *source = IOPMPowerSource::powerSource();
    CheeseburgerBattery *battery = source != nullptr ? new CheeseburgerBattery : nullptr;
    if (battery == nullptr) {
        if (source != nullptr) source->release();
        delete gauge;
        IOLog("CB-BATT service stage=init fail\n");
        return false;
    }
    battery->bindPowerSource(source);
    IOLog("CB-BATT service stage=init ok\n");
    IOService *platform = IOService::getPlatform();
    if (platform == nullptr) {
        delete gauge;
        delete battery;
        IOLog("CB-BATT service stage=platform fail\n");
        return false;
    }
    bool attached = false;
    IOLog("CB-BATT service stage=attach begin\n");
    attached = source->attach(platform);
    if (!attached) {
        delete gauge;
        delete battery;
        IOLog("CB-BATT service stage=attach fail\n");
        return false;
    }
    IOLog("CB-BATT service stage=attach ok\n");
    IOLog("CB-BATT service stage=start begin\n");
    gBatteryService = battery;
    if (!battery->startPolling(pmic, gauge, charger, snapshot)) {
        gBatteryService = nullptr;
        source->detach(platform);
        delete battery;
        IOLog("CB-BATT service stage=start fail\n");
        return false;
    }
    IOLog("CB-BATT service stage=start ok\n");
    IOLog("CB-BATT service registered type=%04x\n", battery->gaugeType());
    return true;
}

// Staged, asynchronous battery bring-up.  Modes are deliberately monotonic:
// 1 SMB2 only; 2 GCC/GPIO/QUP; 3 BQ type; 4 BQ values; 5 valid snapshot then
// publish.  Each timer tick performs at most one bounded stage.  A failure
// disables only this state machine and never stops key/touch input.
class BatteryBringup {
    PmicButtons *pmic_ = nullptr;
    uint32_t mode_ = 0U;
    uint32_t stage_ = 0U;
    GaugeReader *gauge_ = nullptr;
    ChargerSignals charger_ = {};
    bool done_ = true;
    bool failed_ = false;
    bool consoleReady_ = false;
    bool consoleFallback_ = false;
    uint32_t consoleWaitTicks_ = 0U;

    void releaseGauge()
    {
        if (gauge_ != nullptr) {
            delete gauge_;
            gauge_ = nullptr;
        }
    }

    uint32_t errorCode() const
    {
        if (gauge_ != nullptr) return gauge_->bus.lastError_;
        return pmic_ != nullptr ? pmic_->lastError_ : 0U;
    }

    uint32_t errorPhase() const
    {
        if (gauge_ != nullptr) return gauge_->bus.lastPhase_;
        return 0U;
    }

    void complete(const char *stage)
    {
        IOLog("CB-BATT bringup mode=%u stage=%s result=passed\n", mode_, stage);
        releaseGauge();
        done_ = true;
        failed_ = false;
    }

    void fail(const char *stage)
    {
        IOLog("CB-BATT bringup mode=%u stage=%s result=failed err=%x phase=%x\n",
              mode_, stage, errorCode(), errorPhase());
        releaseGauge();
        done_ = true;
        failed_ = true;
    }

public:
    void configure(PmicButtons *pmic, uint32_t mode)
    {
        release();
        pmic_ = pmic;
        mode_ = (mode >= 1U && mode <= 5U) ? mode : 0U;
        stage_ = 0U;
        done_ = (pmic_ == nullptr || mode_ == 0U);
        failed_ = false;
        consoleReady_ = false;
        consoleFallback_ = false;
        consoleWaitTicks_ = 0U;
        if (mode_ != 0U) {
            IOLog("CB-BATT bringup armed mode=%u delay_ms=%u cdc_wait=%u\n",
                  mode_, kBatteryBringupDelayMs,
                  __atomic_load_n(&cheeseburger_usb_cdc_requested, __ATOMIC_ACQUIRE) != 0U ? 1U : 0U);
        }
    }

    bool tick()
    {
        if (done_ || failed_ || pmic_ == nullptr) return false;
        const bool consoleReady = batteryConsoleReady(mode_);
        if (!consoleReady_ && !consoleFallback_) {
            if (!consoleReady) {
                consoleWaitTicks_++;
                if (consoleWaitTicks_ * kBatteryStageGapMs >= kBatteryConsoleWaitMs) {
                    IOLog("CB-BATT bringup mode=%u stage=com-ready timeout_ms=%u fallback=1\n",
                          mode_, kBatteryConsoleWaitMs);
                    consoleFallback_ = true;
                } else {
                    return true;
                }
            } else {
                consoleReady_ = true;
                consoleWaitTicks_ = 0U;
                const uint32_t session = __atomic_load_n(
                    &cheeseburger_usb_console_diag[kUsbConsoleDiagPortState], __ATOMIC_ACQUIRE);
                IOLog("CB-BATT bringup mode=%u console-ready=1 session=%x\n", mode_, session);
            }
        } else if (consoleReady_ && !consoleReady) {
            consoleReady_ = false;
            consoleWaitTicks_ = 0U;
            IOLog("CB-BATT bringup mode=%u console-lost waiting\n", mode_);
            return true;
        }
        if (stage_ == 0U) {
            if (mode_ == 1U) {
                IOLog("CB-BATT bringup mode=1 stage=1-smb2 begin\n");
                if (!pmic_->probeChargerRead(1U)) {
                    fail("1-smb2");
                    return false;
                }
                if (!pmic_->readChargerState(&charger_)) {
                    fail("1-smb2-snapshot");
                    return false;
                }
                complete("1-smb2");
                return false;
            }
            IOLog("CB-BATT bringup mode=%u stage=2a-gcc begin\n", mode_);
            gauge_ = new GaugeReader;
            if (gauge_ == nullptr || !gauge_->beginGcc()) {
                fail("2a-gcc");
                return false;
            }
            IOLog("CB-BATT bringup mode=%u stage=2a-gcc result=passed\n", mode_);
            stage_ = 1U;
            return true;
        }
        if (stage_ == 1U) {
            IOLog("CB-BATT bringup mode=%u stage=2b-gpio begin\n", mode_);
            if (!gauge_->beginPins()) {
                fail("2b-gpio");
                return false;
            }
            IOLog("CB-BATT bringup mode=%u stage=2b-gpio result=passed\n", mode_);
            stage_ = 2U;
            return true;
        }
        if (stage_ == 2U) {
            IOLog("CB-BATT bringup mode=%u stage=2c-qup begin\n", mode_);
            if (!gauge_->beginQup()) {
                fail("2c-qup");
                return false;
            }
            IOLog("CB-BATT bringup mode=%u stage=2c-qup result=passed\n", mode_);
            if (mode_ == 2U) {
                complete("2-gcc-gpio-qup");
                return false;
            }
            stage_ = 3U;
            return true;
        }
        if (stage_ == 3U) {
            IOLog("CB-BATT bringup mode=%u stage=3-bq-type begin\n", mode_);
            if (!gauge_->probeType()) {
                fail("3-bq-type");
                return false;
            }
            if (mode_ == 3U) {
                complete("3-bq-type");
                return false;
            }
            stage_ = 4U;
            return true;
        }
        if (stage_ == 4U) {
            IOLog("CB-BATT bringup mode=%u stage=4-bq-values begin\n", mode_);
            if (!gauge_->readValues()) {
                fail("4-bq-values");
                return false;
            }
            if (mode_ == 4U) {
                complete("4-bq-values");
                return false;
            }
            stage_ = 5U;
            return true;
        }
        if (stage_ == 5U) {
            IOLog("CB-BATT bringup mode=5 stage=5-smb2-snapshot begin\n");
            if (!pmic_->probeChargerRead(5U)) {
                fail("5-smb2-snapshot");
                return false;
            }
            if (!pmic_->readChargerState(&charger_)) {
                fail("5-smb2-snapshot");
                return false;
            }
            if (!gauge_->snapshot.valid || !pmic_->chargerReadAvailable()) {
                fail("5-snapshot-invalid");
                return false;
            }
            IOLog("CB-BATT bringup mode=5 stage=5-snapshot result=passed "
                  "soc=%u mv=%u chgr=%u\n",
                  gauge_->snapshot.soc, gauge_->snapshot.voltageMv,
                  charger_.chargeState);
            stage_ = 6U;
            return true;
        }
        if (stage_ == 6U) {
            IOLog("CB-BATT bringup mode=5 stage=6-publish begin\n");
            GaugeReader *owned = gauge_;
            gauge_ = nullptr;
            const GaugeSnapshot snapshot = owned->snapshot;
            if (!startBatteryService(pmic_, owned, charger_, snapshot)) {
                failed_ = true;
                done_ = true;
                IOLog("CB-BATT bringup mode=5 stage=6-publish result=failed\n");
                return false;
            }
            done_ = true;
            failed_ = false;
            IOLog("CB-BATT bringup mode=5 stage=6-publish result=passed\n");
            return false;
        }
        fail("internal-state");
        return false;
    }

    void release()
    {
        releaseGauge();
        pmic_ = nullptr;
        mode_ = 0U;
        stage_ = 0U;
        done_ = true;
        failed_ = false;
        consoleReady_ = false;
        consoleFallback_ = false;
        consoleWaitTicks_ = 0U;
    }
};

// Keep battery bring-up state out of NativeCheeseburgerInput and PmicButtons.
// Those classes are prelinked OSMetaClass objects; preserving their exact
// layouts keeps the proven early touch/key path unchanged when battery=0.
BatteryBringup *gBatteryBringup = nullptr;
IOTimerEventSource *gBatteryTimer = nullptr;

void batteryBringupTimerFired(OSObject *, IOTimerEventSource *source)
{
    if (gBatteryBringup == nullptr || source == nullptr) return;
    if (gBatteryBringup->tick()) source->setTimeoutMS(kBatteryStageGapMs);
}

bool startBatteryBringup(OSObject *owner, PmicButtons *pmic, uint32_t mode,
                         IOWorkLoop *workLoop)
{
    if (mode == 0U) return true;
    if (gBatteryBringup != nullptr || gBatteryTimer != nullptr || owner == nullptr ||
        pmic == nullptr || workLoop == nullptr) {
        IOLog("CB-BATT bringup unavailable mode=%u\n", mode);
        return false;
    }
    gBatteryBringup = new BatteryBringup;
    if (gBatteryBringup == nullptr) {
        IOLog("CB-BATT bringup allocation failed mode=%u\n", mode);
        return false;
    }
    gBatteryBringup->configure(pmic, mode);
    gBatteryTimer = IOTimerEventSource::timerEventSource(owner, batteryBringupTimerFired);
    if (gBatteryTimer == nullptr ||
        workLoop->addEventSource(gBatteryTimer) != kIOReturnSuccess) {
        if (gBatteryTimer != nullptr) {
            gBatteryTimer->release();
            gBatteryTimer = nullptr;
        }
        gBatteryBringup->release();
        delete gBatteryBringup;
        gBatteryBringup = nullptr;
        IOLog("CB-BATT bringup timer unavailable mode=%u\n", mode);
        return false;
    }
    gBatteryTimer->setTimeoutMS(kBatteryBringupDelayMs);
    return true;
}

void stopBatteryBringup(IOWorkLoop *workLoop)
{
    if (gBatteryTimer != nullptr) {
        gBatteryTimer->cancelTimeout();
        if (workLoop != nullptr) workLoop->removeEventSource(gBatteryTimer);
        gBatteryTimer->release();
        gBatteryTimer = nullptr;
    }
    if (gBatteryBringup != nullptr) {
        gBatteryBringup->release();
        delete gBatteryBringup;
        gBatteryBringup = nullptr;
    }
}

