// SPDX-License-Identifier: BSD-2-Clause-Patent
// Generic MSM8998 QUP v2 I2C FIFO transport.  Board-specific pin/GCC
// configuration is supplied by the touch and battery owners.
#pragma once

#include "CheeseburgerInputCore.h"
#include "CheeseburgerMmio.h"
#include <IOKit/IOLib.h>
#include <string.h>

namespace {

using namespace cheeseburger_input;

constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint32_t kQupBytes = 0x600U;
constexpr uint32_t kGccBranchClockOff = 1U << 31;
constexpr uint32_t kSpinLoops = 200;
constexpr uint32_t kTransferLoops = 5000;

constexpr uint32_t kQupConfig = 0x000;
constexpr uint32_t kQupState = 0x004;
constexpr uint32_t kQupIoMode = 0x008;
constexpr uint32_t kQupSwReset = 0x00c;
constexpr uint32_t kQupOperational = 0x018;
constexpr uint32_t kQupErrorFlags = 0x01c;
constexpr uint32_t kQupOperationalMask = 0x028;
constexpr uint32_t kQupHwVersion = 0x030;
constexpr uint32_t kQupMxOutputCnt = 0x100;
constexpr uint32_t kQupOutFifo = 0x110;
constexpr uint32_t kQupMxWriteCnt = 0x150;
constexpr uint32_t kQupMxInputCnt = 0x200;
constexpr uint32_t kQupMxReadCnt = 0x208;
constexpr uint32_t kQupInFifo = 0x218;
constexpr uint32_t kQupI2cClk = 0x400;
constexpr uint32_t kQupI2cStatus = 0x404;
constexpr uint32_t kQupI2cMasterGen = 0x408;

constexpr uint32_t kQupStateReset = 0;
constexpr uint32_t kQupStateRun = 1;
constexpr uint32_t kQupStatePause = 3;
constexpr uint32_t kQupStateValid = 1U << 2;
constexpr uint32_t kQupI2cMaster = 1U << 4;
constexpr uint32_t kQupOutService = 1U << 8;
constexpr uint32_t kQupInService = 1U << 9;
constexpr uint32_t kQupMxOutputDone = 1U << 10;
constexpr uint32_t kQupMxInputDone = 1U << 11;
constexpr uint32_t kQupNoInput = 1U << 7;
constexpr uint32_t kQuPConfigI2c = (2U << 8) | 7U;
constexpr uint32_t kQupOperationalReset = 0x00000ff0U;
constexpr uint32_t kQupStatusReset = 0x00fffffcU;
constexpr uint32_t kQupErrorReset = 0x0000007cU;
constexpr uint32_t kQupRepack = (1U << 14) | (1U << 15);
constexpr uint32_t kQupInputBlockMode = 1U << 12;
constexpr uint32_t kQupInBlockReadReq = 1U << 13;
constexpr uint32_t kQupConfigDuringRun = 1U << 31;
constexpr uint32_t kQupBusErrorMask = 0x038000fcU;
constexpr uint32_t kQupBusActive = 1U << 8;
constexpr uint32_t kQupCoreErrorMask = 0x0000007cU;
constexpr uint32_t kQupNack = 1U << 3;

struct QupBusConfig {
    uint64_t qupBase;
    uint32_t qupBytes;
    uint64_t pinsBase;
    uint32_t pinsBytes;
    uint32_t pinBaseGpio;
    uint8_t pinData;
    uint8_t pinClock;
    bool strictClock;
    uint32_t gccAhbEnable;
    uint32_t gccAhbHalt;
    uint32_t gccAhbMask;
    uint32_t gccQupEnable;
    uint32_t gccQupCmd;
    uint32_t gccQupCfg;
};

static_assert(sizeof(QupBusConfig) == 64U,
              "strictClock must occupy the existing QupBusConfig padding");

static uint32_t popcount32(uint32_t value)
{
    return static_cast<uint32_t>(__builtin_popcount(value));
}

static uint32_t qupBlockBytes(uint32_t code)
{
    static const uint32_t kSizes[3] = {4U, 16U, 32U};
    return (code & 3U) < 3U ? kSizes[code & 3U] : 0U;
}

// Qualcomm QUP v2 I2C FIFO engine at 0x0c179000.  Register sequences follow
// the mainline i2c-qup driver; no DMA or controller IRQ is attached.
class QupI2CBus {
public:
    QupBusConfig config_ = {};

    QupI2CBus() = default;
    explicit QupI2CBus(const QupBusConfig &config) : config_(config) {}
    IOMemoryMap *qupMap_ = nullptr;
    IOMemoryMap *gccMap_ = nullptr;
    IOMemoryMap *pinsMap_ = nullptr;
    uintptr_t qup_ = 0;
    uintptr_t gcc_ = 0;
    uintptr_t pins_ = 0;
    uint32_t inFifo_ = 8;
    uint32_t outFifo_ = 8;
    uint32_t inBlock_ = 8;
    uint32_t outBlock_ = 8;
    // QUP v2 clock divider for 400 kHz.  The source clock is either the
    // 19.2 MHz XO or GPLL0_OUT_MAIN/12 (50 MHz).  The MSM8998 downstream
    // and mainline QUP encodings both give 48 source periods at 400 kHz:
    // (3 << 8) | (((src / 400000) / 2) - 3) => 0x315 or 0x33b.
    uint32_t clkCtl100_ = 0x0000035dU;
    uint32_t clkCtl400_ = 0x00000315U;
    uint32_t clkCtl_ = 0x0000035dU;
    uint32_t qupClockHz_ = 19200000U;
    bool fastClock_ = false;
    uint32_t maxRead_ = 6;
    uint32_t maxWrite_ = 4;
    uint32_t rawGccAhb_ = 0;
    uint32_t rawGccQup_ = 0;
    uint32_t rawGccCmd_ = 0;
    uint32_t rawGccCfg_ = 0;
    uint32_t rawGccAhbHalt_ = 0;
    uint32_t readyGccAhb_ = 0;
    uint32_t readyGccQup_ = 0;
    uint32_t readyGccCmd_ = 0;
    uint32_t readyGccCfg_ = 0;
    uint32_t readyGccAhbHalt_ = 0;
    uint32_t rawQupState_ = 0;
    uint32_t rawQupConfig_ = 0;
    uint32_t rawQupIoMode_ = 0;
    uint32_t rawQupClkCtl_ = 0;
    uint32_t hwVersion_ = 0;
    uint32_t lastStatus_ = 0;
    uint32_t lastError_ = 0;
    uint32_t lastPhase_ = 0;
    uint32_t transactions_ = 0;
    bool clockTouched_ = false;

    const char *busTag() const
    {
        return config_.strictClock ? "gauge" : "touch";
    }

    void configure(const QupBusConfig &config)
    {
        release();
        config_ = config;
    }

    bool mapAll()
    {
        if (qupMap_ == nullptr) qupMap_ = mapPhysical(config_.qupBase, config_.qupBytes);
        if (gccMap_ == nullptr) gccMap_ = mapPhysical(kGccBase, kGccBytes);
        if (pinsMap_ == nullptr) pinsMap_ = mapPhysical(config_.pinsBase, config_.pinsBytes);
        if (qupMap_ == nullptr || gccMap_ == nullptr || pinsMap_ == nullptr) return false;
        qup_ = static_cast<uintptr_t>(qupMap_->getVirtualAddress());
        gcc_ = static_cast<uintptr_t>(gccMap_->getVirtualAddress());
        pins_ = static_cast<uintptr_t>(pinsMap_->getVirtualAddress());
        return qup_ != 0 && gcc_ != 0 && pins_ != 0;
    }

    void release()
    {
        if (qupMap_) { qupMap_->release(); qupMap_ = nullptr; }
        if (gccMap_) { gccMap_->release(); gccMap_ = nullptr; }
        if (pinsMap_) { pinsMap_->release(); pinsMap_ = nullptr; }
        qup_ = gcc_ = pins_ = 0;
    }

    uint32_t qupRead(uint32_t offset) const
    {
        return readMmio(qup_, offset);
    }

    void qupWrite(uint32_t offset, uint32_t value) const
    {
        writeMmio(qup_, offset, value);
    }

    uint32_t pinCtl(uint32_t gpio) const
    {
        return readMmio(pins_, (gpio - config_.pinBaseGpio) * 0x1000U);
    }

    uint32_t pinIo(uint32_t gpio) const
    {
        return readMmio(pins_, (gpio - config_.pinBaseGpio) * 0x1000U + 4U);
    }

    bool pinInputHigh(uint32_t gpio) const { return (pinIo(gpio) & 1U) != 0U; }
    bool pinOutputHigh(uint32_t gpio) const { return (pinIo(gpio) & 2U) != 0U; }
    bool pinIsGpioOutput(uint32_t gpio) const
    {
        const uint32_t ctl = pinCtl(gpio);
        return ((ctl & 0x3cU) == 0U) && ((ctl & (1U << 9)) != 0U);
    }
    bool linesHigh() const
    {
        return ((pinCtl(87) & 0x3cU) == (3U << 2)) &&
               ((pinCtl(88) & 0x3cU) == (3U << 2)) &&
               pinInputHigh(87) && pinInputHigh(88) && pinInputHigh(89);
    }

    void pinWrite(uint32_t gpio, uint32_t offset, uint32_t value) const
    {
        writeMmio(pins_, (gpio - config_.pinBaseGpio) * 0x1000U + offset, value);
    }

    bool pinMuxI2c(uint32_t gpio)
    {
        const uint32_t ctl = pinCtl(gpio);
        const uint32_t next = (ctl & ~0x3cU) | (3U << 2);
        if (next != ctl) pinWrite(gpio, 0, next);
        return true;
    }

    bool resetTouchLine()
    {
        // GPIO89 is the active-low touch reset.  Preserve the pull-up and
        // 8 mA drive from the board's active pin state, but take the line as
        // an output and explicitly establish low then release high.  The
        // board keeps this push-pull high while the controller runs.
        IOLog("CB-IN touch reset pre cfg=%x/%x/%x io=%x/%x/%x ctl89=%x\n",
              pinCtl(87), pinCtl(88), pinCtl(89), pinIo(87), pinIo(88), pinIo(89),
              pinCtl(89));
        const uint32_t ctl = pinCtl(89);
        const uint32_t next = (ctl & ~0x3ffU) | 0x3U | (3U << 6) | (1U << 9);
        const uint32_t oldIo = pinIo(89);
        pinWrite(89, 4, oldIo & ~2U); // preload output latch low before enabling drive
        pinWrite(89, 0, next);
        IOSleep(8);
        IOLog("CB-IN touch reset low cfg=%x io=%x/%x/%x\n", pinCtl(89), pinIo(87), pinIo(88), pinIo(89));
        pinWrite(89, 4, (oldIo | 2U));
        IOSleep(65);
        IOLog("CB-IN touch reset high cfg=%x io=%x/%x/%x gpio=%d out=%d in=%d\n",
              pinCtl(89), pinIo(87), pinIo(88), pinIo(89), pinIsGpioOutput(89) ? 1 : 0,
              pinOutputHigh(89) ? 1 : 0, pinInputHigh(89) ? 1 : 0);
        __asm__ volatile("dsb sy" ::: "memory");
        return pinIsGpioOutput(89) && pinOutputHigh(89) && pinInputHigh(89);
    }

    bool pollState(uint32_t wanted, uint32_t mask, uint32_t loops)
    {
        for (uint32_t i = 0; i < loops; ++i) {
            const uint32_t state = qupRead(kQupState);
            if ((state & kQupStateValid) && ((state & mask) == wanted)) return true;
            IODelay(1);
        }
        return false;
    }

    bool changeState(uint32_t state)
    {
        if (!pollState(0, 0, kSpinLoops)) { lastError_ = 0x201; return false; }
        qupWrite(kQupState, state);
        if (!pollState(state, 3U, kSpinLoops)) { lastError_ = 0x202U | state; return false; }
        return true;
    }

    void clearErrors()
    {
        const uint32_t qerr = qupRead(kQupErrorFlags) & kQupCoreErrorMask;
        if (qerr) qupWrite(kQupErrorFlags, qerr);
        const uint32_t berr = qupRead(kQupI2cStatus) & kQupBusErrorMask;
        if (berr) qupWrite(kQupI2cStatus, berr);
    }

    bool resetCore(bool inputBlockMode = false)
    {
        lastPhase_ = 0x101;
        qupWrite(kQupSwReset, 1U);
        if (!pollState(0, 3U, kSpinLoops)) { lastError_ = 0x101; return false; }
        lastPhase_ = 0x102;
        qupWrite(kQupConfig, kQuPConfigI2c);
        qupWrite(kQupI2cMasterGen, 1U);
        if (!pollState(kQupI2cMaster, kQupI2cMaster, kSpinLoops)) {
            lastError_ = 0x102;
            return false;
        }
        // SW_RESET does not clear all stale mini-core error/status bits left
        // by firmware.  These are the write-one-to-clear values used by the
        // QUP v2 PIO driver before every first sub-transfer.
        qupWrite(kQupMxInputCnt, 0U);
        qupWrite(kQupMxOutputCnt, 0U);
        qupWrite(kQupMxWriteCnt, 0U);
        qupWrite(kQupMxReadCnt, 0U);
        const uint32_t ioMode = kQupRepack | (inputBlockMode ? kQupInputBlockMode : 0U);
        qupWrite(kQupIoMode, ioMode);
        qupWrite(kQupOperationalMask, 0U);
        qupWrite(kQupErrorFlags, kQupErrorReset);
        qupWrite(kQupI2cStatus, kQupStatusReset);
        qupWrite(kQupOperational, kQupOperationalReset);
        return true;
    }

    // The touch bus is already proven with the original status test.  Keep it
    // byte-for-byte compatible so battery bring-up cannot regress touch or
    // early boot.  BLSP2/gauge only uses the stricter branch2 clock-off test.
    bool waitClockReady()
    {
        const bool gauge = config_.strictClock;
        bool ahbReady = false;
        bool qupReady = false;
        for (uint32_t i = 0; i < 200U; ++i) {
            const uint32_t ahbEnable = readMmio(gcc_, config_.gccAhbEnable);
            const uint32_t ahbHalt = readMmio(gcc_, config_.gccAhbHalt);
            const uint32_t qupCbcr = readMmio(gcc_, config_.gccQupEnable);
            if (gauge) {
                ahbReady = (ahbEnable & config_.gccAhbMask) != 0U &&
                           (ahbHalt & kGccBranchClockOff) == 0U;
                qupReady = (qupCbcr & 1U) != 0U &&
                           (qupCbcr & kGccBranchClockOff) == 0U;
            } else {
                ahbReady = (ahbHalt & 1U) == 0U;
                qupReady = ((qupCbcr & (1U << 31)) == 0U) ||
                           (((qupCbcr >> 28) & 7U) == 2U);
            }
            if (ahbReady && qupReady) {
                readyGccAhb_ = ahbEnable;
                readyGccQup_ = qupCbcr;
                readyGccAhbHalt_ = ahbHalt;
                return true;
            }
            IODelay(1);
        }
        readyGccAhb_ = readMmio(gcc_, config_.gccAhbEnable);
        readyGccQup_ = readMmio(gcc_, config_.gccQupEnable);
        readyGccAhbHalt_ = readMmio(gcc_, config_.gccAhbHalt);
        return false;
    }

    bool beginGcc()
    {
        if (!mapAll()) { lastError_ = 0x201; lastPhase_ = 0x100; return false; }

        rawGccAhb_ = readMmio(gcc_, config_.gccAhbEnable);
        rawGccQup_ = readMmio(gcc_, config_.gccQupEnable);
        rawGccCmd_ = readMmio(gcc_, config_.gccQupCmd);
        rawGccCfg_ = readMmio(gcc_, config_.gccQupCfg);
        rawGccAhbHalt_ = readMmio(gcc_, config_.gccAhbHalt);
        IOLog("CB-QUP stage=gcc-read tag=%s ahb_en=%08x ahb_halt=%08x qup_cbcr=%08x cmd=%08x cfg=%08x\n",
              busTag(), rawGccAhb_, rawGccAhbHalt_, rawGccQup_, rawGccCmd_, rawGccCfg_);
        clockTouched_ = false;
        if ((rawGccAhb_ & config_.gccAhbMask) == 0U) {
            writeMmio(gcc_, config_.gccAhbEnable, rawGccAhb_ | config_.gccAhbMask);
            clockTouched_ = true;
        }
        if ((rawGccQup_ & 1U) == 0U) {
            writeMmio(gcc_, config_.gccQupEnable, rawGccQup_ | 1U);
            clockTouched_ = true;
        }
        IOLog("CB-QUP stage=clock-wait tag=%s touched=%u\n", busTag(), clockTouched_ ? 1U : 0U);
        if (!waitClockReady()) {
            lastError_ = 0x204;
            lastPhase_ = 0x104;
            IOLog("CB-QUP stage=clock-fail tag=%s ahb_en=%08x ahb_halt=%08x qup_cbcr=%08x err=%x\n",
                  busTag(), readyGccAhb_, readyGccAhbHalt_, readyGccQup_, lastError_);
            return false;
        }
        readyGccCmd_ = readMmio(gcc_, config_.gccQupCmd);
        readyGccCfg_ = readMmio(gcc_, config_.gccQupCfg);
        IOLog("CB-QUP stage=gcc-ok tag=%s ahb_en=%08x ahb_halt=%08x qup_cbcr=%08x cmd=%08x cfg=%08x\n",
              busTag(), readyGccAhb_, readyGccAhbHalt_, readyGccQup_, readyGccCmd_, readyGccCfg_);
        return true;
    }

    bool beginPins()
    {
        if ((readyGccAhb_ & config_.gccAhbMask) == 0U) {
            lastError_ = 0x202U;
            lastPhase_ = 0x107U;
            return false;
        }
        const uint32_t beforeData = pinCtl(config_.pinData);
        const uint32_t beforeClock = pinCtl(config_.pinClock);
        const uint32_t ioData = pinIo(config_.pinData);
        const uint32_t ioClock = pinIo(config_.pinClock);
        IOLog("CB-QUP stage=gpio-read tag=%s pin=%u ctl=%08x io=%08x pin=%u ctl=%08x io=%08x\n",
              busTag(), config_.pinData, beforeData, ioData,
              config_.pinClock, beforeClock, ioClock);
        if (((beforeData >> 2) & 0xfU) != 3U) pinMuxI2c(config_.pinData);
        if (((beforeClock >> 2) & 0xfU) != 3U) pinMuxI2c(config_.pinClock);
        __asm__ volatile("dsb sy" ::: "memory");
        const uint32_t afterData = pinCtl(config_.pinData);
        const uint32_t afterClock = pinCtl(config_.pinClock);
        const bool dataMux = ((afterData >> 2) & 0xfU) == 3U;
        const bool clockMux = ((afterClock >> 2) & 0xfU) == 3U;
        IOLog("CB-QUP stage=gpio-ready tag=%s pin=%u ctl=%08x pin=%u ctl=%08x mux=%d/%d\n",
              busTag(), config_.pinData, afterData, config_.pinClock, afterClock,
              dataMux ? 1 : 0, clockMux ? 1 : 0);
        if (!dataMux || !clockMux) {
            lastError_ = 0x208U;
            lastPhase_ = 0x108U;
            return false;
        }
        return true;
    }

    bool beginQup()
    {
        if ((readyGccAhb_ & config_.gccAhbMask) == 0U ||
            ((pinCtl(config_.pinData) >> 2) & 0xfU) != 3U ||
            ((pinCtl(config_.pinClock) >> 2) & 0xfU) != 3U) {
            lastError_ = 0x202U;
            lastPhase_ = 0x109U;
            return false;
        }
        IOLog("CB-QUP stage=first-read tag=%s base=%llx\n",
              busTag(), static_cast<unsigned long long>(config_.qupBase));
        rawQupState_ = qupRead(kQupState);
        rawQupConfig_ = qupRead(kQupConfig);
        rawQupIoMode_ = qupRead(kQupIoMode);
        rawQupClkCtl_ = qupRead(kQupI2cClk);
        hwVersion_ = qupRead(kQupHwVersion);
        IOLog("CB-QUP stage=qup-read tag=%s state=%08x config=%08x io=%08x clk=%08x hw=%08x\n",
              busTag(), rawQupState_, rawQupConfig_, rawQupIoMode_,
              rawQupClkCtl_, hwVersion_);

        outBlock_ = qupBlockBytes(rawQupIoMode_ & 3U);
        inBlock_ = qupBlockBytes((rawQupIoMode_ >> 5) & 3U);
        if (outBlock_ == 0U || inBlock_ == 0U) {
            lastError_ = 0x205;
            lastPhase_ = 0x105;
            return false;
        }
        outFifo_ = outBlock_ * (2U << ((rawQupIoMode_ >> 2) & 7U));
        inFifo_ = inBlock_ * (2U << ((rawQupIoMode_ >> 7) & 7U));
        if (outFifo_ < 8U || outFifo_ > 1024U || inFifo_ < 8U || inFifo_ > 1024U) {
            lastError_ = 0x206;
            lastPhase_ = 0x106;
            return false;
        }
        maxRead_ = (inFifo_ > 2U) ? (inFifo_ - 2U) : 1U;
        maxWrite_ = (outFifo_ > 4U) ? (outFifo_ - 4U) : 1U;
        if (maxWrite_ > 32U) maxWrite_ = 32U;

        // RCG CMD is 0x26020 and CFG is 0x26024 for BLSP2 QUP1 I2C.
        // CFG[10:8] selects the parent and CFG[4:0]+1 its divider.  Only the
        // muxed frequencies in the MSM8998 table are accepted: XO 19.2 MHz or
        // GPLL0_OUT_MAIN/12 = 50 MHz.
        const uint32_t src = (readyGccCfg_ >> 8) & 7U;
        const uint32_t div = (readyGccCfg_ & 0x1fU) + 1U;
        const uint32_t parentHz = src == 0U ? 19200000U : src == 1U ? 600000000U : 0U;
        qupClockHz_ = parentHz ? parentHz / div : 0U;
        if (qupClockHz_ < 4000000U || qupClockHz_ > 50000000U ||
            qupClockHz_ / 100000U < 8U) {
            lastError_ = 0x203;
            lastPhase_ = 0x103;
            return false;
        }
        clkCtl100_ = (3U << 8) | (((qupClockHz_ / 100000U) / 2U) - 3U);
        clkCtl400_ = (3U << 8) | (((qupClockHz_ / 400000U) / 2U) - 3U);
        clkCtl_ = clkCtl100_;
        fastClock_ = false;
        IOLog("CB-QUP stage=clock-plan tag=%s src=%u div=%u clk=%u cmd=%08x cfg=%08x\n",
              busTag(), src, div, qupClockHz_, readyGccCmd_, readyGccCfg_);
        IOLog("CB-QUP stage=reset-begin tag=%s\n", busTag());
        const bool resetOk = resetCore(false);
        IOLog("CB-QUP stage=reset-done tag=%s result=%d err=%x phase=%x\n",
              busTag(), resetOk ? 1 : 0, lastError_, lastPhase_);
        return resetOk;
    }

    bool init()
    {
        // Preserve the original touch bring-up path exactly.  Battery modes use
        // the separately staged beginGcc/beginPins/beginQup path above.
        if (!mapAll()) { lastError_ = 0x201; return false; }

        rawGccAhb_ = readMmio(gcc_, config_.gccAhbEnable);
        rawGccQup_ = readMmio(gcc_, config_.gccQupEnable);
        rawGccCmd_ = readMmio(gcc_, config_.gccQupCmd);
        rawGccCfg_ = readMmio(gcc_, config_.gccQupCfg);
        rawGccAhbHalt_ = readMmio(gcc_, config_.gccAhbHalt);
        clockTouched_ = false;
        if ((rawGccAhb_ & config_.gccAhbMask) == 0U) {
            writeMmio(gcc_, config_.gccAhbEnable, rawGccAhb_ | config_.gccAhbMask);
            clockTouched_ = true;
        }
        if ((rawGccQup_ & 1U) == 0U) {
            writeMmio(gcc_, config_.gccQupEnable, rawGccQup_ | 1U);
            clockTouched_ = true;
        }
        if (!waitClockReady()) {
            lastError_ = 0x204;
            lastPhase_ = 0x104;
            return false;
        }
        readyGccAhb_ = readMmio(gcc_, config_.gccAhbEnable);
        readyGccQup_ = readMmio(gcc_, config_.gccQupEnable);
        readyGccCmd_ = readMmio(gcc_, config_.gccQupCmd);
        readyGccCfg_ = readMmio(gcc_, config_.gccQupCfg);

        const uint32_t pinData = pinCtl(config_.pinData);
        const uint32_t pinClock = pinCtl(config_.pinClock);
        if (((pinData >> 2) & 0xfU) != 3U) pinMuxI2c(config_.pinData);
        if (((pinClock >> 2) & 0xfU) != 3U) pinMuxI2c(config_.pinClock);

        rawQupState_ = qupRead(kQupState);
        rawQupConfig_ = qupRead(kQupConfig);
        rawQupIoMode_ = qupRead(kQupIoMode);
        rawQupClkCtl_ = qupRead(kQupI2cClk);
        hwVersion_ = qupRead(kQupHwVersion);

        outBlock_ = qupBlockBytes(rawQupIoMode_ & 3U);
        inBlock_ = qupBlockBytes((rawQupIoMode_ >> 5) & 3U);
        if (outBlock_ == 0U || inBlock_ == 0U) {
            lastError_ = 0x205;
            lastPhase_ = 0x105;
            return false;
        }
        outFifo_ = outBlock_ * (2U << ((rawQupIoMode_ >> 2) & 7U));
        inFifo_ = inBlock_ * (2U << ((rawQupIoMode_ >> 7) & 7U));
        if (outFifo_ < 8U || outFifo_ > 1024U || inFifo_ < 8U || inFifo_ > 1024U) {
            lastError_ = 0x206;
            lastPhase_ = 0x106;
            return false;
        }
        maxRead_ = (inFifo_ > 2U) ? (inFifo_ - 2U) : 1U;
        maxWrite_ = (outFifo_ > 4U) ? (outFifo_ - 4U) : 1U;
        if (maxWrite_ > 32U) maxWrite_ = 32U;

        // RCG CMD is 0x21020 and CFG is 0x21024.  CFG[10:8] selects the
        // parent and CFG[4:0]+1 is its divider.  Only the muxed frequencies
        // in the MSM8998 QUP5 table are accepted: XO 19.2 MHz (SRC_SEL=0,
        // DIV=1) or GPLL0_OUT_MAIN/12 = 50 MHz (SRC_SEL=1, DIV=12).
        // The GPLL0 parent itself is 600 MHz; the RCG divider produces 50 MHz.
        const uint32_t src = (readyGccCfg_ >> 8) & 7U;
        const uint32_t div = (readyGccCfg_ & 0x1fU) + 1U;
        const uint32_t parentHz = src == 0U ? 19200000U : src == 1U ? 600000000U : 0U;
        qupClockHz_ = parentHz ? parentHz / div : 0U;
        if (qupClockHz_ < 4000000U || qupClockHz_ > 50000000U ||
            qupClockHz_ / 100000U < 8U) {
            lastError_ = 0x203;
            lastPhase_ = 0x103;
            return false;
        }
        clkCtl100_ = (3U << 8) | (((qupClockHz_ / 100000U) / 2U) - 3U);
        clkCtl400_ = (3U << 8) | (((qupClockHz_ / 400000U) / 2U) - 3U);
        clkCtl_ = clkCtl100_;
        fastClock_ = false;
        return resetCore(false);
    }

    bool waitBusIdle(uint32_t loops)
    {
        for (uint32_t i = 0; i < loops; ++i) {
            const uint32_t status = qupRead(kQupI2cStatus);
            if ((status & kQupBusActive) == 0U) { lastStatus_ = status; return true; }
            const uint32_t berr = status & kQupBusErrorMask;
            if (berr) {
                lastStatus_ = status;
                lastError_ = 0x400U | berr;
                clearErrors();
                return false;
            }
            IODelay(1);
        }
        lastError_ = 0x407;
        return false;
    }

    bool waitFor(uint32_t wanted, uint32_t loops)
    {
        for (uint32_t i = 0; i < loops; ++i) {
            const uint32_t op = qupRead(kQupOperational);
            if (op & kQupOutService) qupWrite(kQupOperational, kQupOutService);
            if (op & kQupInService) qupWrite(kQupOperational, kQupInService);
            const uint32_t status = qupRead(kQupI2cStatus);
            const uint32_t qerr = qupRead(kQupErrorFlags) & kQupCoreErrorMask;
            const uint32_t berr = status & kQupBusErrorMask;
            if (qerr || berr) {
                lastStatus_ = status;
                lastError_ = qerr ? (0x300U | qerr) : (0x400U | berr);
                clearErrors();
                return false;
            }
            if (op & wanted) {
                lastStatus_ = status;
                if (status & kQupNack) { lastError_ = 0x405; clearErrors(); return false; }
                return true;
            }
            IODelay(1);
        }
        lastError_ = 0x406;
        return false;
    }

    bool submitWords(const uint8_t *bytes, size_t length)
    {
        uint32_t words[32];
        const size_t count = packQuPWords(bytes, length, words);
        if (count > 32U) return false;
        for (size_t i = 0; i < count; ++i) qupWrite(kQupOutFifo, words[i]);
        return true;
    }

    bool writeTransaction(uint8_t address7, const uint8_t *data, uint8_t length)
    {
        ++transactions_;
        lastPhase_ = 0x200;
        if (length == 0U || length > maxWrite_) { lastError_ = 0x207; return false; }
        if (!resetCore(false)) return false;
        qupWrite(kQupMxWriteCnt, 0U);
        qupWrite(kQupMxReadCnt, 0U);

        QuPTransferPlan plan;
        planQuPTransfer(false, static_cast<uint8_t>(address7 << 1), length, &plan);
        uint8_t bytes[4 + 32];
        if (length > 32U) return false;
        memcpy(bytes, plan.tags, 4U);
        memcpy(bytes + 4U, data, length);

        qupWrite(kQupMxWriteCnt, plan.tx_length);
        qupWrite(kQupConfig, kQuPConfigI2c | kQupNoInput);
        lastPhase_ = 0x204;
        if (!changeState(kQupStateRun)) return false;
        qupWrite(kQupI2cClk, clkCtl_);
        lastPhase_ = 0x205;
        if (!changeState(kQupStatePause)) return false;
        lastPhase_ = 0x206;
        if (!submitWords(bytes, static_cast<size_t>(plan.tx_length))) return false;
        lastPhase_ = 0x207;
        if (!changeState(kQupStateRun)) return false;
        lastPhase_ = 0x208;
        bool ok = waitFor(kQupMxOutputDone, kTransferLoops);
        if (ok) {
            lastPhase_ = 0x209;
            ok = waitBusIdle(kTransferLoops);
        }
        qupWrite(kQupState, kQupStateReset);
        return ok;
    }

    bool readRegister(uint8_t address7, uint8_t subaddress, uint8_t *data, uint8_t length)
    {
        ++transactions_;
        lastPhase_ = 0x300;
        if (length == 0U) { lastError_ = 0x307; return false; }
        const bool block = length > maxRead_;
        if (!resetCore(block)) return false;
        qupWrite(kQupMxWriteCnt, 0U);
        qupWrite(kQupMxReadCnt, 0U);
        qupWrite(kQupMxInputCnt, 0U);
        qupWrite(kQupMxOutputCnt, 0U);

        // Message 1: write the RMI4 register address without STOP (repeated
        // START follows).
        uint8_t first[5] = {
            kQuPStart, static_cast<uint8_t>(address7 << 1), kQuPDataWrite, 1U, subaddress
        };
        qupWrite(kQupMxWriteCnt, 5U);
        qupWrite(kQupConfig, kQuPConfigI2c | kQupNoInput);
        lastPhase_ = 0x304;
        if (!changeState(kQupStateRun)) return false;
        qupWrite(kQupI2cClk, clkCtl_);
        lastPhase_ = 0x305;
        if (!changeState(kQupStatePause)) return false;
        lastPhase_ = 0x306;
        if (!submitWords(first, sizeof(first))) return false;
        lastPhase_ = 0x307;
        if (!changeState(kQupStateRun)) return false;
        lastPhase_ = 0x308;
        if (!waitFor(kQupMxOutputDone, kTransferLoops)) return false;
        lastPhase_ = 0x309;
        if (!changeState(kQupStatePause)) return false;

        QuPTransferPlan plan;
        planQuPTransfer(true, static_cast<uint8_t>((static_cast<unsigned>(address7) << 1) | 1U), length, &plan);
        qupWrite(kQupMxWriteCnt, kQupConfigDuringRun | plan.tx_length);
        if (block) {
            qupWrite(kQupMxInputCnt, kQupConfigDuringRun | (2U + static_cast<uint32_t>(length)));
            qupWrite(kQupMxReadCnt, 0U);
        } else {
            qupWrite(kQupMxReadCnt, kQupConfigDuringRun | plan.rx_length);
            qupWrite(kQupMxInputCnt, 0U);
        }
        qupWrite(kQupConfig, kQuPConfigI2c);
        lastPhase_ = 0x30a;
        if (!submitWords(plan.tags, plan.tags_length)) return false;
        lastPhase_ = 0x30b;
        if (!changeState(kQupStateRun)) return false;
        lastPhase_ = 0x30c;

        if (!block) {
            if (!waitFor(kQupMxInputDone, kTransferLoops)) return false;
            uint32_t words[6];
            lastPhase_ = 0x30d;
            if (!waitBusIdle(kTransferLoops)) { qupWrite(kQupState, kQupStateReset); return false; }
            const uint32_t expectedBytes = plan.rx_length;
            const uint32_t wordCount = (expectedBytes + 3U) / 4U;
            if (wordCount > 6U) { qupWrite(kQupState, kQupStateReset); return false; }
            for (uint32_t i = 0; i < wordCount; ++i) words[i] = qupRead(kQupInFifo);
            qupWrite(kQupState, kQupStateReset);
            uint8_t stream[24];
            for (uint32_t i = 0; i < wordCount; ++i) {
                stream[i * 4U + 0U] = static_cast<uint8_t>(words[i]);
                stream[i * 4U + 1U] = static_cast<uint8_t>(words[i] >> 8);
                stream[i * 4U + 2U] = static_cast<uint8_t>(words[i] >> 16);
                stream[i * 4U + 3U] = static_cast<uint8_t>(words[i] >> 24);
            }
            memcpy(data, stream + 2U, length);
            return true;
        }

        // Block input mode: QUP signals IN_BLOCK_READ_REQ for each inBlock_
        // byte FIFO slab.  The first two stream bytes are the read tags.
        const uint32_t wireTotal = 2U + static_cast<uint32_t>(length);
        uint32_t wireRead = 0U;
        uint32_t produced = 0U;
        bool done = false;
        for (uint32_t i = 0; i < kTransferLoops; ++i) {
            const uint32_t op = qupRead(kQupOperational);
            if (op & kQupOutService) qupWrite(kQupOperational, kQupOutService);
            const uint32_t status = qupRead(kQupI2cStatus);
            const uint32_t qerr = qupRead(kQupErrorFlags) & kQupCoreErrorMask;
            const uint32_t berr = status & kQupBusErrorMask;
            if (qerr || berr) {
                lastStatus_ = status;
                lastError_ = qerr ? (0x300U | qerr) : (0x400U | berr);
                clearErrors();
                qupWrite(kQupState, kQupStateReset);
                return false;
            }
            if ((op & kQupInService) != 0U) {
                const bool request = (op & kQupInBlockReadReq) != 0U;
                qupWrite(kQupOperational, kQupInService);
                if (request) {
                    const uint32_t left = wireTotal - wireRead;
                    uint32_t available = inBlock_;
                    if (available > left) available = left;
                    const uint32_t wordCount = (available + 3U) / 4U;
                    if (wordCount > 8U) { lastError_ = 0x308; qupWrite(kQupState, kQupStateReset); return false; }
                    uint8_t blockBytes[32];
                    for (uint32_t w = 0; w < wordCount; ++w) {
                        const uint32_t word = qupRead(kQupInFifo);
                        blockBytes[w * 4U + 0U] = static_cast<uint8_t>(word);
                        blockBytes[w * 4U + 1U] = static_cast<uint8_t>(word >> 8);
                        blockBytes[w * 4U + 2U] = static_cast<uint8_t>(word >> 16);
                        blockBytes[w * 4U + 3U] = static_cast<uint8_t>(word >> 24);
                    }
                    uint32_t skip = (wireRead == 0U) ? 2U : 0U;
                    for (uint32_t k = skip; k < available && produced < length; ++k)
                        data[produced++] = blockBytes[k];
                    wireRead += available;
                    if (produced == length) { done = true; break; }
                }
            }
            IODelay(1);
        }
        if (!done) {
            lastError_ = 0x406;
            qupWrite(kQupState, kQupStateReset);
            return false;
        }
        lastPhase_ = 0x30d;
        if (!waitBusIdle(kTransferLoops)) { qupWrite(kQupState, kQupStateReset); return false; }
        qupWrite(kQupState, kQupStateReset);
        return true;
    }
};

}  // namespace
