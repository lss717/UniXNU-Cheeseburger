// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// OnePlus 5 (cheeseburger) physical touchscreen and hardware-key input.
//
// The touch controller is a Synaptics S3320 on BLSP1 QUP5 I2C (0x0c179000,
// address 0x20).  Buttons are read without changing state through the
// MSM8998 SPMI PMIC arbiter v3: PM8998 PON at 0x0800, GPIO5 at 0xc400 and
// GPIO6 at 0xc500.  Hardware access is independent for touch and keys and
// both publish standard IOHIDDevice reports.  The implementation never writes
// touch firmware, PON configuration or any other PMIC register.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <sys/proc.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <string.h>

#include "OriginalHidDeviceABI.h"
#include "CheeseburgerInputCore.h"
#include "CheeseburgerPmicCore.h"

extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *identifier);
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_cheeseburger_input_static_init(void)
    __asm__("__GLOBAL__sub_I_NativeCheeseburgerInput.cpp");
extern "C" IOService *native_cheeseburger_input_allocate(void);

extern "C" {
volatile uint32_t cb_input_touch_stage;
volatile int32_t cb_input_touch_error;
volatile uint32_t cb_input_touch_reads;
volatile uint32_t cb_input_touch_reports;
volatile uint32_t cb_input_touch_report_ok;
volatile uint32_t cb_input_touch_report_fail;
volatile uint32_t cb_input_keys_stage;
volatile int32_t cb_input_keys_error;
volatile uint32_t cb_input_keys_reads;
volatile uint32_t cb_input_keys_reports;
volatile uint32_t cb_input_keys_report_ok;
volatile uint32_t cb_input_keys_report_fail;
volatile uint32_t cb_input_keys_raw;
volatile uint32_t cb_input_keys_mask;
volatile uint32_t cb_input_power_events;
volatile uint32_t cb_input_touch_power_recoveries;
}

namespace {

using namespace cheeseburger_input;

constexpr uint8_t kTouchI2CAddress = 0x20;
constexpr uint64_t kQupBase = 0x0c179000ULL;
constexpr uint32_t kQupBytes = 0x600U;
constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint64_t kTouchPinsBase = 0x03d57000ULL; // TLMM EAST GPIO87
constexpr uint32_t kTouchPinsBytes = 0x3000U;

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

constexpr uint32_t kGccBranchClockOff = 1U << 31;
constexpr uint32_t kGccBlsp1AhbEnable = 0x00052004;
constexpr uint32_t kGccBlsp1AhbHalt = 0x00017004;
constexpr uint32_t kGccQup5I2cEnable = 0x00021008;
constexpr uint32_t kGccQup5I2cCmd = 0x00021020;
constexpr uint32_t kGccQup5I2cCfg = 0x00021024;
constexpr uint32_t kGccBlsp1AhbMask = 1U << 17;

constexpr uint32_t kSpinLoops = 200;
constexpr uint32_t kTransferLoops = 5000;

// BLSP2 QUP1 carries the BQ27411 fuel gauge on TLMM GPIO55/56.  GCC keeps
// BLSP1 and BLSP2 AHB enable in the shared register at 0x52004 (different
// bits); BLSP2's halt and QUP1 I2C branch are separate.
constexpr uint64_t kGaugeQupBase = 0x0c1b5000ULL;
constexpr uint64_t kGaugePinsBase = 0x03537000ULL;  // TLMM WEST GPIO55
constexpr uint32_t kGaugePinsBytes = 0x3000U;
static_assert(kGaugePinsBase == 0x03400000ULL + 0x100000ULL + 55ULL * 0x1000ULL,
              "BQ27411 SDA must use TLMM WEST GPIO55");
static_assert(kGaugePinsBase + 0x1000ULL == 0x03538000ULL,
              "BQ27411 SCL must use TLMM WEST GPIO56");
static_assert(kTouchPinsBase == 0x03d57000ULL,
              "touch GPIO87/88 must remain on TLMM EAST");
constexpr uint32_t kGccBlsp2AhbEnable = 0x00052004U;
constexpr uint32_t kGccBlsp2AhbHalt = 0x00025004U;
constexpr uint32_t kGccBlsp2AhbMask = 1U << 15;
constexpr uint32_t kGccBlsp2Qup1I2cEnable = 0x00026008U;
constexpr uint32_t kGccBlsp2Qup1I2cCmd = 0x00026020U;
constexpr uint32_t kGccBlsp2Qup1I2cCfg = 0x00026024U;

struct QupBusConfig {
    uint64_t qupBase;
    uint32_t qupBytes;
    uint64_t pinsBase;
    uint32_t pinsBytes;
    uint32_t pinBaseGpio;
    uint8_t pinData;
    uint8_t pinClock;
    uint32_t gccAhbEnable;
    uint32_t gccAhbHalt;
    uint32_t gccAhbMask;
    uint32_t gccQupEnable;
    uint32_t gccQupCmd;
    uint32_t gccQupCfg;
};

constexpr QupBusConfig kTouchQupConfig = {
    kQupBase, kQupBytes, kTouchPinsBase, kTouchPinsBytes, 87U, 87U, 88U,
    kGccBlsp1AhbEnable, kGccBlsp1AhbHalt, kGccBlsp1AhbMask,
    kGccQup5I2cEnable, kGccQup5I2cCmd, kGccQup5I2cCfg,
};
constexpr QupBusConfig kGaugeQupConfig = {
    kGaugeQupBase, kQupBytes, kGaugePinsBase, kGaugePinsBytes, 55U, 55U, 56U,
    kGccBlsp2AhbEnable, kGccBlsp2AhbHalt, kGccBlsp2AhbMask,
    kGccBlsp2Qup1I2cEnable, kGccBlsp2Qup1I2cCmd, kGccBlsp2Qup1I2cCfg,
};

static IOMemoryMap *mapPhysical(uint64_t base, uint32_t bytes)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(
        static_cast<IOPhysicalAddress>(base), static_cast<IOByteCount>(bytes));
    if (memory == nullptr) return nullptr;
    IOMemoryMap *map = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    memory->release();
    return map;
}

static inline uint32_t readMmio(uintptr_t base, uint32_t offset)
{
    const uint32_t value = *reinterpret_cast<volatile uint32_t *>(base + offset);
    __asm__ volatile("dmb oshld" ::: "memory");
    return value;
}

static inline void writeMmio(uintptr_t base, uint32_t offset, uint32_t value)
{
    *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
    __asm__ volatile("dmb oshst" ::: "memory");
}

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
    QupBusConfig config_ = kTouchQupConfig;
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
        return config_.qupBase == kGaugeQupBase ? "gauge" : "touch";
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
        const bool gauge = config_.qupBase == kGaugeQupBase;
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

struct RmiFunction {
    bool present = false;
    uint16_t query = 0;
    uint16_t command = 0;
    uint16_t control = 0;
    uint16_t data = 0;
    uint8_t interruptCount = 0;
    uint8_t version = 0;
};

class SynapticsTouch {
public:
    QupI2CBus bus;
    RmiFunction f01;
    RmiFunction f12;
    uint16_t currentPage = 0xffff;
    uint8_t slotsSupported = 10;
    uint8_t data1Offset = 0;
    uint8_t data15Offset = 0;
    uint8_t data15Size = 0;
    uint16_t maxX = 1080;
    uint16_t maxY = 1920;
    uint16_t f01QueryBytes[8] = {};
    uint8_t f01Status = 0;
    uint8_t f01Control = 0;
    uint8_t f12Query5[5] = {};
    uint8_t f12Query8[8] = {};
    uint16_t f12MaxX = 0;
    uint16_t f12MaxY = 0;
    uint8_t f12MaxObjects = 0;
    uint8_t f12Control28 = 0;
    bool ready = false;
    bool enforcedAttention = false;
    bool fullScanFallback = false;

    bool writeByte(uint16_t address, uint8_t value)
    {
        return rmiWrite(address, &value, 1U);
    }

    bool readBytes(uint16_t address, uint8_t *out, uint16_t length)
    {
        return rmiRead(address, out, length);
    }

    bool setPage(uint8_t page)
    {
        if (currentPage == page) return true;
        const uint8_t packet[2] = {0xffU, page};
        if (!bus.writeTransaction(kTouchI2CAddress, packet, 2U)) return false;
        currentPage = page;
        return true;
    }

    bool rmiRead(uint16_t address, uint8_t *out, uint16_t length)
    {
        while (length != 0U) {
            const uint8_t page = static_cast<uint8_t>(address >> 8);
            const uint8_t offset = static_cast<uint8_t>(address & 0xffU);
            if (!setPage(page)) return false;
            uint16_t chunk = static_cast<uint16_t>(0x100U - offset);
            if (chunk > length) chunk = length;
            if (chunk > 255U) chunk = 255U;
            if (!bus.readRegister(kTouchI2CAddress, offset, out, static_cast<uint8_t>(chunk)))
                return false;
            address = static_cast<uint16_t>(address + chunk);
            out += chunk;
            length = static_cast<uint16_t>(length - chunk);
        }
        return true;
    }

    bool rmiWrite(uint16_t address, const uint8_t *data, uint16_t length)
    {
        while (length != 0U) {
            const uint8_t page = static_cast<uint8_t>(address >> 8);
            const uint8_t offset = static_cast<uint8_t>(address & 0xffU);
            if (!setPage(page)) return false;
            uint16_t chunk = static_cast<uint16_t>(0x100U - offset);
            if (chunk > length) chunk = length;
            if (chunk > bus.maxWrite_) chunk = static_cast<uint16_t>(bus.maxWrite_);
            if (chunk == 0U || chunk > 32U) return false;
            uint8_t packet[33];
            packet[0] = offset;
            memcpy(packet + 1U, data, chunk);
            if (!bus.writeTransaction(kTouchI2CAddress, packet, static_cast<uint8_t>(chunk + 1U)))
                return false;
            address = static_cast<uint16_t>(address + chunk);
            data += chunk;
            length = static_cast<uint16_t>(length - chunk);
        }
        return true;
    }

    bool scanPdt()
    {
        f01 = RmiFunction{};
        f12 = RmiFunction{};
        uint32_t emptyPages = 0;
        for (uint16_t page = 0; page < 16U; ++page) {
            bool foundOnPage = false;
            const uint16_t pageBase = static_cast<uint16_t>(page << 8);
            for (uint16_t entry = 0x00e9U;; entry = static_cast<uint16_t>(entry - 6U)) {
                uint8_t descriptor[6] = {};
                if (!rmiRead(static_cast<uint16_t>(pageBase + entry), descriptor, 6U)) {
                    cb_input_touch_error = static_cast<int32_t>(bus.lastError_);
                    return false;
                }
                const uint8_t function = descriptor[5];
                if (function == 0U) break;
                RmiFunction parsed;
                parsed.present = true;
                parsed.query = static_cast<uint16_t>(pageBase + descriptor[0]);
                parsed.command = static_cast<uint16_t>(pageBase + descriptor[1]);
                parsed.control = static_cast<uint16_t>(pageBase + descriptor[2]);
                parsed.data = static_cast<uint16_t>(pageBase + descriptor[3]);
                parsed.interruptCount = descriptor[4] & 0x1fU;
                parsed.version = (descriptor[4] >> 5) & 0x07U;
                foundOnPage = true;
                if (function == 0x01U && !f01.present) f01 = parsed;
                else if (function == 0x12U && !f12.present) f12 = parsed;
                if (function == 0x01U || function == 0x12U || function == 0x34U)
                    IOLog("CB-IN pdt page=%u addr=%x fn=%02x q=%x c=%x d=%x intr=%u v=%u\n",
                          page, entry, function, parsed.query, parsed.control,
                          parsed.data, parsed.interruptCount, parsed.version);
                if (entry < 0x00d1U) break;
            }
            if (!foundOnPage) {
                ++emptyPages;
                if (emptyPages >= 2U) break;
            } else {
                emptyPages = 0;
            }
            if (f01.present && f12.present) break;
        }
        if (!f01.present || !f12.present) {
            cb_input_touch_error = 0x501;
            return false;
        }
        return true;
    }

    bool configureFunctions()
    {
        // PDT identification runs at the conservative 100 kHz setting.  Once
        // the register tables are readable, use the configured 400 kHz bus.
        bus.clkCtl_ = bus.clkCtl400_;
        bus.fastClock_ = true;
        // F01 identity / status.  Reading status 0x40 means the controller is
        // in its bootloader; this driver never flashes firmware.
        uint8_t query[21] = {};
        if (!rmiRead(f01.query, query, 21U)) return false;
        memcpy(f01QueryBytes, query, sizeof(f01QueryBytes));
        uint8_t status = 0;
        if (!rmiRead(f01.data, &status, 1U)) return false;
        f01Status = status;
        uint8_t ctrl = 0;
        if (!rmiRead(f01.control, &ctrl, 1U)) return false;
        f01Control = ctrl;
        if (status & 0x40U) {
            cb_input_touch_error = 0x502; // bootloader mode, do not flash
            return false;
        }
        const uint8_t nextCtrl = static_cast<uint8_t>((ctrl & ~0x03U) | 0x04U | 0x80U);
        if (nextCtrl != ctrl) {
            if (!writeByte(f01.control, nextCtrl)) return false;
            f01Control = nextCtrl;
        }
        uint8_t ignored = 0;
        (void)rmiRead(static_cast<uint16_t>(f01.data + 1U), &ignored, 1U);

        // F12 Query5 gives the control-register presence bitmap.
        if (!rmiRead(static_cast<uint16_t>(f12.query + 5U), f12Query5, 5U)) return false;
        const uint32_t ctrl8Offset = popcount32(f12Query5[1]);
        const uint32_t ctrl23Offset = ctrl8Offset + popcount32(f12Query5[2]) +
            popcount32(f12Query5[3] & 0x7fU);
        const uint32_t ctrl28Offset = ctrl23Offset + popcount32(f12Query5[3] >> 7) +
            popcount32(f12Query5[4] & 0x0fU);

        uint8_t ctrl8[4] = {};
        if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl8Offset), ctrl8, 4U)) return false;
        f12MaxX = static_cast<uint16_t>(ctrl8[0] | (static_cast<uint16_t>(ctrl8[1]) << 8));
        f12MaxY = static_cast<uint16_t>(ctrl8[2] | (static_cast<uint16_t>(ctrl8[3]) << 8));
        // F12 reports the inclusive maximum coordinate (1079/1919).  Keep
        // width/height-sized bounds so coordinate validation stays strict.
        maxX = f12MaxX > 1U ? static_cast<uint16_t>(f12MaxX + 1U) : 1080U;
        maxY = f12MaxY > 1U ? static_cast<uint16_t>(f12MaxY + 1U) : 1920U;
        if (maxX == 0U) maxX = 0xffffU;
        if (maxY == 0U) maxY = 0xffffU;

        uint8_t ctrl23[2] = {};
        if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl23Offset), ctrl23, 2U)) return false;
        f12MaxObjects = ctrl23[1];
        slotsSupported = f12MaxObjects;
        if (slotsSupported == 0U) slotsSupported = 10U;
        if (slotsSupported > kMaxTouchSlots) slotsSupported = kMaxTouchSlots;

        // F12 Query8 tells which data registers exist and where Data1/Data15
        // begin.  This is the same descriptor model used by Linux rmi_f12.
        uint8_t sizeQuery8 = 0;
        if (!rmiRead(static_cast<uint16_t>(f12.query + 7U), &sizeQuery8, 1U)) return false;
        if (sizeQuery8 == 0U) sizeQuery8 = 3U;
        if (sizeQuery8 > sizeof(f12Query8)) sizeQuery8 = sizeof(f12Query8);
        if (!rmiRead(static_cast<uint16_t>(f12.query + 8U), f12Query8, sizeQuery8)) return false;
        data1Offset = static_cast<uint8_t>(f12Query8[1] & 1U);
        uint32_t data15OffsetValue = popcount32(f12Query8[1]) + popcount32(f12Query8[2] & 0x7fU);
        if (sizeQuery8 >= 3U && (f12Query8[2] & 0x80U) != 0U && data15OffsetValue <= 0xffU) {
            data15Offset = static_cast<uint8_t>(data15OffsetValue);
            data15Size = static_cast<uint8_t>((slotsSupported + 7U) / 8U);
        } else {
            data15Offset = 0U;
            data15Size = 0U;
        }

        if ((f12Query5[4] & 0x10U) != 0U) {
            if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl28Offset), &f12Control28, 1U))
                return false;
            const uint8_t reportEnable = 0x1fU; // type + X/Y LSB/MSB
            if (f12Control28 != reportEnable) {
                if (!writeByte(static_cast<uint16_t>(f12.control + ctrl28Offset), reportEnable))
                    return false;
                f12Control28 = reportEnable;
            }
        }
        // This S3320 firmware exposes one contiguous 10-object Data1 packet
        // at the function's data base (80 bytes).  The legacy Query8-derived
        // Data15 offset is not an attention map on this part and overlaps the
        // first object; poll all slots directly, as validated on the device.
        data1Offset = 0;
        data15Offset = 0;
        data15Size = 0;
        enforcedAttention = false;
        fullScanFallback = true;
        IOLog("CB-IN touch cfg max=%u/%u f12=%ux%u slots=%u q81=%02x q82=%02x d1=%u d15=%u/%u ctrl28=%02x clk=%u clkctl=%x fast=%d direct=1\n",
              f12MaxX, f12MaxY, maxX, maxY, slotsSupported, f12Query8[1], f12Query8[2],
              data1Offset, data15Offset, data15Size, f12Control28, bus.qupClockHz_, bus.clkCtl_, bus.fastClock_ ? 1 : 0);
        return true;
    }

    bool probe()
    {
        bus.release();
        currentPage = 0xffff;
        if (!bus.init()) {
            cb_input_touch_error = static_cast<int32_t>(bus.lastError_);
            IOLog("CB-IN touch init-failed err=%x phase=%x stat=%x clkctl=%x\n",
                  static_cast<unsigned>(cb_input_touch_error), bus.lastPhase_, bus.lastStatus_, bus.clkCtl_);
            return false;
        }
        cb_input_touch_stage = 1U;
        // Power already comes from the board firmware NPA request.  Reset is
        // deliberately completed before the first transaction, then inspect
        // both real input levels before touching the QUP FIFOs.
        const bool resetOk = bus.resetTouchLine();
        IOLog("CB-IN touch reset result=%d lines=%d/%d/%d mux=%x/%x clk=%uHz cmd=%x cfg=%x ahb=%x/%x up=%x/%x io=%x hw=%x fifo=%u/%u\n",
              resetOk ? 1 : 0, bus.pinInputHigh(87) ? 1 : 0, bus.pinInputHigh(88) ? 1 : 0,
              bus.pinInputHigh(89) ? 1 : 0, bus.pinCtl(87), bus.pinCtl(88), bus.qupClockHz_,
              bus.rawGccCmd_, bus.rawGccCfg_, bus.rawGccAhb_, bus.rawGccQup_,
              bus.readyGccAhbHalt_, bus.readyGccQup_, bus.rawQupIoMode_, bus.hwVersion_,
              bus.outFifo_, bus.inFifo_);
        if (!bus.linesHigh()) {
            cb_input_touch_error = 0x504;
            cb_input_touch_stage = 3U;
            IOLog("CB-IN touch lines-low err=504 pin=%x/%x/%x io=%x/%x/%x\n",
                  bus.pinCtl(87), bus.pinCtl(88), bus.pinCtl(89), bus.pinIo(87), bus.pinIo(88), bus.pinIo(89));
            ready = false;
            return false;
        }
        if (scanPdt() && configureFunctions()) {
            ready = true;
            cb_input_touch_stage = 2U;
            return true;
        }
        cb_input_touch_error = static_cast<int32_t>(bus.lastError_ ? bus.lastError_ : 0x503);
        IOLog("CB-IN touch probe-failed err=%x phase=%x stat=%x state=%x cfg=%x io=%x clk=%x hw=%x gcc=%x/%x/%x/%x pin=%x/%x/%x out89=%x clkctl=%x fifo=%u/%u tx=%u\n",
              static_cast<unsigned>(cb_input_touch_error), bus.lastPhase_, bus.lastStatus_,
              bus.rawQupState_, bus.rawQupConfig_, bus.rawQupIoMode_, bus.rawQupClkCtl_,
              bus.hwVersion_, bus.rawGccAhb_, bus.rawGccQup_, bus.rawGccCmd_, bus.rawGccCfg_,
              bus.pinCtl(87), bus.pinCtl(88), bus.pinCtl(89), bus.pinIo(89),
              bus.clkCtl_, bus.outFifo_, bus.inFifo_, bus.transactions_);
        ready = false;
        return false;
    }

    bool recover()
    {
        // Re-run the board-level reset as well as the QUP/RMI setup.  The
        // controller may have entered its display-off state when only the bus
        // was reinitialised.
        ready = false;
        ready = probe();
        return ready;
    }

    bool readFrame(DecodedTouchFrame *frame, bool forceFull)
    {
        (void)forceFull;
        uint8_t records[kMaxTouchSlots * 8U] = {};
        const uint16_t bytes = static_cast<uint16_t>(slotsSupported * 8U);
        if (!rmiRead(static_cast<uint16_t>(f12.data + data1Offset), records, bytes)) return false;
        const uint16_t present = static_cast<uint16_t>((1U << slotsSupported) - 1U);
        if (decodeTouchFrame(slotsSupported, present, records, bytes, frame) != 0) return false;
        // A display-off/wake transition can leave the controller returning a
        // stale all-ones object.  Coordinates outside the F12 range are never
        // contacts; discard them instead of publishing phantom touches.
        uint16_t active = 0;
        bool rejected = false;
        frame->active_count = 0;
        for (uint8_t i = 0; i < slotsSupported; ++i) {
            if (!frame->slots[i].valid) continue;
            if (frame->slots[i].x >= maxX || frame->slots[i].y >= maxY) {
                frame->slots[i].valid = false;
                rejected = true;
                continue;
            }
            active |= static_cast<uint16_t>(1U << i);
            ++frame->active_count;
        }
        frame->bitmap = active;
        if (rejected && active == 0U) {
            bus.lastError_ = 0x505;  // invalid F12 coordinates / stale frame
            return false;
        }
        return true;
    }
};

}  // namespace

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

    bool spmiWriteAtRaw(uintptr_t base, uint8_t offset, uint8_t value, SpmiLane *lane)
    {
        if (base == 0U) return false;
        uint32_t generation = 0U;
        if (!startLane(lane, &generation)) return false;
        IOLockLock(lock_);
        writeMmio(base, kSpmiWdata0Offset, value);
        writeMmio(base, kSpmiCmdOffset, spmiExtWriteLCommand(offset, 1U));
        SpmiResult result = SpmiResult::Pending;
        for (uint32_t i = 0; i < kSpmiStatusPollLoops; ++i) {
            const uint32_t rawStatus = readMmio(base, kSpmiStatusOffset);
            result = spmiClassifyStatus(rawStatus);
            if (result != SpmiResult::Pending) break;
            IODelay(1);
        }
        bool ok = false;
        if (result == SpmiResult::Done) {
            ok = true;
        } else if (result == SpmiResult::Pending) {
            lastError_ = 0x103U;
            IOLockUnlock(lock_);
            finishLane(lane, generation, false, true);
            return false;
        } else {
            lastError_ = 0x120U | static_cast<uint32_t>(result);
        }
        IOLockUnlock(lock_);
        finishLane(lane, generation, ok);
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
            IOLog("CB-HAP stopped seq=%u reason=%s en=%02x play=%02x status=%02x\n",
                  haptic_.activeSequence, reason, finalEnable, finalPlay, status);
        }
        return true;
    }

    bool configureHapticConservative()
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
        uint8_t values[sizeof(kConfigOffsets)] = {};
        for (uint32_t i = 0; i < sizeof(kConfigOffsets); ++i) {
            uint8_t original = 0;
            if (!hapticRead(kConfigOffsets[i], &original)) return false;
            if (!hapticConservativeWriteValue(kConfigOffsets[i], original, &values[i])) {
                return false;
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

    bool startHapticPulse()
    {
        if (!hapticReady_ || !hapticWritePath_ || hapticFaulted_ ||
            haptic_.phase != HapticPhase::Armed) {
            return false;
        }
        if (!stopHapticHardware("pre-play-check")) return false;
        if (!configureHapticConservative()) {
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
            if (startHapticPulse()) {
                ++hapticStarts_;
                uint64_t afterNs = 0;
                if (!hapticNowNs(&afterNs)) afterNs = preStart;
                hapticStarted(&haptic_, afterNs);
                IOLog("CB-HAP start seq=%u dur_us=%u vmax_mv=%u amp=%02x enable=%02x play=%02x status=%02x\n",
                      seq, haptic_.durationUs, kHapNormalVmaxMv,
                      kHapNormalAmplitude, hapticEnable_, hapticPlay_, hapticStatus_);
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
            }
        }
        IOLockUnlock(hapticStateLock_);
        return accepted;
    }

    // AudioServerPlugIn's Actuator endpoint submits one mono PCM buffer at a
    // time. Nonzero energy is latched into a bounded window of short PMIC
    // pulses: silence closes the window, and one continuous nonzero stream can
    // never hold the motor beyond kActuatorMaxWindowUs.
    bool requestActuatorWindow(uint64_t peak, uint64_t frames, uint64_t sampleRate)
    {
        if (hapticStateLock_ == nullptr || frames == 0U || frames > 32768U ||
            sampleRate < 8000U || sampleRate > 192000U) {
            return false;
        }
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
        }
        if (peak < kActuatorPeakThreshold) {
            IOLockUnlock(hapticStateLock_);
            return false;
        }
        actuatorLastNonzeroNs_ = nowNs;
        if (!actuatorWindowOpen_) {
            actuatorWindowOpen_ = true;
            actuatorWindowUs_ = 0U;
        }
        if (actuatorWindowUs_ >= kActuatorMaxWindowUs ||
            haptic_.phase != HapticPhase::Idle) {
            if (actuatorWindowUs_ >= kActuatorMaxWindowUs && !actuatorLimitLogged_) {
                actuatorLimitLogged_ = true;
                IOLog("CB-HAP actuator window-limited us=%u requests=%u\n",
                      actuatorWindowUs_, actuatorRequests_);
            }
            IOLockUnlock(hapticStateLock_);
            return false;
        }
        const bool accepted = hapticRequest(&haptic_, nowNs, kSystemHapticPulseUs, 0U);
        if (accepted) {
            actuatorWindowUs_ += kSystemHapticPulseUs;
            ++actuatorRequests_;
            if (actuatorRequests_ <= 24U) {
                IOLog("CB-HAP actuator peak=%llu frames=%llu rate=%llu us=%u accepted=1\n",
                      static_cast<unsigned long long>(peak),
                      static_cast<unsigned long long>(frames),
                      static_cast<unsigned long long>(sampleRate), actuatorWindowUs_);
            }
        }
        IOLockUnlock(hapticStateLock_);
        return accepted;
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
              uint32_t torchMode = 0U, uint32_t batteryMode = 0U)
    {
        releaseMaps();
        hapticMode_ = hapticMode;
        hapticReady_ = false;
        hapticWritePath_ = false;
        hapticFaulted_ = false;
        hapticLoggedFault_ = false;
        haptic_ = HapticMachine{};
        actuatorWindowOpen_ = false;
        actuatorLimitLogged_ = false;
        actuatorLastNonzeroNs_ = 0U;
        actuatorWindowUs_ = 0U;
        actuatorRequests_ = 0U;
        torchMode_ = 0U;
        torchReady_ = false;
        torchWritePath_ = false;
        torchFaulted_ = false;
        torchLoggedFault_ = false;
        torchActive_ = false;
        torchLevel_ = 0U;
        chargerReady_ = false;
        batteryMode_ = batteryMode <= 5U ? batteryMode : 0U;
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

constexpr uint8_t kGaugeI2CAddress = 0x55U;
constexpr uint8_t kGaugeControl = 0x00U;
constexpr uint8_t kGaugeTemperature = 0x02U;
constexpr uint8_t kGaugeVoltage = 0x04U;
constexpr uint8_t kGaugeRemainingCapacity = 0x0cU;
constexpr uint8_t kGaugeAverageCurrent = 0x10U;
constexpr uint8_t kGaugeStateOfCharge = 0x1cU;
constexpr uint16_t kGaugeExpectedType = 0x0421U;
constexpr uint32_t kBatteryRefreshMs = 2000U;
constexpr uint32_t kBatterySlowEvery = 30U;  // gauge at 60 s, charger at 2 s
constexpr uint32_t kBatteryBringupDelayMs = 2000U;
constexpr uint32_t kBatteryStageGapMs = 300U;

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
              -static_cast<int32_t>(snapshot.currentRawMa),
              static_cast<int32_t>(temp) - 2731);
        return true;
    }
};

// Keep IOPMPowerSource's already-published runtime class for this prelinked
// kernel image.  A second OSMetaClass derived from an IOPMPowerSource in
// __PRELINK_DATA reintroduces the same static-constructor binding hazard that
// previously stopped early boot; the concrete C++ storage below therefore
// inherits the base runtime identity and only implements the polling hooks.
class CheeseburgerBattery : public IOPMPowerSource {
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
        const OSSymbol *symbol = OSSymbol::withCString(key);
        OSNumber *number = OSNumber::withNumber(value, 32);
        if (symbol != nullptr && number != nullptr) setPSProperty(symbol, number);
        OSSafeReleaseNULL(number);
        OSSafeReleaseNULL(symbol);
    }

    void booleanProperty(const char *key, bool value)
    {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        if (symbol != nullptr) {
            setPSProperty(symbol, value ? kOSBooleanTrue : kOSBooleanFalse);
        }
        OSSafeReleaseNULL(symbol);
    }

    bool publishSnapshot(bool forceLog, bool usePending = false,
                         bool refreshGauge = true)
    {
        ++ticks_;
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
            (refreshGauge && (ticks_ % kBatterySlowEvery) == 0U)) {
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
        const uint64_t flags = (charger.batteryPresent ? 1ULL : 0ULL) |
                               (charger.externalConnected ? 2ULL : 0ULL) |
                               (charger.charging ? 4ULL : 0ULL) |
                               (charger.fullyCharged ? 8ULL : 0ULL) |
                               (charger.validInput ? 16ULL : 0ULL);
        const int32_t temperatureTenths =
            static_cast<int32_t>(tempRaw_) - 2731;
        // BQ27411 reports positive current while discharging.  IOPMPowerSource
        // follows the opposite sign: positive charging, negative discharging.
        const int32_t amperageMa = -static_cast<int32_t>(currentRawMa_);
        setBatteryInstalled(charger.batteryPresent);
        setExternalConnected(charger.externalConnected);
        setExternalChargeCapable(charger.externalChargeCapable);
        setIsCharging(charger.charging);
        if (charger.batteryPresent) {
            setCurrentCapacity(soc_);
            setMaxCapacity(100U);
            setVoltage(voltageMv_);
            setAmperage(amperageMa);
            setAtWarnLevel(soc_ <= 20U);
            setAtCriticalLevel(soc_ <= 5U);
            setTimeRemaining(0xffff);
        }
        booleanProperty(kIOPMFullyChargedKey, charger.fullyCharged);
        numberProperty("InstantAmperage", static_cast<uint64_t>(static_cast<int64_t>(amperageMa)));
        numberProperty("Temperature", static_cast<uint64_t>(static_cast<int64_t>(temperatureTenths)));
        numberProperty("AppleRawCurrentCapacity", remainingMah_);
        numberProperty("AppleRawBatteryVoltage", voltageMv_);
        if (!published_) {
            IOLog("CB-BATT service stage=register begin\n");
            registerService();
            published_ = true;
            IOLog("CB-BATT service stage=register ok\n");
        }
        updateStatus();
        ++samples_;
        ++publishes_;

        const bool changed = lastSoc_ != soc_ || lastFlags_ != flags ||
                             lastVoltage_ != voltageMv_ ||
                             lastAmperage_ != amperageMa ||
                             lastTemperature_ != temperatureTenths;
        if (forceLog || changed || (samples_ % 30U) == 0U) {
            IOLog("CB-BATT sample=%u type=%04x soc=%u rm=%u mv=%u ma=%d temp=%d "
                  "chgr=%u flags=%llx p=%u ok=%u bad=%u publish=%u\n",
                  samples_, gaugeType_, soc_, remainingMah_, voltageMv_, amperageMa,
                  temperatureTenths, charger.chargeState,
                  static_cast<unsigned long long>(flags), published_ ? 1U : 0U,
                  samples_, invalidSamples_, publishes_);
        }
        lastSoc_ = soc_;
        lastFlags_ = static_cast<uint32_t>(flags);
        lastVoltage_ = voltageMv_;
        lastAmperage_ = amperageMa;
        lastTemperature_ = temperatureTenths;
        return true;
    }

    static void timerFired(OSObject *owner, IOTimerEventSource *source)
    {
        CheeseburgerBattery *self = static_cast<CheeseburgerBattery *>(owner);
        if (self == nullptr || source == nullptr) return;
        (void)self->publishSnapshot(false);
        source->setTimeoutMS(kBatteryRefreshMs);
    }

public:
    uint16_t gaugeType() const { return gaugeType_; }

    bool startPolling(PmicButtons *pmic, GaugeReader *gauge,
                      const ChargerSignals &initialCharger,
                      const GaugeSnapshot &initialSnapshot)
    {
        gauge_ = gauge;
        if (pmic == nullptr || gauge_ == nullptr || !gauge_->typeReady ||
            !initialSnapshot.valid) {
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
        timer_ = IOTimerEventSource::timerEventSource(this, timerFired);
        if (timer_ == nullptr || workLoop_->addEventSource(timer_) != kIOReturnSuccess) {
            return false;
        }
        if (!publishSnapshot(true, true, false)) return false;
        timer_->setTimeoutMS(kBatteryRefreshMs);
        return true;
    }

    void free() override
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
        IOPMPowerSource::free();
    }
};

CheeseburgerBattery *gBatteryService = nullptr;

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
    CheeseburgerBattery *battery = new CheeseburgerBattery;
    if (battery == nullptr || !battery->init()) {
        delete gauge;
        if (battery) battery->release();
        IOLog("CB-BATT service stage=init fail\n");
        return false;
    }
    IOLog("CB-BATT service stage=init ok\n");
    IOService *platform = IOService::getPlatform();
    if (platform == nullptr) {
        delete gauge;
        battery->release();
        IOLog("CB-BATT service stage=platform fail\n");
        return false;
    }
    bool attached = false;
    IOLog("CB-BATT service stage=attach begin\n");
    attached = battery->attach(platform);
    if (!attached) {
        delete gauge;
        battery->release();
        IOLog("CB-BATT service stage=attach fail\n");
        return false;
    }
    IOLog("CB-BATT service stage=attach ok\n");
    IOLog("CB-BATT service stage=start begin\n");
    if (!battery->startPolling(pmic, gauge, charger, snapshot)) {
        battery->detach(platform);
        battery->release();
        IOLog("CB-BATT service stage=start fail\n");
        return false;
    }
    IOLog("CB-BATT service stage=start ok\n");
    gBatteryService = battery;  // platform attachment + explicit reference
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
        if (mode_ != 0U) {
            IOLog("CB-BATT bringup armed mode=%u delay_ms=%u\n",
                  mode_, kBatteryBringupDelayMs);
        }
    }

    bool tick()
    {
        if (done_ || failed_ || pmic_ == nullptr) return false;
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

namespace {

constexpr uint8_t kTouchReportId = 3;
constexpr uint8_t kKeyReportId = 2;
constexpr uint8_t kTouchFingers = 10;

const uint8_t kTouchDescriptor[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, kTouchReportId,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0,
    0x09, 0x54, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02, 0xc0
};

const uint8_t kKeyDescriptor[] = {
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x85, kKeyReportId,
    // Power, Volume Increment, Volume Decrement, Consumer Menu (iOS Home).
    0x09, 0x30, 0x09, 0xe9, 0x09, 0xea, 0x09, 0x40,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x04, 0x81, 0x02,
    0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0xc0
};
constexpr uint8_t kVolumeChordWindowTicks = 5U;

static bool loadHidFamilyAndResource(IOService **resource)
{
    *resource = nullptr;
    (void)OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
    OSDictionary *matching = IOService::serviceMatching("IOHIDResource");
    if (matching == nullptr) return false;
    IOService *found = IOService::waitForMatchingService(matching, 5000000000ULL);
    matching->release();
    if (found == nullptr) return false;
    *resource = found;
    return true;
}

}  // namespace

namespace {

constexpr uint32_t kHapticSharedBytes = 0x4000U;
constexpr uint64_t kHapticSlotCount = 16U;
constexpr uint32_t kHapticPropertyLogLimit = 192U;

PmicButtons *gSharedHapticPmic = nullptr;
volatile uint32_t gHapticPropertyLogs = 0U;
volatile uint32_t gHapticServiceLogs = 0U;
volatile uint32_t gHapticClientLogs = 0U;
volatile uint32_t gActuatorClientLogs = 0U;

struct HapticPropertyApply {
    IOService *service;
    const char *serviceName;
    uint32_t emitted;
    bool ok;
};

bool applyHapticProperty(void *context, const OSSymbol *key, OSObject *value)
{
    HapticPropertyApply *state = static_cast<HapticPropertyApply *>(context);
    if (state == nullptr || state->service == nullptr || key == nullptr) return true;
    if (!state->service->setProperty(key, value)) state->ok = false;
    if (state->emitted >= 6U) return true;
    const uint32_t ordinal =
        __atomic_add_fetch(&gHapticPropertyLogs, 1U, __ATOMIC_RELAXED);
    if (ordinal > kHapticPropertyLogLimit) return true;
    const char *name = key->getCStringNoCopy();
    const char *kind = "obj";
    unsigned long long number = 0;
    if (OSNumber *n = OSDynamicCast(OSNumber, value)) {
        kind = "num";
        number = n->unsigned64BitValue();
    } else if (OSBoolean *b = OSDynamicCast(OSBoolean, value)) {
        kind = "bool";
        number = b->isTrue() ? 1ULL : 0ULL;
    } else if (OSDictionary *d = OSDynamicCast(OSDictionary, value)) {
        kind = "dict";
        number = d->getCount();
    } else if (OSArray *a = OSDynamicCast(OSArray, value)) {
        kind = "array";
        number = a->getCount();
    } else if (OSData *d = OSDynamicCast(OSData, value)) {
        kind = "data";
        number = d->getLength();
    } else if (OSString *str = OSDynamicCast(OSString, value)) {
        kind = "str";
        number = str->getLength();
    }
    IOLog("CB-HAP prop svc=%s key=%s kind=%s value=%llx n=%u\n",
          state->serviceName, name, kind, number, ordinal);
    ++state->emitted;
    return true;
}

}  // namespace

class CheeseburgerHapticsService;

class CheeseburgerHapticsClient : public IOUserClient {
    OSDeclareDefaultStructors(CheeseburgerHapticsClient)
    CheeseburgerHapticsService *service_ = nullptr;
    bool opened_ = false;
public:
    bool initWithTask(task_t task, void *security, UInt32 type,
                      OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options,
                                 IOMemoryDescriptor **memory) override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target, void *reference) override;
};

class CheeseburgerHapticsService : public IOService {
    OSDeclareDefaultStructors(CheeseburgerHapticsService)
    IOBufferMemoryDescriptor *waveMemory_ = nullptr;
    uint32_t opens_ = 0;
    uint32_t selects_ = 0;
    uint32_t assets_ = 0;
public:
    friend class CheeseburgerHapticsClient;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    bool handleOpen(IOService *client, IOOptionBits options, void *arg) override;
    void handleClose(IOService *client, IOOptionBits options) override;
    bool handleIsOpen(const IOService *client) const override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type,
                           OSDictionary *properties,
                           IOUserClient **client) override;
    IOReturn setProperties(OSObject *properties) override;
    IOReturn copySharedMemory(UInt32 type, IOOptionBits *options,
                              IOMemoryDescriptor **memory);
    void noteAssetUpdate(const void *input, uint32_t inputSize);
    bool requestPulse(uint64_t state, uint64_t speed, uint64_t reserved);
    bool submitActuator(uint64_t peak, uint64_t frames, uint64_t sampleRate);
    void noteSelector(uint32_t selector, uint32_t inputCount);
};

OSDefineMetaClassAndStructors(CheeseburgerHapticsClient, IOUserClient)
OSDefineMetaClassAndStructors(CheeseburgerHapticsService, IOService)

bool CheeseburgerHapticsService::start(IOService *provider)
{
    if (!IOService::start(provider)) return false;
    waveMemory_ = IOBufferMemoryDescriptor::withCapacity(
        kHapticSharedBytes, kIODirectionInOut, true);
    if (waveMemory_ == nullptr) {
        IOService::stop(provider);
        return false;
    }
    return true;
}

void CheeseburgerHapticsService::stop(IOService *provider)
{
    OSSafeReleaseNULL(waveMemory_);
    IOService::stop(provider);
}

void CheeseburgerHapticsService::free()
{
    OSSafeReleaseNULL(waveMemory_);
    IOService::free();
}

bool CheeseburgerHapticsService::handleOpen(IOService *, IOOptionBits, void *)
{
    ++opens_;
    if (opens_ <= 16U) {
        IOLog("CB-HAP open svc=%s count=%u\n", getName(), opens_);
    }
    return true;
}

void CheeseburgerHapticsService::handleClose(IOService *, IOOptionBits)
{
}

bool CheeseburgerHapticsService::handleIsOpen(const IOService *) const
{
    return false;
}

IOReturn CheeseburgerHapticsService::newUserClient(task_t task, void *security,
                                                   UInt32 type,
                                                   OSDictionary *properties,
                                                   IOUserClient **client)
{
    if (client == nullptr) return kIOReturnBadArgument;
    *client = nullptr;
    if (type != 0U) return kIOReturnUnsupported;
    CheeseburgerHapticsClient *created = new CheeseburgerHapticsClient;
    if (created == nullptr) return kIOReturnNoMemory;
    bool attached = false;
    if (!created->initWithTask(task, security, type, properties) ||
        !(attached = created->attach(this)) || !created->start(this)) {
        if (attached) created->detach(this);
        created->release();
        return kIOReturnNotOpen;
    }
    *client = created;
    return kIOReturnSuccess;
}

IOReturn CheeseburgerHapticsService::setProperties(OSObject *properties)
{
    OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
    if (dict == nullptr || dict->getCount() == 0U) return kIOReturnBadArgument;
    HapticPropertyApply context = {this, getName(), 0U, true};
    dict->iterateObjects(&context, applyHapticProperty);
    return context.ok ? kIOReturnSuccess : kIOReturnError;
}

IOReturn CheeseburgerHapticsService::copySharedMemory(UInt32 type,
                                                      IOOptionBits *options,
                                                      IOMemoryDescriptor **memory)
{
    if (memory == nullptr || options == nullptr) return kIOReturnBadArgument;
    *memory = nullptr;
    if (type != 0U || waveMemory_ == nullptr) return kIOReturnUnsupported;
    waveMemory_->retain();
    *memory = waveMemory_;
    *options = kIOMapAnywhere;
    return kIOReturnSuccess;
}

void CheeseburgerHapticsService::noteAssetUpdate(const void *, uint32_t)
{
    ++assets_;
    if (assets_ <= 16U) {
        const uint16_t *words =
            static_cast<const uint16_t *>(waveMemory_->getBytesNoCopy());
        IOLog("CB-HAP asset svc=%s update=%u slot=%u words=%04x/%04x/%04x/%04x\n",
              getName(), assets_, words ? words[0] : 0U,
              words ? words[1] : 0U, words ? words[2] : 0U,
              words ? words[3] : 0U, words ? words[4] : 0U);
    }
}

bool CheeseburgerHapticsService::requestPulse(uint64_t state, uint64_t speed,
                                              uint64_t reserved)
{
    PmicButtons *pmic =
        __atomic_load_n(&gSharedHapticPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    const bool accepted = pmic->requestSystemHaptic();
    if (selects_ <= 32U) {
        IOLog("CB-HAP play svc=%s state=%llu speed=%llu r3=%llu accepted=%u\n",
              getName(), state, speed, reserved, accepted ? 1U : 0U);
    }
    return accepted;
}

bool CheeseburgerHapticsService::submitActuator(uint64_t peak, uint64_t frames,
                                                uint64_t sampleRate)
{
    PmicButtons *pmic =
        __atomic_load_n(&gSharedHapticPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    return pmic->requestActuatorWindow(peak, frames, sampleRate);
}

void CheeseburgerHapticsService::noteSelector(uint32_t selector,
                                              uint32_t inputCount)
{
    ++selects_;
    if (selects_ <= 48U) {
        IOLog("CB-HAP selector svc=%s sel=%u in=%u count=%u\n",
              getName(), selector, inputCount, selects_);
    }
}

bool CheeseburgerHapticsClient::initWithTask(task_t task, void *security,
                                             UInt32 type,
                                             OSDictionary *properties)
{
    return IOUserClient::initWithTask(task, security, type, properties);
}

bool CheeseburgerHapticsClient::start(IOService *provider)
{
    service_ = OSDynamicCast(CheeseburgerHapticsService, provider);
    if (service_ == nullptr || !IOUserClient::start(provider)) return false;
    opened_ = service_->open(this);
    return opened_;
}

void CheeseburgerHapticsClient::stop(IOService *provider)
{
    if (opened_ && service_ != nullptr) {
        service_->close(this);
        opened_ = false;
    }
    service_ = nullptr;
    IOUserClient::stop(provider);
}

IOReturn CheeseburgerHapticsClient::clientClose()
{
    terminate();
    return kIOReturnSuccess;
}

IOReturn CheeseburgerHapticsClient::clientMemoryForType(
    UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory)
{
    if (service_ == nullptr) return kIOReturnNotReady;
    return service_->copySharedMemory(type, options, memory);
}

IOReturn CheeseburgerHapticsClient::externalMethod(
    uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *, OSObject *, void *)
{
    if (service_ == nullptr || args == nullptr) return kIOReturnNotReady;
    const uint32_t inputCount = (selector == 0U)
        ? args->structureInputSize : args->scalarInputCount;
    service_->noteSelector(selector, inputCount);
    if (selector == 0U) {
        if (args->structureInputSize > kHapticSharedBytes ||
            args->structureOutputSize > kHapticSharedBytes) {
            return kIOReturnBadArgument;
        }
        service_->noteAssetUpdate(args->structureInput,
                                  args->structureInputSize);
        return kIOReturnSuccess;
    }
    if (selector == 1U) {
        if (args->scalarInputCount != 0U || args->scalarOutput == nullptr ||
            args->scalarOutputCount == 0U) {
            return kIOReturnBadArgument;
        }
        args->scalarOutput[0] = kHapticSlotCount;
        args->scalarOutputCount = 1U;
        if ((++gHapticClientLogs) <= 16U) {
            IOLog("CB-HAP slots svc=%s slots=%llu\n",
                  service_->getName(),
                  static_cast<unsigned long long>(kHapticSlotCount));
        }
        return kIOReturnSuccess;
    }
    if (selector == 2U) {
        if (args->scalarInputCount != 3U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        const uint64_t first = args->scalarInput[0];
        const uint64_t second = args->scalarInput[1];
        const uint64_t third = args->scalarInput[2];
        return service_->requestPulse(first, second, third)
                   ? kIOReturnSuccess : kIOReturnBusy;
    }
    if (selector == 3U) {
        if (args->scalarInputCount != 3U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        const bool accepted = service_->submitActuator(args->scalarInput[0],
                                                      args->scalarInput[1],
                                                      args->scalarInput[2]);
        if (__atomic_add_fetch(&gActuatorClientLogs, 1U, __ATOMIC_RELAXED) <= 24U) {
            IOLog("CB-HAP actuator-call svc=%s peak=%llu frames=%llu rate=%llu accepted=%u\n",
                  service_->getName(),
                  static_cast<unsigned long long>(args->scalarInput[0]),
                  static_cast<unsigned long long>(args->scalarInput[1]),
                  static_cast<unsigned long long>(args->scalarInput[2]),
                  accepted ? 1U : 0U);
        }
        return accepted ? kIOReturnSuccess : kIOReturnBusy;
    }
    return kIOReturnUnsupported;
}

namespace {

PmicButtons *gSharedTorchPmic = nullptr;
IOService *gTorchService = nullptr;
volatile uint32_t gTorchClientLogs = 0U;
volatile uint32_t gTorchCalls = 0U;

}  // namespace

class AppleH6CamIn;

class CheeseburgerTorchClient : public IOUserClient {
    OSDeclareDefaultStructors(CheeseburgerTorchClient)
    AppleH6CamIn *service_ = nullptr;
    bool opened_ = false;
public:
    bool initWithTask(task_t task, void *security, UInt32 type,
                      OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target, void *reference) override;
};

class AppleH6CamIn : public IOService {
    OSDeclareDefaultStructors(AppleH6CamIn)
    uint32_t opens_ = 0;
public:
    friend class CheeseburgerTorchClient;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    bool handleOpen(IOService *client, IOOptionBits options, void *arg) override;
    void handleClose(IOService *client, IOOptionBits options) override;
    bool handleIsOpen(const IOService *client) const override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type,
                           OSDictionary *properties,
                           IOUserClient **client) override;
    bool setLevel(uint32_t level);
};

OSDefineMetaClassAndStructors(CheeseburgerTorchClient, IOUserClient)
OSDefineMetaClassAndStructors(AppleH6CamIn, IOService)

bool AppleH6CamIn::start(IOService *provider)
{
    return IOService::start(provider);
}

void AppleH6CamIn::stop(IOService *provider)
{
    IOService::stop(provider);
}

bool AppleH6CamIn::handleOpen(IOService *, IOOptionBits, void *)
{
    if (opens_ != 0U) return false;
    ++opens_;
    if (__atomic_add_fetch(&gTorchClientLogs, 1U, __ATOMIC_RELAXED) <= 16U) {
        IOLog("CB-TORCH open client count=1\n");
    }
    return true;
}

void AppleH6CamIn::handleClose(IOService *, IOOptionBits)
{
    if (opens_ != 0U) --opens_;
}

bool AppleH6CamIn::handleIsOpen(const IOService *) const
{
    return opens_ != 0U;
}

bool AppleH6CamIn::setLevel(uint32_t level)
{
    PmicButtons *pmic = __atomic_load_n(&gSharedTorchPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    return pmic->setTorchLevel(level);
}

IOReturn AppleH6CamIn::newUserClient(task_t task, void *security, UInt32 type,
                                     OSDictionary *properties,
                                     IOUserClient **client)
{
    if (client == nullptr) return kIOReturnBadArgument;
    *client = nullptr;
    if (type != 0U) return kIOReturnUnsupported;
    const char *process = proc_best_name(current_proc());
    if (process == nullptr || strcmp(process, "mediaserverd") != 0) {
        if (__atomic_add_fetch(&gTorchClientLogs, 1U, __ATOMIC_RELAXED) <= 16U) {
            IOLog("CB-TORCH refuse-client process=%s\n", process ? process : "null");
        }
        return kIOReturnNotPrivileged;
    }
    CheeseburgerTorchClient *created = new CheeseburgerTorchClient;
    if (created == nullptr) return kIOReturnNoMemory;
    bool attached = false;
    if (!created->initWithTask(task, security, type, properties) ||
        !(attached = created->attach(this)) || !created->start(this)) {
        if (attached) created->detach(this);
        created->release();
        return kIOReturnNotOpen;
    }
    *client = created;
    return kIOReturnSuccess;
}

bool CheeseburgerTorchClient::initWithTask(task_t task, void *security,
                                           UInt32 type,
                                           OSDictionary *properties)
{
    return IOUserClient::initWithTask(task, security, type, properties);
}

bool CheeseburgerTorchClient::start(IOService *provider)
{
    service_ = OSDynamicCast(AppleH6CamIn, provider);
    if (service_ == nullptr || !IOUserClient::start(provider)) return false;
    opened_ = service_->open(this);
    return opened_;
}

void CheeseburgerTorchClient::stop(IOService *provider)
{
    if (service_ != nullptr) {
        (void)service_->setLevel(0U);
        if (opened_) {
            service_->close(this);
            opened_ = false;
        }
    }
    service_ = nullptr;
    IOUserClient::stop(provider);
}

IOReturn CheeseburgerTorchClient::clientClose()
{
    if (service_ != nullptr) (void)service_->setLevel(0U);
    terminate();
    return kIOReturnSuccess;
}

IOReturn CheeseburgerTorchClient::externalMethod(
    uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *, OSObject *, void *)
{
    if (service_ == nullptr || args == nullptr) return kIOReturnNotReady;
    if (selector != 0U || args->scalarInputCount != 1U ||
        args->scalarInput == nullptr) {
        return kIOReturnUnsupported;
    }
    const uint64_t level = args->scalarInput[0];
    if (level > kTorchLevelMax) return kIOReturnBadArgument;
    const bool ok = service_->setLevel(static_cast<uint32_t>(level));
    if (__atomic_add_fetch(&gTorchCalls, 1U, __ATOMIC_RELAXED) <= 64U) {
        IOLog("CB-TORCH call level=%llu ok=%u\n",
              static_cast<unsigned long long>(level), ok ? 1U : 0U);
    }
    return ok ? kIOReturnSuccess : kIOReturnBusy;
}

namespace {

void registerTorchService(PmicButtons *pmic)
{
    if (gTorchService != nullptr || pmic == nullptr) return;
    if (!pmic->systemTorchAvailable()) {
        IOLog("CB-TORCH service unavailable\n");
        return;
    }
    IOService *parent = IOService::getResourceService();
    if (parent == nullptr) {
        IOLog("CB-TORCH service no-resource-service\n");
        return;
    }
    __atomic_store_n(&gSharedTorchPmic, pmic, __ATOMIC_RELEASE);
    AppleH6CamIn *service = new AppleH6CamIn;
    if (service == nullptr) {
        __atomic_store_n(&gSharedTorchPmic, nullptr, __ATOMIC_RELEASE);
        return;
    }
    bool attached = false, started = false, registered = false;
    if (service->init()) {
        service->setName("AppleH6CamIn");
        service->setProperty("NativeSandboxGrantProcess", "mediaserverd");
        attached = service->attach(parent);
        if (attached) started = service->start(parent);
        if (started) {
            service->registerService();
            registered = true;
        }
    }
    IOLog("CB-TORCH service attached=%d started=%d registered=%d\n",
          attached ? 1 : 0, started ? 1 : 0, registered ? 1 : 0);
    if (registered) {
        gTorchService = service;
    } else {
        __atomic_store_n(&gSharedTorchPmic, nullptr, __ATOMIC_RELEASE);
        if (attached) service->detach(parent);
        if (started) service->stop(parent);
        service->release();
    }
}

}  // namespace

namespace {

IOService *gHapticServiceAudio = nullptr;
IOService *gHapticServiceButton = nullptr;

void registerHapticServices(PmicButtons *pmic)
{
    if (gHapticServiceAudio != nullptr || gHapticServiceButton != nullptr ||
        pmic == nullptr) {
        return;
    }
    const uint32_t services =
        __atomic_add_fetch(&gHapticServiceLogs, 1U, __ATOMIC_RELAXED);
    if (!pmic->systemHapticAvailable()) {
        IOLog("CB-HAP service unavailable stage=%u\n", services);
        return;
    }
    IOService *parent = IOService::getResourceService();
    if (parent == nullptr) {
        IOLog("CB-HAP service no-resource-service stage=%u\n", services);
        return;
    }
    __atomic_store_n(&gSharedHapticPmic, pmic, __ATOMIC_RELEASE);
    const char *names[2] = {
        "AppleSPUHapticsAudioDriver",
        "AppleSPUButtonDriver",
    };
    IOService **slots[2] = {&gHapticServiceAudio, &gHapticServiceButton};
    for (uint32_t i = 0; i < 2U; ++i) {
        CheeseburgerHapticsService *service = new CheeseburgerHapticsService;
        if (service == nullptr) continue;
        bool attached = false;
        bool started = false;
        bool registered = false;
        if (service->init()) {
            service->setName(names[i]);
            service->setProperty("Button Haptics Asset Interface", 1ULL, 32);
            // backboardd hosts Haptics/ButtonResolver for the 20G81 UI.
            // Grant only this bounded service client past the user-client MACF
            // check; the hardware still uses the existing PMIC state machine.
            service->setProperty("NativeSandboxGrantProcess", "backboardd,mediaserverd");
            attached = service->attach(parent);
            if (attached) started = service->start(parent);
            if (started) {
                service->registerService();
                registered = true;
            }
        }
        IOLog("CB-HAP service name=%s attached=%d started=%d registered=%d\n",
              names[i], attached ? 1 : 0, started ? 1 : 0, registered ? 1 : 0);
        if (registered) {
            *slots[i] = service;
        } else {
            if (attached) service->detach(parent);
            if (started) service->stop(parent);
            service->release();
        }
    }
    if (gHapticServiceAudio == nullptr && gHapticServiceButton == nullptr) {
        __atomic_store_n(&gSharedHapticPmic, nullptr, __ATOMIC_RELEASE);
    }
}

void unregisterHapticPmic(PmicButtons *pmic)
{
    PmicButtons *expected = pmic;
    __atomic_compare_exchange_n(&gSharedHapticPmic, &expected, nullptr, false,
                                __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    expected = pmic;
    __atomic_compare_exchange_n(&gSharedTorchPmic, &expected, nullptr, false,
                                __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

}  // namespace

/*
 * NativeCheeseburgerInput emits ordinary Digitizer/Touch reports.  The
 * generic IOHIDEventDriver turns those into per-finger IOHIDEvents, but it
 * never sets kIOHIDDigitizerEventFromEdgeTip.  UIKit therefore sees edge type
 * 0 for a touch that began at the panel edge, and SpringBoard's bottom-edge
 * Control Center recognizer does not activate.
 *
 * IOHIDFamily-1915.140.3 (the exact 20G81 build) exposes dispatchEvent at
 * IOHIDEventDriver vtable slot 198: IOService contributes 168 slots and the
 * IOHIDEventService new virtuals put dispatchEvent 30 places after slot 168
 * (setSystemProperties is the extra new virtual before the reserved methods).
 * IOHIDEvent has getType/getIntegerValue/setIntegerValue/getFixedValue at
 * slots 18/23/24/25.  The values below are taken from that exact source tag;
 * they are not the slot numbers from another IOHIDFamily build.
 *
 * Install a private copy of only this touch driver's vtable, preserving every
 * other slot and every other HID service.  The wrapper latches only contacts
 * that begin in the bottom 48 panel pixels, retains the bit through the
 * contact's lifetime, and clears it on lift/cancel so a reused contact
 * identifier is classified from its new start position.
 */
namespace touch_edge {
enum : uint16_t {
    kDriverSlots = 256,
    kDispatchEventSlot = 198,
    kGetTypeSlot = 18,
    kGetIntegerSlot = 23,
    kSetIntegerSlot = 24,
    kGetFixedSlot = 25,
    kContactIds = 256,
};
enum : uint32_t {
    kDigitizerType = 11,
    kFieldX = 0x0b0000U,
    kFieldY = 0x0b0001U,
    kFieldIndex = 0x0b0005U,
    kFieldEventMask = 0x0b0007U,
    kFieldTouch = 0x0b0009U,
    kMaskTouch = 1U << 1,
    kMaskCancel = 1U << 7,
    kFromEdgeTip = 1U << 11,
};
static constexpr uint32_t kPanelHeight = 1920U;
static constexpr uint32_t kBottomEdgePixels = 48U;
static constexpr int32_t kBottomMinFixed =
    static_cast<int32_t>(65536U - (kBottomEdgePixels * 65536U / kPanelHeight));

static uintptr_t originalDispatch;
static volatile uint8_t bottomLatched[kContactIds];
static volatile uint32_t beginLogCount;
static volatile uint32_t markLogCount;
static volatile uint32_t collectionLogCount;
static volatile uint32_t skippedChildren;

template <typename R, typename... A>
static R call(void *object, unsigned slot, A... args)
{
    uintptr_t *table = *reinterpret_cast<uintptr_t **>(object);
    return reinterpret_cast<R (*)(void *, A...)>(table[slot])(object, args...);
}

static uint32_t eventMask(void *event)
{
    return static_cast<uint32_t>(
        call<int32_t, uint32_t, IOOptionBits>(event, kGetIntegerSlot,
            kFieldEventMask, 0));
}

static bool markFinger(void *event)
{
    if (call<uint32_t, IOOptionBits>(event, kGetTypeSlot, 0) !=
        kDigitizerType) {
        return false;
    }

    const int32_t signedIndex = call<int32_t, uint32_t, IOOptionBits>(
        event, kGetIntegerSlot, kFieldIndex, 0);
    if (signedIndex < 0 || signedIndex >= static_cast<int32_t>(kContactIds)) {
        __atomic_fetch_add(&skippedChildren, 1U, __ATOMIC_RELAXED);
        return false;
    }
    const uint32_t index = static_cast<uint32_t>(signedIndex);
    const uint32_t mask = eventMask(event);
    const bool touch = call<int32_t, uint32_t, IOOptionBits>(
        event, kGetIntegerSlot, kFieldTouch, 0) != 0;

    if ((mask & kMaskTouch) != 0U && touch) {
        const int32_t x = call<int32_t, uint32_t, IOOptionBits>(
            event, kGetFixedSlot, kFieldX, 0);
        const int32_t y = call<int32_t, uint32_t, IOOptionBits>(
            event, kGetFixedSlot, kFieldY, 0);
        const bool bottom = y >= kBottomMinFixed;
        bottomLatched[index] = bottom ? 1U : 0U;
        if (__atomic_fetch_add(&beginLogCount, 1U, __ATOMIC_RELAXED) < 128U) {
            IOLog("CB-EDGE begin id=%u mask=%x touch=%u x=%x y=%x bottom=%u\n",
                  index, mask, touch ? 1U : 0U,
                  static_cast<unsigned>(x), static_cast<unsigned>(y),
                  bottom ? 1U : 0U);
        }
    }

    const bool latched = bottomLatched[index] != 0U;
    if (latched) {
        call<void, uint32_t, int32_t, IOOptionBits>(event,
            kSetIntegerSlot, kFieldEventMask,
            static_cast<int32_t>(mask | kFromEdgeTip), 0);
        if (__atomic_fetch_add(&markLogCount, 1U, __ATOMIC_RELAXED) < 128U) {
            IOLog("CB-EDGE mark id=%u mask=%x->%x\n", index, mask,
                  mask | kFromEdgeTip);
        }
    }

    if (!touch || (mask & kMaskCancel) != 0U) {
        bottomLatched[index] = 0U;
    }
    return latched;
}

static void dispatch(IOService *self, OSObject *event, IOOptionBits options)
{
    if (event != nullptr &&
        call<uint32_t, IOOptionBits>(event, kGetTypeSlot, 0) ==
            kDigitizerType) {
        OSArray *children = *reinterpret_cast<OSArray **>(
            reinterpret_cast<uint8_t *>(event) + 24);
        if (children != nullptr && OSDynamicCast(OSArray, children) != nullptr &&
            children->getCount() != 0U) {
            bool any = false;
            const uint32_t count = children->getCount();
            for (uint32_t i = 0; i < count; ++i) {
                OSObject *child = children->getObject(i);
                if (child != nullptr && child->metaCast("IOHIDEvent")) {
                    any |= markFinger(child);
                } else {
                    __atomic_fetch_add(&skippedChildren, 1U, __ATOMIC_RELAXED);
                }
            }
            if (any) {
                const uint32_t mask = eventMask(event);
                call<void, uint32_t, int32_t, IOOptionBits>(event,
                    kSetIntegerSlot, kFieldEventMask,
                    static_cast<int32_t>(mask | kFromEdgeTip), 0);
                if (__atomic_fetch_add(&collectionLogCount, 1U,
                        __ATOMIC_RELAXED) < 64U) {
                    IOLog("CB-EDGE coll n=%u mask=%x->%x\n", count, mask,
                          mask | kFromEdgeTip);
                }
            }
        } else if (children == nullptr) {
            (void)markFinger(event);
        }
    }

    if (originalDispatch != 0U) {
        reinterpret_cast<void (*)(IOService *, OSObject *, IOOptionBits)>(
            originalDispatch)(self, event, options);
    }
}

static IOService *findEventDriver(IOService *parent, uint32_t depth)
{
    if (parent == nullptr || depth == 0U) return nullptr;
    OSIterator *iterator = parent->getChildIterator(gIOServicePlane);
    if (iterator == nullptr) return nullptr;
    IOService *found = nullptr;
    while (OSObject *object = iterator->getNextObject()) {
        IOService *entry = OSDynamicCast(IOService, object);
        if (entry == nullptr) continue;
        const OSMetaClass *meta = entry->getMetaClass();
        if (meta != nullptr &&
            strcmp(meta->getClassName(), "IOHIDEventDriver") == 0) {
            found = entry;
            break;
        }
        found = findEventDriver(entry, depth - 1U);
        if (found != nullptr) break;
    }
    iterator->release();
    return found;
}

static bool install(IORegistryEntry *driver)
{
    if (driver == nullptr || originalDispatch != 0U) return false;
    uintptr_t *table = *reinterpret_cast<uintptr_t **>(driver);
    if (table == nullptr) return false;
    uintptr_t *copy = static_cast<uintptr_t *>(
        IOMalloc(kDriverSlots * sizeof(uintptr_t)));
    if (copy == nullptr) return false;
    memcpy(copy, table, kDriverSlots * sizeof(uintptr_t));
    originalDispatch = copy[kDispatchEventSlot];
    copy[kDispatchEventSlot] = reinterpret_cast<uintptr_t>(&dispatch);
    __asm__ volatile("dmb ish" ::: "memory");
    *reinterpret_cast<uintptr_t **>(driver) = copy;
    IOLog("CB-EDGE install slots=%u dispatch=%u original=%p bottomY=%u\n",
          static_cast<unsigned>(kDriverSlots),
          static_cast<unsigned>(kDispatchEventSlot),
          reinterpret_cast<void *>(originalDispatch),
          static_cast<unsigned>(kBottomMinFixed));
    return true;
}

static bool installed()
{
    return originalDispatch != 0U;
}
}  // namespace touch_edge

class NativeCheeseburgerInput : public IOHIDDevice {
    OSDeclareDefaultStructors(NativeCheeseburgerInput)
public:
    enum Mode : uint8_t { kTouchMode = 1, kKeyMode = 2 };
private:
    Mode mode_ = kTouchMode;
    IOWorkLoop *workLoop_ = nullptr;
    IOTimerEventSource *timer_ = nullptr;
    SynapticsTouch touch_;
    PmicButtons pmic_;
    uint32_t touchPollFailures_ = 0;
    uint32_t touchBackoff_ = 0;
    uint32_t touchReports_ = 0;
    uint32_t touchReportOk_ = 0;
    uint32_t touchReportFail_ = 0;
    uint32_t touchDownEdges_ = 0;
    uint32_t touchUpEdges_ = 0;
    uint32_t touchMoves_ = 0;
    uint16_t touchLastRawX_ = 0;
    uint16_t touchLastRawY_ = 0;
    bool touchHavePrevious_ = false;
    uint16_t previousMask_ = 0;
    uint16_t previousNormX_[kMaxTouchSlots] = {};
    uint16_t previousNormY_[kMaxTouchSlots] = {};
    uint32_t touchFullScanCounter_ = 0;
    uint32_t touchPowerGeneration_ = 0;
    bool touchLoggedError_ = false;
    bool touchLoggedBitmapMiss_ = false;
    DebouncedButton debounce_[3] = {};
    uint8_t keyStableMask_ = 0;
    uint8_t keyPhysicalMask_ = 0;
    KeyChordTracker keyChord_ = {};
    uint32_t keyRawMask_ = 0;
    uint8_t keyReports_ = 0;
    uint8_t keyReportOk_ = 0;
    uint8_t keyReportFail_ = 0;
    uint32_t keyDownEdges_ = 0;
    uint32_t keyUpEdges_ = 0;
    uint32_t keyHomeDownEdges_ = 0;
    uint32_t keyHomeUpEdges_ = 0;
    uint32_t touchEdgeProbeTicks_ = 0;
    bool touchEdgeReady_ = false;

    void maybeInstallTouchEdgeBridge()
    {
        if (touchEdgeReady_) return;
        if ((touchEdgeProbeTicks_++ & 15U) != 0U) return;
        IOService *driver = touch_edge::findEventDriver(this, 4U);
        if (driver != nullptr &&
            (touch_edge::install(driver) || touch_edge::installed())) {
            touchEdgeReady_ = true;
        }
    }

public:
    void setMode(Mode mode) { mode_ = mode; }

    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override
    {
        if (out == nullptr) return kIOReturnBadArgument;
        const uint8_t *data = mode_ == kTouchMode ? kTouchDescriptor : kKeyDescriptor;
        const size_t length = mode_ == kTouchMode ? sizeof(kTouchDescriptor) : sizeof(kKeyDescriptor);
        *out = IOBufferMemoryDescriptor::withBytes(data, length, kIODirectionNone);
        return *out != nullptr ? kIOReturnSuccess : kIOReturnNoMemory;
    }

    OSString *newTransportString() const override
    {
        return OSString::withCString(mode_ == kTouchMode ? "I2C" : "SPMI");
    }

    OSString *newProductString() const override
    {
        return OSString::withCString(mode_ == kTouchMode ?
            "Cheeseburger Touchscreen" : "Cheeseburger Power/Volume Keys");
    }

    IOWorkLoop *getWorkLoop() const override { return workLoop_; }

    bool submitReport(const void *data, size_t length)
    {
        IOBufferMemoryDescriptor *buffer = IOBufferMemoryDescriptor::withBytes(
            data, length, kIODirectionNone);
        if (buffer == nullptr) return false;
        const IOReturn result = IOHIDDevice::handleReport(buffer, 0, 0);
        buffer->release();
        return result == kIOReturnSuccess;
    }

    static void timerFired(OSObject *owner, IOTimerEventSource *source)
    {
        NativeCheeseburgerInput *self = OSDynamicCast(NativeCheeseburgerInput, owner);
        if (!self) return;
        if (self->mode_ == kTouchMode) self->touchTick();
        else self->keysTick();
        source->setTimeoutMS(8);
    }

    void touchTick()
    {
        maybeInstallTouchEdgeBridge();
        const uint32_t powerGeneration =
            __atomic_load_n(&cb_input_power_events, __ATOMIC_ACQUIRE);
        if (powerGeneration != touchPowerGeneration_) {
            touchPowerGeneration_ = powerGeneration;
            releaseAllTouches();
            touchPollFailures_ = 0U;
            touchLoggedError_ = false;
            touchBackoff_ = 0U;
            const bool ready = touch_.probe();
            if (ready) {
                ++cb_input_touch_power_recoveries;
                cb_input_touch_error = 0;
                touchBackoff_ = 2U;
                IOLog("CB-IN touch power-ready events=%u recover=%u reads=%u\n",
                      powerGeneration, cb_input_touch_power_recoveries,
                      cb_input_touch_reads);
            } else {
                cb_input_touch_error = static_cast<int32_t>(touch_.bus.lastError_);
                IOLog("CB-IN touch power-failed events=%u err=%x phase=%x\n",
                      powerGeneration, static_cast<unsigned>(cb_input_touch_error),
                      touch_.bus.lastPhase_);
            }
            return;
        }
        if (!touch_.ready) return;
        if (touchBackoff_ != 0U) { --touchBackoff_; return; }

        bool forceFull = false;
        if (touch_.fullScanFallback) {
            forceFull = true;
        } else if ((++touchFullScanCounter_ & 7U) == 0U) {
            // If the attention bitmap ever misses a contact, the periodic
            // full-record check below detects it without logging per frame.
            forceFull = false;
        }
        DecodedTouchFrame frame = {};
        bool ok = touch_.readFrame(&frame, forceFull);
        if (ok && !touch_.fullScanFallback && frame.bitmap == 0U &&
            (touchFullScanCounter_ & 15U) == 0U) {
            DecodedTouchFrame scan = {};
            if (touch_.readFrame(&scan, true) && scan.bitmap != 0U) {
                frame = scan;
                if (!touchLoggedBitmapMiss_) {
                    touchLoggedBitmapMiss_ = true;
                    IOLog("CB-IN touch bitmap-miss bitmap=%x full=%x\n",
                          frame.bitmap, scan.bitmap);
                }
            }
        }
        if (!ok) {
            ++touchPollFailures_;
            cb_input_touch_error = static_cast<int32_t>(touch_.bus.lastError_);
            if (!touchLoggedError_) {
                touchLoggedError_ = true;
                IOLog("CB-IN touch error err=%x reads=%u fail=%u\n",
                      static_cast<unsigned>(cb_input_touch_error), cb_input_touch_reads,
                      touchPollFailures_);
            }
            if (touchPollFailures_ >= 3U) {
                releaseAllTouches();
                touchBackoff_ = 10U;
                if (touch_.recover()) {
                    touchPollFailures_ = 0U;
                    touchLoggedError_ = false;
                    IOLog("CB-IN touch recovered reads=%u\n", cb_input_touch_reads);
                }
            }
            return;
        }
        ++cb_input_touch_reads;
        if (touchPollFailures_ != 0U) {
            touchPollFailures_ = 0U;
            touchLoggedError_ = false;
            IOLog("CB-IN touch recovered reads=%u\n", cb_input_touch_reads);
        }

        uint8_t report[62] = {};
        report[0] = kTouchReportId;
        uint8_t entry = 0;
        uint16_t currentMask = 0;
        uint16_t currentX[kMaxTouchSlots] = {};
        uint16_t currentY[kMaxTouchSlots] = {};
        for (uint8_t i = 0; i < touch_.slotsSupported && i < kMaxTouchSlots; ++i) {
            if ((frame.bitmap & (1U << i)) == 0U || !frame.slots[i].valid) continue;
            const uint16_t normX = normalizeAxis(frame.slots[i].x, touch_.maxX);
            const uint16_t normY = normalizeAxis(frame.slots[i].y, touch_.maxY);
            currentMask |= static_cast<uint16_t>(1U << i);
            currentX[i] = normX;
            currentY[i] = normY;
            touchLastRawX_ = frame.slots[i].x;
            touchLastRawY_ = frame.slots[i].y;
            if (entry < kTouchFingers) {
                uint8_t *finger = report + 1U + entry * 6U;
                finger[0] = 0x03U;
                finger[1] = static_cast<uint8_t>(i + 1U);
                finger[2] = static_cast<uint8_t>(normX);
                finger[3] = static_cast<uint8_t>(normX >> 8);
                finger[4] = static_cast<uint8_t>(normY);
                finger[5] = static_cast<uint8_t>(normY >> 8);
                ++entry;
            }
            if ((previousMask_ & (1U << i)) == 0U) ++touchDownEdges_;
        }
        uint8_t liftCount = 0;
        for (uint8_t i = 0; i < touch_.slotsSupported && i < kMaxTouchSlots; ++i) {
            if ((previousMask_ & (1U << i)) == 0U || (currentMask & (1U << i)) != 0U) continue;
            if (entry < kTouchFingers) {
                uint8_t *finger = report + 1U + entry * 6U;
                finger[0] = 0x02U;
                finger[1] = static_cast<uint8_t>(i + 1U);
                finger[2] = static_cast<uint8_t>(previousNormX_[i]);
                finger[3] = static_cast<uint8_t>(previousNormX_[i] >> 8);
                finger[4] = static_cast<uint8_t>(previousNormY_[i]);
                finger[5] = static_cast<uint8_t>(previousNormY_[i] >> 8);
                ++entry;
            }
            ++liftCount;
            ++touchUpEdges_;
        }
        report[61] = entry;
        bool changed = (currentMask != previousMask_) || liftCount != 0U;
        if (!changed) {
            for (uint8_t i = 0; i < touch_.slotsSupported && i < kMaxTouchSlots; ++i) {
                if ((currentMask & (1U << i)) != 0U &&
                    (currentX[i] != previousNormX_[i] || currentY[i] != previousNormY_[i])) {
                    changed = true;
                    ++touchMoves_;
                    break;
                }
            }
        }
        if (!changed || entry == 0U) return;
        ++touchReports_;
        cb_input_touch_reports = touchReports_;
        const bool sent = submitReport(report, sizeof(report));
        if (sent) {
            ++touchReportOk_;
            cb_input_touch_report_ok = touchReportOk_;
            const uint16_t priorMask = previousMask_;
            previousMask_ = currentMask;
            for (uint8_t i = 0; i < kMaxTouchSlots; ++i) {
                previousNormX_[i] = currentX[i];
                previousNormY_[i] = currentY[i];
            }
            touchHavePrevious_ = currentMask != 0U;
            if (currentMask == 0U) {
                IOLog("CB-IN touch up down=%u up=%u reports=%u ok=%u fail=%u\n",
                      touchDownEdges_, touchUpEdges_, touchReports_, touchReportOk_, touchReportFail_);
            } else if (liftCount != 0U || (priorMask & currentMask) != currentMask) {
                IOLog("CB-IN touch down=%u up=%u active=%u reports=%u ok=%u fail=%u raw=%u/%u\n",
                      touchDownEdges_, touchUpEdges_, popcount32(currentMask),
                      touchReports_, touchReportOk_, touchReportFail_,
                      touchLastRawX_, touchLastRawY_);
            }
        } else {
            ++touchReportFail_;
            cb_input_touch_report_fail = touchReportFail_;
        }
    }

    void releaseAllTouches()
    {
        if (!touchHavePrevious_ || previousMask_ == 0U) return;
        uint8_t report[62] = {};
        report[0] = kTouchReportId;
        uint8_t entry = 0;
        for (uint8_t i = 0; i < kMaxTouchSlots; ++i) {
            if ((previousMask_ & (1U << i)) == 0U) continue;
            uint8_t *finger = report + 1U + entry * 6U;
            finger[0] = 0x02U;
            finger[1] = static_cast<uint8_t>(i + 1U);
            finger[2] = static_cast<uint8_t>(previousNormX_[i]);
            finger[3] = static_cast<uint8_t>(previousNormX_[i] >> 8);
            finger[4] = static_cast<uint8_t>(previousNormY_[i]);
            finger[5] = static_cast<uint8_t>(previousNormY_[i] >> 8);
            ++entry;
        }
        report[61] = entry;
        ++touchReports_;
        if (submitReport(report, sizeof(report))) {
            ++touchReportOk_;
            previousMask_ = 0U;
            touchHavePrevious_ = false;
            ++touchUpEdges_;
        } else {
            ++touchReportFail_;
        }
        cb_input_touch_reports = touchReports_;
        cb_input_touch_report_ok = touchReportOk_;
        cb_input_touch_report_fail = touchReportFail_;
    }

    void keysTick()
    {
        pmic_.torchTick();
        pmic_.hapticTick();
        uint32_t raw = 0;
        const uint32_t valid = pmic_.sample(&raw);
        keyRawMask_ = raw;
        cb_input_keys_raw = raw;
        cb_input_keys_reads++;
        uint8_t nextMask = 0U;
        for (uint32_t i = 0; i < 3U; ++i) {
            const bool oneValid = (valid & (1U << i)) != 0U;
            const bool rawActive = (raw & (1U << i)) != 0U;
            const uint8_t debounceSamples = (i == 0U) ? 1U : 3U;
            const bool before = debounce_[i].stable;
            const bool event = sampleDebouncedButton(&debounce_[i], oneValid, rawActive,
                                                     debounceSamples);
            const bool after = debounce_[i].stable;
            if (after) nextMask |= static_cast<uint8_t>(1U << i);
            if (event && after != before) {
                if (after) {
                    ++keyDownEdges_;
                    // Touch and key devices are independent.  Publish a wake
                    // generation so the touch timer reinitialises its hardware
                    // after the display power key changes panel state.
                    if (i == 0U)
                        __atomic_add_fetch(&cb_input_power_events, 1U,
                                           __ATOMIC_RELEASE);
                } else {
                    ++keyUpEdges_;
                }
            }
        }
        keyPhysicalMask_ = nextMask;
        const uint8_t reportMask = updateKeyChordReport(&keyChord_, nextMask,
                                                        kVolumeChordWindowTicks);
        if (reportMask == keyStableMask_) return;
        const uint8_t previousReport = keyStableMask_;
        keyStableMask_ = reportMask;
        if ((reportMask & kReportHomeBit) != 0U &&
            (previousReport & kReportHomeBit) == 0U) {
            ++keyHomeDownEdges_;
        } else if ((reportMask & kReportHomeBit) == 0U &&
                   (previousReport & kReportHomeBit) != 0U) {
            ++keyHomeUpEdges_;
        }
        cb_input_keys_mask = keyStableMask_;
        const uint8_t report[2] = {kKeyReportId, keyStableMask_};
        const bool sent = submitReport(report, sizeof(report));
        ++keyReports_;
        if (sent) ++keyReportOk_;
        else ++keyReportFail_;
        cb_input_keys_reports = keyReports_;
        cb_input_keys_report_ok = keyReportOk_;
        cb_input_keys_report_fail = keyReportFail_;
        IOLog("CB-IN keys raw=%u phys=%u mask=%u down=%u up=%u home=%u/%u "
              "reports=%u ok=%u fail=%u\n", keyRawMask_, keyPhysicalMask_,
              keyStableMask_, keyDownEdges_, keyUpEdges_, keyHomeDownEdges_,
              keyHomeUpEdges_, keyReports_, keyReportOk_, keyReportFail_);
    }

public:
    bool start(IOService *provider) override
    {
        workLoop_ = IOWorkLoop::workLoop();
        if (workLoop_ == nullptr) return false;

        bool hardwareReady = false;
        if (mode_ == kTouchMode) {
            hardwareReady = touch_.probe();
            if (!hardwareReady) {
                IOLog("CB-IN touch unavailable err=%x stage=%u\n",
                      static_cast<unsigned>(cb_input_touch_error), cb_input_touch_stage);
            }
        } else {
            uint32_t hapticMode = 0;
            uint32_t hapticRequestMs = 0;
            uint32_t torchMode = 0;
            uint32_t batteryMode = 0;
            (void)PE_get_default("cheeseburger-haptic", &hapticMode, sizeof(hapticMode));
            if (!PE_get_default("cheeseburger-haptic-test-ms", &hapticRequestMs,
                                sizeof(hapticRequestMs))) {
                hapticRequestMs = 0;
            }
            if (!PE_get_default("cheeseburger-torch", &torchMode, sizeof(torchMode)))
                torchMode = 0;
            if (!PE_get_default("cheeseburger-battery", &batteryMode, sizeof(batteryMode)))
                batteryMode = 0;
            hardwareReady = pmic_.init(hapticMode, hapticRequestMs,
                                       torchMode, batteryMode);
            if (hardwareReady) {
                cb_input_keys_stage = 1U;
                registerHapticServices(&pmic_);
                registerTorchService(&pmic_);
                IOLog("CB-IN keys init arb=%x feat=%x ppid=%x/%x/%x apid=%d/%d/%d own=%u/%u/%u raw=%x/%x/%x\n",
                       pmic_.version_, pmic_.features_, kPmicPonPpid, kPmicGpio5Ppid, kPmicGpio6Ppid,
                       pmic_.apid_[0], pmic_.apid_[1], pmic_.apid_[2],
                       pmic_.owner_[0], pmic_.owner_[1], pmic_.owner_[2],
                       pmic_.rawPon_, pmic_.rawGpio5_, pmic_.rawGpio6_);
            } else {
                cb_input_keys_stage = 0xffU;
                IOLog("CB-IN keys unavailable\n");
            }
        }
        if (!hardwareReady) {
            if (workLoop_) { workLoop_->release(); workLoop_ = nullptr; }
            return false;
        }

        const char *inputIdentity = (mode_ == kTouchMode) ? "CheeseburgerTouch" : "CheeseburgerKeys";
        if (!setProperty("HIDDefaultBehavior", true) ||
            !setProperty("Built-In", true) ||
            !setProperty("PhysicalDeviceUniqueID", inputIdentity)) {
            releaseHardware();
            return false;
        }
        if (mode_ == kTouchMode) {
            setProperty("PrimaryUsagePage", static_cast<unsigned long long>(0x0d), 32);
            setProperty("PrimaryUsage", static_cast<unsigned long long>(0x04), 32);
            setProperty("DisplayIntegrated", true);
            setProperty("DigitizerCollectionDispatch", true);
        } else {
            setProperty("PrimaryUsagePage", static_cast<unsigned long long>(0x0c), 32);
            setProperty("PrimaryUsage", static_cast<unsigned long long>(0x01), 32);
            setProperty("IOProbeScore", static_cast<unsigned long long>(50000), 32);
        }
        if (!IOHIDDevice::start(provider)) {
            releaseHardware();
            return false;
        }
        timer_ = IOTimerEventSource::timerEventSource(this, timerFired);
        if (timer_ == nullptr || workLoop_->addEventSource(timer_) != kIOReturnSuccess) {
            releaseHardware();
            IOHIDDevice::stop(provider);
            return false;
        }
        timer_->setTimeoutMS(8);
        if (mode_ == kKeyMode && pmic_.batteryMode_ != 0U) {
            (void)startBatteryBringup(this, &pmic_, pmic_.batteryMode_, workLoop_);
        }
        return true;
    }

    void stop(IOService *provider) override
    {
        if (timer_) {
            timer_->cancelTimeout();
            if (workLoop_) workLoop_->removeEventSource(timer_);
            timer_->release();
            timer_ = nullptr;
        }
        releaseHardware();
        IOHIDDevice::stop(provider);
    }

    void free() override
    {
        releaseHardware();
        if (workLoop_) { workLoop_->release(); workLoop_ = nullptr; }
        IOHIDDevice::free();
    }

private:
    void releaseHardware()
    {
        if (mode_ == kTouchMode) {
            touch_.bus.release();
        } else {
            stopBatteryBringup(workLoop_);
            unregisterHapticPmic(&pmic_);
            pmic_.release();
        }
    }
};

OSDefineMetaClassAndStructors(NativeCheeseburgerInput, IOHIDDevice)

extern "C" IOService *native_cheeseburger_input_allocate(void)
{
    return new NativeCheeseburgerInput;
}

namespace {

bool gInputStarted = false;
uint32_t gInputGates = 0;

void inputThread(void *context, wait_result_t)
{
    thread_set_thread_name(current_thread(), "cheeseburger-input");
    const uint32_t gates = context ? *static_cast<uint32_t *>(context) : 0U;
    IOService *resource = nullptr;
    if (!loadHidFamilyAndResource(&resource)) {
        IOLog("CB-IN init IOHIDResource unavailable\n");
        thread_terminate(current_thread());
        return;
    }

    const OSMetaClass *hidDeviceMeta = nullptr;
    const OSSymbol *metaName = OSSymbol::withCString("IOHIDDevice");
    if (metaName) {
        hidDeviceMeta = OSMetaClass::getMetaClassWithName(metaName);
        metaName->release();
    }
    const uint32_t hidSize = hidDeviceMeta ? hidDeviceMeta->getClassSize() : 0U;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    int metaStatus = -1;
    if (handle) {
        native_cheeseburger_input_static_init();
        metaStatus = OSMetaClass::postModLoad(handle);
    }
    IOLog("CB-IN init hid=%u meta=%d resource=%p\n", hidSize, metaStatus, resource);
    if (hidSize != 0xd0U || metaStatus != 0) {
        resource->release();
        thread_terminate(current_thread());
        return;
    }

    for (uint32_t mode = NativeCheeseburgerInput::kTouchMode;
         mode <= NativeCheeseburgerInput::kKeyMode; ++mode) {
        if ((mode == NativeCheeseburgerInput::kTouchMode && (gates & 1U) == 0U) ||
            (mode == NativeCheeseburgerInput::kKeyMode && (gates & 2U) == 0U)) continue;
        IOService *device = native_cheeseburger_input_allocate();
        NativeCheeseburgerInput *input = OSDynamicCast(NativeCheeseburgerInput, device);
        if (!input) continue;
        input->setMode(static_cast<NativeCheeseburgerInput::Mode>(mode));
        bool attached = false;
        bool started = false;
        if (input->init()) {
            attached = input->attach(resource);
            if (attached) started = input->start(resource);
        }
        IOLog("CB-IN device mode=%u attached=%d started=%d\n",
              mode, attached ? 1 : 0, started ? 1 : 0);
        if (!started) {
            if (attached) input->detach(resource);
            input->release();
        }
    }
    resource->release();
    thread_terminate(current_thread());
}

}  // namespace

extern "C" void native_cheeseburger_input_start(void)
{
    if (gInputStarted) return;
    uint32_t touchPower = 0;
    uint32_t touchStatus = 0;
    const bool haveTouchPower = PE_parse_boot_argn("cb-tp", &touchPower, sizeof(touchPower));
    const bool haveTouchStatus = PE_parse_boot_argn("cb-ts", &touchStatus, sizeof(touchStatus));
    if (haveTouchPower || haveTouchStatus) {
        IOLog("CB-IN uefi-tp tag=%08x detail=%08x stage=%u result=%u handle=%02x locate=%02x rev=%02x create=%02x request=%02x\n",
              touchPower, touchStatus, (touchPower >> 16) & 0xffU, (touchPower >> 8) & 0xffU,
              touchPower & 0xffU, touchStatus & 0xffU, (touchStatus >> 8) & 0xffU,
              (touchStatus >> 16) & 0xffU, (touchStatus >> 24) & 0xffU);
    }
    uint32_t touchEnabled = 0;
    uint32_t keysEnabled = 0;
    (void)PE_parse_boot_argn("cheeseburger-touch", &touchEnabled, sizeof(touchEnabled));
    (void)PE_parse_boot_argn("cheeseburger-buttons", &keysEnabled, sizeof(keysEnabled));
    if (touchEnabled == 0U && keysEnabled == 0U) {
        IOLog("CB-IN disabled\n");
        return;
    }
    gInputGates = (touchEnabled ? 1U : 0U) | (keysEnabled ? 2U : 0U);
    gInputStarted = true;
    thread_t thread = nullptr;
    if (kernel_thread_start(inputThread, &gInputGates, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        IOLog("CB-IN thread-start-failed gates=%u\n", gInputGates);
        gInputStarted = false;
    }
}
