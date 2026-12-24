// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// OnePlus 5 MSM8998 USB A0 board probe.
//
// Firmware has already brought up the single DWC3 controller for fastboot.
// This initial stage is strictly read-only: it verifies the firmware handoff
// power/clock/reset and QUSB2 state in GCC, waits a bounded interval for a
// valid Synopsys core ID, then records hardware parameters, role, VBUS/link
// state and policy intent.  It does not write the controller, attach an IRQ,
// submit a transfer or expose CDC.  Failure unwinds only this service.

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSArray.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSMetaClass.h>
#include <string.h>
#include <libkern/OSKextLib.h>

#include "CheeseburgerUsb.h"
#include "CheeseburgerUsbPolicy.h"
#include "native/USBConsoleBridge.h"
#include "native/QcomUSB.h"
#include "native/QcomUSBDevice.h"
#include <IOKit/usb/IOUSBDeviceControlRequest.h>

extern "C" {
volatile uint32_t cheeseburger_usb_stage;
volatile uint32_t cheeseburger_usb_error;
volatile uint32_t cheeseburger_usb_id;
volatile uint32_t cheeseburger_usb_hwparams[8];
volatile uint32_t cheeseburger_usb_gcc_checks;
volatile uint32_t cheeseburger_usb_qusb_status;
volatile uint32_t cheeseburger_usb_qusb_powerdown;
volatile uint32_t cheeseburger_usb_qscratch_hs;
volatile uint32_t cheeseburger_usb_qscratch_ss;
volatile uint32_t cheeseburger_usb_gctl;
volatile uint32_t cheeseburger_usb_dcfg;
volatile uint32_t cheeseburger_usb_dsts;
volatile uint32_t cheeseburger_usb_role;
volatile uint32_t cheeseburger_usb_link;
volatile uint32_t cheeseburger_usb_vbus;
volatile uint32_t cheeseburger_usb_irq_count;
volatile uint32_t cheeseburger_usb_policy_state;
volatile uint32_t cheeseburger_usb_cdc_requested;
volatile uint32_t cheeseburger_usb_bus_status;
volatile uint32_t cheeseburger_usb_bus_regs[16];
volatile uint32_t cheeseburger_usb_poll_count;
volatile uint32_t cheeseburger_usb_event_count;
volatile uint32_t cheeseburger_usb_last_event;
volatile uint32_t cheeseburger_usb_fault_code;
volatile uint32_t cheeseburger_usb_ctl_diag[12];
volatile uint32_t cheeseburger_usb_mux_diag[8];
volatile uint32_t cheeseburger_usb_mux_ep_submit[4];
volatile uint32_t cheeseburger_usb_mux_ep_fail[4];
volatile uint32_t cheeseburger_usb_mux_ep_complete[4];
volatile uint32_t cheeseburger_usb_mux_ep_last_status[4];
volatile uint32_t cheeseburger_usb_mux_pkt[16];
volatile char cheeseburger_usb_mux_peer_text[96];
volatile uint32_t cheeseburger_usb_mux_peer_ready;
}

namespace {

constexpr uint64_t kDwc3Base = 0x0a800000ULL;
constexpr uint32_t kDwc3Bytes = 0xcd00U;
constexpr uint64_t kQscratchBase = 0x0a8f8800ULL;
constexpr uint32_t kQscratchBytes = 0x400U;

// MSM8998 GCC is always-on SoC clock/reset infrastructure.  The offsets and
// branch semantics come from mainline Linux drivers/clk/qcom/gcc-msm8998.c,
// drivers/clk/qcom/clk-branch.h and drivers/clk/qcom/gdsc.c.
constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0xb0000U;
constexpr uint32_t kGccCfgNocUsb3Axi = 0x5018;
constexpr uint32_t kGccAggre1Usb3Axi = 0x82024;
constexpr uint32_t kGccUsb30Master = 0xf008;
constexpr uint32_t kGccUsb30Sleep = 0xf00c;
constexpr uint32_t kGccUsb30MockUtmi = 0xf010;
constexpr uint32_t kGccUsbPhyCfgAhb2Phy = 0x6a004;
constexpr uint32_t kGccRx1Usb2Clkref = 0x88014;
constexpr uint32_t kGccUsb30Gdsc = 0xf004;
constexpr uint32_t kGccUsb30Bcr = 0xf000;
constexpr uint32_t kGccUsbPhyCfgAhb2PhyBcr = 0x6a000;
constexpr uint32_t kGccQusb2PhyPrimBcr = 0x12000;

// MSM8998 QUSB2 PHY.  mainline Linux phy-qcom-qusb2.c: PLL_STATUS=0x1a0
// (CORE_READY_STATUS bit 0) and PORT_POWERDOWN=0x210 (POWER_DOWN bit 0).
constexpr uint64_t kQusb2Base = 0x0c012000ULL;
constexpr uint32_t kQusb2Bytes = 0x2a8U;
constexpr uint32_t kQusb2PllStatus = 0x1a0;
constexpr uint32_t kQusb2Powerdown = 0x210;
// cheeseburger qcom,qusb-phy-init-seq (LineageOS device DT), value/offset pairs.
constexpr uint32_t kQusb2Pll = 0x000;
constexpr uint32_t kQusb2PllAnalogControlsTwo = 0x004;
constexpr uint32_t kQusb2PllCmode = 0x02c;
constexpr uint32_t kQusb2PllLockDelay = 0x184;
constexpr uint32_t kQusb2PllClockInverters = 0x18c;
constexpr uint32_t kQusb2ChgControl2 = 0x21c;
constexpr uint32_t kQusb2PortTune1 = 0x23c;
constexpr uint32_t kQusb2PortTune2 = 0x240;
struct Qusb2InitEntry { uint32_t offset; uint32_t value; };
constexpr Qusb2InitEntry kCheeseburgerQusb2Init[] = {
    {kQusb2Pll, 0x80},
    {kQusb2PllAnalogControlsTwo, 0x13},
    {kQusb2PllClockInverters, 0x7c},
    {kQusb2PllCmode, 0x80},
    {kQusb2PllLockDelay, 0x0a},
    {kQusb2ChgControl2, 0x9c},
    {kQusb2PortTune1, 0xf0},
    {kQusb2PortTune2, 0x0f},
};

// Synopsys DWC3 register offsets from mainline Linux dwc3/core.h.
constexpr uint32_t kDwc3Gctl = 0xc110;
constexpr uint32_t kDwc3Gsnpsid = 0xc120;
constexpr uint32_t kDwc3Ghwparams0 = 0xc140;
constexpr uint32_t kDwc3Dcfg = 0xc700;
constexpr uint32_t kDwc3Dsts = 0xc70c;
constexpr uint32_t kDwc3QscratchHsPhyCtrl = 0x10;
constexpr uint32_t kDwc3QscratchSsPhyCtrl = 0x30;
constexpr uint32_t kDwc3QscratchGeneralCfg = 0x08;
// QSCRATCH glue for a USB2-only (HS) DWC3 core, as used by mainline
// dwc3-qcom for msm8998 oneplus5 ("qcom,select-utmi-as-pipe-clk") and by
// the downstream dwc3-msm device-mode VBUS override.
constexpr uint32_t kQscratchPipeUtmiClkSel = 1U << 0;
constexpr uint32_t kQscratchPipe3PhyStatusSw = 1U << 3;
constexpr uint32_t kQscratchPipeUtmiClkDis = 1U << 8;
constexpr uint32_t kQscratchSwSessvldSel = 1U << 28;
constexpr uint32_t kQscratchLane0PwrPresent = 1U << 24;

constexpr uint32_t kDwc3SynopsysIpMask = 0xffff0000U;
constexpr uint32_t kDwc3SynopsysIp = 0x55330000U;
constexpr uint32_t kBranchClkOff = 0x80000000U;
constexpr uint32_t kBranchFsmStatus = 0x70000000U;
constexpr uint32_t kBranchFsmStatusOn = 0x10000000U;
constexpr uint32_t kGdscPowerOn = 0x80000000U;
constexpr uint32_t kQusbCoreReady = 0x1U;
constexpr uint32_t kQusbPowerDown = 0x1U;
constexpr uint32_t kQscratchUtmiOtgVbusValid = 1U << 20;

constexpr uint32_t kGccClockCheckCount = 7U;
constexpr uint32_t kGccGdscCheck = 1U << 7;
constexpr uint32_t kGccCoreResetCheck = 1U << 8;
constexpr uint32_t kGccPhyCfgResetCheck = 1U << 9;
constexpr uint32_t kGccQusbResetCheck = 1U << 10;
constexpr uint32_t kGccAllChecks = (1U << 11) - 1U;

bool compatibleContains(IOService *provider, const char *needle)
{
    if (provider == nullptr || needle == nullptr) {
        return false;
    }
    OSData *compatible = OSDynamicCast(OSData, provider->getProperty("compatible"));
    if (compatible == nullptr || compatible->getBytesNoCopy() == nullptr) {
        return false;
    }
    const uint8_t *bytes = static_cast<const uint8_t *>(compatible->getBytesNoCopy());
    const size_t length = compatible->getLength();
    const size_t needleLength = strlen(needle) + 1;
    if (needleLength <= 1 || needleLength > length) {
        return false;
    }
    for (size_t at = 0; at + needleLength <= length; ++at) {
        if (memcmp(bytes + at, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

void storeU32(volatile uint32_t *destination, uint32_t value)
{
    __atomic_store_n(destination, value, __ATOMIC_RELEASE);
}

// Private CDC-only diagnostic experiment switch. pid.codes 1209:0001 is a
// shared, non-unique test VID/PID (https://pid.codes/1209/0001/): it must
// never be redistributed or shipped in a shared build. Only the console-only
// private test build takes this branch; the Apple-facing identity remains the
// default for the Mux configuration so both can coexist later.
constexpr bool kPrivateCdcTestIdentity = true;
struct PrivateCdcIdentityProperty { const char *key; uint8_t le32[4]; };
constexpr PrivateCdcIdentityProperty kPrivateCdcIdentity[] = {
    {"vendor-id",       {0x09, 0x12, 0x00, 0x00}},  // 0x00001209
    {"product-id",      {0x01, 0x00, 0x00, 0x00}},  // 0x00000001
    {"device-class",    {0x02, 0x00, 0x00, 0x00}},  // CDC, single-function layout
    {"device-subclass", {0x02, 0x00, 0x00, 0x00}},  // ACM
    {"device-protocol", {0x00, 0x00, 0x00, 0x00}},
};

}  // namespace

class CheeseburgerUsb : public QcomUSBController {
    OSDeclareDefaultStructors(CheeseburgerUsb)
private:
    IOMemoryMap *coreMap_ = nullptr;
    IOMemoryMap *qscratchMap_ = nullptr;
    IOMemoryMap *gccMap_ = nullptr;
    IOMemoryMap *qusbMap_ = nullptr;
    uintptr_t core_ = 0;
    uintptr_t qscratch_ = 0;
    uintptr_t gcc_ = 0;
    uintptr_t qusb_ = 0;
    QcomUSBDevice *device_ = nullptr;

    static uint32_t read32(uintptr_t base, uint32_t offset)
    {
        const uint32_t value = *reinterpret_cast<volatile uint32_t *>(base + offset);
        __asm__ volatile("dmb oshld" ::: "memory");
        return value;
    }

    static void write32(uintptr_t base, uint32_t offset, uint32_t value)
    {
        *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
        __asm__ volatile("dmb oshst" ::: "memory");
    }

    IOMemoryMap *mapPhysical(uint64_t address, uint32_t bytes)
    {
        IODeviceMemory *memory = IODeviceMemory::withRange(
            static_cast<IOPhysicalAddress>(address), static_cast<IOPhysicalLength>(bytes));
        if (memory == nullptr) {
            return nullptr;
        }
        IOMemoryMap *mapping = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
        memory->release();
        return mapping;
    }

    void releaseMappings()
    {
        delete fCore; fCore = nullptr;
        delete fRegisters; fRegisters = nullptr;
        if (fLoop != nullptr) { fLoop->release(); fLoop = nullptr; }
        if (qusbMap_ != nullptr) { qusbMap_->release(); qusbMap_ = nullptr; }
        if (gccMap_ != nullptr) { gccMap_->release(); gccMap_ = nullptr; }
        if (qscratchMap_ != nullptr) { qscratchMap_->release(); qscratchMap_ = nullptr; }
        if (coreMap_ != nullptr) { coreMap_->release(); coreMap_ = nullptr; }
        core_ = 0;
        qscratch_ = 0;
        gcc_ = 0;
        qusb_ = 0;
    }

    void resetDiagnostics()
    {
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageIdle);
        storeU32(&cheeseburger_usb_error, kCheeseburgerUsbErrorNone);
        storeU32(&cheeseburger_usb_id, 0);
        for (unsigned i = 0; i < 8; ++i) {
            storeU32(&cheeseburger_usb_hwparams[i], 0);
        }
        storeU32(&cheeseburger_usb_gcc_checks, 0);
        storeU32(&cheeseburger_usb_qusb_status, 0);
        storeU32(&cheeseburger_usb_qusb_powerdown, 0);
        storeU32(&cheeseburger_usb_qscratch_hs, 0);
        storeU32(&cheeseburger_usb_qscratch_ss, 0);
        storeU32(&cheeseburger_usb_gctl, 0);
        storeU32(&cheeseburger_usb_dcfg, 0);
        storeU32(&cheeseburger_usb_dsts, 0);
        storeU32(&cheeseburger_usb_role, 0);
        storeU32(&cheeseburger_usb_link, 0);
        storeU32(&cheeseburger_usb_vbus, 0);
        storeU32(&cheeseburger_usb_irq_count, 0);
        storeU32(&cheeseburger_usb_policy_state, kCheeseburgerUsbLogPolicyAbsent);
        storeU32(&cheeseburger_usb_cdc_requested, 0);
        storeU32(&cheeseburger_usb_bus_status, 0);
        for (unsigned i = 0; i < 16; ++i) {
            storeU32(&cheeseburger_usb_bus_regs[i], 0);
        }
        storeU32(&cheeseburger_usb_poll_count, 0);
        storeU32(&cheeseburger_usb_event_count, 0);
        storeU32(&cheeseburger_usb_last_event, 0);
        storeU32(&cheeseburger_usb_fault_code, 0);
        for (unsigned i = 0; i < 12; ++i) {
            storeU32(&cheeseburger_usb_ctl_diag[i], 0);
        }
        for (unsigned i = 0; i < 8; ++i) {
            storeU32(&cheeseburger_usb_mux_diag[i], 0);
        }
        for (unsigned i = 0; i < 4; ++i) {
            storeU32(&cheeseburger_usb_mux_ep_submit[i], 0);
            storeU32(&cheeseburger_usb_mux_ep_fail[i], 0);
            storeU32(&cheeseburger_usb_mux_ep_complete[i], 0);
            storeU32(&cheeseburger_usb_mux_ep_last_status[i], 0);
        }
        for (unsigned i = 0; i < 16; ++i) {
            storeU32(&cheeseburger_usb_mux_pkt[i], 0);
        }
        for (unsigned i = 0; i < 96; ++i) {
            __atomic_store_n(&cheeseburger_usb_mux_peer_text[i], '\0', __ATOMIC_RELAXED);
        }
        storeU32(&cheeseburger_usb_mux_peer_ready, 0);
    }

    void readLogPolicy()
    {
        IORegistryEntry *node = IORegistryEntry::fromPath(
            "/chosen/unixnu-log", gIODTPlane);
        const int present = node != nullptr;
        OSData *debug = node != nullptr
            ? OSDynamicCast(OSData, node->getProperty("debug")) : nullptr;
        OSData *sinks = node != nullptr
            ? OSDynamicCast(OSData, node->getProperty("sinks")) : nullptr;
        OSData *serial = node != nullptr
            ? OSDynamicCast(OSData, node->getProperty("serial")) : nullptr;
        const struct CheeseburgerUsbLogPolicy policy =
            cheeseburger_usb_parse_log_policy(
                present,
                debug != nullptr
                    ? static_cast<const uint8_t *>(debug->getBytesNoCopy()) : nullptr,
                debug != nullptr ? debug->getLength() : 0,
                sinks != nullptr
                    ? static_cast<const uint8_t *>(sinks->getBytesNoCopy()) : nullptr,
                sinks != nullptr ? sinks->getLength() : 0,
                serial != nullptr
                    ? static_cast<const uint8_t *>(serial->getBytesNoCopy()) : nullptr,
                serial != nullptr ? serial->getLength() : 0);
        storeU32(&cheeseburger_usb_policy_state, policy.state);
        storeU32(&cheeseburger_usb_cdc_requested, policy.cdc_requested);
        const int debug_requested = debug != nullptr &&
            debug->getLength() == 4 && debug->getBytesNoCopy() != nullptr &&
            cheeseburger_usb_read_le32(
                static_cast<const uint8_t *>(debug->getBytesNoCopy())) == 1U;
        ml_usb_console_arm(policy.cdc_requested != 0 || debug_requested);
        if (debug_requested != 0 && policy.cdc_requested == 0U) {
            cheeseburger_usb_arm_mux_debug();
        }
        if (node != nullptr) {
            node->release();
        }
    }

    bool failProbe(uint32_t error)
    {
        const uint32_t current = __atomic_load_n(&cheeseburger_usb_error, __ATOMIC_ACQUIRE);
        if (current == kCheeseburgerUsbErrorNone) {
            storeU32(&cheeseburger_usb_error, error);
        }
        releaseMappings();
        return false;
    }

    bool checkGcc()
    {
        static const uint32_t clocks[kGccClockCheckCount] = {
            kGccCfgNocUsb3Axi,
            kGccAggre1Usb3Axi,
            kGccUsb30Master,
            kGccUsb30Sleep,
            kGccUsb30MockUtmi,
            kGccUsbPhyCfgAhb2Phy,
            kGccRx1Usb2Clkref,
        };
        uint32_t checks = 0;
        uint32_t firstError = kCheeseburgerUsbErrorNone;

        for (uint32_t i = 0; i < kGccClockCheckCount; ++i) {
            const uint32_t value = read32(gcc_, clocks[i]);
            const bool enabled = (value & 1U) != 0 &&
                (((value & kBranchClkOff) == 0) ||
                 ((value & kBranchFsmStatus) == kBranchFsmStatusOn));
            if (enabled) {
                checks |= 1U << i;
            } else if (firstError == kCheeseburgerUsbErrorNone) {
                firstError = kCheeseburgerUsbErrorClockOff;
            }
        }

        const uint32_t gdsc = read32(gcc_, kGccUsb30Gdsc);
        if ((gdsc & kGdscPowerOn) != 0) {
            checks |= kGccGdscCheck;
        } else if (firstError == kCheeseburgerUsbErrorNone) {
            firstError = kCheeseburgerUsbErrorGdscOff;
        }

        if ((read32(gcc_, kGccUsb30Bcr) & 1U) == 0) {
            checks |= kGccCoreResetCheck;
        } else if (firstError == kCheeseburgerUsbErrorNone) {
            firstError = kCheeseburgerUsbErrorResetAsserted;
        }
        if ((read32(gcc_, kGccUsbPhyCfgAhb2PhyBcr) & 1U) == 0) {
            checks |= kGccPhyCfgResetCheck;
        } else if (firstError == kCheeseburgerUsbErrorNone) {
            firstError = kCheeseburgerUsbErrorResetAsserted;
        }
        if ((read32(gcc_, kGccQusb2PhyPrimBcr) & 1U) == 0) {
            checks |= kGccQusbResetCheck;
        } else if (firstError == kCheeseburgerUsbErrorNone) {
            firstError = kCheeseburgerUsbErrorResetAsserted;
        }

        storeU32(&cheeseburger_usb_gcc_checks, checks);
        if (checks != kGccAllChecks) {
            if (firstError == kCheeseburgerUsbErrorNone) {
                firstError = kCheeseburgerUsbErrorClockOff;
            }
            return failProbe(firstError);
        }
        return true;
    }

    bool checkQusb()
    {
        uint32_t status = 0;
        uint32_t powerdown = 0;
        for (unsigned attempt = 0; attempt < 20; ++attempt) {
            status = read32(qusb_, kQusb2PllStatus) & 0xffU;
            powerdown = read32(qusb_, kQusb2Powerdown);
            if ((status & kQusbCoreReady) != 0 &&
                (powerdown & kQusbPowerDown) == 0) {
                storeU32(&cheeseburger_usb_qusb_status, status);
                storeU32(&cheeseburger_usb_qusb_powerdown, powerdown);
                return true;
            }
            IODelay(1000);
        }
        storeU32(&cheeseburger_usb_qusb_status, status);
        storeU32(&cheeseburger_usb_qusb_powerdown, powerdown);
        return failProbe(kCheeseburgerUsbErrorQusbNotReady);
    }

    bool readController()
    {
        uint32_t id = 0;
        for (unsigned attempt = 0; attempt < 20; ++attempt) {
            id = read32(core_, kDwc3Gsnpsid);
            if ((id & kDwc3SynopsysIpMask) == kDwc3SynopsysIp) {
                break;
            }
            IODelay(1000);
        }
        storeU32(&cheeseburger_usb_id, id);
        if ((id & kDwc3SynopsysIpMask) != kDwc3SynopsysIp) {
            return failProbe(kCheeseburgerUsbErrorIdInvalid);
        }
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageIdValid);

        for (unsigned i = 0; i < 8; ++i) {
            storeU32(&cheeseburger_usb_hwparams[i],
                read32(core_, kDwc3Ghwparams0 + i * 4U));
        }
        const uint32_t gctl = read32(core_, kDwc3Gctl);
        const uint32_t dcfg = read32(core_, kDwc3Dcfg);
        const uint32_t dsts = read32(core_, kDwc3Dsts);
        const uint32_t qsHs = read32(qscratch_, kDwc3QscratchHsPhyCtrl);
        const uint32_t qsSs = read32(qscratch_, kDwc3QscratchSsPhyCtrl);

        storeU32(&cheeseburger_usb_gctl, gctl);
        storeU32(&cheeseburger_usb_dcfg, dcfg);
        storeU32(&cheeseburger_usb_dsts, dsts);
        storeU32(&cheeseburger_usb_role, (gctl >> 12) & 3U);
        storeU32(&cheeseburger_usb_link, (dsts >> 18) & 0xfU);
        storeU32(&cheeseburger_usb_qscratch_hs, qsHs);
        storeU32(&cheeseburger_usb_qscratch_ss, qsSs);
        storeU32(&cheeseburger_usb_vbus,
            (qsHs & kQscratchUtmiOtgVbusValid) != 0 ? 1U : 0U);
        storeU32(&cheeseburger_usb_irq_count, 0);
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageSampled);
        return true;
    }

    bool bringUpNative(IOService *provider)
    {
        IODeviceMemory *coreMemory = provider != nullptr ? provider->getDeviceMemoryWithIndex(0) : nullptr;
        OSArray *deviceMemory = OSArray::withCapacity(1);
        if (coreMemory == nullptr || deviceMemory == nullptr || !deviceMemory->setObject(coreMemory)) {
            OSSafeReleaseNULL(deviceMemory);
            return failProbe(kCheeseburgerUsbErrorProviderWindow);
        }
        setDeviceMemory(deviceMemory);
        deviceMemory->release();
        fLoop = IOWorkLoop::workLoop();
        if (fLoop == nullptr) return failProbe(kCheeseburgerUsbErrorIdInvalid);
        fRegisters = new USB::MMIO(reinterpret_cast<volatile void *>(core_), kDwc3Bytes);
        if (fRegisters == nullptr) return failProbe(kCheeseburgerUsbErrorIdInvalid);
        fCore = new DWC3::Core<USB::MMIO>(*fRegisters);
        if (fCore == nullptr) return failProbe(kCheeseburgerUsbErrorIdInvalid);
        if (fCore->probe(kDwc3Bytes, 32) != USB::Result::Success) {
            return failProbe(kCheeseburgerUsbErrorIdInvalid);
        }
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageProviderReady);
        fResources.version = 2;
        fResources.flags = USB::PlatformContract::Clocks | USB::PlatformContract::Rails |
            USB::PlatformContract::PHY | USB::PlatformContract::Interconnect |
            USB::PlatformContract::Exclusive | USB::PlatformContract::DMABypass;
        fResources.coreHz = 60000000;
        fResources.referenceHz = 19200000;
        fResources.addressBits = 32;
        fResources.maximumSpeed = static_cast<uint32_t>(USB::Speed::High);
        fResources.sourceMicroamps = 0;
        fResources.reserved = 0;
        if (!fResources.valid()) return failProbe(kCheeseburgerUsbErrorIdInvalid);
        if (!setProperty("USBRole", "Device") ||
            !setProperty("USBDevicePersonality", "Native") ||
            !setProperty("USBDMAMemoryMode", "Uncached") ||
            !setProperty("USBRoleEpoch", static_cast<UInt64>(1), 64) ||
            !setProperty("USBConnection", static_cast<UInt64>(1), 64) ||
            !setProperty("USBOrientation", "Normal") ||
            !setProperty("USBPowerRole", "Sink")) return failProbe(kCheeseburgerUsbErrorIdInvalid);
        static const char *interruptKeys[] = {"IOInterruptControllers", "IOInterruptSpecifiers"};
        for (const char *key : interruptKeys) {
            OSArray *values = OSDynamicCast(OSArray, provider->getProperty(key));
            if (values != nullptr && values->getCount() != 0) {
                OSArray *one = OSArray::withCapacity(1);
                if (one == nullptr || !one->setObject(values->getObject(0)) || !setProperty(key, one)) {
                    OSSafeReleaseNULL(one);
                    return failProbe(kCheeseburgerUsbErrorIdInvalid);
                }
                one->release();
            }
        }
        const char *configuration = cheeseburger_usb_cdc_requested != 0
            ? "cheeseburgerConsole" : "cheeseburgerMux";
        OSData *description = OSData::withBytes(configuration,
            static_cast<unsigned>(strlen(configuration) + 1));
        if (description == nullptr || !setProperty("configuration-string", description)) {
            OSSafeReleaseNULL(description);
            return failProbe(kCheeseburgerUsbErrorIdInvalid);
        }
        description->release();
        if (cheeseburger_usb_cdc_requested != 0 && kPrivateCdcTestIdentity) {
            // Private CDC-only diagnostic identity: the Family's prepareDefaults
            // reads these provider OSData strings (vendor-id / product-id /
            // device-class / device-subclass / device-protocol) as little-endian
            // 32-bit values before it builds the 18-byte device descriptor.
            for (const auto &entry : kPrivateCdcIdentity) {
                OSData *value = OSData::withBytes(entry.le32, sizeof(entry.le32));
                const bool ok = value != nullptr && setProperty(entry.key, value);
                if (value != nullptr) value->release();
                if (!ok) return failProbe(kCheeseburgerUsbErrorIdInvalid);
            }
        }
        return true;
    }

public:
    // Mainline dwc3-qcom runs this once for USB2-only boards before the
    // core is brought up. Without it the core's pipe clock input is not
    // routed from the UTMI PHY and device connect never completes.
    void selectUtmiAsPipeClock()
    {
        if (qscratch_ == 0) {
            return;
        }
        write32(qscratch_, kDwc3QscratchGeneralCfg,
            read32(qscratch_, kDwc3QscratchGeneralCfg) | kQscratchPipeUtmiClkDis);
        IODelay(200);
        write32(qscratch_, kDwc3QscratchGeneralCfg,
            read32(qscratch_, kDwc3QscratchGeneralCfg) |
                kQscratchPipeUtmiClkSel | kQscratchPipe3PhyStatusSw);
        IODelay(200);
        write32(qscratch_, kDwc3QscratchGeneralCfg,
            read32(qscratch_, kDwc3QscratchGeneralCfg) & ~kQscratchPipeUtmiClkDis);
    }

    // Mainline dwc3_qcom_vbus_override_enable(true) and the msm8998
    // dwc3_override_vbus_status(true) both set these two bits so the
    // controller sees a valid session and raises the device pull-up.
    void enableVbusOverride()
    {
        if (qscratch_ == 0) {
            return;
        }
        write32(qscratch_, kDwc3QscratchHsPhyCtrl,
            read32(qscratch_, kDwc3QscratchHsPhyCtrl) |
                kQscratchUtmiOtgVbusValid | kQscratchSwSessvldSel);
        // mainline dwc3_qcom_vbus_override_enable(true) also raises
        // LANE0_PWR_PRESENT on the SS PHY control.
        write32(qscratch_, kDwc3QscratchSsPhyCtrl,
            read32(qscratch_, kDwc3QscratchSsPhyCtrl) | kQscratchLane0PwrPresent);
    }

    UInt32 scratchRead(UInt32 offset) const override
    {
        return qscratch_ != 0 ? read32(qscratch_, offset) : 0xffffffffU;
    }

    UInt32 phyRead(UInt32 offset) const override
    {
        return qusb_ != 0 ? read32(qusb_, offset) : 0xffffffffU;
    }

    // mainline qusb2_phy_init() and downstream qusb_phy_init() assert the
    // GCC QUSB2PHY reset, power the PHY down, reload the board init sequence
    // and power it back up on every controller bring-up. UEFI used this PHY
    // in host mode, so restore the cheeseburger calibration before the role
    // switch instead of trusting the leftover host state.
    bool reinitQusb2Phy()
    {
        if (qusb_ == 0 || gcc_ == 0) {
            return false;
        }
        write32(gcc_, kGccQusb2PhyPrimBcr, 1U);
        IODelay(200);
        write32(gcc_, kGccQusb2PhyPrimBcr, 0U);
        IODelay(200);
        write32(qusb_, kQusb2Powerdown,
            read32(qusb_, kQusb2Powerdown) | kQusbPowerDown);
        for (const auto &entry : kCheeseburgerQusb2Init) {
            write32(qusb_, entry.offset, entry.value);
        }
        write32(qusb_, kQusb2Powerdown,
            read32(qusb_, kQusb2Powerdown) & ~kQusbPowerDown);
        for (unsigned attempt = 0; attempt < 20; ++attempt) {
            if ((read32(qusb_, kQusb2PllStatus) & kQusbCoreReady) != 0) {
                return true;
            }
            IODelay(1000);
        }
        return false;
    }

    // Downstream dwc3_msm_block_reset(core_reset=true) and mainline
    // dwc3-qcom probe both assert the GCC USB3 block reset. Moving from
    // UEFI's host role to peripheral requires this USB hardware reset
    // before the device controller works.
    void usbBlockReset()
    {
        if (gcc_ == 0) {
            return;
        }
        write32(gcc_, kGccUsb30Bcr, 1U);
        IODelay(1000);
        write32(gcc_, kGccUsb30Bcr, 0U);
        IODelay(10000);
    }

    void prepareDeviceHandoff() override
    {
        usbBlockReset();
        reinitQusb2Phy();
        selectUtmiAsPipeClock();
        enableVbusOverride();
    }

    IOService *probe(IOService *provider, SInt32 *score) override
    {
        if (!compatibleContains(provider, "qcom,msm8998-dwc3")) {
            return nullptr;
        }
        if (score != nullptr) {
            *score = 2000;
        }
        return this;
    }

    bool start(IOService *provider) override
    {
        if (!IOService::start(provider)) {
            return false;
        }
        resetDiagnostics();
        readLogPolicy();

        IODeviceMemory *coreMemory = provider != nullptr
            ? provider->getDeviceMemoryWithIndex(0) : nullptr;
        IODeviceMemory *scratchMemory = provider != nullptr
            ? provider->getDeviceMemoryWithIndex(1) : nullptr;
        if (coreMemory == nullptr || scratchMemory == nullptr) {
            return failProbe(kCheeseburgerUsbErrorProviderWindow);
        }
        if (coreMemory->getPhysicalAddress() != kDwc3Base ||
            coreMemory->getLength() < kDwc3Bytes ||
            scratchMemory->getPhysicalAddress() != kQscratchBase ||
            scratchMemory->getLength() < kQscratchBytes) {
            return failProbe(kCheeseburgerUsbErrorWindowGeometry);
        }

        coreMap_ = coreMemory->map(kIOMapInhibitCache);
        qscratchMap_ = scratchMemory->map(kIOMapInhibitCache);
        if (coreMap_ == nullptr || qscratchMap_ == nullptr) {
            return failProbe(kCheeseburgerUsbErrorMap);
        }
        core_ = static_cast<uintptr_t>(coreMap_->getVirtualAddress());
        qscratch_ = static_cast<uintptr_t>(qscratchMap_->getVirtualAddress());
        if (core_ == 0 || qscratch_ == 0) {
            return failProbe(kCheeseburgerUsbErrorMap);
        }
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageMapped);

        gccMap_ = mapPhysical(kGccBase, kGccBytes);
        if (gccMap_ == nullptr) {
            return failProbe(kCheeseburgerUsbErrorGccMap);
        }
        gcc_ = static_cast<uintptr_t>(gccMap_->getVirtualAddress());
        if (gcc_ == 0) {
            return failProbe(kCheeseburgerUsbErrorMap);
        }
        if (!checkGcc()) {
            return false;
        }
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageGccReady);

        qusbMap_ = mapPhysical(kQusb2Base, kQusb2Bytes);
        if (qusbMap_ == nullptr) {
            return failProbe(kCheeseburgerUsbErrorMap);
        }
        qusb_ = static_cast<uintptr_t>(qusbMap_->getVirtualAddress());
        if (qusb_ == 0) {
            return failProbe(kCheeseburgerUsbErrorMap);
        }
        if (!checkQusb()) {
            return false;
        }
        storeU32(&cheeseburger_usb_stage, kCheeseburgerUsbStageQusbReady);

        if (!readController()) {
            return false;
        }
        if (!bringUpNative(provider)) {
            return false;
        }
        registerService();
        const OSReturn familyLoad = OSKextLoadKextWithIdentifier(
            "com.apple.iokit.IOUSBDeviceFamily");
        if (familyLoad != kOSReturnSuccess) {
            return failProbe(kCheeseburgerUsbErrorDeviceFamilyLoad);
        }
        QcomUSBDevice *device = OSTypeAlloc(QcomUSBDevice);
        if (!device || !device->init() || !device->attach(this)) {
            OSSafeReleaseNULL(device);
            return failProbe(kCheeseburgerUsbErrorDeviceNoProvider);
        }
        if (!device->start(this)) {
            device->detach(this);
            device->release();
            return false;
        }
        device_ = device;
        return true;
    }

    void stop(IOService *provider) override
    {
        if (device_ != nullptr) {
            device_->terminate(kIOServiceSynchronous);
            device_->release();
            device_ = nullptr;
        }
        releaseMappings();
        IOService::stop(provider);
    }

    void free() override
    {
        releaseMappings();
        IOService::free();
    }
};

// The 20G81 controller family stores the setup packet at +0x10 and enters its
// packet-processing state 2 after reset.  Keep this tiny adapter explicit here;
// all remaining request state transitions execute in Apple's original code.
void IOUSBDeviceControlRequest::inputSetupPacket(UInt8 *setup)
{
    if (setup == nullptr) return;
    UInt8 *bytes = reinterpret_cast<UInt8 *>(this);
    memcpy(bytes + 0x10, setup, 8);
    *reinterpret_cast<UInt32 *>(bytes + 0x0c) = 2;
}

OSDefineMetaClassAndStructors(QcomUSBController, IOService)
OSDefineMetaClassAndStructors(CheeseburgerUsb, QcomUSBController)
