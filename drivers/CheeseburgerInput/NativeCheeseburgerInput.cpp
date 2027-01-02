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
#include "CheeseburgerSmemProbe.h"
#include "../Bluetooth/bt_b2_tlmm.h"
#include "../Bluetooth/bt_b3a_gcc.h"
#include "../Bluetooth/bt_b3b_uart3_clock.h"
#include "../Bluetooth/bt_b4_uartdm_status.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceTreeSupport.h>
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
#include <libkern/crypto/sha2.h>
#include <string.h>

#include "OriginalHidDeviceABI.h"
#include "CheeseburgerInputCore.h"
#include "CheeseburgerPmicCore.h"
#include "CheeseburgerMssLoadCore.h"
#include "CheeseburgerMssAuthCore.h"
#include "CheeseburgerMssPlanCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"

extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *identifier);
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_cheeseburger_input_static_init(void)
    __asm__("__GLOBAL__sub_I_NativeCheeseburgerInput.cpp");
extern "C" IOService *native_cheeseburger_input_allocate(void);
extern "C" const uint8_t cb_mba_image[];
extern "C" const uint8_t cb_mba_image_end[];
extern "C" const uint8_t cb_modem_mdt_image[];
extern "C" const uint8_t cb_modem_mdt_image_end[];
extern "C" const uint8_t cb_mba_200908_image[];
extern "C" const uint8_t cb_mba_200908_image_end[];
extern "C" const uint8_t cb_modem_mdt_200908_image[];
extern "C" const uint8_t cb_modem_mdt_200908_image_end[];
extern "C" uintptr_t ml_static_vtop(uintptr_t);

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


#include "CheeseburgerQup.h"
#include "CheeseburgerTouch.h"
#include "CheeseburgerPmic.h"
#include "CheeseburgerBattery.h"
#include "CheeseburgerHaptics.h"
#include "CheeseburgerTorch.h"
#include "CheeseburgerGpuA1.h"
#include "CheeseburgerGpuA2.h"
#include "CheeseburgerGpuA2A1.h"
#include "CheeseburgerGpuA2A2.h"
#include "CheeseburgerGpuA2A3.h"
#include "CheeseburgerGpuA2B.h"
#include "CheeseburgerGpuA2B3.h"
#include "CheeseburgerGpuA2B4.h"
#include "CheeseburgerGpuA2B7.h"
#include "CheeseburgerGpuA2B14.h"
#include "CheeseburgerRpmRingCore.h"
#include "CheeseburgerRpmTocDiag.h"
#include "CheeseburgerRpmApDescDiag.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmW1CorrelationCore.h"
#include "CheeseburgerRpmW1SendCore.h"
#include "CheeseburgerGpuA2B24Core.h"
#include "CheeseburgerRpmSharedEntryCore.h"
#include "CheeseburgerRpmProductionPortCore.h"
#include "CheeseburgerGpuA2B26.h"
#include "CheeseburgerGpuA2B30.h"
#include "CheeseburgerRpmEbs.h"
#include "CheeseburgerRpmUsbDiagXnu.h"
#include "CheeseburgerRpmTraceBundleXnu.h"

using namespace cheeseburger_input;
namespace mssauth = cheeseburger_mss_auth;
namespace rpmarbiter = cheeseburger_rpm_session;
using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_owner_transport::RpmOwnerDispatchAction;
using cheeseburger_rpm_owner_transport::RpmOwnerDispatchResult;
namespace rpmring = cheeseburger_rpm_ring;
namespace rpmsession = cheeseburger_rpm_owner_session;
namespace apdesc = cheeseburger_rpm_ap_desc_diag;

namespace {

constexpr uint8_t kTouchReportId = 3;
constexpr uint8_t kKeyReportId = 2;
constexpr uint8_t kTouchFingers = 10;

static bool gA2b24ProbePresent = false;
static bool gA2b26ProbePresent = false;
static bool gA2b30ProbePresent = false;
static bool gA2b24GateEvaluated = false;
static cheeseburger_gpu_a2b24::GateResult gA2b24GateResult = {
    cheeseburger_gpu_a2b24::GateDecision::Disabled, false};

static bool probeArgPresent(const char *name)
{
    uint32_t value = 0;
    return PE_parse_boot_argn(name, &value, sizeof(value)) != 0;
}

static cheeseburger_gpu_a2b24::GateResult evaluateA2b24Gate()
{
    if (gA2b24GateEvaluated) return gA2b24GateResult;
    gA2b24GateEvaluated = true;
    uint32_t requested = 0;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2b24", &requested, sizeof(requested)) != 0;
    if (!requested_present) return gA2b24GateResult;
    // Presence of the new diagnostic suppresses every older probe even when
    // this run is rejected for a missing/mismatched isolation argument.
    gA2b24ProbePresent = true;
    uint32_t w1 = 0;
    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    const char *const other_names[] = {
        "cb-gpu-a1", "cb-gpu-a2a", "cb-gpu-a2a1", "cb-gpu-a2a2",
        "cb-gpu-a2a3", "cb-gpu-a2b", "cb-gpu-a2b3", "cb-gpu-a2b4",
        "cb-gpu-a2b7", "cb-gpu-a2b14", "cb-gpu-a2b26", "cb-gpu-a2b30",
    };
    bool other = false;
    for (const char *name : other_names)
        if (probeArgPresent(name)) { other = true; break; }
    // XNU-local exclusion can be supplied by this branch's owner claim and
    // RAII mapping lifetime.  Predecessor/firmware handoff and global AP
    // exclusion remain independently unproven; none of these bits is inferred
    // from w1=0 or an empty queue.
    constexpr bool kXnuSingleOwnerClaimReady = true;
    constexpr bool kPredecessorHandoffProven = false;
    constexpr bool kMappingIrqLifetimeProven = true;
    constexpr bool kFirmwareGlobalExclusionProven = false;
    const cheeseburger_gpu_a2b24::GateInputs inputs = {
        requested_present, requested, w1_present, w1, other,
        kXnuSingleOwnerClaimReady, kPredecessorHandoffProven,
        kMappingIrqLifetimeProven, kFirmwareGlobalExclusionProven,
    };
    const cheeseburger_gpu_a2b24::GateResult result =
        cheeseburger_gpu_a2b24::evaluateGate(inputs);
    gA2b24GateResult = result;
    IOLog("CB-GA2B24 gate=%s requested=%u w1p=%u w1=%u other=%u xnu=%u pred=%u map=%u global=%u\n",
          cheeseburger_gpu_a2b24::gateDecisionName(result.decision),
          requested, unsigned(w1_present), w1, unsigned(other),
          unsigned(kXnuSingleOwnerClaimReady),
          unsigned(kPredecessorHandoffProven),
          unsigned(kMappingIrqLifetimeProven),
          unsigned(kFirmwareGlobalExclusionProven));
    if (result.decision != cheeseburger_gpu_a2b24::GateDecision::Run) {
        IOLog("CB-GA2B24 stage=done result=skip reason=%s reads=0 writes=0\n",
              cheeseburger_gpu_a2b24::gateDecisionName(result.decision));
    }
    return result;
}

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
        bool homePressed = false;
        if ((reportMask & kReportHomeBit) != 0U &&
            (previousReport & kReportHomeBit) == 0U) {
            ++keyHomeDownEdges_;
            homePressed = true;
        } else if ((reportMask & kReportHomeBit) == 0U &&
                   (previousReport & kReportHomeBit) != 0U) {
            ++keyHomeUpEdges_;
        }
        cb_input_keys_mask = keyStableMask_;
        const uint8_t report[2] = {kKeyReportId, keyStableMask_};
        const bool sent = submitReport(report, sizeof(report));
        if (homePressed) {
            // This handset has no physical solid-state Home button.  The
            // volume-up + volume-down chord is its Home button, so provide the
            // same immediate click haptic that the hardware button path would
            // normally supply (including the Settings haptic preview page).
            const bool haptic = pmic_.requestHomeHaptic();
            if (keyHomeDownEdges_ <= 16U) {
                IOLog("CB-HAP chord-home accepted=%u edge=%u\n",
                      haptic ? 1U : 0U, keyHomeDownEdges_);
            }
        }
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
            uint32_t batteryRecover = 0;
            uint32_t batteryUsbinAdc = 0;
            uint32_t batteryApsdCc = 0;
            uint32_t batteryAdapterAllow = 0;
            uint32_t batteryOtgOff = 0;
            (void)PE_get_default("cheeseburger-haptic", &hapticMode, sizeof(hapticMode));
            if (!PE_get_default("cheeseburger-haptic-test-ms", &hapticRequestMs,
                                sizeof(hapticRequestMs))) {
                hapticRequestMs = 0;
            }
            if (!PE_get_default("cheeseburger-torch", &torchMode, sizeof(torchMode)))
                torchMode = 0;
            if (!PE_get_default("cheeseburger-battery", &batteryMode, sizeof(batteryMode)))
                batteryMode = 0;
            // Explicit experiment switch for the forced-sink Type-C rearm; an
            // unset or zero value keeps all PMIC writes disabled.
            if (!PE_get_default("cheeseburger-battery-recover", &batteryRecover,
                                sizeof(batteryRecover)))
                batteryRecover = 0;
            // Diagnostic switch for the read-mostly PMI8998 RRADC usbin_v
            // probe (RRADC trigger/continuous bits only; no SMB2 writes).
            if (!PE_get_default("cheeseburger-battery-usbin-adc", &batteryUsbinAdc,
                                sizeof(batteryUsbinAdc)))
                batteryUsbinAdc = 0;
            // Experimental single-variable switch: clear TYPE_C_CFG
            // APSD_START_ON_CC once per replug when USBIN ADC proves ~5 V
            // while the charger still reports UV.
            if (!PE_get_default("cheeseburger-battery-apsd-cc", &batteryApsdCc,
                                sizeof(batteryApsdCc)))
                batteryApsdCc = 0;
            // Experimental single-variable switch: write USBIN_ADAPTER_ALLOW
            // to the vendor removal value 0x07 once per replug.
            if (!PE_get_default("cheeseburger-battery-allow", &batteryAdapterAllow,
                                sizeof(batteryAdapterAllow)))
                batteryAdapterAllow = 0;
            // Experimental single-variable switch: clear CMD_OTG.OTG_EN when
            // the OTG boost is enabled while USBIN shows ~5 V but UV=1.
            if (!PE_get_default("cheeseburger-battery-otg-off", &batteryOtgOff,
                                sizeof(batteryOtgOff)))
                batteryOtgOff = 0;
            hardwareReady = pmic_.init(hapticMode, hapticRequestMs,
                                       torchMode, batteryMode, batteryRecover,
                                       batteryUsbinAdc, batteryApsdCc,
                                       batteryAdapterAllow, batteryOtgOff);
            if (hardwareReady) {
                cb_input_keys_stage = 1U;
                registerHapticServices(&pmic_);
                registerTorchService(&pmic_);
                IOLog("CB-IN keys init arb=%x feat=%x ppid=%x/%x/%x apid=%d/%d/%d own=%u/%u/%u raw=%x/%x/%x\n",
                       pmic_.version_, pmic_.features_, kPmicPonPpid, kPmicGpio5Ppid, kPmicGpio6Ppid,
                       pmic_.apid_[0], pmic_.apid_[1], pmic_.apid_[2],
                       pmic_.owner_[0], pmic_.owner_[1], pmic_.owner_[2],
                       pmic_.rawPon_, pmic_.rawGpio5_, pmic_.rawGpio6_);
                // A2b.3/A2b.4/A2b.7/A2b.14 are deliberately invoked only
                // after the shared PMIC manager is live.  A2b.24 is an
                // isolated w1=0 handshake gate; its presence suppresses this
                // entire PMIC-adjacent probe family as well.
                if (!gA2b24ProbePresent && !gA2b26ProbePresent && !gA2b30ProbePresent) {
                uint32_t a2b14_requested = 0U;
                const bool a2b14_selected = PE_parse_boot_argn(
                    "cb-gpu-a2b14", &a2b14_requested, sizeof(a2b14_requested)) != 0 &&
                    a2b14_requested == 1U;
                uint32_t a2b7_requested = 0U;
                const bool a2b7_selected = PE_parse_boot_argn(
                    "cb-gpu-a2b7", &a2b7_requested, sizeof(a2b7_requested)) != 0 &&
                    a2b7_requested == 1U;
                uint32_t a2b4_requested = 0U;
                const bool a2b4_selected = PE_parse_boot_argn(
                    "cb-gpu-a2b4", &a2b4_requested, sizeof(a2b4_requested)) != 0 &&
                    a2b4_requested == 1U;
                if (a2b14_selected) {
                    cheeseburger_gpu_a2b14_io::runGpuA2B14Once(pmic_);
                } else if (a2b7_selected) {
                    cheeseburger_gpu_a2b7_io::runGpuA2B7Once();
                } else if (a2b4_selected) {
                    cheeseburger_gpu_a2b4_io::runGpuA2B4Once(pmic_);
                } else {
                    cheeseburger_gpu_a2b3_io::runGpuA2B3Once(pmic_);
                }
                }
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

// XNU bsd/sys/proc_internal.h. Callback returns PROC_RETURNED.
using W1Visit = int (*)(proc_t, void *);
extern "C" void proc_iterate(unsigned, W1Visit, void *, W1Visit, void *);
extern "C" volatile uint32_t native_legacy_sample_dst_peak;

struct W1Processes {
    int springboard, wifid, configd, preferences;
};

static int w1Visit(proc_t process, void *context)
{
    auto &seen = *static_cast<W1Processes *>(context);
    int pid = proc_pid(process);
    char name[32] = {};
    proc_name(pid, name, sizeof(name));
    if (!strcmp(name, "SpringBoard")) seen.springboard = pid;
    if (!strcmp(name, "wifid")) seen.wifid = pid;
    if (!strcmp(name, "Preferences")) seen.preferences = pid;
    if (!strcmp(name, "configd")) seen.configd = pid;
    return 0;
}

extern "C" unsigned cb_wifi_kext_state(const char *);

// PVT1 qcom,mss restart_reg matches GCC_MSS_RESTART. Sample only bit 0.
// A deasserted reset is not proof of firmware execution.
static void w1Restart(unsigned sample)
{
    constexpr uint32_t offset = 0x79000;
    static_assert(offset + 4 <= kGccBytes, "MSS restart outside GCC");
    IODeviceMemory *mem = IODeviceMemory::withRange(kGccBase + offset, 4);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 4) {
        if (map) map->release();
        IOLog("CB-WG n=%u reset-map-failed\n", sample);
        return;
    }
    IOLog("CB-WG n=%u before-reset-read\n", sample);
    uint32_t bit = readMmio(static_cast<uintptr_t>(map->getVirtualAddress()), 0) & 1u;
    map->release();
    IOLog("CB-WG n=%u mss_reset_bit=%u\n", sample, bit);
}

static void w1DirectoryRow(unsigned sample, unsigned i, uint32_t off, uint32_t len,
                           uint32_t hosts, cb_smem::Row row)
{
    IOLog("CB-WI n=%u i=%u off=%x len=%x hosts=%x row=%u\n",
          sample, i, off, len, hosts, unsigned(row));
}

extern "C" boolean_t pmap_valid_page(ppnum_t);
extern "C" bool pmap_page_is_excluded(ppnum_t);
extern "C" uint64_t vm_first_phys, vm_last_phys;

static bool w1RpmSessionEnsure();
static bool w1RpmLeaseWrite(uintptr_t base, uint32_t offset, uint32_t value,
                            rpmarbiter::RpmSessionRole requested);

static rpmsession::RpmOwnerSessionCore w1RpmOwnerSession;

class W1RpmAccessScope {
public:
    // postebs runs before native_cheeseburger_input_static_init(), so the
    // dynamically constructed RpmOwnerSessionCore is not live yet.  The
    // session lease lives in the constant-initialized gRpmSessionSlot and is
    // sufficient for that first read-only sample.  inputThread's first and
    // prelocal samples still take a short per-phase owner-session claim.
    explicit W1RpmAccessScope(const char *op, bool claim_owner_session = true)
        : op_(op), active_(false), owner_claimed_(false)
    {
        if (!w1RpmSessionEnsure()) {
            IOLog("CB-RA op=%s arbiter=busy\n", op_);
            return;
        }
        if (!claim_owner_session) {
            active_ = true;
            return;
        }
        owner_claimed_ = w1RpmOwnerSession.claimExclusiveAccess();
        active_ = owner_claimed_;
        if (!active_)
            IOLog("CB-RA op=%s access=busy\n", op_);
    }

    ~W1RpmAccessScope()
    {
        if (owner_claimed_)
            (void)w1RpmOwnerSession.releaseExclusiveAccess();
    }

    W1RpmAccessScope(const W1RpmAccessScope &) = delete;
    W1RpmAccessScope &operator=(const W1RpmAccessScope &) = delete;
    bool ok() const { return active_; }

private:
    const char *op_;
    bool active_;
    bool owner_claimed_;
};

static void w1Version(const cb_smem::Snapshot &s, volatile uint32_t *dst)
{
    IODeviceMemory *mem = IODeviceMemory::withRange(0x17911008, 4);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 4) {
        if (map) map->release();
        IOLog("CB-WM irq-map-failed\n");
        return;
    }
    uintptr_t irq = static_cast<uintptr_t>(map->getVirtualAddress());
    IOLog("CB-WM before-version\n");
    auto result = cb_smem::sendVersion(s, dst,
        []() { __asm__ volatile("dsb sy" ::: "memory"); },
        [irq]() { writeMmio(irq, 0, 0x8000); __asm__ volatile("dsb sy" ::: "memory"); });
    map->release();
    IOLog("CB-WM send=%u tx=%u/%u\n", unsigned(result), dst[12], dst[13]);
}

static void w1MutexTest(const volatile uint32_t *base, bool send = false, bool smp = false)
{
    W1RpmAccessScope access("smem-mutex");
    if (!access.ok()) return;
    // MSM8998 TCSR, SMEM mutex 3. No retry, never clear another owner.
    constexpr uint32_t address = 0x01f40000 + 3 * 0x1000;
    IODeviceMemory *mem = IODeviceMemory::withRange(address, 4);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 4) {
        if (map) map->release();
        IOLog("CB-WK lock-map-failed\n");
        return;
    }
    uintptr_t reg = static_cast<uintptr_t>(map->getVirtualAddress());
    IOMemoryMap *window = nullptr;
    if (base) {
        IODeviceMemory *part = IODeviceMemory::withRange(cb_smem::smemBase + cb_smem::mpssOffset, 0x5000);
        window = part ? part->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (part) part->release();
        if (!window || !window->getVirtualAddress() || window->getLength() < 0x5000) {
            if (window) window->release();
            map->release();
            IOLog("CB-WL window-failed\n");
            return;
        }
    }
    auto dst = window ? reinterpret_cast<volatile uint32_t *>(window->getVirtualAddress()) : nullptr;
    cb_smem::Publish status = cb_smem::skipped;
    cb_smem::LockSample r = {};
    IOLog("CB-WK try-once addr=%x\n", address);
    auto rc = cb_smem::lockedOnce([reg]() { return readMmio(reg, 0); },
        [reg](uint32_t value) {
            __asm__ volatile("dmb sy" ::: "memory");
            writeMmio(reg, 0, value);
            __asm__ volatile("dsb sy" ::: "memory");
        }, r, [&]() {
            if (dst) status = cb_smem::publishEmpty(base, dst,
                [reg]() { return readMmio(reg, 0) == 1; },
                []() { __asm__ volatile("dsb sy" ::: "memory"); }, smp);
        });
    map->release();
    IOLog("CB-WK lock=%u before=%x claim=%x confirm=%x after=%x\n",
          unsigned(rc), r.before, r.claim, r.confirm, r.after);
    if (base) {
        cb_smem::Snapshot after = {};
        auto check = cb_smem::inspect(base, after, true);
        IOLog("CB-WL publish=%u check=%u mask=%x end=%x sizes=%u/%u/%u\n",
              unsigned(status), unsigned(check), after.mask, after.endOffset,
              after.sizes[0], after.sizes[1], after.sizes[2]);
        if (smp) {
            bool notify = status == cb_smem::committed && rc == cb_smem::released &&
                          !r.after && check == cb_smem::ok && after.endOffset == 392 &&
                          after.peerValid == 1 && after.items == 1;
            IOLog("CB-WQ publish=%u peer=%x eligible=%u\n", unsigned(status), after.peerValid, unsigned(notify));
            if (notify) {
                IODeviceMemory *bell = IODeviceMemory::withRange(0x17911008, 4);
                IOMemoryMap *irq = bell ? bell->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
                if (bell) bell->release();
                if (irq && irq->getVirtualAddress() && irq->getLength() >= 4) {
                    __asm__ volatile("dsb sy" ::: "memory");
                    writeMmio(static_cast<uintptr_t>(irq->getVirtualAddress()), 0, 0x4000);
                    __asm__ volatile("dsb sy" ::: "memory");
                    IOLog("CB-WQ notified=1\n");
                } else IOLog("CB-WQ irq-map-failed\n");
                if (irq) irq->release();
            }
        } else if (send && status == cb_smem::committed && rc == cb_smem::released &&
            r.after == 0 && check == cb_smem::ok) w1Version(after, dst);
        if (window) window->release();
    }

}

struct W1RpmRingIo {
    uintptr_t reg;
    uintptr_t irq;
    uintptr_t toc;
    rpmarbiter::RpmSessionRole role = rpmarbiter::RpmSessionRole::W1Diagnostic;
    // Latched when the role/touch gate refuses a write or IRQ.  Subsequent
    // writes/IRQ from the same context are stopped instead of being retried;
    // the ring core's readback then propagates the failure to the caller.
    bool write_refused = false;
};


static uint32_t w1RpmRead32(void *context, uint32_t offset)
{
    W1RpmRingIo *io = static_cast<W1RpmRingIo *>(context);
    if (offset >= cb_smem::rpmTocOffset && offset < cb_smem::rpmRamBytes) {
        if (io == nullptr || io->toc == 0u) return 0u;
        return readMmio(io->toc, offset - cb_smem::rpmTocOffset);
    }
    if (io == nullptr || io->reg == 0u) return 0u;
    return readMmio(io->reg, offset);
}

static uint32_t w1RpmLocalRingWriteOps = 0u;

static void w1RpmWrite32(void *context, uint32_t offset, uint32_t value)
{
    W1RpmRingIo *io = static_cast<W1RpmRingIo *>(context);
    if (io == nullptr || io->reg == 0u || io->write_refused) return;
    if (!w1RpmLeaseWrite(io->reg, offset, value, io->role)) {
        io->write_refused = true;
        return;
    }
    __atomic_add_fetch(&w1RpmLocalRingWriteOps, 1u, __ATOMIC_RELAXED);
}

static void w1RpmBarrier(void *)
{
    __asm__ volatile("dsb sy" ::: "memory");
}

static bool w1RpmNotifyIrq(void *context)
{
    W1RpmRingIo *io = static_cast<W1RpmRingIo *>(context);
    if (io == nullptr || io->irq == 0u || io->write_refused) return false;
    if (!w1RpmLeaseWrite(io->irq, 0, cb_smem::rpmIrqMask, io->role)) {
        io->write_refused = true;
        return false;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    return true;
}

static rpmring::RpmRingOps w1RpmMakeOps(W1RpmRingIo *io)
{
    return {io, &w1RpmRead32, &w1RpmWrite32, &w1RpmBarrier,
            &w1RpmNotifyIrq};
}

// The diagnostic binding owns its MMIO context by value.  This is the same
// lifetime rule as RpmDiagnosticSessionScope, but keeps the Native call sites
// compact and logs the completed bind/unbind pair after the mapping is still
// live.  A rejected re-entrant bind therefore cannot replace the context used
// by the outer scope.
class W1RpmSessionScope {
public:
    W1RpmSessionScope(const char *op, uintptr_t reg, uintptr_t irq,
                      uintptr_t toc, const cb_smem::RpmLayout &layout)
        : op_(op), io_{reg, irq, toc},
          scope_(w1RpmOwnerSession, io_, layout, &w1RpmMakeOps),
          bind_ok_(scope_.ok())
    {
    }

    ~W1RpmSessionScope()
    {
        const bool unbound = scope_.close();
        IOLog("CB-RG op=%s bind=%u unbind=%u gen=%u ep=%u\n",
              op_, unsigned(bind_ok_), unsigned(unbound),
              w1RpmOwnerSession.ownerGeneration(),
              w1RpmOwnerSession.bindingEpoch());
    }

    W1RpmSessionScope(const W1RpmSessionScope &) = delete;
    W1RpmSessionScope &operator=(const W1RpmSessionScope &) = delete;

    bool ok() const { return bind_ok_; }

private:
    const char *op_;
    W1RpmRingIo io_;
    rpmsession::RpmDiagnosticSessionScope<W1RpmRingIo> scope_;
    bool bind_ok_;
};

static void w1RpmIndices(unsigned sample, const cb_smem::RpmLayout &r)
{
    if (!cb_smem::rpmPvt1(r)) {
        IOLog("CB-WT n=%u unexpected-layout\n", sample);
        return;
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(0x778000, 0x1000);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 0x1000) {
        if (map) map->release();
        IOLog("CB-WT n=%u map-failed\n", sample);
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(map->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    IOLog("CB-WT n=%u before-indices\n", sample);
    const rpmring::RpmQueueState q = rpmring::readQueues(ops, r);
    map->release();
    IOLog("CB-WT n=%u tx=%x/%x rc=%u pending=%u\n", sample,
          q.tx.tail, q.tx.head, q.tx_code, q.tx_pending);
    IOLog("CB-WT n=%u rx=%x/%x rc=%u pending=%u\n", sample,
          q.rx.tail, q.rx.head, q.rx_code, q.rx_pending);
}

static void w1RpmDirectory(unsigned sample = 0)
{
    W1RpmAccessScope access("directory");
    if (!access.ok()) return;
    constexpr uint32_t address = 0x778000 + 0x7000 - 256;
    IODeviceMemory *mem = IODeviceMemory::withRange(address, 256);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 256) {
        if (map) map->release();
        IOLog("CB-WS map-failed\n");
        return;
    }
    W1RpmRingIo io = {0u, 0u, static_cast<uintptr_t>(map->getVirtualAddress())};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    IOLog("CB-WS before-toc=%x\n", address);
    const unsigned rc = rpmring::readDirectory(ops, words, r);
    map->release();
    IOLog("CB-WS rc=%u magic=%x count=%u tx=%x/%x rx=%x/%x\n",
          rc, words[0], words[1], r.tx, r.txBytes, r.rx, r.rxBytes);
    if (sample && !rc) w1RpmIndices(sample, r);
}

namespace rpmarbiter = cheeseburger_rpm_session;
namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmsharedport = cheeseburger_rpm_production_port;

// B3i: one main-tree admission point for the raw W1 diagnostic and the future
// production RPM owner.  Production is disabled by default and every owner
// evidence claim is false; local exclusion is not firmware handoff proof.
static rpmarbiter::RpmSessionArbiter gRpmSessionArbiter;

// B3i follow-up: one role-aware slot owns the shared lease.  W1 may only
// exercise the W1Diagnostic role; the isolated A2b24 path may only obtain the
// Production transport grant and binds the session in ProductionHandshake
// role.  Neither can borrow or release the other's lease.  The arbiter inside
// the slot remains the only admission point.
static rpmarbiter::RpmSessionSlot gRpmSessionSlot(&gRpmSessionArbiter);

// R2.3: the single shared-entry facade over that same slot and the one owner
// session.  The A2b24 handshake below is its only Native caller, uses the
// handshake-only session bind, and remains behind the default-off production
// gate.
static rpmshared::RpmSharedEntry gRpmSharedEntry(&gRpmSessionSlot,
                                                 &w1RpmOwnerSession);
static bool w1RpmSessionBlockedLogged = false;

static bool w1RpmSessionEnsure()
{
    constexpr rpmarbiter::RpmSessionRole role =
        rpmarbiter::RpmSessionRole::W1Diagnostic;
    if (gRpmSessionSlot.validFor(role))
        return true;
    rpmarbiter::RpmSessionBlocker blocker = rpmarbiter::RpmSessionBlocker::None;
    if (!gRpmSessionSlot.ensure(role, &blocker)) {
        if (!w1RpmSessionBlockedLogged) {
            IOLog("CB-RPMG role=w1 acquire=0 reason=%s held=%s prod=0\n",
                  rpmarbiter::rpmSessionBlockerName(blocker),
                  rpmarbiter::rpmSessionRoleName(gRpmSessionSlot.role()));
            w1RpmSessionBlockedLogged = true;
        }
        return false;
    }
    IOLog("CB-RPMG role=w1 acquire=1 gen=%u bind=%u flush=%u prod=0\n",
          gRpmSessionSlot.ownerGeneration(),
          gRpmSessionSlot.bindingEpoch(),
          gRpmSessionSlot.flushEpoch());
    return true;
}

// The W1 caller owns only its diagnostic lease.  If another role holds the
// slot, this returns without releasing it.
static void w1RpmSessionEnd()
{
    constexpr rpmarbiter::RpmSessionRole role =
        rpmarbiter::RpmSessionRole::W1Diagnostic;
    if (!gRpmSessionSlot.valid())
        return;
    if (!gRpmSessionSlot.validFor(role)) {
        IOLog("CB-RPMG role=w1 release=0 reason=not-owner held=%s\n",
              rpmarbiter::rpmSessionRoleName(gRpmSessionSlot.role()));
        return;
    }
    const uint32_t generation = gRpmSessionSlot.ownerGeneration();
    const uint32_t binding = gRpmSessionSlot.bindingEpoch();
    const bool released = gRpmSessionSlot.releaseOwned(role);
    IOLog("CB-RPMG role=w1 release=%u gen=%u bind=%u touched=%u\n",
          unsigned(released), generation, binding,
          unsigned(gRpmSessionArbiter.w1RingTouched()));
}

// R2.24: non-production W1 request correlation.  This never submits to the
// production owner and never widens isValidWireMessageId: the legacy wire ids
// 1..9 are mapped to private ledger keys only for local slot/duplicate state.
static cheeseburger_rpm_w1::RpmW1RequestCorrelator gW1RpmRequestCorrelator;

static cheeseburger_rpm_w1::RpmW1OwnerIdentity w1RpmW1Identity()
{
    cheeseburger_rpm_w1::RpmW1OwnerIdentity identity = {};
    constexpr rpmarbiter::RpmSessionRole role =
        rpmarbiter::RpmSessionRole::W1Diagnostic;
    // Only the legacy untokenized W1Diagnostic lease may operate the raw W1
    // path.  An exclusive grant or the Production role is reported as None so
    // this correlator cannot be used to bypass the existing authority split.
    identity.role = gRpmSessionSlot.validFor(role)
                        ? role
                        : rpmarbiter::RpmSessionRole::None;
    identity.session = gRpmSessionSlot.ownerGeneration();
    identity.owner_generation = w1RpmOwnerSession.ownerGeneration();
    identity.binding_epoch = w1RpmOwnerSession.bindingEpoch();
    return identity;
}

static unsigned w1RpmSendCorrelatedRequest(
    unsigned sample, const char *op, uint32_t msgId, uintptr_t reg,
    uintptr_t irq, const cb_smem::RpmLayout &r, const uint32_t *words,
    uint32_t bytes, uint64_t &local_request_id)
{
    using namespace cheeseburger_rpm_w1;
    W1RpmRingIo io = {reg, irq, 0u};
    const RpmW1SendResult result = sendW1ProbeRequest(
        gW1RpmRequestCorrelator, gRpmSessionSlot, w1RpmOwnerSession,
        io, r, &w1RpmMakeOps, msgId, words, bytes);
    local_request_id = result.local_request_id;
    IOLog("CB-WX n=%u op=%s corr=1 msg=%u local=%llu tx=%u out=%s frame=%s corrstatus=%s pub=%u possible=%u irqA=%u irqOk=%u unc=%u\n",
          sample, op, msgId,
          static_cast<unsigned long long>(result.local_request_id),
          unsigned(result.tx.legacy_code),
          rpmW1SendOutcomeName(result.outcome),
          rpmW1FrameRejectName(result.frame_status),
          rpmW1CorrelationStatusName(result.correlation_status),
          unsigned(result.frame_published), unsigned(result.possible_publish),
          unsigned(result.tx.irq_attempted), unsigned(result.tx.irq_ok),
          unsigned(result.tx.publish_unknown));
    if (result.outcome == RpmW1SendOutcome::Published ||
        result.outcome == RpmW1SendOutcome::PossiblyPublished ||
        result.outcome == RpmW1SendOutcome::Unpublished)
        return result.tx.legacy_code;
    return 0u;
}

static void w1RpmRecordWaitEnd(unsigned sample, uint64_t local_request_id,
                               unsigned wait_rc, bool answered)
{
    if (answered || local_request_id == 0u) return;
    using namespace cheeseburger_rpm_w1;
    const RpmW1OwnerIdentity identity = w1RpmW1Identity();
    const RpmW1CorrelationStatus status =
        wait_rc == 2u
            ? gW1RpmRequestCorrelator.markWaitAborted(local_request_id,
                                                      identity)
            : gW1RpmRequestCorrelator.markTimedOut(local_request_id, identity);
    IOLog("CB-WX n=%u corr-wait=0 local=%llu rc=%u status=%s\n",
          sample, static_cast<unsigned long long>(local_request_id), wait_rc,
          rpmW1CorrelationStatusName(status));
}

static bool w1RpmLeaseWrite(uintptr_t base, uint32_t offset, uint32_t value,
                            rpmarbiter::RpmSessionRole requested)
{
    if (!gRpmSessionSlot.validFor(requested)) {
        if (!w1RpmSessionBlockedLogged) {
            IOLog("CB-RPMG role=%s write=0 reason=no-lease held=%s offset=%x\n",
                  rpmarbiter::rpmSessionRoleName(requested),
                  rpmarbiter::rpmSessionRoleName(gRpmSessionSlot.role()),
                  offset);
            w1RpmSessionBlockedLogged = true;
        }
        return false;
    }
    if (!rpmarbiter::rpmSessionWrite(
            gRpmSessionSlot, requested, base, offset, value,
            [](uintptr_t b, uint32_t o, uint32_t v) { writeMmio(b, o, v); })) {
        IOLog("CB-RPMG role=%s write=0 reason=touch-rejected offset=%x\n",
              rpmarbiter::rpmSessionRoleName(requested), offset);
        return false;
    }
    return true;
}

static unsigned w1RpmState = 0;  // 0 none, 1 VERSION sent, 2 VERSION_ACK sent

static IOMemoryMap *w1RpmIrqMap()
{
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmIrqBase, 4);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    return map;
}

static unsigned w1RpmSendFrame(uintptr_t reg, uintptr_t irq,
                               const cb_smem::RpmLayout &r, uint32_t at,
                               uint32_t header, uint32_t features)
{
    W1RpmRingIo io = {reg, irq, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    const uint32_t words[2] = {header, features};
    return rpmring::appendTxFrame(ops, r, words, sizeof(words), at).legacy_code;
}

static void w1RpmScan(unsigned sample, uintptr_t reg,
                      const cb_smem::RpmLayout &r,
                      const cb_smem::RpmPair &rx, uint32_t available,
                      unsigned &messages, unsigned &versionSeen,
                      unsigned &ackSeen, unsigned &openSeen,
                      unsigned &openRequests, unsigned &bad)
{
    W1RpmRingIo io = {reg, 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    uint32_t off = 0;
    while (off + 8 <= available && messages < 16) {
        const uint32_t start = rpmring::wrapOffset(rx.tail, off, r.rxBytes);
        rpmring::RpmRingFrame frame = {};
        const rpmring::RpmFrameReadStatus status = rpmring::readFrameAt(
            ops, r, start, available - off, frame);
        if (status != rpmring::RpmFrameReadStatus::Ok) {
            IOLog("CB-WU n=%u m=%u parse=%u len=%u cmd=%u p1=%u p2=%x avail=%u\n",
                  sample, messages, unsigned(status), frame.bytes, frame.cmd,
                  frame.p1, frame.p2, available - off);
            bad = 1;
            break;
        }
        const uint32_t cmd = frame.cmd;
        const uint32_t p1 = frame.p1;
        const uint32_t p2 = frame.p2;
        IOLog("CB-WU n=%u m=%u len=%u cmd=%u p1=%u p2=%x\n",
              sample, messages, frame.bytes, cmd, p1, p2);
        if (cmd == 2) {
            const uint32_t nameBytes = p2 & 0xffffu;
            char text[33] = {};
            uint32_t words[4] = {};
            const uint32_t copy = nameBytes < 32 ? nameBytes : 32;
            for (uint32_t i = 0; i < copy; i += 4) {
                const uint32_t w = frame.words[2u + i / 4u];
                if (i / 4 < 4) words[i / 4] = w;
                for (uint32_t j = 0; j < 4 && i + j < copy; ++j)
                    text[i + j] = static_cast<char>((w >> (8 * j)) & 0xffu);
            }
            for (uint32_t i = 0; i < copy; ++i)
                if (text[i] && (text[i] < 0x20 || text[i] > 0x7e)) text[i] = '?';
            text[copy] = 0;
            const bool match = (nameBytes == 12 || nameBytes == 13) &&
                               !strncmp(text, "rpm_requests", 12);
            if (match) openRequests = 1;
            openSeen = 1;
            IOLog("CB-WU n=%u m=%u open=1 match=%u nameLen=%u name=%s words=%x/%x/%x/%x\n",
                  sample, messages, unsigned(match), nameBytes,
                  text[0] ? text : "?", words[0], words[1], words[2], words[3]);
        } else if (cmd == 9 || cmd == 12) {
            IOLog("CB-WU n=%u m=%u data=1 chunk=%u left=%u\n",
                  sample, messages, frame.chunk, frame.left);
        } else if (cmd == 0 || cmd == 1) {
            if (p1 == 1) {
                if (cmd == 0) versionSeen = 1;
                else ackSeen = 1;
            } else bad = 1;
        }
        off += frame.bytes;
        ++messages;
    }
    if (off != available) bad = 1;
}

static unsigned w1RpmReadToc(uint32_t (&words)[64], cb_smem::RpmLayout &r);

static void w1RpmVersion(unsigned sample)
{
    W1RpmAccessScope access("version");
    if (!access.ok()) return;
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    const unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu) {
        IOLog("CB-WU n=%u toc-map-failed\n", sample);
        return;
    }
    IOLog("CB-WU n=%u rc=%u magic=%x count=%u tx=%x/%x rx=%x/%x\n",
          sample, drc, words[0], words[1], r.tx, r.txBytes, r.rx, r.rxBytes);
    if (drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WU n=%u gate=3 send=0\n", sample);
        return;
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 0x1000) {
        if (map) map->release();
        IOLog("CB-WU n=%u map-failed\n", sample);
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(map->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    if (sample == 2) {
        if (w1RpmState) {
            IOLog("CB-WU n=2 gate=4 send=0 state=%u\n", w1RpmState);
            map->release();
            return;
        }
        const rpmring::RpmQueueState q = rpmring::readQueues(ops, r);
        const unsigned gate = cb_smem::rpmGate(r, q.tx, q.tx2, q.rx, q.rx2);
        if (gate) {
            IOLog("CB-WU n=2 gate=%u send=0 tx=%x/%x rx=%x/%x\n",
                  gate, q.tx.tail, q.tx.head, q.rx.tail, q.rx.head);
            map->release();
            return;
        }
        IOMemoryMap *irqMap = w1RpmIrqMap();
        if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
            if (irqMap) irqMap->release();
            IOLog("CB-WU n=2 irq-map-failed\n");
            map->release();
            return;
        }
        const unsigned send = w1RpmSendFrame(io.reg,
            static_cast<uintptr_t>(irqMap->getVirtualAddress()),
            r, 0, cb_smem::rpmHeader(0, 1), 0);
        if (send == 3) w1RpmState = 1;
        const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
        const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
        IOLog("CB-WU n=2 gate=0 send=%u tx=%x/%x rx=%x/%x ring=%u\n",
              send, afterTx.tail, afterTx.head, afterRx.tail, afterRx.head,
              unsigned(send == 3));
        irqMap->release();
        map->release();
        return;
    }
    const rpmring::RpmQueueState q = rpmring::readQueues(ops, r);
    const cb_smem::RpmPair tx = q.tx;
    const cb_smem::RpmPair rx = q.rx;
    const uint32_t sent = q.tx_pending;
    const uint32_t received = q.rx_pending;
    const unsigned tc = q.tx_code;
    const unsigned rc = q.rx_code;
    unsigned frames = 0, bad = 0, versionSeen = 0, ack = 0, openSeen = 0, openReq = 0;
    if (!rc) {
        if ((received & 7) || received > 128) bad = 1;
        else if (received)
            w1RpmScan(sample, io.reg, r, rx, received, frames, versionSeen, ack,
                      openSeen, openReq, bad);
    }
    IOLog("CB-WU n=%u tx=%x/%x tc=%u pending=%u rx=%x/%x rc=%u pending=%u frames=%u bad=%u open=%u openReq=%u\n",
          sample, tx.tail, tx.head, tc, sent, rx.tail, rx.head, rc, received, frames, bad,
          openSeen, openReq);
    unsigned ackSend = 0;
    if (sample == 3 && w1RpmState == 1 && !tc && !rc && !bad &&
        versionSeen && tx.tail == 8 && tx.head == 8) {
        IOMemoryMap *irqMap = w1RpmIrqMap();
        if (irqMap && irqMap->getVirtualAddress() && irqMap->getLength() >= 4) {
            ackSend = w1RpmSendFrame(io.reg,
                static_cast<uintptr_t>(irqMap->getVirtualAddress()),
                r, 8, cb_smem::rpmHeader(1, 1), 0);
            if (ackSend == 3) w1RpmState = 2;
        } else {
            IOLog("CB-WU n=3 irq-map-failed\n");
        }
        if (irqMap) irqMap->release();
    }
    const uint32_t expected = w1RpmState == 2 ? 16 : 8;
    const bool consumed = w1RpmState != 0 && !tc && tx.tail == expected && tx.head == expected;
    const bool ready = consumed && !rc && !bad && ack;
    IOLog("CB-WU n=%u ackSend=%u state=%u version=%u ack=%u ready=%u\n",
          sample, ackSend, w1RpmState, versionSeen, ack, unsigned(ready));
    map->release();
}

static unsigned w1RpmOpenPhase = 0;
static unsigned w1RpmPeerVersion = 0, w1RpmPeerVersionAck = 0;
static unsigned w1RpmVersionAckSent = 0, w1RpmVersioned = 0;
static unsigned w1RpmRemoteOpen = 0, w1RpmOpenAckSent = 0;
static unsigned w1RpmLocalOpenSent = 0, w1RpmOwnOpened = 0;
static unsigned w1RpmOpenReady = 0;
static uint32_t w1RpmRcid = 0;

static unsigned w1RpmReadToc(uint32_t (&words)[64], cb_smem::RpmLayout &r)
{
    IODeviceMemory *toc = IODeviceMemory::withRange(
        cb_smem::rpmRamBase + cb_smem::rpmTocOffset, 256);
    IOMemoryMap *map = toc
        ? toc->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
    if (toc) toc->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 256) {
        if (map) map->release();
        return 0xffffffffu;
    }
    W1RpmRingIo io = {0u, 0u, static_cast<uintptr_t>(map->getVirtualAddress())};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    const unsigned rc = rpmring::readDirectory(ops, words, r);
    map->release();
    return rc;
}

// R2.60: one explicit, read-only TOC diagnostic. It reuses the reviewed
// 256-byte mapping and one 64-word directory read in w1RpmReadToc above; the
// existing AP-only rpmDirectory parser is untouched. This path never writes a
// ring, emits an IRQ, or starts the W1 handshake.
static void w1RpmTocDiagnosticOnce(
    const cheeseburger_rpm_toc_diag::GateInput &gateInput, uint64_t nonce)
{
    uint32_t words[64] = {};
    cb_smem::RpmLayout layout = {};
    unsigned apRc = 0xffffffffu;
    bool accessOk = false;
    auto readToc = [&](uint32_t (&dst)[64]) {
        W1RpmAccessScope access("toc-diag");
        if (access.ok()) {
            accessOk = true;
            apRc = w1RpmReadToc(dst, layout);
        }
    };
    const uint32_t nonceHi = static_cast<uint32_t>(nonce >> 32);
    const uint32_t nonceLo = static_cast<uint32_t>(nonce);
    const cheeseburger_rpm_toc_diag::GateDecision gate =
        cheeseburger_rpm_toc_diag::executeOneShot(gateInput, words, readToc);
    if (gate != cheeseburger_rpm_toc_diag::GateDecision::Run) {
        IOLog("CB-RTC skip=1 tag=260 nonce=%08x%08x gate=%s reads=0 writes=0\n",
              nonceHi, nonceLo,
              cheeseburger_rpm_toc_diag::gateName(gate));
        return;
    }
    if (!accessOk) {
        IOLog("CB-RTC skip=1 tag=260 nonce=%08x%08x gate=access-busy reads=0 writes=0\n",
              nonceHi, nonceLo);
        return;
    }

    const cheeseburger_rpm_toc_diag::Result result =
        cheeseburger_rpm_toc_diag::analyze(words);
    const unsigned status = static_cast<unsigned>(result.table_status);
    const unsigned decision = static_cast<unsigned>(result.decision);
    IOLog("CB-RTC begin=1 tag=260 nonce=%08x%08x magic=%08x count=%u rows=%u ap=%u status=%u decision=%u sum=%08x\n",
          nonceHi, nonceLo, words[0], words[1], result.rows, apRc,
          status, decision, result.checksum);
    for (uint32_t i = 0; i < result.rows; ++i) {
        const cheeseburger_rpm_toc_diag::Entry &entry = result.entries[i];
        IOLog("CB-RTC i=%u id=%08x off=%x size=%x\n",
              i, entry.id, entry.offset, entry.size);
    }
    IOLog("CB-RTC end=1 tag=260 nonce=%08x%08x rows=%u status=%u decision=%u sum=%08x\n",
          nonceHi, nonceLo, result.rows, status, decision, result.checksum);
}

static IOMemoryMap *w1RpmReadOnlyMap(uint64_t base, uint32_t bytes)
{
    IODeviceMemory *mem = IODeviceMemory::withRange(base, bytes);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly |
                                       kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < bytes) {
        if (map) map->release();
        return nullptr;
    }
    return map;
}

struct W1RpmDescMapContext {
    uintptr_t tx_base;
    uintptr_t rx_base;
    uint32_t tx_offset;
    uint32_t rx_offset;
    bool bad;
};

static uint32_t w1RpmDescRead32(void *context, uint32_t offset)
{
    W1RpmDescMapContext *ctx = static_cast<W1RpmDescMapContext *>(context);
    if (ctx == nullptr || ctx->bad) {
        if (ctx) ctx->bad = true;
        return 0xffffffffu;
    }
    if (offset == ctx->tx_offset) return readMmio(ctx->tx_base, 0u);
    if (offset == ctx->tx_offset + 4u) return readMmio(ctx->tx_base, 4u);
    if (offset == ctx->rx_offset) return readMmio(ctx->rx_base, 0u);
    if (offset == ctx->rx_offset + 4u) return readMmio(ctx->rx_base, 4u);
    ctx->bad = true;
    return 0xffffffffu;
}

static apdesc::Sample w1RpmReadApDescSample(const cb_smem::RpmLayout &layout,
                                            uint32_t local_ops, bool &map_ok)
{
    map_ok = false;
    if (!cb_smem::rpmPvt1(layout)) return {};
    IOMemoryMap *txMap = w1RpmReadOnlyMap(
        cb_smem::rpmRamBase + layout.tx, 8u);
    IOMemoryMap *rxMap = w1RpmReadOnlyMap(
        cb_smem::rpmRamBase + layout.rx, 8u);
    if (!txMap || !rxMap) {
        if (txMap) txMap->release();
        if (rxMap) rxMap->release();
        return {};
    }
    W1RpmDescMapContext context = {
        static_cast<uintptr_t>(txMap->getVirtualAddress()),
        static_cast<uintptr_t>(rxMap->getVirtualAddress()),
        layout.tx, layout.rx, false,
    };
    apdesc::ReadOps ops = {&context, &w1RpmDescRead32};
    apdesc::Sample sample = apdesc::readSample(ops, layout, local_ops);
    map_ok = !context.bad;
    txMap->release();
    rxMap->release();
    return sample;
}

static bool gRpmDescPostEbsAttempted = false;
static bool gRpmDescFirstAttempted = false;
static bool gRpmDescPreLocalAttempted = false;
static bool gRpmDescPreviousCaptured = false;
static bool gRpmDescLayoutKnown = false;
static cb_smem::RpmLayout gRpmDescLayout = {};
static apdesc::Sample gRpmDescPrevious = {};

// R2.61: bounded, default-off read-only AP descriptor observation.  The
// first sample is taken after HID resource validation and before HID device
// setup; the second is taken before the Native W1 path can perform any
// operation.  Only the two 8-byte AP
// descriptors (TX @ r.tx, RX @ r.rx) are mapped read-only and read.  The
// read-only operation counter records accepted XNU W1 ring writes; it is not
// evidence about other AP-side writers or TZ.
static void w1RpmDescDiagPhase(const char *phase, uint64_t nonce,
                               bool owner_session_live)
{
    uint32_t descRaw = 0u;
    uint32_t bundleRaw = 0u;
    const bool descPresent = PE_parse_boot_argn("cb-rpm-desc",
        &descRaw, sizeof(descRaw)) != 0;
    const bool bundlePresent = PE_parse_boot_argn("cb-rpm-bundle",
        &bundleRaw, sizeof(bundleRaw)) != 0;
    if (!descPresent && !bundlePresent) return;
    if (strcmp(phase, "postebs") == 0) {
        if (gRpmDescPostEbsAttempted) return;
        gRpmDescPostEbsAttempted = true;
    } else if (strcmp(phase, "first") == 0) {
        if (gRpmDescFirstAttempted) return;
        gRpmDescFirstAttempted = true;
    } else if (strcmp(phase, "prelocal") == 0) {
        if (gRpmDescPreLocalAttempted) return;
        gRpmDescPreLocalAttempted = true;
    } else {
        return;
    }

    const bool descExact = descPresent && descRaw == 1u &&
        RpmEbsBootArgIsOne(PE_boot_args(), "cb-rpm-desc");
    const bool bundleExact = bundlePresent && bundleRaw == 1u &&
        RpmEbsBootArgIsOne(PE_boot_args(), "cb-rpm-bundle");
    const bool trackingBundle = bundleExact;
    bool otherDiag = (bundlePresent && !bundleExact);
    const char *conflictArgs[] = {
        "cb-rpm-toc", "w1", "cb-tp", "cb-ts", "cb-gpu-a1",
        "cb-gpu-a2a", "cb-gpu-a2a1", "cb-gpu-a2a2", "cb-gpu-a2a3",
        "cb-gpu-a2b", "cb-gpu-a2b3", "cb-gpu-a2b4", "cb-gpu-a2b7",
        "cb-gpu-a2b14", "cb-gpu-a2b24", "cb-gpu-a2b26", "cb-gpu-a2b30",
        "cb-bt-b2", "cb-bt-b3a", "cb-bt-b3b", "cb-bt-b3b2",
        "cb-bt-b4-status", "cb-dbgcal",
    };
    for (const char *name : conflictArgs) {
        if (probeArgPresent(name)) {
            otherDiag = true;
            break;
        }
    }
    const bool exact = descExact || bundleExact;
    const bool cbReBs = RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs");
    const cheeseburger_rpm_toc_diag::GateInput gateInput = {
        exact, cbReBs, nonce != 0u, otherDiag,
    };
    const uint32_t nonceHi = static_cast<uint32_t>(nonce >> 32);
    const uint32_t nonceLo = static_cast<uint32_t>(nonce);
    bool accessOk = false;
    bool mapOk = false;
    unsigned tocRc = 0xffffffffu;
    apdesc::Sample sample = {};
    const apdesc::Sample empty = {};
    const cheeseburger_rpm_toc_diag::GateDecision gate =
        apdesc::executeSample(gateInput, sample, [&]() -> apdesc::Sample {
            W1RpmAccessScope access("ap-desc", owner_session_live);
            if (!access.ok()) return empty;
            accessOk = true;
            if (!gRpmDescLayoutKnown) {
                uint32_t words[64] = {};
                cb_smem::RpmLayout layout = {};
                tocRc = w1RpmReadToc(words, layout);
                if (tocRc != 0u || !cb_smem::rpmPvt1(layout)) return empty;
                gRpmDescLayout = layout;
                gRpmDescLayoutKnown = true;
            } else {
                tocRc = 0u;
            }
            const uint32_t localOps = __atomic_load_n(
                &w1RpmLocalRingWriteOps, __ATOMIC_RELAXED);
            return w1RpmReadApDescSample(gRpmDescLayout, localOps, mapOk);
        });
    const uint32_t previousLocalOps = gRpmDescPreviousCaptured
        ? gRpmDescPrevious.local_ops : 0u;
    if (gate != cheeseburger_rpm_toc_diag::GateDecision::Run) {
        IOLog("CB-RAD skip=1 tag=261 s=%s n=%08x%08x gate=%s reads=0 writes=0\n",
              phase, nonceHi, nonceLo,
              cheeseburger_rpm_toc_diag::gateName(gate));
        if (trackingBundle) {
            cheeseburger_rpm_trace_bundle_io::recordApPhase(
                phase, static_cast<uint32_t>(gate), false, false, false,
                tocRc, 0u, 0u, 0u, 0u, sample, nullptr,
                previousLocalOps, nonce);
        }
        return;
    }
    if (!accessOk) {
        IOLog("CB-RAD skip=1 tag=261 s=%s n=%08x%08x gate=access-busy reads=0 writes=0\n",
              phase, nonceHi, nonceLo);
        // Do not call w1RpmSessionEnd here: access failure can mean another
        // same-role owner already holds the claim, and release would revoke
        // its lease rather than ours.
        if (trackingBundle) {
            cheeseburger_rpm_trace_bundle_io::recordApPhase(
                phase, static_cast<uint32_t>(gate), true, false, false,
                tocRc, gRpmDescLayout.tx, gRpmDescLayout.txBytes,
                gRpmDescLayout.rx, gRpmDescLayout.rxBytes,
                sample, nullptr, previousLocalOps, nonce);
        }
        return;
    }
    IOLog("CB-RAD s=%s tag=261 n=%08x%08x ok=%u t=%x o=%x/%x/%x/%x a=%u m=%u txv=%u rxv=%u txs=%u rxs=%u local=%u reads=%u tx=%x/%x/%x/%x rx=%x/%x/%x/%x\n",
          phase, nonceHi, nonceLo, unsigned(sample.valid), tocRc,
          gRpmDescLayout.tx, gRpmDescLayout.txBytes,
          gRpmDescLayout.rx, gRpmDescLayout.rxBytes,
          unsigned(accessOk), unsigned(mapOk), unsigned(sample.tx_valid),
          unsigned(sample.rx_valid), unsigned(sample.tx_stable),
          unsigned(sample.rx_stable), sample.local_ops, sample.reads,
          sample.tx_read, sample.tx_write, sample.tx_read2, sample.tx_write2,
          sample.rx_read, sample.rx_write, sample.rx_read2, sample.rx_write2);
    apdesc::Delta delta = {};
    bool haveDelta = false;
    if (gRpmDescPreviousCaptured) {
        delta = apdesc::compareSamples(gRpmDescPrevious, sample);
        haveDelta = true;
        IOLog("CB-RAD d=%s tag=261 n=%08x%08x ok=%u cls=%u mask=%x ap=%u peer=%u local=%u/%u\n",
              phase, nonceHi, nonceLo, unsigned(delta.valid),
              static_cast<unsigned>(delta.change_class), delta.mask,
              unsigned(delta.ap_owned_changed), unsigned(delta.peer_owned_changed),
              gRpmDescPrevious.local_ops, sample.local_ops);
    }
    if (trackingBundle) {
        cheeseburger_rpm_trace_bundle_io::recordApPhase(
            phase, static_cast<uint32_t>(gate), true, true, mapOk, tocRc,
            gRpmDescLayout.tx, gRpmDescLayout.txBytes,
            gRpmDescLayout.rx, gRpmDescLayout.rxBytes,
            sample, haveDelta ? &delta : nullptr, previousLocalOps, nonce);
    }
    gRpmDescPrevious = sample;
    gRpmDescPreviousCaptured = true;
    // The W1 diagnostic lease is deliberately kept across postebs -> first ->
    // prelocal.  The input thread (or the start-failure path) releases it once.
}
static unsigned w1RpmTxAppend(unsigned sample, const char *op,
                              uintptr_t reg, uintptr_t irq,
                              const cb_smem::RpmLayout &r,
                              const uint32_t *words, uint32_t bytes,
                              bool mark_version = false,
                              bool mark_local_open = false,
                              bool *mark_ok = nullptr)
{
    if (mark_ok != nullptr) *mark_ok = false;
    W1RpmSessionScope sessionScope(op, reg, irq, 0u, r);
    if (!sessionScope.ok()) {
        IOLog("CB-RP n=%u op=%s bind=0\n", sample, op);
        return 0u;
    }
    const rpmring::RpmTxResult tx = w1RpmOwnerSession.sendFrame(words, bytes);
    bool marked = !(mark_version || mark_local_open);
    if (tx.reason == rpmring::RpmTxReason::Published) {
        if (mark_version) {
            w1RpmOwnerSession.markVersionRequestSent();
            marked = true;
        }
        if (mark_local_open)
            marked = w1RpmOwnerSession.markLocalOpenSent();
    }
    if (mark_ok != nullptr) *mark_ok = marked;
    IOLog("CB-RP n=%u op=%s tx=%u pub=%u irqA=%u irqOk=%u mark=%u\n",
          sample, op, tx.legacy_code, unsigned(tx.head_published),
          unsigned(tx.irq_attempted), unsigned(tx.irq_ok), unsigned(marked));
    return tx.legacy_code;
}

static void w1RpmOpenPoll(unsigned sample, uintptr_t reg, uintptr_t irq,
                          const cb_smem::RpmLayout &r, unsigned &messages,
                          unsigned &bad)
{
    W1RpmSessionScope sessionScope("poll", reg, irq, 0u, r);
    if (!sessionScope.ok()) {
        IOLog("CB-WV n=%u owner-bind-failed\n", sample);
        bad = 1;
        return;
    }
    while (messages < 16u) {
        const rpmsession::RpmSessionPollResult result = w1RpmOwnerSession.pollOne();
        if (result.status == rpmsession::RpmSessionPollStatus::NoFrame ||
            result.status == rpmsession::RpmSessionPollStatus::RingChanged)
            break;
        const rpmring::RpmRingFrame &frame = w1RpmOwnerSession.lastFrame();
        const cheeseburger_rpm_rx::RpmRxFrame &classified =
            w1RpmOwnerSession.lastClassified();
        const RpmOwnerDispatchResult &dispatch = w1RpmOwnerSession.lastDispatch();
        if (result.read_status != rpmring::RpmFrameReadStatus::Ok) {
            IOLog("CB-WV n=%u m=%u parse=%u len=%u cmd=%u p1=%u p2=%x\n",
                  sample, messages, unsigned(result.read_status), frame.bytes,
                  frame.cmd, frame.p1, frame.p2);
            bad = 1;
            break;
        }
        IOLog("CB-WV n=%u m=%u len=%u cmd=%u p1=%u p2=%x\n",
              sample, messages, frame.bytes, frame.cmd, frame.p1, frame.p2);
        if (frame.cmd == 2u) {
            char openName[33] = {};
            uint32_t openWords[4] = {};
            const uint32_t openNameBytes = frame.p2 & 0xffffu;
            const uint32_t copy = openNameBytes < 32u ? openNameBytes : 32u;
            for (uint32_t i = 0; i < copy; i += 4u) {
                const uint32_t w = frame.words[2u + i / 4u];
                if (i / 4u < 4u) openWords[i / 4u] = w;
                for (uint32_t j = 0; j < 4u && i + j < copy; ++j)
                    openName[i + j] = static_cast<char>((w >> (8u * j)) & 0xffu);
            }
            for (uint32_t i = 0; i < copy; ++i)
                if (openName[i] && (openName[i] < 0x20 || openName[i] > 0x7e))
                    openName[i] = '?';
            openName[copy] = 0;
            const bool openIsRpm =
                classified.kind == cheeseburger_rpm_rx::RpmRxFrameKind::OpenRequest;
            IOLog("CB-WV n=%u m=%u open=1 match=%u nameLen=%u name=%s words=%x/%x/%x/%x\n",
                  sample, messages, unsigned(openIsRpm), openNameBytes,
                  openName[0] ? openName : "?", openWords[0], openWords[1],
                  openWords[2], openWords[3]);
        } else if (frame.cmd == 9u || frame.cmd == 12u) {
            IOLog("CB-WV n=%u m=%u data=1 chunk=%u left=%u\n",
                  sample, messages, frame.chunk, frame.left);
        }
        if (dispatch.action == RpmOwnerDispatchAction::SendVersionAck) {
            w1RpmPeerVersion = 1;
            w1RpmVersioned = 1;
            IOLog("CB-WV n=%u m=%u verAck=%u pub=%u irqA=%u irqOk=%u mark=%u\n",
                  sample, messages, result.ack_tx.legacy_code,
                  unsigned(result.ack_tx.head_published),
                  unsigned(result.ack_tx.irq_attempted),
                  unsigned(result.ack_tx.irq_ok),
                  unsigned(result.ack_marked_sent));
            if (result.ack_marked_sent) w1RpmVersionAckSent = 1;
            else bad = 1;
        } else if (dispatch.action == RpmOwnerDispatchAction::SendOpenAck) {
            w1RpmRemoteOpen = 1;
            w1RpmRcid = dispatch.ack_rcid;
            IOLog("CB-WV n=%u m=%u openAck=%u pub=%u irqA=%u irqOk=%u mark=%u rcid=%u\n",
                  sample, messages, result.ack_tx.legacy_code,
                  unsigned(result.ack_tx.head_published),
                  unsigned(result.ack_tx.irq_attempted),
                  unsigned(result.ack_tx.irq_ok),
                  unsigned(result.ack_marked_sent), dispatch.ack_rcid);
            if (result.ack_marked_sent) w1RpmOpenAckSent = 1;
            else bad = 1;
        } else if (classified.kind ==
                   cheeseburger_rpm_rx::RpmRxFrameKind::VersionRequest) {
            w1RpmPeerVersion = 1;
            w1RpmVersioned = 1;
        } else if (classified.kind ==
                   cheeseburger_rpm_rx::RpmRxFrameKind::VersionAck) {
            w1RpmVersioned = 1;
            w1RpmPeerVersionAck = 1;
        } else if (classified.kind ==
                   cheeseburger_rpm_rx::RpmRxFrameKind::OpenAck) {
            w1RpmOwnOpened = 1;
            IOLog("CB-WV n=%u m=%u localOpenAck=1\n", sample, messages);
        }
        if (result.status != rpmsession::RpmSessionPollStatus::Committed) {
            IOLog("CB-WV n=%u m=%u owner=%s committed=%u ack=%u\n",
                  sample, messages,
                  rpmsession::rpmSessionPollStatusName(result.status),
                  unsigned(result.frame_committed), result.ack_tx.legacy_code);
            if (result.frame_committed) ++messages;
            bad = 1;
            break;
        }
        ++messages;
        if (bad) break;
    }
    if (messages >= 16u && w1RpmOwnerSession.rxAvailable() >= 8u) {
        IOLog("CB-WV n=%u partial=1 left=%u\n", sample,
              w1RpmOwnerSession.rxAvailable());
        bad = 1;
    }
    IOLog("CB-RP n=%u op=poll frames=%u bad=%u peerVerReq=%u peerVerAck=%u localVerAck=%u peerOpenReq=%u localOpenAck=%u peerOpenAck=%u gen=%u ep=%u\n",
          sample, messages, bad, w1RpmPeerVersion, w1RpmPeerVersionAck,
          w1RpmVersionAckSent, w1RpmRemoteOpen, w1RpmOpenAckSent,
          w1RpmOwnOpened, w1RpmOwnerSession.ownerGeneration(),
          w1RpmOwnerSession.bindingEpoch());
}

static void w1RpmOpen(unsigned sample)
{
    W1RpmAccessScope access("open");
    if (!access.ok()) return;
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu) {
        IOLog("CB-WV n=%u toc-map-failed\n", sample);
        return;
    }
    IOLog("CB-WV n=%u rc=%u magic=%x count=%u tx=%x/%x rx=%x/%x\n",
          sample, drc, words[0], words[1], r.tx, r.txBytes, r.rx, r.rxBytes);
    if (drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WV n=%u gate=3\n", sample);
        return;
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 0x1000) {
        if (map) map->release();
        IOLog("CB-WV n=%u map-failed\n", sample);
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(map->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    if (sample == 2) {
        if (w1RpmOpenPhase) {
            IOLog("CB-WV n=2 gate=4 state=%u\n", w1RpmOpenPhase);
            map->release();
            return;
        }
        const rpmring::RpmQueueState q = rpmring::readQueues(ops, r);
        const unsigned gate = cb_smem::rpmGate(r, q.tx, q.tx2, q.rx, q.rx2);
        if (gate) {
            IOLog("CB-WV n=2 gate=%u tx=%x/%x rx=%x/%x\n",
                  gate, q.tx.tail, q.tx.head, q.rx.tail, q.rx.head);
            map->release();
            return;
        }
        IOMemoryMap *irqMap = w1RpmIrqMap();
        if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
            if (irqMap) irqMap->release();
            IOLog("CB-WV n=2 irq-map-failed\n");
            map->release();
            return;
        }
        const uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());
        const uint32_t version[2] = {cb_smem::rpmHeader(0, 1), 0u};
        const unsigned send = w1RpmTxAppend(sample, "version", io.reg, irq,
                                             r, version, sizeof(version), true);
        if (send == 3) w1RpmOpenPhase = 1;
        const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
        const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
        IOLog("CB-WV n=2 gate=0 send=%u tx=%x/%x rx=%x/%x ring=%u\n",
              send, afterTx.tail, afterTx.head, afterRx.tail, afterRx.head,
              unsigned(send == 3));
        irqMap->release();
        map->release();
        return;
    }
    const cb_smem::RpmPair beforeTx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair beforeRx = rpmring::readPair(ops, r.rx);
    IOLog("CB-WV n=%u before tx=%x/%x rx=%x/%x\n",
          sample, beforeTx.tail, beforeTx.head, beforeRx.tail, beforeRx.head);
    if (!w1RpmOpenPhase) {
        IOLog("CB-WV n=%u blocked state=0\n", sample);
        map->release();
        return;
    }
    IOMemoryMap *irqMap = w1RpmIrqMap();
    if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
        if (irqMap) irqMap->release();
        IOLog("CB-WV n=%u irq-map-failed\n", sample);
        map->release();
        return;
    }
    const uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());
    unsigned messages = 0, bad = 0;
    w1RpmOpenPoll(sample, io.reg, irq, r, messages, bad);
    if (!bad && !w1RpmLocalOpenSent && w1RpmRemoteOpen && w1RpmVersioned) {
        uint32_t open[6] = {
            cb_smem::rpmHeader(2, 1), 13u,
            0x5f6d7072u, 0x75716572u, 0x73747365u, 0u
        };
        bool mark_ok = false;
        const unsigned st = w1RpmTxAppend(sample, "open", io.reg, irq, r,
                                          open, sizeof(open), false, true,
                                          &mark_ok);
        IOLog("CB-WV n=%u openSend=%u openMark=%u lcid=1 rcid=%u\n",
              sample, st, unsigned(mark_ok), w1RpmRcid);
        if (st == 3 && mark_ok) {
            w1RpmLocalOpenSent = 1;
            w1RpmOpenPhase = 2;
        } else {
            bad = 1;
        }
    }
    const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
    bool ready = !bad && w1RpmOwnOpened && w1RpmRemoteOpen && w1RpmVersioned &&
                 w1RpmOpenAckSent && w1RpmLocalOpenSent &&
                 (!w1RpmPeerVersion || w1RpmVersionAckSent) &&
                 afterTx.tail == afterTx.head;
    if (ready) w1RpmOpenReady = 1;
    IOLog("CB-WV n=%u after tx=%x/%x rx=%x/%x msgs=%u bad=%u version=%u peerVer=%u verAck=%u remoteOpen=%u rcid=%u openAck=%u localOpen=%u ownAck=%u ready=%u\n",
          sample, afterTx.tail, afterTx.head, afterRx.tail, afterRx.head,
          messages, bad, w1RpmVersioned, w1RpmPeerVersion, w1RpmVersionAckSent,
          w1RpmRemoteOpen, w1RpmRcid, w1RpmOpenAckSent, w1RpmLocalOpenSent,
          w1RpmOwnOpened, unsigned(ready));
    IOLog("CB-RP n=%u op=done ready=%u peerVerAck=%u peerOpenAck=%u localVerAck=%u localOpenAck=%u rxTail=%x/%x bound=%u gen=%u ep=%u\n",
          sample, unsigned(ready), w1RpmPeerVersionAck, w1RpmOwnOpened,
          w1RpmVersionAckSent, w1RpmOpenAckSent, afterRx.tail, afterRx.head,
          unsigned(w1RpmOwnerSession.bound()),
          w1RpmOwnerSession.ownerGeneration(),
          w1RpmOwnerSession.bindingEpoch());
    irqMap->release();
    map->release();
}

static unsigned w1RpmRequestSent = 0, w1RpmRequestAnswered = 0;
static unsigned w1RpmRequestMatched = 0, w1RpmRequestError = 0;
static char w1RpmRequestErrorText[40] = {};

static void w1RpmParseAnswer(unsigned sample, const uint32_t *payload,
                             uint32_t bytes, uint32_t expectId)
{
    using namespace cheeseburger_rpm_w1;
    const RpmW1ReplyResult judged =
        gW1RpmRequestCorrelator.observeReplyExpected(
            payload, bytes, expectId, w1RpmW1Identity());
    if (!judged.valid) {
        IOLog("CB-WX n=%u answer=bad status=%s bytes=%u w0=%x w1=%x corr=%s\n",
              sample,
              cheeseburger_rpm_v0::rpmReplyParseStatusName(judged.parse_status),
              bytes, (payload != nullptr && bytes >= 4u) ? payload[0] : 0u,
              (payload != nullptr && bytes >= 8u) ? payload[1] : 0u,
              rpmW1CorrelationStatusName(judged.status));
        return;
    }
    if (!judged.matched) {
        IOLog("CB-WX n=%u reply=0 msg=%u expect=%u corr=%s local=%llu\n",
              sample, judged.legacy_wire_message_id, expectId,
              rpmW1CorrelationStatusName(judged.status),
              static_cast<unsigned long long>(judged.local_request_id));
        return;
    }
    w1RpmRequestMatched = 1u;
    w1RpmRequestAnswered = 1u;
    w1RpmRequestError = judged.remote_error ? 1u : 0u;
    w1RpmRequestErrorText[0] = 0;
    if (judged.remote_error) {
        strlcpy(w1RpmRequestErrorText, judged.error_text,
                sizeof(w1RpmRequestErrorText));
    }
    IOLog("CB-WX n=%u reply=1 msg=%u match=1 err=%u text=%s corr=%s local=%llu\n",
          sample, judged.legacy_wire_message_id, w1RpmRequestError,
          w1RpmRequestErrorText[0] ? w1RpmRequestErrorText : "-",
          rpmW1CorrelationStatusName(judged.status),
          static_cast<unsigned long long>(judged.local_request_id));
}

static unsigned w1RpmRequestPoll(unsigned sample, uintptr_t reg,
                                 uintptr_t irq,
                                 const cb_smem::RpmLayout &r, uint32_t expectId)
{
    W1RpmSessionScope sessionScope("request-poll", reg, irq, 0u, r);
    if (!sessionScope.ok()) return 2u;
    for (unsigned guard = 0; guard < 8; ++guard) {
        const rpmsession::RpmSessionPollResult result = w1RpmOwnerSession.pollOne();
        if (result.status == rpmsession::RpmSessionPollStatus::NoFrame ||
            result.status == rpmsession::RpmSessionPollStatus::RingChanged)
            return 0u;
        uint32_t payload[64] = {};
        uint32_t count = 0;
        auto drainReply = [&]() -> bool {
            if (w1RpmOwnerSession.receiveReply(payload, 64u, &count) !=
                RpmReceiveStatus::Frame)
                return false;
            w1RpmParseAnswer(sample, payload, count * 4u, expectId);
            if (w1RpmRequestMatched == 0) {
                w1RpmRequestAnswered = 0;
                w1RpmRequestError = 0;
                w1RpmRequestErrorText[0] = 0;
                return false;
            }
            return true;
        };
        if (result.status == rpmsession::RpmSessionPollStatus::MailboxBusy) {
            if (drainReply()) return 1u;
            continue;
        }
        if (result.read_status != rpmring::RpmFrameReadStatus::Ok) {
            IOLog("CB-WX n=%u rx-bad=%u\n", sample, unsigned(result.read_status));
            return 2u;
        }
        const rpmring::RpmRingFrame &frame = w1RpmOwnerSession.lastFrame();
        if (frame.cmd == 9u || frame.cmd == 12u) {
            IOLog("CB-WX n=%u rx=1 cmd=%u p1=%u chunk=%u left=%u\n",
                  sample, frame.cmd, frame.p1, frame.chunk, frame.left);
        } else {
            IOLog("CB-WX n=%u rx=1 cmd=%u p1=%u p2=%x\n",
                  sample, frame.cmd, frame.p1, frame.p2);
        }
        if (result.reply_queued && drainReply()) return 1u;
        if (result.status == rpmsession::RpmSessionPollStatus::CommitUnknown)
            return 2u;
        if (result.status != rpmsession::RpmSessionPollStatus::Committed)
            return 2u;
        if (w1RpmRequestAnswered) return 1u;
    }
    return w1RpmRequestAnswered ? 1u : 0u;
}

static void w1RpmRequest(unsigned sample)
{
    W1RpmAccessScope access("request");
    if (!access.ok()) return;
    if (sample != 4 || w1RpmRequestSent) return;
    if (!w1RpmOpenReady) {
        IOLog("CB-WX n=4 blocked openReady=0\n");
        return;
    }
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu || drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WX n=4 toc=%u layout=0\n", drc);
        return;
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 0x1000) {
        if (map) map->release();
        IOLog("CB-WX n=4 map-failed\n");
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(map->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    const cb_smem::RpmPair tx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair rx = rpmring::readPair(ops, r.rx);
    IOLog("CB-WX n=4 before tx=%x/%x rx=%x/%x\n", tx.tail, tx.head, rx.tail, rx.head);
    if (tx.tail != tx.head || rx.tail != rx.head) {
        IOLog("CB-WX n=4 blocked queues tx=%x/%x rx=%x/%x\n",
              tx.tail, tx.head, rx.tail, rx.head);
        map->release();
        return;
    }
    IOMemoryMap *irqMap = w1RpmIrqMap();
    if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
        if (irqMap) irqMap->release();
        IOLog("CB-WX n=4 irq-map-failed\n");
        map->release();
        return;
    }
    const uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());
    const uint32_t msgId = 1;
    uint32_t request[14] = {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, msgId, 0u,
        0x7a7a7a7au, 0u, 12u,
        0x6c766c76u, 4u, 0u
    };
    w1RpmRequestSent = 1;
    w1RpmRequestAnswered = 0u;
    w1RpmRequestMatched = 0u;
    w1RpmRequestError = 0u;
    w1RpmRequestErrorText[0] = 0;
    uint64_t localRequestId = 0u;
    const unsigned send = w1RpmSendCorrelatedRequest(
        sample, "request", msgId, io.reg, irq, r, request, sizeof(request),
        localRequestId);
    IOLog("CB-WX n=4 send=%u msg=%u type=zzzz chunk=40\n", send, msgId);
    if (send != 3) {
        irqMap->release();
        map->release();
        return;
    }
    unsigned pollRc = 0u;
    for (unsigned ms = 0; ms <= 2000 && !w1RpmRequestAnswered; ms += 10) {
        pollRc = w1RpmRequestPoll(sample, io.reg, irq, r, msgId);
        if (pollRc) break;
        IOSleep(10);
    }
    w1RpmRecordWaitEnd(sample, localRequestId, pollRc,
                       w1RpmRequestAnswered != 0u);
    const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
    IOLog("CB-WX n=4 done answered=%u matched=%u error=%u tx=%x/%x rx=%x/%x\n",
          w1RpmRequestAnswered, w1RpmRequestMatched, w1RpmRequestError,
          afterTx.tail, afterTx.head, afterRx.tail, afterRx.head);
    if (!w1RpmRequestAnswered) IOLog("CB-WX n=4 timeout=1\n");
    irqMap->release();
    map->release();
}

static unsigned w1RpmVoteSent = 0;
static unsigned w1RpmVoteCxOk = 0, w1RpmVoteMxOk = 0;
static unsigned w1MssClocksOk = 0, w1MssProxyOk = 0;

static unsigned w1RpmKvpRequest(unsigned sample, uintptr_t reg, uintptr_t irq,
                                const cb_smem::RpmLayout &r, uint32_t msgId,
                                uint32_t state, uint32_t type, uint32_t id,
                                uint32_t key, uint32_t value,
                                unsigned &answered, unsigned &matched, unsigned &error)
{
    w1RpmRequestAnswered = 0;
    w1RpmRequestMatched = 0;
    w1RpmRequestError = 0;
    w1RpmRequestErrorText[0] = 0;
    uint32_t request[14] = {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, msgId, state,
        type, id, 12u,
        key, 4u, value
    };
    uint64_t localRequestId = 0u;
    const unsigned send = w1RpmSendCorrelatedRequest(
        sample, "vote", msgId, reg, irq, r, request, sizeof(request),
        localRequestId);
    IOLog("CB-WX n=%u vote_send=%u msg=%u type=%x value=%u\n",
          sample, send, msgId, type, value);
    if (send != 3) {
        answered = matched = error = 0;
        return 0;
    }
    unsigned pollRc = 0u;
    for (unsigned ms = 0; ms <= 2000 && !w1RpmRequestAnswered; ms += 10) {
        pollRc = w1RpmRequestPoll(sample, reg, irq, r, msgId);
        if (pollRc) break;
        IOSleep(10);
    }
    answered = w1RpmRequestAnswered;
    matched = w1RpmRequestMatched;
    error = w1RpmRequestError;
    w1RpmRecordWaitEnd(sample, localRequestId, pollRc, answered != 0u);
    return answered;
}

static unsigned w1RpmVoteRequestKey(unsigned sample, uintptr_t reg, uintptr_t irq,
                                    const cb_smem::RpmLayout &r, uint32_t msgId,
                                    uint32_t type, uint32_t key, uint32_t value,
                                    unsigned &answered, unsigned &matched, unsigned &error)
{
    return w1RpmKvpRequest(sample, reg, irq, r, msgId, 0u, type, 0u, key, value,
                           answered, matched, error);
}

static unsigned w1RpmVoteRequest(unsigned sample, uintptr_t reg, uintptr_t irq,
                                 const cb_smem::RpmLayout &r, uint32_t msgId,
                                 uint32_t type, uint32_t value,
                                 unsigned &answered, unsigned &matched, unsigned &error)
{
    return w1RpmVoteRequestKey(sample, reg, irq, r, msgId, type, 0x6c766c76u, value,
                               answered, matched, error);
}

static void w1RpmVote(unsigned sample)
{
    W1RpmAccessScope access("vote");
    if (!access.ok()) return;
    if (sample != 4 || w1RpmVoteSent) return;
    if (!w1RpmOpenReady) {
        IOLog("CB-WX n=4 vote blocked openReady=0\n");
        return;
    }
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu || drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WX n=4 vote toc=%u layout=0\n", drc);
        return;
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < 0x1000) {
        if (map) map->release();
        IOLog("CB-WX n=4 vote map-failed\n");
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(map->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    const cb_smem::RpmPair tx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair rx = rpmring::readPair(ops, r.rx);
    IOLog("CB-WX n=4 vote before tx=%x/%x rx=%x/%x\n", tx.tail, tx.head, rx.tail, rx.head);
    if (tx.tail != tx.head || rx.tail != rx.head) {
        IOLog("CB-WX n=4 vote blocked queues tx=%x/%x rx=%x/%x\n",
              tx.tail, tx.head, rx.tail, rx.head);
        map->release();
        return;
    }
    IOMemoryMap *irqMap = w1RpmIrqMap();
    if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
        if (irqMap) irqMap->release();
        IOLog("CB-WX n=4 vote irq-map-failed\n");
        map->release();
        return;
    }
    const uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());
    w1RpmVoteSent = 1;
    w1RpmVoteCxOk = 0;
    w1RpmVoteMxOk = 0;
    unsigned answered = 0, matched = 0, error = 0;
    w1RpmVoteRequest(sample, io.reg, irq, r, 1, 0x78637772u, 384u,
                     answered, matched, error);
    bool cxOk = answered && matched && !error;
    w1RpmVoteCxOk = cxOk ? 1U : 0U;
    IOLog("CB-WX n=4 cx answered=%u matched=%u error=%u ok=%u\n",
          answered, matched, error, unsigned(cxOk));
    if (!cxOk) {
        const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
        const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
        IOLog("CB-WX n=4 vote done cx=0 mx=0 tx=%x/%x rx=%x/%x\n",
              afterTx.tail, afterTx.head, afterRx.tail, afterRx.head);
        irqMap->release();
        map->release();
        return;
    }
    const cb_smem::RpmPair midTx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair midRx = rpmring::readPair(ops, r.rx);
    if (midTx.tail != midTx.head || midRx.tail != midRx.head) {
        IOLog("CB-WX n=4 mx blocked queues tx=%x/%x rx=%x/%x\n",
              midTx.tail, midTx.head, midRx.tail, midRx.head);
        IOLog("CB-WX n=4 vote done cx=1 mx=0 tx=%x/%x rx=%x/%x\n",
              midTx.tail, midTx.head, midRx.tail, midRx.head);
        irqMap->release();
        map->release();
        return;
    }
    answered = matched = error = 0;
    w1RpmVoteRequest(sample, io.reg, irq, r, 2, 0x786d7772u, 384u,
                     answered, matched, error);
    bool mxOk = answered && matched && !error;
    w1RpmVoteMxOk = mxOk ? 1U : 0U;
    IOLog("CB-WX n=4 mx answered=%u matched=%u error=%u ok=%u\n",
          answered, matched, error, unsigned(mxOk));
    const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);
    IOLog("CB-WX n=4 vote done cx=1 mx=%u tx=%x/%x rx=%x/%x\n",
          unsigned(mxOk), afterTx.tail, afterTx.head, afterRx.tail, afterRx.head);
    irqMap->release();
    map->release();
}

static bool w1MssClockOn(uint32_t cbcr)
{
    const uint32_t state = cbcr & 0xf0000000u;
    return state == 0u || state == 0x20000000u;
}

static bool w1MssBranchEnable(uintptr_t gcc, uint32_t offset,
                              uint32_t &before, uint32_t &after)
{
    before = readMmio(gcc, offset);
    after = before;
    if ((before & 1u) == 0u) {
        writeMmio(gcc, offset, before | 1u);
        __asm__ volatile("dsb sy" ::: "memory");
    }
    after = readMmio(gcc, offset);
    if (w1MssClockOn(after)) return true;
    for (unsigned i = 0; i < 100; ++i) {
        IOSleep(1);
        after = readMmio(gcc, offset);
        if (w1MssClockOn(after)) return true;
    }
    return false;
}

static bool w1MssVoteClockEnable(uintptr_t gcc, uint32_t voteOffset, uint32_t mask,
                                 uint32_t cbcrOffset, uint32_t &afterVote,
                                 uint32_t &afterCbcr)
{
    const uint32_t beforeVote = readMmio(gcc, voteOffset);
    afterVote = beforeVote;
    if ((beforeVote & mask) == 0u) {
        writeMmio(gcc, voteOffset, beforeVote | mask);
        __asm__ volatile("dsb sy" ::: "memory");
    }
    afterVote = readMmio(gcc, voteOffset);
    afterCbcr = readMmio(gcc, cbcrOffset);
    if (w1MssClockOn(afterCbcr)) return true;
    for (unsigned i = 0; i < 100; ++i) {
        IOSleep(1);
        afterCbcr = readMmio(gcc, cbcrOffset);
        if (w1MssClockOn(afterCbcr)) return true;
    }
    return false;
}

static bool w1MssGateEnable(uintptr_t gcc, uint32_t offset, uint32_t mask,
                            uint32_t &before, uint32_t &after)
{
    before = readMmio(gcc, offset);
    after = before;
    if ((before & mask) == mask) return true;
    writeMmio(gcc, offset, before | mask);
    __asm__ volatile("dsb sy" ::: "memory");
    after = readMmio(gcc, offset);
    return (after & mask) == mask;
}

static void w1MssClockEnable(unsigned sample)
{
    W1RpmAccessScope access("mss-clock");
    if (!access.ok()) return;
    if (sample != 4) return;
    w1MssClocksOk = 0;
    if (!w1RpmVoteCxOk || !w1RpmVoteMxOk) {
        IOLog("CB-WY n=4 clocks blocked cx=%u mx=%u\n",
              w1RpmVoteCxOk, w1RpmVoteMxOk);
        return;
    }

    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu || drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WY n=4 swen toc=%u layout=0\n", drc);
        return;
    }
    IODeviceMemory *rpmMem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *rpmMap = rpmMem
        ? rpmMem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (rpmMem) rpmMem->release();
    if (!rpmMap || !rpmMap->getVirtualAddress() || rpmMap->getLength() < 0x1000) {
        if (rpmMap) rpmMap->release();
        IOLog("CB-WY n=4 swen map-failed\n");
        return;
    }
    uintptr_t reg = static_cast<uintptr_t>(rpmMap->getVirtualAddress());
    W1RpmRingIo io = {reg, 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    auto tx = rpmring::readPair(ops, r.tx);
    auto rx = rpmring::readPair(ops, r.rx);
    if (tx.tail != tx.head || rx.tail != rx.head) {
        IOLog("CB-WY n=4 swen blocked queues tx=%x/%x rx=%x/%x\n",
              tx.tail, tx.head, rx.tail, rx.head);
        rpmMap->release();
        return;
    }
    IOMemoryMap *irqMap = w1RpmIrqMap();
    if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
        if (irqMap) irqMap->release();
        IOLog("CB-WY n=4 swen irq-map-failed\n");
        rpmMap->release();
        return;
    }
    uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());

    unsigned answered = 0, matched = 0, error = 0;
    // pil_q6v5_make_proxy_votes calls regulator_set_load(vreg_cx, 100000)
    // before regulator_enable: rwcx key "ma" = 100 mA.
    w1RpmVoteRequestKey(sample, reg, irq, r, 3, 0x78637772u, 0x0000616du, 100u,
                        answered, matched, error);
    bool cxLoadOk = answered && matched && !error;
    IOLog("CB-WY n=4 cxload answered=%u matched=%u error=%u ok=%u\n",
          answered, matched, error, unsigned(cxLoadOk));
    if (!cxLoadOk) {
        irqMap->release();
        rpmMap->release();
        return;
    }
    auto loadTx = rpmring::readPair(ops, r.tx);
    auto loadRx = rpmring::readPair(ops, r.rx);
    if (loadTx.tail != loadTx.head || loadRx.tail != loadRx.head) {
        IOLog("CB-WY n=4 cxload blocked queues tx=%x/%x rx=%x/%x\n",
              loadTx.tail, loadTx.head, loadRx.tail, loadRx.head);
        irqMap->release();
        rpmMap->release();
        return;
    }

    answered = matched = error = 0;
    w1RpmVoteRequestKey(sample, reg, irq, r, 4, 0x78637772u, 0x6e657773u, 1u,
                        answered, matched, error);
    bool cxSwenOk = answered && matched && !error;
    IOLog("CB-WY n=4 swen cx answered=%u matched=%u error=%u ok=%u\n",
          answered, matched, error, unsigned(cxSwenOk));
    if (!cxSwenOk) {
        irqMap->release();
        rpmMap->release();
        return;
    }

    auto midTx = rpmring::readPair(ops, r.tx);
    auto midRx = rpmring::readPair(ops, r.rx);
    if (midTx.tail != midTx.head || midRx.tail != midRx.head) {
        IOLog("CB-WY n=4 swen mx blocked queues tx=%x/%x rx=%x/%x\n",
              midTx.tail, midTx.head, midRx.tail, midRx.head);
        irqMap->release();
        rpmMap->release();
        return;
    }
    answered = matched = error = 0;
    w1RpmVoteRequestKey(sample, reg, irq, r, 5, 0x786d7772u, 0x6e657773u, 1u,
                        answered, matched, error);
    bool mxSwenOk = answered && matched && !error;
    IOLog("CB-WY n=4 swen mx answered=%u matched=%u error=%u ok=%u\n",
          answered, matched, error, unsigned(mxSwenOk));
    irqMap->release();
    rpmMap->release();
    if (!mxSwenOk) return;

    IOMemoryMap *gccMap = mapPhysical(kGccBase, kGccBytes);
    if (!gccMap || !gccMap->getVirtualAddress() || gccMap->getLength() < kGccBytes) {
        if (gccMap) gccMap->release();
        IOLog("CB-WY n=4 gcc-map-failed\n");
        return;
    }
    uintptr_t gcc = static_cast<uintptr_t>(gccMap->getVirtualAddress());
    constexpr uint32_t kIface = 0x8a000;
    constexpr uint32_t kMnoc = 0x8a004;
    constexpr uint32_t kSnoc = 0x8a03c;
    constexpr uint32_t kQ6Bimc = 0x8a040;
    constexpr uint32_t kBus = 0x4401c;
    constexpr uint32_t kMem = 0x38004;
    constexpr uint32_t kMemBcr = 0x38000;
    constexpr uint32_t kMemVote = 0x52004;
    constexpr uint32_t kGpllVote = 0x5200c;
    constexpr uint32_t kRestart = 0x79000;

    uint32_t iface0 = readMmio(gcc, kIface);
    uint32_t bus0 = readMmio(gcc, kBus);
    uint32_t mem0 = readMmio(gcc, kMem);
    uint32_t memVote0 = readMmio(gcc, kMemVote);
    uint32_t gpllVote0 = readMmio(gcc, kGpllVote);
    uint32_t snoc0 = readMmio(gcc, kSnoc);
    uint32_t mnoc0 = readMmio(gcc, kMnoc);
    uint32_t q6bimc = readMmio(gcc, kQ6Bimc);
    uint32_t restart = readMmio(gcc, kRestart);
    uint32_t memBcr = readMmio(gcc, kMemBcr);
    IOLog("CB-WY n=4 before iface=%x bus=%x mem=%x vote=%x vote1=%x snoc=%x mnoc=%x q6bimc=%x restart=%x bcr=%x\n",
          iface0, bus0, mem0, memVote0, gpllVote0, snoc0, mnoc0, q6bimc,
          restart, memBcr);

    uint32_t iface = iface0, bus = bus0, mem = mem0;
    uint32_t memVote = memVote0, gpllVote = gpllVote0;
    uint32_t snoc = snoc0, mnoc = mnoc0;
    bool ifaceOk = w1MssBranchEnable(gcc, kIface, iface0, iface);
    IOLog("CB-WY n=4 iface ok=%u before=%x after=%x\n",
          unsigned(ifaceOk), iface0, iface);
    bool busOk = false;
    if (ifaceOk) {
        busOk = w1MssBranchEnable(gcc, kBus, bus0, bus);
        IOLog("CB-WY n=4 bus ok=%u before=%x after=%x\n",
              unsigned(busOk), bus0, bus);
    }
    bool memOk = false;
    if (ifaceOk && busOk) {
        memOk = w1MssVoteClockEnable(gcc, kMemVote, 1u << 10, kMem,
                                     memVote, mem);
        IOLog("CB-WY n=4 mem ok=%u before=%x after=%x vote=%x\n",
              unsigned(memOk), mem0, mem, memVote);
    }
    bool gpllOk = false;
    if (ifaceOk && busOk && memOk) {
        gpllOk = w1MssGateEnable(gcc, kGpllVote, 1u << 2,
                                 gpllVote0, gpllVote);
        IOLog("CB-WY n=4 gpll0 ok=%u before=%x after=%x\n",
              unsigned(gpllOk), gpllVote0, gpllVote);
    }
    bool snocOk = false;
    if (ifaceOk && busOk && memOk && gpllOk) {
        snocOk = w1MssBranchEnable(gcc, kSnoc, snoc0, snoc);
        IOLog("CB-WY n=4 snoc ok=%u before=%x after=%x\n",
              unsigned(snocOk), snoc0, snoc);
    }
    bool mnocOk = false;
    if (ifaceOk && busOk && memOk && gpllOk && snocOk) {
        mnocOk = w1MssBranchEnable(gcc, kMnoc, mnoc0, mnoc);
        IOLog("CB-WY n=4 mnoc ok=%u before=%x after=%x\n",
              unsigned(mnocOk), mnoc0, mnoc);
    }
    q6bimc = readMmio(gcc, kQ6Bimc);
    restart = readMmio(gcc, kRestart);
    memBcr = readMmio(gcc, kMemBcr);
    IOLog("CB-WY n=4 after iface=%x bus=%x mem=%x vote=%x vote1=%x snoc=%x mnoc=%x q6bimc=%x restart=%x bcr=%x\n",
          iface, bus, mem, memVote, gpllVote, snoc, mnoc, q6bimc, restart, memBcr);
    const bool clocksOk = ifaceOk && busOk && memOk && gpllOk && snocOk && mnocOk;
    w1MssClocksOk = clocksOk ? 1U : 0U;
    IOLog("CB-WY n=4 clocks done iface=%u bus=%u mem=%u gpll0=%u snoc=%u mnoc=%u q6bimc=%u\n",
          unsigned(ifaceOk), unsigned(busOk), unsigned(memOk), unsigned(gpllOk),
          unsigned(snocOk), unsigned(mnocOk), unsigned(w1MssClockOn(q6bimc)));
    gccMap->release();
}

static void w1MssProxyClockVotes(unsigned sample)
{
    W1RpmAccessScope access("mss-proxy");
    if (!access.ok()) return;
    if (sample != 4) return;
    w1MssProxyOk = 0;
    if (!w1RpmVoteCxOk || !w1RpmVoteMxOk || !w1MssClocksOk) {
        IOLog("CB-WZ n=4 proxy blocked cx=%u mx=%u clocks=%u\n",
              w1RpmVoteCxOk, w1RpmVoteMxOk, w1MssClocksOk);
        return;
    }
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu || drc || !cb_smem::rpmPvt1(r)) {
        IOLog("CB-WZ n=4 proxy toc=%u layout=0\n", drc);
        return;
    }
    IODeviceMemory *rpmMem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    IOMemoryMap *rpmMap = rpmMem
        ? rpmMem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (rpmMem) rpmMem->release();
    if (!rpmMap || !rpmMap->getVirtualAddress() || rpmMap->getLength() < 0x1000) {
        if (rpmMap) rpmMap->release();
        IOLog("CB-WZ n=4 proxy map-failed\n");
        return;
    }
    W1RpmRingIo io = {static_cast<uintptr_t>(rpmMap->getVirtualAddress()), 0u, 0u};
    const rpmring::RpmRingOps ops = w1RpmMakeOps(&io);
    IOMemoryMap *irqMap = w1RpmIrqMap();
    if (!irqMap || !irqMap->getVirtualAddress() || irqMap->getLength() < 4) {
        if (irqMap) irqMap->release();
        IOLog("CB-WZ n=4 proxy irq-map-failed\n");
        rpmMap->release();
        return;
    }
    const uintptr_t irq = static_cast<uintptr_t>(irqMap->getVirtualAddress());
    auto sendOne = [&](uint32_t msgId, uint32_t state, uint32_t id,
                       uint32_t key, uint32_t value) -> bool {
        const cb_smem::RpmPair tx = rpmring::readPair(ops, r.tx);
        const cb_smem::RpmPair rx = rpmring::readPair(ops, r.rx);
        if (tx.tail != tx.head || rx.tail != rx.head) {
            IOLog("CB-WZ n=4 proxy msg=%u blocked queues tx=%x/%x rx=%x/%x\n",
                  msgId, tx.tail, tx.head, rx.tail, rx.head);
            return false;
        }
        unsigned answered = 0, matched = 0, error = 0;
        w1RpmKvpRequest(sample, io.reg, irq, r, msgId, state, 0x306b6c63u,
                        id, key, value, answered, matched, error);
        const bool ok = answered && matched && !error;
        IOLog("CB-WZ n=4 proxy msg=%u state=%u id=%u key=%x value=%u "
              "answered=%u matched=%u error=%u ok=%u\n",
              msgId, state, id, key, value,
              answered, matched, error, unsigned(ok));
        return ok;
    };
    const bool xoActive = sendOne(6, 0u, 0u, 0x62616e45u, 1u);
    const bool xoSleep = xoActive ? sendOne(7, 1u, 0u, 0x62616e45u, 1u) : false;
    const bool qdssActive = xoSleep
        ? sendOne(8, 0u, 1u, 0x54415453u, 2147484u) : false;
    const bool qdssSleep = qdssActive
        ? sendOne(9, 1u, 1u, 0x54415453u, 2147484u) : false;
    const cb_smem::RpmPair tx = rpmring::readPair(ops, r.tx);
    const cb_smem::RpmPair rx = rpmring::readPair(ops, r.rx);
    const bool proxyOk = xoActive && xoSleep && qdssActive && qdssSleep;
    if (proxyOk) w1MssProxyOk = 1U;
    IOLog("CB-WZ n=4 proxy done xo=%u qdss=%u tx=%x/%x rx=%x/%x\n",
          unsigned(xoActive && xoSleep), unsigned(qdssActive && qdssSleep),
          tx.tail, tx.head, rx.tail, rx.head);
    irqMap->release();
    rpmMap->release();
}

// Qualcomm TZ SCM interface used before releasing the modem DSP.  The PIL
// driver assigns the MBA buffer to the MSS VMID before Q6 may fetch from it;
// skipping that transfer leaves the XPU to reject the first Q6 access.
namespace {

constexpr uint32_t kScmSipBase = 0x02000000u;
constexpr uint32_t kScmSvcInfo = 0x06u;
constexpr uint32_t kScmIsCallAvail = 0x01u;
constexpr uint32_t kScmSmc64Mask = 0x40000000u;
constexpr uint32_t kScmAtomicMask = 0x80000000u;
constexpr uint32_t kScmVersionUnknown = 0xffffffffu;
constexpr uint32_t kScmVmidHlos = 0x03u;
constexpr uint32_t kScmVmidMssMsa = 0x0fu;
constexpr uint32_t kScmPermRead = 0x04u;
constexpr uint32_t kScmPermWrite = 0x02u;
constexpr uint32_t kScmPermExec = 0x01u;

alignas(4096) uint8_t cbScmArgsPage[4096];
uint32_t cbScmVersionMask = kScmVersionUnknown;

static void cbScmSyncCache(void *address, size_t length, bool invalidate)
{
    __asm__ volatile("dsb sy" ::: "memory");
    const uintptr_t begin = reinterpret_cast<uintptr_t>(address) & ~static_cast<uintptr_t>(63);
    const uintptr_t end = reinterpret_cast<uintptr_t>(address) + length;
    for (uintptr_t at = begin; at < end; at += 64) {
        if (invalidate)
            __asm__ volatile("dc ivac, %0" :: "r"(at) : "memory");
        else
            __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
    }
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
}

static int64_t cbScmInvoke(uint32_t functionId, uint64_t argInfo,
                           uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                           bool smc64, uint64_t *out1)
{
    register uint64_t x0 __asm__("x0") = functionId;
    register uint64_t x1 __asm__("x1") = argInfo;
    register uint64_t x2 __asm__("x2") = a0;
    register uint64_t x3 __asm__("x3") = a1;
    register uint64_t x4 __asm__("x4") = a2;
    register uint64_t x5 __asm__("x5") = a3;
    register uint64_t x6 __asm__("x6") = 0;
    do {
        __asm__ volatile("smc #0"
            : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6)
            :
            : "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
              "x16", "x17", "memory");
    } while (static_cast<uint32_t>(x0) == 1u);
    if (out1) *out1 = x1;
    return smc64 ? static_cast<int64_t>(x0)
                 : static_cast<int64_t>(static_cast<int32_t>(x0));
}

static uint32_t cbScmGetVersionMask(void)
{
    if (cbScmVersionMask != kScmVersionUnknown) return cbScmVersionMask;
    const uint32_t base = kScmSipBase | (kScmSvcInfo << 8) | kScmIsCallAvail;
    const uint64_t probeArg = base | kScmAtomicMask;
    uint64_t available = 0;
    int64_t ret = cbScmInvoke(base | kScmAtomicMask | kScmSmc64Mask, 1u,
                              probeArg, 0, 0, 0, true, &available);
    if (ret == 0 && available != 0) {
        cbScmVersionMask = kScmSmc64Mask;
        return cbScmVersionMask;
    }
    available = 0;
    ret = cbScmInvoke(base | kScmAtomicMask, 1u, probeArg, 0, 0, 0, false, &available);
    if (ret == 0 && available != 0) {
        cbScmVersionMask = 0u;
        return cbScmVersionMask;
    }
    return kScmVersionUnknown;
}

static int cbScmMemProtInPage(
    uint8_t *page, uint64_t pagePhys,
    const cheeseburger_mss::ScmMemProtSpec &spec, bool cacheable)
{
    const uint32_t mask = cbScmGetVersionMask();
    if (mask == kScmVersionUnknown) return -1001;
    cheeseburger_mss::ScmMemProtRequest request{};
    if (cheeseburger_mss::layoutScmMemProtRequest(page, pagePhys, spec,
                                                  &request) !=
        cheeseburger_mss::ScmLayoutError::Ok) {
        return -1002;
    }
    if (cacheable) {
        cbScmSyncCache(page, cheeseburger_mss::kScmMemProtClearBytes, false);
    } else {
        __asm__ volatile("dsb sy" ::: "memory");
    }

    uint64_t ignored = 0;
    const bool smc64 = mask == kScmSmc64Mask;
    const uint32_t functionId =
        cheeseburger_mss::scmMemProtFunctionId(request, smc64);
    const int64_t ret = cbScmInvoke(
        functionId, request.argumentInfo, request.registerArgs[0],
        request.registerArgs[1], request.registerArgs[2],
        request.registerArgs[3], smc64, &ignored);
    if (cacheable) {
        cbScmSyncCache(page, cheeseburger_mss::kScmMemProtClearBytes, true);
    } else {
        __asm__ volatile("dsb sy" ::: "memory");
    }
    return ret == 0 ? 0 : static_cast<int>(ret);
}

static int cbScmAssignMbaInPage(uint8_t *page, uint64_t pagePhys,
                                uint32_t sourceVm, uint32_t destVm,
                                uint32_t destPerm, uint64_t address,
                                uint64_t size, bool cacheable)
{
    cheeseburger_mss::ScmMemProtSpec spec{};
    spec.rangeCount = 1U;
    spec.ranges[0] = {address, size};
    spec.sourceCount = 1U;
    spec.sources[0] = sourceVm;
    spec.destinationCount = 1U;
    spec.destinations[0] = {destVm, destPerm, 0ULL, 0U, 0U};
    return cbScmMemProtInPage(page, pagePhys, spec, cacheable);
}

static int cbScmAssignMba(uint64_t address, uint64_t size)
{
    const uintptr_t pageVirt = reinterpret_cast<uintptr_t>(cbScmArgsPage);
    const uintptr_t pagePhys = ml_static_vtop(pageVirt);
    return cbScmAssignMbaInPage(cbScmArgsPage, pagePhys, kScmVmidHlos,
                                kScmVmidMssMsa, kScmPermRead | kScmPermWrite,
                                address, size, true);
}

static int cbScmAssignMssToHlos(uint64_t address, uint64_t size)
{
    const uintptr_t pageVirt = reinterpret_cast<uintptr_t>(cbScmArgsPage);
    const uintptr_t pagePhys = ml_static_vtop(pageVirt);
    return cbScmAssignMbaInPage(cbScmArgsPage, pagePhys, kScmVmidMssMsa,
                                kScmVmidHlos,
                                kScmPermRead | kScmPermWrite | kScmPermExec,
                                address, size, true);
}

static const char *mssLayoutErrorName(mssauth::LayoutError error)
{
    switch (error) {
    case mssauth::LayoutError::Ok: return "ok";
    case mssauth::LayoutError::Null: return "layout-null";
    case mssauth::LayoutError::Length: return "layout-length";
    case mssauth::LayoutError::ElfHeader: return "layout-elf";
    case mssauth::LayoutError::ProgramHeaderTable: return "layout-phdr-table";
    case mssauth::LayoutError::LoadableCount: return "layout-loadable-count";
    case mssauth::LayoutError::FileCount: return "layout-file-count";
    case mssauth::LayoutError::ZeroOnly: return "layout-zero-only";
    case mssauth::LayoutError::Relocatable: return "layout-relocatable";
    case mssauth::LayoutError::SegmentBounds: return "layout-bounds";
    case mssauth::LayoutError::Overlap: return "layout-overlap";
    case mssauth::LayoutError::FileShape: return "layout-file-shape";
    case mssauth::LayoutError::Alignment: return "layout-alignment";
    case mssauth::LayoutError::Summary: return "layout-summary";
    case mssauth::LayoutError::Metadata: return "layout-metadata";
    default: return "layout-unknown";
    }
}

static bool w1MssAuthImagesValid(
    bool use200908, const uint8_t *mba, const uint8_t *mbaEnd,
    const uint8_t *mdt, const uint8_t *mdtEnd, const char **reason,
    mssauth::LayoutSummary *layoutSummary)
{
    const mssauth::ProfileSpec &profile = use200908
        ? mssauth::kFirmware200908Profile
        : mssauth::kLegacy201203Profile;
    *reason = "unchecked";
    const uintptr_t mbaStart = reinterpret_cast<uintptr_t>(mba);
    const uintptr_t mbaEndAddress = reinterpret_cast<uintptr_t>(mbaEnd);
    const uintptr_t mdtStart = reinterpret_cast<uintptr_t>(mdt);
    const uintptr_t mdtEndAddress = reinterpret_cast<uintptr_t>(mdtEnd);
    if (!mba || !mbaEnd || mbaEndAddress <= mbaStart) {
        *reason = "mba-unavailable";
        return false;
    }
    if (!mdt || !mdtEnd || mdtEndAddress <= mdtStart) {
        *reason = "mdt-unavailable";
        return false;
    }
    const uintptr_t mbaBytes = mbaEndAddress - mbaStart;
    const uintptr_t mdtBytes = mdtEndAddress - mdtStart;
    if (mbaBytes != profile.mbaBytes) {
        *reason = "mba-size";
        return false;
    }
    if (mdtBytes != profile.mdtBytes) {
        *reason = "mdt-size";
        return false;
    }

    uint8_t mbaDigest[32] = {};
    uint8_t mdtDigest[32] = {};
    SHA256_CTX hash;
    SHA256_Init(&hash);
    SHA256_Update(&hash, mba, static_cast<size_t>(mbaBytes));
    SHA256_Final(mbaDigest, &hash);
    SHA256_Init(&hash);
    SHA256_Update(&hash, mdt, static_cast<size_t>(mdtBytes));
    SHA256_Final(mdtDigest, &hash);

    const mssauth::PairStatus pair = mssauth::classifyPair(mbaDigest, mdtDigest);
    const mssauth::PairStatus expected = use200908
        ? mssauth::PairStatus::Firmware200908
        : mssauth::PairStatus::Legacy201203;
    if (pair == mssauth::PairStatus::Mixed) {
        *reason = "mixed-profile";
        return false;
    }
    if (pair == mssauth::PairStatus::Unknown) {
        *reason = "unknown-profile";
        return false;
    }
    if (pair != expected ||
        !mssauth::digestEqual(mbaDigest, profile.mbaSha256) ||
        !mssauth::digestEqual(mdtDigest, profile.mdtSha256)) {
        *reason = "profile-mismatch";
        return false;
    }
    const mssauth::LayoutError layoutError = mssauth::validateMdtLayout(
        mdt, static_cast<size_t>(mdtBytes), profile, layoutSummary);
    if (layoutError != mssauth::LayoutError::Ok) {
        *reason = mssLayoutErrorName(layoutError);
        return false;
    }
    *reason = "ok";
    return true;
}

static bool w1AdtU64(IORegistryEntry *node, const char *name, uint64_t *value)
{
    OSData *data = node ? OSDynamicCast(OSData, node->getProperty(name)) : nullptr;
    if (!data || data->getLength() != 8U || !data->getBytesNoCopy() || !value)
        return false;
    memcpy(value, data->getBytesNoCopy(), 8U);
    return true;
}

static bool w1AdtRangeProperty(IORegistryEntry *node, const char *name,
                               cheeseburger_mss_plan::Range *range,
                               bool *present, bool *malformed)
{
    if (present) *present = false;
    if (malformed) *malformed = false;
    OSData *data = node ? OSDynamicCast(OSData, node->getProperty(name)) : nullptr;
    if (!data) return false;
    if (present) *present = true;
    if (!range || data->getLength() != 16U || !data->getBytesNoCopy()) {
        if (malformed) *malformed = true;
        return false;
    }
    const uint8_t *bytes = static_cast<const uint8_t *>(data->getBytesNoCopy());
    memcpy(&range->base, bytes, 8U);
    memcpy(&range->size, bytes + 8U, 8U);
    return true;
}

static bool w1AdtRangeTable(IORegistryEntry *node, const char *name,
                            cheeseburger_mss_plan::Range *ranges, uint32_t *slots,
                            bool *present, bool *malformed)
{
    if (present) *present = false;
    if (malformed) *malformed = false;
    OSData *data = node ? OSDynamicCast(OSData, node->getProperty(name)) : nullptr;
    if (!data) return false;
    if (present) *present = true;
    const uint32_t length = data->getLength();
    if (!ranges || !slots || length < 16U ||
        length > cheeseburger_mss_plan::kMaxTableSlots * 16U ||
        (length & 15U) || !data->getBytesNoCopy()) {
        if (malformed) *malformed = true;
        return false;
    }
    const uint8_t *bytes = static_cast<const uint8_t *>(data->getBytesNoCopy());
    const uint32_t count = length / 16U;
    for (uint32_t i = 0; i < count; ++i) {
        memcpy(&ranges[i].base, bytes + i * 16U, 8U);
        memcpy(&ranges[i].size, bytes + i * 16U + 8U, 8U);
    }
    *slots = count;
    return true;
}

static void w1MssPlanPreflight()
{
    using namespace cheeseburger_mss_plan;
    static const char *const kActionNames[] = {"invalid", "meta", "copy", "zero"};

    IOLog("CB-MP n=1 start profile=200908 target=%llx/%llx\n",
          static_cast<unsigned long long>(kTargetBase),
          static_cast<unsigned long long>(kTargetBytes));

    const char *profileReason = nullptr;
    mssauth::LayoutSummary authLayout = {};
    if (!w1MssAuthImagesValid(true, cb_mba_200908_image,
                              cb_mba_200908_image_end,
                              cb_modem_mdt_200908_image,
                              cb_modem_mdt_200908_image_end,
                              &profileReason, &authLayout)) {
        IOLog("CB-MP n=1 done ok=0 reason=profile-%s\n",
              profileReason ? profileReason : "unknown");
        return;
    }
    IOLog("CB-MP n=1 source profile=200908 mba-sha256=1 mdt-sha256=1 layout=1\n");

    const uintptr_t mdtStart = reinterpret_cast<uintptr_t>(cb_modem_mdt_200908_image);
    const uintptr_t mdtEnd = reinterpret_cast<uintptr_t>(cb_modem_mdt_200908_image_end);
    if (mdtEnd <= mdtStart) {
        IOLog("CB-MP n=1 done ok=0 reason=mdt-unavailable\n");
        return;
    }
    LoadPlan plan = {};
    const PlanError planError = compileLoadPlan(
        cb_modem_mdt_200908_image, static_cast<size_t>(mdtEnd - mdtStart),
        mssauth::kFirmware200908Profile, &plan);
    if (planError != PlanError::Ok) {
        IOLog("CB-MP n=1 done ok=0 reason=%s\n", planErrorName(planError));
        return;
    }
    IOLog("CB-MP n=1 plan ph=%u load=%u files=%u zero=%u meta=%u "
          "file-bytes=%llu mem-bytes=%llu tail-zero=%llu gaps=%llu span=%llu\n",
          plan.summary.programHeaders, plan.summary.loadableSegments,
          plan.summary.fileSegments, plan.summary.zeroSegments,
          plan.summary.metadataHeaders,
          static_cast<unsigned long long>(plan.summary.fileBytes),
          static_cast<unsigned long long>(plan.summary.memBytes),
          static_cast<unsigned long long>(plan.summary.tailZeroBytes),
          static_cast<unsigned long long>(plan.summary.gapBytes),
          static_cast<unsigned long long>(plan.summary.spanBytes));

    MemoryEvidence evidence = {};
    const char *reason = nullptr;

    if (!PE_state.initialized || !PE_state.bootArgs ||
        !PE_state.deviceTreeHead || PE_state.deviceTreeSize == 0U) {
        reason = "bootargs-missing";
    } else {
        const boot_args *boot = static_cast<const boot_args *>(PE_state.bootArgs);
        evidence.dramBase = 0ULL;
        evidence.dramSize = 0ULL;
        evidence.xnuBase = boot->physBase;
        evidence.xnuSize = boot->memSize;
        evidence.xnuUsable = boot->memSizeActual;
        evidence.topOfKernelData = boot->topOfKernelData;
        evidence.vmFirst = vm_first_phys;
        evidence.vmLast = vm_last_phys;
        evidence.videoBase = boot->Video.v_baseAddr;
        if (evidence.videoBase != 0ULL && boot->Video.v_rowBytes != 0ULL &&
            boot->Video.v_height != 0ULL) {
            if (boot->Video.v_rowBytes > (~uint64_t{0}) / boot->Video.v_height)
                reason = "video-range";
            else
                evidence.videoSize = boot->Video.v_rowBytes * boot->Video.v_height;
        }
        if (reason == nullptr) {
            evidence.adtBase = ml_static_vtop(
                reinterpret_cast<uintptr_t>(PE_state.deviceTreeHead));
            evidence.adtSize = PE_state.deviceTreeSize;
            evidence.bootArgsBase = ml_static_vtop(
                reinterpret_cast<uintptr_t>(PE_state.bootArgs));
            evidence.bootArgsSize = sizeof(boot_args);
            if (evidence.adtBase == 0ULL || evidence.bootArgsBase == 0ULL)
                reason = "bootargs-range";
        }
    }

    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) {
        if (reason == nullptr) reason = "xnu-evidence-missing";
    } else {
        uint64_t value = 0ULL;
        if (reason == nullptr && w1AdtU64(chosen, "dram-base", &value))
            evidence.dramBase = value;
        else if (reason == nullptr)
            reason = "dram-bounds";
        if (reason == nullptr && w1AdtU64(chosen, "dram-size", &value))
            evidence.dramSize = value;
        else if (reason == nullptr)
            reason = "dram-bounds";

        bool present = false;
        bool malformed = false;
        if (w1AdtRangeTable(chosen, "darwinboot-memory-excluded",
                            evidence.excluded, &evidence.excludedSlots,
                            &present, &malformed)) {
            /* parsed */
        } else if (malformed && reason == nullptr) {
            reason = "excluded-malformed";
        }
        present = false;
        malformed = false;
        if (w1AdtRangeTable(chosen, "darwinboot-memory-outside",
                            evidence.outside, &evidence.outsideSlots,
                            &present, &malformed)) {
            /* parsed */
        } else if (malformed && reason == nullptr) {
            reason = "outside-malformed";
        }
        chosen->release();
    }

    IORegistryEntry *map = IORegistryEntry::fromPath(
        "/chosen/memory-map", gIODTPlane);
    if (map == nullptr) {
        if (reason == nullptr) reason = "payload-missing";
    } else {
        static const char *const kPayloadNames[] = {
            "PackedRAMDisk", "RAMDisk", "TrustCache", "GpuAddon", "RootPolicies",
        };
        bool haveRam = false;
        bool haveTrust = false;
        bool haveAddon = false;
        for (const char *name : kPayloadNames) {
            Range range = {};
            bool present = false;
            bool malformed = false;
            if (w1AdtRangeProperty(map, name, &range, &present, &malformed)) {
                if (range.size != 0ULL &&
                    evidence.payloadCount < kMaxPayloads) {
                    evidence.payloads[evidence.payloadCount++] = range;
                    if (!strcmp(name, "PackedRAMDisk") || !strcmp(name, "RAMDisk"))
                        haveRam = true;
                    else if (!strcmp(name, "TrustCache"))
                        haveTrust = true;
                    else if (!strcmp(name, "GpuAddon"))
                        haveAddon = true;
                }
            } else if (malformed && reason == nullptr) {
                reason = "payload-malformed";
            }
        }
        if (!haveRam || !haveTrust || !haveAddon) {
            if (reason == nullptr) reason = "payload-missing";
        }
        map->release();
    }

    if (reason == nullptr) {
        uint32_t valid = 0U;
        uint32_t excluded = 0U;
        const uint32_t pages = static_cast<uint32_t>(kTargetBytes / kPageBytes);
        for (uint32_t i = 0; i < pages; ++i) {
            const uint64_t pa = kTargetBase + static_cast<uint64_t>(i) * kPageBytes;
            const ppnum_t pn = static_cast<ppnum_t>(pa >> 12);
            if (pmap_valid_page(pn)) ++valid;
            else if (pmap_page_is_excluded(pn)) ++excluded;
        }
        evidence.pmapPageCount = pages;
        evidence.pmapValidPages = valid;
        evidence.pmapExcludedPages = excluded;
    }

    IOLog("CB-MP n=1 boot dram=%llx/%llx xnu=%llx/%llx vm=%llx/%llx "
          "usable=%llx top=%llx adt=%llx/%llx video=%llx/%llx bootargs=%llx/%llx\n",
          static_cast<unsigned long long>(evidence.dramBase),
          static_cast<unsigned long long>(evidence.dramSize),
          static_cast<unsigned long long>(evidence.xnuBase),
          static_cast<unsigned long long>(evidence.xnuSize),
          static_cast<unsigned long long>(evidence.vmFirst),
          static_cast<unsigned long long>(evidence.vmLast),
          static_cast<unsigned long long>(evidence.xnuUsable),
          static_cast<unsigned long long>(evidence.topOfKernelData),
          static_cast<unsigned long long>(evidence.adtBase),
          static_cast<unsigned long long>(evidence.adtSize),
          static_cast<unsigned long long>(evidence.videoBase),
          static_cast<unsigned long long>(evidence.videoSize),
          static_cast<unsigned long long>(evidence.bootArgsBase),
          static_cast<unsigned long long>(evidence.bootArgsSize));
    uint32_t excludedCount = 0U;
    for (uint32_t i = 0; i < evidence.excludedSlots; ++i) {
        if (evidence.excluded[i].size != 0ULL) ++excludedCount;
    }
    uint32_t outsideCount = 0U;
    for (uint32_t i = 0; i < evidence.outsideSlots; ++i) {
        if (evidence.outside[i].size != 0ULL) ++outsideCount;
    }
    IOLog("CB-MP n=1 live excluded=%u/%u outside=%u/%u payload=%u "
          "pmap-valid=%u/%u pmap-excluded=%u\n",
          excludedCount, evidence.excludedSlots,
          outsideCount, evidence.outsideSlots,
          evidence.payloadCount, evidence.pmapValidPages,
          evidence.pmapPageCount, evidence.pmapExcludedPages);

    if (reason != nullptr) {
        IOLog("CB-MP n=1 done ok=0 reason=%s\n", reason);
        return;
    }

    MemorySummary memory = {};
    const PlanError memoryError = validateMemoryEvidence(evidence, &memory);
    if (memoryError != PlanError::Ok) {
        IOLog("CB-MP n=1 done ok=0 reason=%s\n", planErrorName(memoryError));
        return;
    }

    for (uint32_t i = 0; i < kProgramHeaders; ++i) {
        const PlanEntry &entry = plan.entries[i];
        const unsigned action = static_cast<unsigned>(entry.action);
        const char *actionName = action < (sizeof(kActionNames) / sizeof(kActionNames[0]))
            ? kActionNames[action] : "invalid";
        IOLog("CB-MP n=1 ph=%02u type=%u load=%u action=%s paddr=%08x "
              "filesz=%u memsz=%u tail=%u gap=%u align=%x file=%s ok=1\n",
              i, entry.header.type, unsigned(entry.loadable), actionName,
              entry.header.paddr, entry.header.filesz, entry.header.memsz,
              entry.tailZero, entry.gapBefore, entry.header.align,
              entry.file ? entry.file : "-");
    }
    IOLog("CB-MP n=1 done ok=1 reason=ok ph=%u load=%u files=%u zero=%u "
          "meta=%u file-bytes=%llu mem-bytes=%llu tail-zero=%llu gaps=%llu span=%llu "
          "payloads=%u outside=%u excluded=%u pmap-valid=%u/%u\n",
          plan.summary.programHeaders, plan.summary.loadableSegments,
          plan.summary.fileSegments, plan.summary.zeroSegments,
          plan.summary.metadataHeaders,
          static_cast<unsigned long long>(plan.summary.fileBytes),
          static_cast<unsigned long long>(plan.summary.memBytes),
          static_cast<unsigned long long>(plan.summary.tailZeroBytes),
          static_cast<unsigned long long>(plan.summary.gapBytes),
          static_cast<unsigned long long>(plan.summary.spanBytes),
          memory.payloads, memory.outsideNonzero, memory.excludedNonzero,
          memory.pmapValidPages, memory.pmapPageCount);
}
// w1=34 (AL): run only the stock MODEM.MDT metadata authentication after
// MBA is ready.  This path uses RMB only; it must never read Q6 registers.
// The metadata buffer is the upper half of the 2 MiB pil_mba_mem region:
// vendor dma_alloc_attrs allocates the 1 MiB MBA first, then the 4K-aligned
// 0x3000 metadata allocation at 0x94600000.
static void w1MssMdtAuth(uintptr_t rmb, bool use200908)
{
    const char *tag = use200908 ? "CB-AN" : "CB-AM";
    constexpr uint64_t kMdtBase = 0x94600000ULL;
    constexpr uint64_t kMdtTransferBytes = 0x3000ULL;
    constexpr uint32_t kMdtImageBytes = 8412u;
    constexpr uint64_t kMbaBase = 0x94500000ULL;
    constexpr uint64_t kMbaAssignedBytes = 0x100000ULL;
    constexpr uint64_t kMbaPoolBytes = 0x200000ULL;

    const uint8_t *src = use200908 ? cb_modem_mdt_200908_image : cb_modem_mdt_image;
    const uint8_t *srcEnd = use200908 ? cb_modem_mdt_200908_image_end
                                      : cb_modem_mdt_image_end;
    const uintptr_t srcStart = reinterpret_cast<uintptr_t>(src);
    const uintptr_t srcEndAddress = reinterpret_cast<uintptr_t>(srcEnd);
    if (!src || !srcEnd || srcEndAddress <= srcStart) {
        IOLog("%s n=4 mdt unavailable\n", tag);
        return;
    }
    const uintptr_t srcBytes = srcEndAddress - srcStart;
    if (srcBytes != kMdtImageBytes) {
        IOLog("%s n=4 mdt bad-size=%u\n", tag,
              static_cast<unsigned>(srcBytes));
        return;
    }
    auto le16 = [src](unsigned off) -> uint32_t {
        return static_cast<uint32_t>(src[off]) |
               (static_cast<uint32_t>(src[off + 1]) << 8);
    };
    auto le32 = [src](unsigned off) -> uint32_t {
        return static_cast<uint32_t>(src[off]) |
               (static_cast<uint32_t>(src[off + 1]) << 8) |
               (static_cast<uint32_t>(src[off + 2]) << 16) |
               (static_cast<uint32_t>(src[off + 3]) << 24);
    };
    const uint32_t magic = le32(0);
    const uint32_t entry = le32(24);
    const uint32_t phoff = le32(28);
    const uint32_t phentsize = le16(42);
    const uint32_t phnum = le16(44);
    const bool headerOk = magic == 0x464c457fu && phoff == 52u &&
                          phentsize == 32u && phnum == 30u &&
                          entry == 0x8d000000u;
    IOLog("%s n=4 mdt bytes=%u magic=%x ph=%u/%u/%u entry=%x ok=%u\n",
          tag, static_cast<unsigned>(srcBytes), magic, phoff, phentsize,
          phnum, entry, unsigned(headerOk));
    if (!headerOk) return;
    const mssauth::ProfileSpec &profile = use200908
        ? mssauth::kFirmware200908Profile
        : mssauth::kLegacy201203Profile;
    const mssauth::LayoutError layoutError =
        mssauth::validateMdtLayout(src, static_cast<size_t>(srcBytes), profile);
    if (layoutError != mssauth::LayoutError::Ok) {
        IOLog("%s n=4 mdt layout-reject=%s\n", tag,
              mssLayoutErrorName(layoutError));
        return;
    }

    const uint64_t argsPhys = static_cast<uint64_t>(ml_static_vtop(
        reinterpret_cast<uintptr_t>(cbScmArgsPage)));
    const bool aligned = (kMdtBase & 0xfffULL) == 0ULL;
    const bool inPool = kMdtBase >= kMbaBase &&
                        kMdtBase + kMdtTransferBytes <= kMbaBase + kMbaPoolBytes;
    const bool mbaOverlap =
        kMdtBase < (kMbaBase + kMbaAssignedBytes) &&
        (kMdtBase + kMdtTransferBytes) > kMbaBase;
    const bool argsOverlap = argsPhys != 0ULL &&
        kMdtBase < (argsPhys + 0x1000ULL) &&
        (kMdtBase + kMdtTransferBytes) > argsPhys;
    const bool low32 = (kMdtBase + kMdtTransferBytes) <= 0x100000000ULL;
    const bool layoutOk = aligned && inPool && !mbaOverlap && !argsOverlap &&
                          low32;
    IOLog("%s n=4 layout mdt=%llx/%x align=%u inpool=%u mba-ov=%u "
          "args=%llx args-ov=%u low32=%u ok=%u\n", tag,
          static_cast<unsigned long long>(kMdtBase),
          static_cast<unsigned>(kMdtTransferBytes), unsigned(aligned),
          unsigned(inPool), unsigned(mbaOverlap),
          static_cast<unsigned long long>(argsPhys), unsigned(argsOverlap),
          unsigned(low32), unsigned(layoutOk));
    if (!layoutOk) return;

    IOMemoryMap *mdtMap = mapPhysical(
        kMdtBase, static_cast<uint32_t>(kMdtTransferBytes));
    if (!mdtMap || !mdtMap->getVirtualAddress() ||
        mdtMap->getLength() < kMdtTransferBytes) {
        IOLog("%s n=4 map-failed\n", tag);
        if (mdtMap) mdtMap->release();
        return;
    }
    volatile uint8_t *dst = reinterpret_cast<volatile uint8_t *>(
        mdtMap->getVirtualAddress());
    for (uintptr_t i = 0; i < srcBytes; ++i) dst[i] = src[i];
    __asm__ volatile("dsb sy" ::: "memory");
    bool copyOk = true;
    for (uintptr_t i = 0; i < srcBytes; ++i) {
        if (dst[i] != src[i]) { copyOk = false; break; }
    }
    mdtMap->release();
    IOLog("%s n=4 copy bytes=%u ok=%u\n", tag,
          static_cast<unsigned>(srcBytes), unsigned(copyOk));
    if (!copyOk) return;

    const int toMss = cbScmAssignMba(kMdtBase, kMdtTransferBytes);
    IOLog("%s n=4 scm mss=%d size=%llx\n", tag, toMss,
          static_cast<unsigned long long>(kMdtTransferBytes));
    if (toMss != 0) return;

    __asm__ volatile("dsb sy" ::: "memory");
    writeMmio(rmb, 0x18u, 0u);  // RMB_PMI_CODE_LENGTH = 0
    writeMmio(rmb, 0x10u, static_cast<uint32_t>(kMdtBase));
    const uint64_t t0 = mach_absolute_time();
    writeMmio(rmb, 0x08u, 0x01u);  // CMD_META_DATA_READY
    __asm__ volatile("dsb sy" ::: "memory");
    IOLog("%s n=4 start meta=%llx len=%x cmd=1\n", tag,
          static_cast<unsigned long long>(kMdtBase), 0u);

    uint64_t timeoutTicks = 0;
    clock_interval_to_absolutetime_interval(
        10000u, kMillisecondScale, &timeoutTicks);
    uint32_t status = 0xffffffffu;
    uint32_t lastLogged = 0xfffffffeu;
    bool changed = false;
    bool timedOut = false;
    for (;;) {
        status = readMmio(rmb, 0x0cu);
        const uint64_t now = mach_absolute_time();
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(now - t0, &ns);
        const uint64_t us = ns / 1000u;
        if (status != lastLogged) {
            changed = true;
            lastLogged = status;
            IOLog("%s n=4 status us=%llu raw=%x(%d)\n", tag,
                  static_cast<unsigned long long>(us), status,
                  static_cast<int32_t>(status));
        }
        if (static_cast<int32_t>(status) < 0) break;
        if (status == 0x03u) break;
        if ((now - t0) >= timeoutTicks) { timedOut = true; break; }
        IODelay(50);
    }

    const int toHlos = cbScmAssignMssToHlos(kMdtBase, kMdtTransferBytes);
    uint64_t endNs = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &endNs);
    const uint32_t pbl = readMmio(rmb, 0x04u);
    const bool ok = status == 0x03u && !timedOut && toHlos == 0;
    IOLog("%s n=4 done us=%llu pbl=%x mba=%x(%d) chg=%u timeout=%u "
          "mss=%d hlos=%d ok=%u\n", tag,
          static_cast<unsigned long long>(endNs / 1000u), pbl, status,
          static_cast<int32_t>(status), unsigned(changed),
          unsigned(timedOut), toMss, toHlos, unsigned(ok));
}
}  // namespace

static void w1MssMbaStart(unsigned sample, bool holdReset, bool steppedRelease, bool lowScm, bool strapAcc, bool splitRelease, bool abDiag, bool haltTest, bool earlyRmb, bool lateRmb, bool postReady, unsigned mdtAuthProfile)
{
    if (sample != 4) return;
    const bool mdtAuth = mdtAuthProfile != 0u;
    const bool profile200908 = mdtAuthProfile == 2u;
    const char *authTag = profile200908 ? "CB-AN" : "CB-AM";
    const char *aliveTag = mdtAuth ? authTag : "CB-AL";
    const uint8_t *mbaImage = profile200908 ? cb_mba_200908_image : cb_mba_image;
    const uint8_t *mbaImageEnd = profile200908 ? cb_mba_200908_image_end : cb_mba_image_end;
    const uint8_t *mdtImage = profile200908 ? cb_modem_mdt_200908_image : cb_modem_mdt_image;
    const uint8_t *mdtImageEnd = profile200908 ? cb_modem_mdt_200908_image_end : cb_modem_mdt_image_end;
    if (mdtAuth) {
        mssauth::LayoutSummary summary = {};
        const char *reject = nullptr;
        if (!w1MssAuthImagesValid(profile200908, mbaImage, mbaImageEnd,
                                  mdtImage, mdtImageEnd, &reject, &summary)) {
            IOLog("%s n=4 auth profile=%u rejected=%s\n", authTag,
                  profile200908 ? 200908u : 201203u, reject);
            return;
        }
        if (profile200908) {
            IOLog("CB-AN n=4 auth profile=200908 mba-bytes=%u mdt-bytes=%u "
                  "mba-sha256=1 mdt-sha256=1 layout=1 ph=%u load=%u files=%u "
                  "sum-filesz=%u sum-memsz=%u span=%08x..%08x\n",
                  static_cast<unsigned>(mbaImageEnd - mbaImage),
                  static_cast<unsigned>(mdtImageEnd - mdtImage),
                  summary.programHeaders, summary.loadableSegments,
                  summary.fileSegments, summary.sumFilesz, summary.sumMemsz,
                  summary.spanStart, summary.spanEnd);
        }
    }
    if (!w1MssClocksOk || !w1MssProxyOk) {
        IOLog("CB-AA n=4 mba blocked clocks=%u proxy=%u\n",
              w1MssClocksOk, w1MssProxyOk);
        return;
    }
    const uintptr_t mbaStart = reinterpret_cast<uintptr_t>(mbaImage);
    const uintptr_t mbaEnd = reinterpret_cast<uintptr_t>(mbaImageEnd);
    if (mbaEnd <= mbaStart) {
        IOLog("CB-AA n=4 mba unavailable\n");
        return;
    }
    const uintptr_t imageBytes = mbaEnd - mbaStart;
    if (imageBytes < 52u || imageBytes > 0x200000u) {
        IOLog("CB-AA n=4 mba bad-size=%u\n", static_cast<unsigned>(imageBytes));
        return;
    }
    const uint32_t magic = static_cast<uint32_t>(mbaImage[0]) |
        (static_cast<uint32_t>(mbaImage[1]) << 8) |
        (static_cast<uint32_t>(mbaImage[2]) << 16) |
        (static_cast<uint32_t>(mbaImage[3]) << 24);
    if (magic != 0x464c457fu) {
        IOLog("CB-AA n=4 mba bad-magic=%x\n", magic);
        return;
    }

    constexpr uint64_t kQ6Base = 0x04080000ULL;
    constexpr uint64_t kRmbBase = 0x04180000ULL;
    constexpr uint64_t kRestartBase = 0x00179000ULL;
    constexpr uint64_t kMbaBase = 0x94500000ULL;
    constexpr uint32_t kMbaBytes = 0x200000U;
    const bool outside = vm_first_phys && vm_last_phys > vm_first_phys &&
        (kMbaBase + kMbaBytes <= vm_first_phys || kMbaBase >= vm_last_phys);
    if (!outside) {
        IOLog("CB-AA n=4 mba blocked overlap=%llx/%llx\n",
              static_cast<unsigned long long>(vm_first_phys),
              static_cast<unsigned long long>(vm_last_phys));
        return;
    }

    IOMemoryMap *q6Map = mapPhysical(kQ6Base, 0x200U);
    IOMemoryMap *rmbMap = mapPhysical(kRmbBase, 0x100U);
    IOMemoryMap *restartMap = mapPhysical(kRestartBase, 4U);
    IOMemoryMap *mbaMap = mapPhysical(kMbaBase, kMbaBytes);
    auto releaseMaps = [&]() {
        if (mbaMap) mbaMap->release();
        if (restartMap) restartMap->release();
        if (rmbMap) rmbMap->release();
        if (q6Map) q6Map->release();
    };
    if (!q6Map || !q6Map->getVirtualAddress() || q6Map->getLength() < 0x200U ||
        !rmbMap || !rmbMap->getVirtualAddress() || rmbMap->getLength() < 0x100U ||
        !restartMap || !restartMap->getVirtualAddress() || restartMap->getLength() < 4U ||
        !mbaMap || !mbaMap->getVirtualAddress() || mbaMap->getLength() < kMbaBytes) {
        IOLog("CB-AA n=4 map-failed q6=%u rmb=%u restart=%u mba=%u\n",
              unsigned(q6Map != nullptr), unsigned(rmbMap != nullptr),
              unsigned(restartMap != nullptr), unsigned(mbaMap != nullptr));
        releaseMaps();
        return;
    }
    uintptr_t q6 = static_cast<uintptr_t>(q6Map->getVirtualAddress());
    uintptr_t rmb = static_cast<uintptr_t>(rmbMap->getVirtualAddress());
    uintptr_t restart = static_cast<uintptr_t>(restartMap->getVirtualAddress());

    IOLog("CB-AA n=4 pre q6 reset=%x gfmux=%x pwr=%x mem=%x xo=%x bhs=%x bhs62=%x\n",
          readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
          readMmio(q6, 0x34), readMmio(q6, 0x38), readMmio(q6, 0x78),
          readMmio(q6, 0xc4));
    IOLog("CB-AA n=4 pre rmb image=%x pbl=%x cmd=%x status=%x meta=%x code=%x/%x proto=%x restart=%x\n",
          readMmio(rmb, 0x00), readMmio(rmb, 0x04), readMmio(rmb, 0x08),
          readMmio(rmb, 0x0c), readMmio(rmb, 0x10), readMmio(rmb, 0x14),
          readMmio(rmb, 0x18), readMmio(rmb, 0x1c), readMmio(restart, 0));

    volatile uint32_t *mbaDst = reinterpret_cast<volatile uint32_t *>(
        mbaMap->getVirtualAddress());
    const uint32_t *mbaSrc = reinterpret_cast<const uint32_t *>(mbaImage);
    const uintptr_t words = imageBytes / 4U;
    for (uintptr_t i = 0; i < words; ++i) mbaDst[i] = mbaSrc[i];
    volatile uint8_t *mbaDstBytes = reinterpret_cast<volatile uint8_t *>(mbaDst);
    for (uintptr_t i = words * 4U; i < imageBytes; ++i) mbaDstBytes[i] = mbaImage[i];
    __asm__ volatile("dsb sy" ::: "memory");
    bool copyOk = true;
    for (uintptr_t i = 0; i < words; ++i) {
        if (mbaDst[i] != mbaSrc[i]) { copyOk = false; break; }
    }
    if (copyOk) {
        for (uintptr_t i = words * 4U; i < imageBytes; ++i) {
            if (mbaDstBytes[i] != mbaImage[i]) { copyOk = false; break; }
        }
    }
    IOLog("CB-AA n=4 mba size=%u base=%x magic=%x copy=%u\n",
          static_cast<unsigned>(imageBytes), static_cast<unsigned>(kMbaBase),
          magic, unsigned(copyOk));
    if (!copyOk) { releaseMaps(); return; }

    // Linux pil_mss_reset_load_mba assigns the 1 MiB MBA/DP pool to the
    // subsystem VMID before reset; qcom,mem-protect-id is 0xF on MSM8998.
    int assignStatus = -1;
    if (lowScm) {
        const uint64_t lowPhys = kMbaBase + 0x100000ULL;
        uint8_t *lowPage = reinterpret_cast<uint8_t *>(
            static_cast<uintptr_t>(mbaMap->getVirtualAddress()) + 0x100000ULL);
        const uint64_t staticPhys = ml_static_vtop(
            reinterpret_cast<uintptr_t>(cbScmArgsPage));
        IOLog("CB-AD n=4 scm page static=%llx low=%llx\n",
              static_cast<unsigned long long>(staticPhys),
              static_cast<unsigned long long>(lowPhys));
        const int toMss = cbScmAssignMbaInPage(
            lowPage, lowPhys, kScmVmidHlos, kScmVmidMssMsa,
            kScmPermRead | kScmPermWrite, kMbaBase, 0x100000ULL, false);
        const int toHlos = toMss == 0 ? cbScmAssignMbaInPage(
            lowPage, lowPhys, kScmVmidMssMsa, kScmVmidHlos,
            kScmPermRead | kScmPermWrite | kScmPermExec, kMbaBase, 0x100000ULL, false) : -1;
        const int finalMss = toHlos == 0 ? cbScmAssignMbaInPage(
            lowPage, lowPhys, kScmVmidHlos, kScmVmidMssMsa,
            kScmPermRead | kScmPermWrite, kMbaBase, 0x100000ULL, false) : -1;
        IOLog("CB-AD n=4 scm roundtrip mss=%d hlos=%d final=%d mask=%x\n",
              toMss, toHlos, finalMss, static_cast<unsigned>(cbScmVersionMask));
        assignStatus = finalMss;
        mbaMap->release();
        mbaMap = nullptr;
    } else {
        mbaMap->release();
        mbaMap = nullptr;
        assignStatus = cbScmAssignMba(kMbaBase, 0x100000ULL);
    }
    IOLog("CB-AA n=4 scm assign=%d mask=%x\n",
          assignStatus, static_cast<unsigned>(cbScmVersionMask));
    if (assignStatus != 0) { releaseMaps(); return; }

    writeMmio(restart, 0, 0u);
    __asm__ volatile("dsb sy" ::: "memory");
    IODelay(2);
    writeMmio(rmb, 0x00, static_cast<uint32_t>(kMbaBase));
    writeMmio(rmb, 0x14, 0u);
    writeMmio(rmb, 0x18, 0u);
    __asm__ volatile("dsb sy" ::: "memory");
    IOLog("CB-AA n=4 loaded rmb image=%x code=%x/%x restart=%x\n",
          readMmio(rmb, 0x00), readMmio(rmb, 0x14), readMmio(rmb, 0x18),
          readMmio(restart, 0));
    uint32_t strap = readMmio(q6, 0x110);
    if (strapAcc) {
        writeMmio(q6, 0x110, 0x20u);
        __asm__ volatile("dsb sy" ::: "memory");
        IOLog("CB-AE n=4 strap pre=%x post=%x\n", strap, readMmio(q6, 0x110));
    } else {
        IOLog("CB-AE n=4 strap pre=%x\n", strap);
    }
    uint32_t reset = readMmio(q6, 0x14);
    writeMmio(q6, 0x14, reset | 0x7u);

    uint32_t xo = readMmio(q6, 0x38);
    if ((xo & 1u) == 0u) writeMmio(q6, 0x38, xo | 1u);
    for (unsigned i = 0; i < 200; ++i) {
        xo = readMmio(q6, 0x38);
        if ((xo & (1u << 31)) == 0u) break;
        IODelay(1);
    }
    const bool xoOk = (xo & (1u << 31)) == 0u;
    IOLog("CB-AA n=4 xo=%x ok=%u\n", xo, unsigned(xoOk));
    if (!xoOk) { releaseMaps(); return; }

    uint32_t pwr = readMmio(q6, 0x30);
    pwr |= (1u << 24);
    writeMmio(q6, 0x30, pwr);
    __asm__ volatile("dsb sy" ::: "memory");
    IODelay(1);
    uint32_t bhs62 = 0;
    for (unsigned i = 0; i < 200; ++i) {
        bhs62 = readMmio(q6, 0xc4);
        if ((bhs62 & 1u) != 0u) break;
        IODelay(1);
    }
    const bool bhsOk = (bhs62 & 1u) != 0u;
    IOLog("CB-AA n=4 bhs62=%x ok=%u\n", bhs62, unsigned(bhsOk));
    if (!bhsOk) { releaseMaps(); return; }

    pwr |= (1u << 25);
    writeMmio(q6, 0x30, pwr);
    pwr = readMmio(q6, 0x30);
    pwr &= ~(1u << 22);
    writeMmio(q6, 0x30, pwr);
    pwr |= (1u << 18) | (1u << 19);
    writeMmio(q6, 0x30, pwr);
    uint32_t mem = readMmio(q6, 0x34);
    for (int bit = 28; bit >= 0; --bit) {
        mem |= (1u << bit);
        writeMmio(q6, 0x34, mem);
        mem = readMmio(q6, 0x34);
        IODelay(1);
    }
    IOLog("CB-AA n=4 mempwr=%x\n", mem);
    pwr = readMmio(q6, 0x30);
    pwr &= ~(1u << 21);
    writeMmio(q6, 0x30, pwr);
    pwr &= ~(1u << 20);
    writeMmio(q6, 0x30, pwr);
    reset = readMmio(q6, 0x14);
    if (holdReset) {
        IOLog("CB-AA n=4 hold reset=%x gfmux=%x pwr=%x mem=%x\n",
              readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
              readMmio(q6, 0x34));
        if (abDiag) {
            constexpr uint64_t kHaltBases[3] = {0x01f63000ULL, 0x01f65000ULL, 0x01f64000ULL};
            uint32_t haltVals[3][3] = {};
            unsigned haltOk[3] = {};
            for (int i = 0; i < 3; ++i) {
                IOMemoryMap *hm = mapPhysical(kHaltBases[i], 0x10U);
                if (hm && hm->getVirtualAddress() && hm->getLength() >= 0x10U) {
                    uintptr_t hb = static_cast<uintptr_t>(hm->getVirtualAddress());
                    haltVals[i][0] = readMmio(hb, 0x0);
                    haltVals[i][1] = readMmio(hb, 0x4);
                    haltVals[i][2] = readMmio(hb, 0x8);
                    haltOk[i] = 1;
                }
                if (hm) hm->release();
            }
            IOLog("CB-AP n=4 halt q6=%x/%x/%x ok=%u modem=%x/%x/%x ok=%u nc=%x/%x/%x ok=%u\n",
                  haltVals[0][0], haltVals[0][1], haltVals[0][2], haltOk[0],
                  haltVals[1][0], haltVals[1][1], haltVals[1][2], haltOk[1],
                  haltVals[2][0], haltVals[2][1], haltVals[2][2], haltOk[2]);
            IOLog("CB-AP n=4 q6 rst_evb=%x dbg_cfg=%x strap=%x\n",
                  readMmio(q6, 0x10), readMmio(q6, 0x18), readMmio(q6, 0x110));
            if (haltTest) {
                IOMemoryMap *hm = mapPhysical(0x01f65000ULL, 0x10U);
                if (hm && hm->getVirtualAddress() && hm->getLength() >= 0x10U) {
                    uintptr_t hb = static_cast<uintptr_t>(hm->getVirtualAddress());
                    const uint32_t preReq = readMmio(hb, 0x0);
                    const uint32_t preAck = readMmio(hb, 0x4);
                    const uint32_t preIdle = readMmio(hb, 0x8);
                    writeMmio(hb, 0x0, 1u);
                    __asm__ volatile("dsb sy" ::: "memory");
                    uint32_t ack = 0;
                    unsigned loops = 0;
                    for (loops = 0; loops < 2000; ++loops) {
                        ack = readMmio(hb, 0x4);
                        if (ack != 0u) break;
                        IODelay(50);
                    }
                    const uint32_t idle = readMmio(hb, 0x8);
                    IOLog("CB-AQ n=4 halt-modem pre=%x/%x/%x post-req=%x ack=%x idle=%x loops=%u\n",
                          preReq, preAck, preIdle, readMmio(hb, 0x0), ack, idle, loops);
                    writeMmio(hb, 0x0, 0u);
                    __asm__ volatile("dsb sy" ::: "memory");
                    IOLog("CB-AQ n=4 halt-modem clear req=%x ack=%x idle=%x\n",
                          readMmio(hb, 0x0), readMmio(hb, 0x4), readMmio(hb, 0x8));
                } else {
                    IOLog("CB-AQ n=4 halt-modem map-failed\n");
                }
                if (hm) hm->release();
            }
            IOMemoryMap *imem = mapPhysical(0x146bf000ULL, 0x1000U);
            if (imem && imem->getVirtualAddress() && imem->getLength() >= 0x1000U) {
                uintptr_t im = static_cast<uintptr_t>(imem->getVirtualAddress());
                IOLog("CB-AP n=4 imem rr=%x dload=%x md=%x/%x pil=%08x/%08x/%x/%x/%x\n",
                      readMmio(im, 0x65c), readMmio(im, 0x1c),
                      readMmio(im, 0x10), readMmio(im, 0x14),
                      readMmio(im, 0x94c), readMmio(im, 0x950),
                      readMmio(im, 0x954), readMmio(im, 0x958), readMmio(im, 0x95c));
                imem->release();
            } else {
                IOLog("CB-AP n=4 imem map-failed\n");
                if (imem) imem->release();
            }
        }
        releaseMaps();
        return;
    }
    uint32_t gfmux = readMmio(q6, 0x20);
    if (splitRelease) {
        // Diagnostic only.  LineageOS/stock __pil_q6v55_reset clears
        // CORE_ARES and STOP_CORE in one write and then sets GFMUX.  The
        // mainline driver splits that write; this mode separates core clock
        // enable (STOP_CORE still set) from execution start (STOP_CORE clear).
        reset &= ~(1u << 1);
        writeMmio(q6, 0x14, reset);
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(50000);
        IOLog("CB-AG n=4 core-release reset=%x gfmux=%x pwr=%x\n",
              readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30));
        IODelay(50000);
        gfmux = readMmio(q6, 0x20);
        gfmux |= (1u << 1);
        writeMmio(q6, 0x20, gfmux);
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(50000);
        IOLog("CB-AG n=4 clock-stopped reset=%x gfmux=%x pwr=%x rmb=%x/%x\n",
              readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
              readMmio(rmb, 0x04), readMmio(rmb, 0x0c));
        IODelay(50000);
        reset = readMmio(q6, 0x14);
        reset &= ~1u;
        writeMmio(q6, 0x14, reset);
        __asm__ volatile("dsb sy" ::: "memory");
        if (earlyRmb) {
            const uint64_t t0 = mach_absolute_time();
            uint32_t pbl0 = readMmio(rmb, 0x04);
            uint32_t mba0 = readMmio(rmb, 0x0c);
            uint64_t ns0 = 0;
            absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns0);
            IOLog("CB-AJ n=4 s0 us=%llu pbl=%x mba=%x\n",
                  static_cast<unsigned long long>(ns0 / 1000u), pbl0, mba0);
            const unsigned sampleUs[] = {500u, 1000u, 2000u, 4000u, 8000u,
                                         16000u, 32000u, 64000u};
            for (unsigned i = 0; i < sizeof(sampleUs) / sizeof(sampleUs[0]); ++i) {
                uint64_t ticks = 0;
                clock_interval_to_absolutetime_interval(
                    sampleUs[i], kMicrosecondScale, &ticks);
                const uint64_t deadline = t0 + ticks;
                while (mach_absolute_time() < deadline) {
                    __asm__ volatile("yield" ::: "memory");
                }
                const uint32_t pbl = readMmio(rmb, 0x04);
                const uint32_t mba = readMmio(rmb, 0x0c);
                uint64_t ns = 0;
                absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
                IOLog("CB-AJ n=4 s%u us=%llu pbl=%x mba=%x\n", i + 1,
                      static_cast<unsigned long long>(ns / 1000u), pbl, mba);
            }
            if (lateRmb) {
                const unsigned lateMs[] = {72u, 80u, 88u, 96u, 104u, 112u, 120u, 128u};
                unsigned next = 0;
                bool readySeen = false;
                uint64_t readyUs = 0;
                uint32_t readyMba = 0;
                while (next < sizeof(lateMs) / sizeof(lateMs[0])) {
                    uint64_t ticks = 0;
                    clock_interval_to_absolutetime_interval(
                        lateMs[next], kMillisecondScale, &ticks);
                    if (mach_absolute_time() < t0 + ticks) {
                        IOSleep(1);
                        continue;
                    }
                    const uint32_t pbl = readMmio(rmb, 0x04);
                    const uint32_t mba = readMmio(rmb, 0x0c);
                    uint64_t ns = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
                    const uint64_t us = ns / 1000u;
                    IOLog("CB-AK n=4 s%u us=%llu pbl=%x mba=%x\n",
                          lateMs[next], static_cast<unsigned long long>(us), pbl, mba);
                    if (pbl == 1u && (mba == 1u || mba == 2u)) {
                        readySeen = true;
                        readyUs = us;
                        readyMba = mba;
                        if (postReady) break;
                    }
                    do { ++next; } while (next < sizeof(lateMs) / sizeof(lateMs[0]) &&
                                           us >= static_cast<uint64_t>(lateMs[next]) * 1000u);
                }
                if (!postReady) {
                    uint64_t endNs = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &endNs);
                    IOLog("CB-AK n=4 rmb-done us=%llu\n",
                          static_cast<unsigned long long>(endNs / 1000u));
                } else if (!readySeen) {
                    uint64_t endNs = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &endNs);
                    IOLog("%s n=4 not-ready us=%llu\n", aliveTag,
                          static_cast<unsigned long long>(endNs / 1000u));
                    releaseMaps();
                    return;
                } else if (mdtAuth) {
                    IOLog("%s n=4 ready us=%llu pbl=1 mba=%x\n", authTag,
                          static_cast<unsigned long long>(readyUs), readyMba);
                    w1MssMdtAuth(rmb, profile200908);
                    releaseMaps();
                    return;
                } else {
                    IOLog("CB-AL n=4 ready us=%llu pbl=1 mba=%x\n",
                          static_cast<unsigned long long>(readyUs), readyMba);
                    uint32_t lastPbl = 1u, lastMba = readyMba;
                    bool changed = false;
                    const unsigned stepMs = 10u;
                    const unsigned steps = 40u;
                    for (unsigned s = 1; s <= steps; ++s) {
                        uint64_t ticks = 0;
                        clock_interval_to_absolutetime_interval(
                            (readyUs / 1000u) + s * stepMs, kMillisecondScale, &ticks);
                        while (mach_absolute_time() < t0 + ticks) {
                            IOSleep(1);
                        }
                        uint64_t ns = 0;
                        absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
                        const uint64_t us = ns / 1000u;
                        if ((s % 5u) == 0u) {
                            IOLog("CB-AL n=4 alive us=%llu\n",
                                  static_cast<unsigned long long>(us));
                        }
                        const uint32_t pbl = readMmio(rmb, 0x04);
                        const uint32_t mba = readMmio(rmb, 0x0c);
                        if (pbl != lastPbl || mba != lastMba) {
                            changed = true;
                            IOLog("CB-AL n=4 chg us=%llu pbl=%x(%d) mba=%x(%d)\n",
                                  static_cast<unsigned long long>(us),
                                  pbl, static_cast<int32_t>(pbl),
                                  mba, static_cast<int32_t>(mba));
                            lastPbl = pbl;
                            lastMba = mba;
                            if (static_cast<int32_t>(pbl) < 0 ||
                                static_cast<int32_t>(mba) < 0) {
                                break;
                            }
                        }
                    }
                    uint64_t endNs = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &endNs);
                    IOLog("CB-AL n=4 obs-done us=%llu pbl=%x(%d) mba=%x(%d) chg=%u timeout=%u\n",
                          static_cast<unsigned long long>(endNs / 1000u),
                          lastPbl, static_cast<int32_t>(lastPbl),
                          lastMba, static_cast<int32_t>(lastMba),
                          unsigned(changed), unsigned(!changed));
                    releaseMaps();
                    return;
                }
            }        }
        IODelay(50000);
        IOLog("CB-AG n=4 exec-release reset=%x gfmux=%x pwr=%x rmb=%x/%x\n",
              readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
              readMmio(rmb, 0x04), readMmio(rmb, 0x0c));
        IODelay(50000);
    } else {
        reset &= ~((1u << 1) | (1u << 0));
        writeMmio(q6, 0x14, reset);
        if (steppedRelease) {
            __asm__ volatile("dsb sy" ::: "memory");
            IODelay(50000);
            IOLog("CB-AC n=4 release reset=%x gfmux=%x pwr=%x mem=%x\n",
                  readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
                  readMmio(q6, 0x34));
            IODelay(50000);
            IOLog("CB-AC n=4 clock-pre reset=%x gfmux=%x pwr=%x\n",
                  readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30));
            IODelay(50000);
        }
        gfmux |= (1u << 1);
        writeMmio(q6, 0x20, gfmux);
        if (steppedRelease) {
            __asm__ volatile("dsb sy" ::: "memory");
            IODelay(50000);
            IOLog("CB-AC n=4 clock-post reset=%x gfmux=%x pwr=%x rmb=%x/%x\n",
                  readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
                  readMmio(rmb, 0x04), readMmio(rmb, 0x0c));
            IODelay(50000);
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    IOLog("CB-AA n=4 start reset=%x gfmux=%x pwr=%x\n",
          reset, gfmux, readMmio(q6, 0x30));

    uint32_t pbl = 0, mbaStatus = 0;
    uint32_t lastPbl = 0xffffffffu, lastMba = 0xffffffffu;
    for (unsigned ms = 0; ms <= 1000; ++ms) {
        pbl = readMmio(rmb, 0x04);
        mbaStatus = readMmio(rmb, 0x0c);
        if (pbl != lastPbl || mbaStatus != lastMba || ms == 0 || ms == 1 ||
            ms == 2 || ms == 5 || ms == 10 || ms == 20 || ms == 50 ||
            ms == 100 || ms == 200 || ms == 500 || ms == 1000) {
            IOLog("CB-AA n=4 post ms=%u pbl=%x mba=%x cmd=%x code=%x/%x debug=%x q6=%x/%x/%x\n",
                  ms, pbl, mbaStatus, readMmio(rmb, 0x08), readMmio(rmb, 0x14),
                  readMmio(rmb, 0x18), readMmio(rmb, 0x20), readMmio(q6, 0x14),
                  readMmio(q6, 0x20), readMmio(q6, 0x30));
        }
        lastPbl = pbl;
        lastMba = mbaStatus;
        if (pbl != 0u) break;
        IODelay(1000);
    }
    IOLog("CB-AA n=4 pbl=%x\n", pbl);
    if (pbl != 1u) { releaseMaps(); return; }

    for (unsigned ms = 0; ms <= 5000; ++ms) {
        const uint32_t before = mbaStatus;
        mbaStatus = readMmio(rmb, 0x0c);
        if (mbaStatus != before || ms == 0 || ms == 1 || ms == 2 || ms == 5 ||
            ms == 10 || ms == 20 || ms == 50 || ms == 100 || ms == 200 ||
            ms == 500 || ms == 1000 || ms == 2000 || ms == 5000) {
            IOLog("CB-AA n=4 mba-poll ms=%u status=%x proto=%x meta=%x debug=%x q6=%x/%x/%x\n",
                  ms, mbaStatus, readMmio(rmb, 0x1c), readMmio(rmb, 0x10),
                  readMmio(rmb, 0x20), readMmio(q6, 0x14), readMmio(q6, 0x20),
                  readMmio(q6, 0x30));
        }
        if (mbaStatus != 0u) break;
        IODelay(1000);
    }
    const bool mbaOk = mbaStatus == 1u || mbaStatus == 2u;
    IOLog("CB-AA n=4 mba status=%x proto=%x meta=%x debug=%x ok=%u\n",
          mbaStatus, readMmio(rmb, 0x1c), readMmio(rmb, 0x10),
          readMmio(rmb, 0x20), unsigned(mbaOk));
    if (mbaOk) {
        IOLog("CB-AA n=4 post q6 reset=%x gfmux=%x pwr=%x mem=%x\n",
              readMmio(q6, 0x14), readMmio(q6, 0x20), readMmio(q6, 0x30),
              readMmio(q6, 0x34));
        IOLog("CB-AA n=4 done mba=1 modem=0\n");
    }
    releaseMaps();
}

static void w1MssClocks(unsigned sample)
{
    // GCC branch controls only. No Q6 or RMB accesses to a possibly unpowered domain.
    constexpr uint32_t offsets[] = {0x8a000, 0x8a004, 0x8a03c, 0x4401c};
    uint32_t raw[4] = {};
    for (unsigned i = 0; i < 4; ++i) {
        IODeviceMemory *mem = IODeviceMemory::withRange(kGccBase + offsets[i], 4);
        IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
        if (mem) mem->release();
        if (!map || !map->getVirtualAddress() || map->getLength() < 4) {
            if (map) map->release();
            IOLog("CB-WN n=%u map-failed=%x\n", sample, offsets[i]);
            return;
        }
        IOLog("CB-WN n=%u before=%x\n", sample, offsets[i]);
        raw[i] = readMmio(static_cast<uintptr_t>(map->getVirtualAddress()), 0);
        map->release();
    }
    IOLog("CB-WN n=%u cfg=%x mnoc=%x snoc=%x q6axi=%x\n", sample, raw[0], raw[1], raw[2], raw[3]);
}

static void w1Smem(unsigned sample, unsigned probe)
{
    if (probe >= 9) {
        if (PAGE_SIZE != 4096) { IOLog("CB-WK unsupported-page\n"); return; }
        auto r = cb_smem::checkPages(vm_first_phys, vm_last_phys, pmap_valid_page, pmap_page_is_excluded);
        IOLog("CB-WK n=%u first=%llx last=%llx managed=%u excluded=%u outside=%u unknown=%u\n",
              sample, (unsigned long long)vm_first_phys, (unsigned long long)vm_last_phys,
              r.managed, r.excluded, r.outside, r.unknown);
        if (r.managed || r.unknown || r.excluded + r.outside != 512) return;
    }
    if (probe >= 12) {
        // PVT1 reserved-memory reg cells, not the stale node suffixes.
        bool outside = vm_first_phys && vm_last_phys > vm_first_phys &&
            (vm_first_phys >= 0x94700000ULL || vm_last_phys <= 0x8d000000ULL);
        IOLog("CB-WN n=%u firmwareSpanOutside=%u\n", sample, unsigned(outside));
        w1MssClocks(sample);
    }
    bool testLock = false;
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::smemBase, cb_smem::bytes);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < cb_smem::bytes) {
        if (map) map->release();
        IOLog("CB-WE n=%u map failed\n", sample);
        return;
    }
    cb_smem::Snapshot s = {};
    IOLog("CB-WE n=%u mapped\n", sample);
    auto rc = cb_smem::inspect(reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()), s, probe >= 4);
    if (probe >= 6 && rc == cb_smem::ok) {
        cb_smem::Layout l = {};
        auto fit = cb_smem::estimate(reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()), s, l,
                                     probe >= 7 ? w1DirectoryRow : nullptr, sample, probe >= 8);
        if (probe >= 8 && fit == cb_smem::fits) {
            testLock = ((probe == 14 && sample == 2) || (probe == 9 && sample == 4) || (cb_smem::publicationMode(probe) && sample == 3)) && s.offset == 0xf3000 &&
                       l.length == 0x94000 && l.start == 32 && l.limit == l.length;
            IOLog("CB-WJ n=%u end=%x spare=%x dry=1\n", sample,
                  s.offset + l.start + l.need, l.limit - l.start - l.need);
        }
        IOLog("CB-WH n=%u fit=%u len=%x start=%x limit=%x need=%x desc=%x tx=%x\n",
              sample, unsigned(fit), l.length, l.start, l.limit, l.need, l.desc, l.tx);
    }
    if (testLock && (cb_smem::publicationMode(probe) || probe == 14))
        w1MutexTest(reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()), probe == 11, probe == 14);
    if (probe >= 12 && rc == cb_smem::ok) {
        uint32_t state = 0;
        __asm__ volatile("dmb oshld" ::: "memory");
        auto code = cb_smem::slaveState(reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()), s, state);
        IOLog("CB-WN n=%u slave=%u state=%x fatal=%u ready=%u\n",
              sample, unsigned(code), state, state & 1, (state >> 1) & 1);
    }
    if (probe == 11 && sample == 4 && rc == cb_smem::ok) {
        uint32_t h = 0, features = 0;
        __asm__ volatile("dmb oshld" ::: "memory");
        bool valid = cb_smem::peekVersion(reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()), s, h, features);
        IOLog("CB-WM final mask=%x tx=%u/%u rx=%u/%u versionFrame=%u cmd=%u ver=%u features=%x\n",
              s.mask, s.indices[0], s.indices[1], s.indices[2], s.indices[3],
              unsigned(valid), valid ? h & 65535u : 65535u, valid ? h >> 16 : 0u, valid ? features : 0u);
    }
    map->release();
    if (testLock && probe == 9) w1MutexTest(nullptr);
    IOLog("CB-WE n=%u rc=%u count=%u off=%x items=%u mask=%x\n", sample,
          unsigned(rc), s.entries, s.offset, s.items, s.mask);
    if (probe >= 4) {
        IOLog("CB-WF n=%u rc=%u line=%u bytes=%u items=%u cached=%x\n",
              sample, unsigned(rc), s.line, s.cachedBytes, s.cachedItems, s.cachedMask);
        if (rc == cb_smem::ok)
            IOLog("CB-WF n=%u peer=%x valid=%x ap=%u mp=%u\n", sample,
                  s.peerMask, s.peerValid, s.version[0], s.version[1]);
    }
    if (rc == cb_smem::ok && s.mask) {
        IOLog("CB-WE n=%u len=%u/%u/%u tx=%u/%u rx=%u/%u\n", sample,
              s.sizes[0], s.sizes[1], s.sizes[2], s.indices[0], s.indices[1],
              s.indices[2], s.indices[3]);
    }
}

static void w1Load(unsigned sample)
{
    const char *ids[] = {
        "com.apple.iokit.IONetworkingFamily",
        "com.apple.driver.corecapture",
        "com.apple.driver.mDNSOffloadUserClient-Embedded",
        "com.apple.iokit.IOSkywalkFamily",
        "com.apple.iokit.IOTimeSyncFamily",
        "com.apple.iokit.IO80211Family",
    };
    for (const char *id : ids) {
        unsigned state = cb_wifi_kext_state(id);
        IOLog("CB-WD n=%u state=%x %s\n", sample, state, id);
    }
    if (sample != 1) return;
    for (const char *id : ids) {
        unsigned before = cb_wifi_kext_state(id);
        if (!before) {
            IOLog("CB-WD missing %s\n", id);
            break;
        }
        if ((before & 12u) == 12u) continue;
        IOLog("CB-WD load %s\n", id);
        kern_return_t rc = OSKextLoadKextWithIdentifier(id);
        unsigned after = cb_wifi_kext_state(id);
        IOLog("CB-WD rc=%x pre=%x post=%x %s\n", unsigned(rc), before, after, id);
        if (rc != KERN_SUCCESS || !(after & 4u)) break;
    }
}

// B2 default-off, whitelisted, read-only TLMM snapshot of BLSP1 UART3 pins
// (GPIO45-48, EAST tile).  The pinctrl table provenance, register fields and
// the reason plain ctl/io reads have no side effects are documented in
// drivers/Bluetooth/bt_b2_tlmm.h.  This path never writes a register, never
// opens a clock or pinmux, never touches UART3/BAM, and stops on the first
// unexpected address, mapping failure or all-ones sentinel read.
static IOMemoryMap *btB2MapReadOnly(uint64_t base, uint32_t bytes)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(base, bytes);
    if (memory == nullptr) return nullptr;
    IOMemoryMap *map = memory->map(kIOMapAnywhere | kIOMapReadOnly |
                                   kIOMapInhibitCache);
    memory->release();
    return map;
}

static void btB2PinSnapshot()
{
    if (!bt_b2_window_valid()) {
        IOLog("CB-BT2 done ok=0 reason=geometry\n");
        return;
    }
    IOLog("CB-BT2 start base=%llx bytes=%llu ro=1 pins=45-48\n",
          static_cast<unsigned long long>(BT_B2_TLMM_WINDOW_BASE),
          static_cast<unsigned long long>(BT_B2_TLMM_WINDOW_BYTES));

    IOMemoryMap *map = btB2MapReadOnly(BT_B2_TLMM_WINDOW_BASE,
                                       BT_B2_TLMM_WINDOW_BYTES);
    if (map == nullptr) {
        IOLog("CB-BT2 done ok=0 reason=map\n");
        return;
    }
    const uintptr_t base = static_cast<uintptr_t>(map->getVirtualAddress());
    if (base == 0) {
        map->release();
        IOLog("CB-BT2 done ok=0 reason=map\n");
        return;
    }

    unsigned uart3 = 0;
    unsigned gpio = 0;
    unsigned other = 0;
    unsigned reads = 0;
    for (unsigned pin = 0; pin < BT_B2_TLMM_PIN_COUNT; pin++) {
        const uint32_t gpioNumber = BT_B2_TLMM_FIRST_GPIO + pin;
        const uint64_t ctlAddr = bt_b2_register_address(pin * 2u);
        const uint64_t ioAddr = bt_b2_register_address(pin * 2u + 1u);
        if (!bt_b2_address_whitelisted(ctlAddr) ||
            !bt_b2_address_whitelisted(ioAddr)) {
            IOLog("CB-BT2 done ok=0 reason=whitelist pin=%u\n", gpioNumber);
            map->release();
            return;
        }
        const uint32_t ctl = readMmio(
            base, static_cast<uint32_t>(ctlAddr - BT_B2_TLMM_WINDOW_BASE));
        const uint32_t io = readMmio(
            base, static_cast<uint32_t>(ioAddr - BT_B2_TLMM_WINDOW_BASE));
        reads += 2u;
        if (bt_b2_sentinel(ctl) || bt_b2_sentinel(io)) {
            IOLog("CB-BT2 done ok=0 reason=sentinel pin=%u ctl=%08x io=%08x "
                  "reads=%u\n", gpioNumber, ctl, io, reads);
            map->release();
            return;
        }
        const uint32_t mux = bt_b2_mux(ctl);
        const char *fn = bt_b2_function_name(gpioNumber, mux);
        if (mux == 2u) uart3++;
        else if (mux == 0u) gpio++;
        else other++;
        IOLog("CB-BT2 p=%u ctl=%08x io=%08x mux=%u fn=%s bias=%s drv=%u "
              "oe=%u in=%u out=%u\n",
              gpioNumber, ctl, io, mux, fn, bt_b2_bias_name(bt_b2_bias(ctl)),
              bt_b2_drive_ma(ctl), bt_b2_oe(ctl), bt_b2_in(io), bt_b2_out(io));
    }
    map->release();
    IOLog("CB-BT2 done ok=1 reads=%u uart3=%u gpio=%u other=%u\n",
          reads, uart3, gpio, other);
}

// B3a default-off, whitelisted, read-only GCC snapshot of the shared BLSP1
// AHB vote/branch and the UART3 apps branch/RCG.  See bt_b3a_gcc.h for the
// clock-gcc-8998.c / clock-local2.c register provenance.  Only the nine listed
// words are read; nothing is written, no clock is enabled/disabled, and the
// first unexpected address, map failure or 0xffffffff sentinel stops the run.
static void btB3aGccSnapshot()
{
    if (!bt_b3a_window_valid()) {
        IOLog("CB-BT3A done ok=0 reason=geometry\n");
        return;
    }
    IOLog("CB-BT3A start base=100000 bytes=720896 ro=1 regs=9\n");
    IOMemoryMap *map = btB2MapReadOnly(BT_B3A_GCC_BASE, BT_B3A_GCC_MAP_BYTES);
    if (map == nullptr) {
        IOLog("CB-BT3A done ok=0 reason=map\n");
        return;
    }
    const uintptr_t base = static_cast<uintptr_t>(map->getVirtualAddress());
    if (base == 0) {
        map->release();
        IOLog("CB-BT3A done ok=0 reason=map\n");
        return;
    }

    uint32_t value[BT_B3A_REGISTER_COUNT] = {};
    for (unsigned i = 0; i < BT_B3A_REGISTER_COUNT; i++) {
        const uint64_t address = bt_b3a_register_address(i);
        if (!bt_b3a_address_whitelisted(address)) {
            IOLog("CB-BT3A done ok=0 reason=whitelist idx=%u\n", i);
            map->release();
            return;
        }
        value[i] = readMmio(base, bt_b3a_offset(i));
        if (bt_b3a_sentinel(value[i])) {
            IOLog("CB-BT3A done ok=0 reason=sentinel idx=%u reads=%u\n",
                  i, i + 1u);
            map->release();
            return;
        }
    }
    map->release();

    const uint32_t vote = value[0];
    const uint32_t bcr = value[1];
    const uint32_t ahb = value[2];
    const uint32_t uart3 = value[3];
    const uint32_t cmd = value[4];
    const uint32_t cfg = value[5];
    const uint32_t m = value[6];
    const uint32_t n = value[7];
    const uint32_t d = value[8];

    IOLog("CB-BT3A vote off=52004 val=%08x blsp1_ahb_vote=%u\n",
          vote, bt_b3a_blsp1_ahb_vote(vote));
    IOLog("CB-BT3A bcr off=17000 val=%08x ares=%u\n",
          bcr, bt_b3a_bcr_ares(bcr));
    IOLog("CB-BT3A ahb off=17004 val=%08x state=%s ena=%u hwctl=%u cdiv=%u\n",
          ahb, bt_b3a_branch_state_name(bt_b3a_branch_state(ahb)),
          bt_b3a_cbcr_enable(ahb), bt_b3a_cbcr_hw_ctl(ahb),
          bt_b3a_cbcr_cdiv(ahb));
    IOLog("CB-BT3A uart3 off=1e004 val=%08x state=%s ena=%u hwctl=%u cdiv=%u\n",
          uart3, bt_b3a_branch_state_name(bt_b3a_branch_state(uart3)),
          bt_b3a_cbcr_enable(uart3), bt_b3a_cbcr_hw_ctl(uart3),
          bt_b3a_cbcr_cdiv(uart3));
    IOLog("CB-BT3A rcg off=1e00c val=%08x root_en=%u status=%u cfg=%08x src=%u "
          "div=%u mnd=%u\n",
          cmd, bt_b3a_rcg_root_enable(cmd), bt_b3a_rcg_root_status(cmd),
          cfg, bt_b3a_cfg_src_sel(cfg), bt_b3a_cfg_div(cfg),
          bt_b3a_cfg_mnd_mode(cfg));
    IOLog("CB-BT3A mnd m=%08x n=%08x d=%08x\n", m, n, d);
    IOLog("CB-BT3A done ok=1 reads=9\n");
}

// B3b default-off, single-shot reversible UART3 clock test.  Only the six
// UART3-exclusive clock words (M, N, D, CFG, CMD, CBCR) may be written; the
// shared BLSP1 AHB vote/branch and BCR are read-only preconditions.  Every
// write is validated by the state machine against its writable mask and this
// adapter refuses any non-UART3 offset as a second guard.  B3b2 additionally
// maps the v1.4 UARTDM core read-only and reads only MR1/MR2 after the branch
// is verified on and before it is disabled.  No PLL, pinmux, BAM, IRQ, PMIC
// or RPM register is touched.
static const uint64_t kBtUartDmBase = 0x0c171000ULL;
static const uint32_t kBtUartDmBytes = 0x200U;

struct btB3bMmioContext {
    uintptr_t base;
    uintptr_t uartdm_base;
    const char *tag;
    struct bt_b4_uartdm_snapshot *b4_status;
};

static int btB3bRead32(void *context, uint32_t offset, uint32_t *value)
{
    if (context == nullptr || value == nullptr) return -1;
    const uint64_t address = BT_B3A_GCC_BASE + offset;
    if (!bt_b3a_address_whitelisted(address)) return -1;
    *value = readMmio(static_cast<struct btB3bMmioContext *>(context)->base, offset);
    return 0;
}

static int btB3bWrite32(void *context, uint32_t offset, uint32_t value)
{
    if (context == nullptr) return -1;
    if (offset != BT_B3B_OFF_M && offset != BT_B3B_OFF_N &&
        offset != BT_B3B_OFF_D && offset != BT_B3B_OFF_CFG &&
        offset != BT_B3B_OFF_CMD && offset != BT_B3B_OFF_CBCR)
        return -1;
    writeMmio(static_cast<struct btB3bMmioContext *>(context)->base, offset, value);
    return 0;
}

static int btB3bUartdmRead(void *context, unsigned index, uint32_t *value)
{
    if (context == nullptr || value == nullptr) return -1;
    struct btB3bMmioContext *mmio = static_cast<struct btB3bMmioContext *>(context);
    if (mmio->uartdm_base == 0) return -1;
    uint32_t offset;
    if (index == BT_B3B_UARTDM_MR1) offset = 0x0U;
    else if (index == BT_B3B_UARTDM_MR2) offset = 0x4U;
    else return -1;
    if (offset + sizeof(uint32_t) > kBtUartDmBytes) return -1;
    *value = readMmio(mmio->uartdm_base, offset);
    return 0;
}

/* B4 status provider: only the seven v1.4 register offsets listed in
 * bt_b4_uartdm_status.h are reachable.  This callback has no write path. */
static int btB4UartdmRead(void *context, uint32_t offset, uint32_t *value)
{
    if (context == nullptr || value == nullptr) return -1;
    struct btB3bMmioContext *mmio = static_cast<struct btB3bMmioContext *>(context);
    if (mmio->uartdm_base == 0) return -1;
    if (!bt_b4_uartdm_offset_whitelisted(offset) ||
        (uint64_t)offset + sizeof(uint32_t) > kBtUartDmBytes)
        return -1;
    *value = readMmio(mmio->uartdm_base, offset);
    return 0;
}

static int btB4UartdmStatusProbe(void *context,
                                 const struct bt_b3b_report *report,
                                 uint32_t observed_cbcr,
                                 uint32_t observed_cmd,
                                 uint32_t observed_cfg)
{
    if (context == nullptr || report == nullptr) return -1;
    struct btB3bMmioContext *mmio = static_cast<struct btB3bMmioContext *>(context);
    if (mmio->b4_status == nullptr) return -1;

    struct bt_b4_uartdm_gate gate = {};
    const bool shared_ready =
        report->precheck_ok && report->observed_on &&
        report->external_change == 0 &&
        bt_b3a_blsp1_ahb_vote(report->baseline_vote) == 1u &&
        bt_b3a_branch_state(report->baseline_ahb) == BT_B3A_BRANCH_ON &&
        bt_b3a_bcr_ares(report->baseline_bcr) == 0u;
    const bool uart3_branch =
        bt_b3a_branch_state(observed_cbcr) == BT_B3A_BRANCH_ON;
    const bool uart3_root =
        ((observed_cmd >> 31) & 1u) == 0u &&
        (observed_cmd & 0x2u) == 0x2u &&
        (observed_cfg & BT_B3B_CFG_WRITABLE_MASK) == BT_B3B_CFG_7P3728M;
    gate.clock_window_verified = shared_ready && uart3_branch && uart3_root;
    gate.shared_blsp1_ahb_ready = shared_ready;
    gate.uart3_branch_on = uart3_branch;
    gate.uart3_root_on = uart3_root;
    /* No pinmux ownership, WCN power, or PIO configuration proof exists in
     * this diagnostic window.  Raw reads stay allowed, but external CTS/RX
     * and PIO usability remain UNKNOWN in the decoder. */
    gate.uart3_pinmux_verified = 0u;
    gate.wcn_power_verified = 0u;
    gate.uart3_pio_configuration_verified = 0u;

    const struct bt_b4_uartdm_ops ops = { btB4UartdmRead };
    const int rc = bt_b4_uartdm_status_probe(
        &ops, context, &gate, mmio->b4_status);
    return rc == BT_B4_UARTDM_OK ? 0 : -1;
}

static void btB3bDelayUs(void *context, uint32_t microseconds)
{
    (void)context;
    IODelay(microseconds);
}

static void btB3bTrace(void *context, const char *stage, uint32_t a, uint32_t b)
{
    const char *tag = context
        ? static_cast<struct btB3bMmioContext *>(context)->tag
        : "CB-BT3B";
    IOLog("%s step=%s a=%08x b=%08x\n", tag ? tag : "CB-BT3B",
          stage ? stage : "?", a, b);
}

static void btB3bUart3ClockTest(bool probeUartdm, bool collectB4Status)
{
    const bool doUartdm = probeUartdm || collectB4Status;
    const char *tag = collectB4Status ? "CB-BT4" :
        (probeUartdm ? "CB-BT3B2" : "CB-BT3B");
    IOLog("%s start gcc=100000 target=m180 n=ffffc476 d=ffffc2f6 cfg=2601 uartdm=%d b4=%d\n",
          tag, probeUartdm ? 1 : 0, collectB4Status ? 1 : 0);
    IOMemoryMap *map = mapPhysical(BT_B3A_GCC_BASE, BT_B3A_GCC_MAP_BYTES);
    if (map == nullptr) {
        IOLog("%s done ok=0 reason=map\n", tag);
        return;
    }
    const uintptr_t base = static_cast<uintptr_t>(map->getVirtualAddress());
    if (base == 0) {
        map->release();
        IOLog("%s done ok=0 reason=map\n", tag);
        return;
    }
    IOMemoryMap *uartdmMap = nullptr;
    uintptr_t uartdmBase = 0;
    if (doUartdm) {
        uartdmMap = btB2MapReadOnly(kBtUartDmBase, kBtUartDmBytes);
        if (uartdmMap == nullptr) {
            map->release();
            IOLog("%s done ok=0 reason=uartdm-map\n", tag);
            return;
        }
        uartdmBase = static_cast<uintptr_t>(uartdmMap->getVirtualAddress());
        if (uartdmBase == 0) {
            uartdmMap->release();
            map->release();
            IOLog("%s done ok=0 reason=uartdm-map\n", tag);
            return;
        }
    }
    struct bt_b4_uartdm_snapshot b4 = {};
    b4.result = BT_B4_UARTDM_ERR_GATE;
    b4.reason = "not-run";
    b4.failed_reg = 0xffu;
    struct btB3bMmioContext context = {
        base, uartdmBase, tag, collectB4Status ? &b4 : nullptr
    };
    const struct bt_b3b_ops ops = {
        btB3bRead32, btB3bWrite32, btB3bDelayUs, btB3bTrace,
        probeUartdm ? btB3bUartdmRead : nullptr,
        collectB4Status ? btB4UartdmStatusProbe : nullptr
    };
    struct bt_b3b_report report;
    const int rc = bt_b3b_uart3_clock_test(&ops, &context, &report);
    if (uartdmMap != nullptr) uartdmMap->release();
    map->release();
    IOLog("%s base cbcr=%08x cmd=%08x cfg=%08x m=%08x n=%08x d=%08x\n",
          tag, report.baseline_cbcr, report.baseline_cmd, report.baseline_cfg,
          report.baseline_m, report.baseline_n, report.baseline_d);
    IOLog("%s final cbcr=%08x cmd=%08x cfg=%08x m=%08x n=%08x d=%08x\n",
          tag, report.final_cbcr, report.final_cmd, report.final_cfg,
          report.final_m, report.final_n, report.final_d);
    IOLog("%s data pre=%d writes=%d observed=%d restored=%d unknown=%d ext=%d\n",
          tag, report.precheck_ok, report.writes, report.observed_on,
          report.restored, report.unknown, report.external_change);
    IOLog("%s uartdm attempted=%d ok=%d mr1=%08x mr2=%08x reason=%s\n",
          tag, report.uart_probe_attempted, report.uart_probe_ok,
          report.uart_mr1, report.uart_mr2,
          report.uart_probe_reason ? report.uart_probe_reason : "not-run");
    if (collectB4Status) {
        IOLog("CB-BT4 status rc=%s reads=%u valid=%02x mr1=%08x mr2=%08x dmen=%08x sr=%08x isr=%08x txfs=%08x rxfs=%08x txrdy=%u txemt=%u rxrdy=%u err=%u cts_raw=%u cts_flow=%u bam=%u/%u sc=%u/%u packed=%u pio_fields=%u conflict=%u unk=%u cts=%s rx=%s pio=%s pinmux=0 power=0\n",
              bt_b4_uartdm_result_name(b4.result),
              (unsigned)b4.read_calls, (unsigned)b4.valid_mask,
              b4.raw[BT_B4_UARTDM_REG_MR1],
              b4.raw[BT_B4_UARTDM_REG_MR2],
              b4.raw[BT_B4_UARTDM_REG_DMEN],
              b4.raw[BT_B4_UARTDM_REG_SR],
              b4.raw[BT_B4_UARTDM_REG_ISR],
              b4.raw[BT_B4_UARTDM_REG_TXFS],
              b4.raw[BT_B4_UARTDM_REG_RXFS],
              (unsigned)b4.controller_tx_ready,
              (unsigned)b4.controller_tx_empty,
              (unsigned)b4.controller_rx_ready,
              (unsigned)b4.sr_error_any,
              (unsigned)b4.isr_current_cts_raw,
              (unsigned)b4.mr1_cts_flow_enabled,
              (unsigned)b4.tx_bam_enabled,
              (unsigned)b4.rx_bam_enabled,
              (unsigned)b4.tx_sc_enabled,
              (unsigned)b4.rx_sc_enabled,
              (unsigned)b4.pio_path_indicated,
              (unsigned)b4.pio_fields_reliable,
              (unsigned)b4.dmen_mode_conflict,
              (unsigned)b4.dmen_unknown_bits,
              bt_b4_claim_name(b4.cts_clear_to_send),
              bt_b4_claim_name(b4.rx_link_data),
              bt_b4_claim_name(b4.pio_usable));
    }
    IOLog("%s done ok=%d stage=%s reason=%s\n",
          tag, rc == BT_B3B_OK ? 1 : 0,
          report.stage ? report.stage : "?",
          report.reason ? report.reason : "?");
}
struct W1RpmA2b24PortState {
    struct BackendContext {
        uintptr_t reg = 0u;
        uintptr_t irq = 0u;
    };
    IOMemoryMap *ringMap = nullptr;
    IOMemoryMap *irqMap = nullptr;
    BackendContext backend = {};
    rpmsharedport::RpmProductionPort port;
    cb_smem::RpmLayout layout = {};
    rpmring::RpmRingOps ops = {};
};

static uint32_t w1RpmA2b24BackendRead(void *context, uint32_t offset)
{
    W1RpmA2b24PortState::BackendContext *ctx =
        static_cast<W1RpmA2b24PortState::BackendContext *>(context);
    if (ctx == nullptr || ctx->reg == 0u) return 0u;
    return readMmio(ctx->reg, offset);
}

static void w1RpmA2b24BackendWrite(void *context, uint32_t offset,
                                   uint32_t value)
{
    W1RpmA2b24PortState::BackendContext *ctx =
        static_cast<W1RpmA2b24PortState::BackendContext *>(context);
    if (ctx == nullptr || ctx->reg == 0u) return;
    writeMmio(ctx->reg, offset, value);
}

static void w1RpmA2b24BackendBarrier(void *)
{
    __asm__ volatile("dsb sy" ::: "memory");
}

static bool w1RpmA2b24BackendIrq(void *context)
{
    W1RpmA2b24PortState::BackendContext *ctx =
        static_cast<W1RpmA2b24PortState::BackendContext *>(context);
    if (ctx == nullptr || ctx->irq == 0u) return false;
    writeMmio(ctx->irq, 0, cb_smem::rpmIrqMask);
    __asm__ volatile("dsb sy" ::: "memory");
    return true;
}

static void w1RpmA2b24PortClose(void *context)
{
    W1RpmA2b24PortState *state = static_cast<W1RpmA2b24PortState *>(context);
    if (state == nullptr) return;
    if (state->irqMap) state->irqMap->release();
    if (state->ringMap) state->ringMap->release();
    state->irqMap = nullptr;
    state->ringMap = nullptr;
    state->backend = {};
    state->port.clear();
    state->layout = {};
    state->ops = {};
}

// Called only after gRpmSharedEntry.authorizeProduction() succeeded.  The
// production ring/IRQ ops carry the exclusive grant through
// RpmProductionPort; a refused credential latches the port closed.
static bool w1RpmA2b24PortOpen(void *context)
{
    W1RpmA2b24PortState *state = static_cast<W1RpmA2b24PortState *>(context);
    if (state == nullptr) return false;
    w1RpmA2b24PortClose(state);
    uint32_t words[64] = {};
    cb_smem::RpmLayout r = {};
    const unsigned drc = w1RpmReadToc(words, r);
    if (drc == 0xffffffffu || drc || !cb_smem::rpmPvt1(r)) return false;
    IODeviceMemory *mem = IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000);
    state->ringMap = mem
        ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    if (!state->ringMap || !state->ringMap->getVirtualAddress() ||
        state->ringMap->getLength() < 0x1000) {
        w1RpmA2b24PortClose(state);
        return false;
    }
    state->irqMap = w1RpmIrqMap();
    if (!state->irqMap || !state->irqMap->getVirtualAddress() ||
        state->irqMap->getLength() < 4) {
        w1RpmA2b24PortClose(state);
        return false;
    }
    state->backend.reg =
        static_cast<uintptr_t>(state->ringMap->getVirtualAddress());
    state->backend.irq =
        static_cast<uintptr_t>(state->irqMap->getVirtualAddress());
    const rpmsharedport::RpmProductionBackend backend = {
        &state->backend,
        &w1RpmA2b24BackendRead,
        &w1RpmA2b24BackendWrite,
        &w1RpmA2b24BackendBarrier,
        &w1RpmA2b24BackendIrq,
    };
    state->layout = r;
    state->port.reset(&gRpmSharedEntry, backend, state->backend.reg,
                      state->backend.irq);
    state->ops = state->port.ops();
    return true;
}

static uint64_t w1RpmA2b24NowUs()
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000u;
}

// Acquire the exclusive Production transport grant before opening or mapping
// any RPM page.  The A2B24 session is later bound in the handshake-only role,
// so resource submissions stay disabled.  A refused authorization leaves
// reads=0 writes=0 and never touches the port, TOC or queue indices.
static bool w1RpmA2b24SessionEnsure()
{
    constexpr rpmarbiter::RpmSessionRole productionRole =
        rpmarbiter::RpmSessionRole::Production;
    rpmarbiter::RpmSessionBlocker blocker = rpmarbiter::RpmSessionBlocker::None;
    if (!gRpmSharedEntry.authorizeProduction(&blocker)) {
        IOLog("CB-GA2B24 stage=done result=skip reason=%s held=%s reads=0 writes=0 vote=0\n",
              rpmarbiter::rpmSessionBlockerName(blocker),
              rpmarbiter::rpmSessionRoleName(gRpmSessionSlot.role()));
        return false;
    }
    IOLog("CB-RPMG role=%s acquire=1 gen=%u bind=%u flush=%u\n",
          rpmarbiter::rpmSessionRoleName(productionRole),
          gRpmSessionSlot.ownerGeneration(),
          gRpmSessionSlot.bindingEpoch(),
          gRpmSessionSlot.flushEpoch());
    return true;
}

// Drop an authorization that was never bound (e.g. port open failed).  The
// normal handshake path releases or abandons through the runner while the
// mapping is still live.
static void w1RpmA2b24SessionEnd()
{
    if (gRpmSharedEntry.authorized())
        (void)gRpmSharedEntry.abandon();
}

// Native Run path.  Only reached when the isolated A2b24 gate has global
// access proof (the constants remain false in this round).  It uses the same
// RpmSharedEntry / RpmProductionPort / RpmProductionHandshakeRunner as the
// host replay and never submits an MX request or power vote.
static void w1RpmA2b24HandshakeOnce()
{
    if (!w1RpmA2b24SessionEnsure())
        return;
    W1RpmA2b24PortState state = {};
    if (!w1RpmA2b24PortOpen(&state)) {
        w1RpmA2b24SessionEnd();
        w1RpmA2b24PortClose(&state);
        IOLog("CB-GA2B24 stage=done result=skip reason=port-open-failed reads=0 writes=0 vote=0\n");
        return;
    }
    if (!gRpmSharedEntry.bindAuthorizedHandshake(state.ops, state.layout)) {
        const char *reason =
            rpmshared::rpmSharedBlockerName(gRpmSharedEntry.lastBlocker());
        w1RpmA2b24SessionEnd();
        w1RpmA2b24PortClose(&state);
        IOLog("CB-GA2B24 stage=done result=skip reason=%s reads=0 writes=0 vote=0\n",
              reason);
        return;
    }
    rpmsharedport::RpmProductionHandshakeRunner runner(
        gRpmSharedEntry, state.port, 5000000ull);
    const uint64_t startUs = w1RpmA2b24NowUs();
    if (!runner.start(startUs)) {
        (void)runner.finish();
        const char *reason =
            rpmshared::rpmSharedBlockerName(gRpmSharedEntry.lastBlocker());
        const uint32_t writes = state.port.writes();
        w1RpmA2b24PortClose(&state);
        IOLog("CB-GA2B24 stage=done result=skip reason=%s stage=%s reads=0 writes=%u vote=0\n",
              reason, rpmsharedport::rpmProductionHandshakeStageName(runner.stage()),
              writes);
        return;
    }
    while (runner.stage() ==
               rpmsharedport::RpmProductionHandshakeStage::VersionSent ||
           runner.stage() ==
               rpmsharedport::RpmProductionHandshakeStage::OpenSent) {
        (void)runner.poll(w1RpmA2b24NowUs());
        if (runner.stage() ==
                rpmsharedport::RpmProductionHandshakeStage::VersionSent ||
            runner.stage() ==
                rpmsharedport::RpmProductionHandshakeStage::OpenSent)
            IOSleep(10);
    }
    const bool ok =
        runner.stage() == rpmsharedport::RpmProductionHandshakeStage::Ready &&
        runner.readyObserved() && !state.port.failed();
    const bool clean = runner.finish();
    const bool port_failed = state.port.failed();
    const bool write_refused = state.port.writeRefused();
    const bool irq_refused = state.port.irqRefused();
    const bool uncertain = state.port.uncertain();
    const uint32_t writes = state.port.writes();
    const uint32_t irqs = state.port.irqs();
    const char *blocker =
        rpmshared::rpmSharedBlockerName(gRpmSharedEntry.lastBlocker());
    w1RpmA2b24PortClose(&state);
    IOLog("CB-GA2B24 stage=done result=%s stage=%s peerVerReq=%u peerVerAck=%u peerOpenReq=%u peerOpenAck=%u openSent=%u ready=%u finish=%u blocker=%s reads=0 writes=%u irqs=%u portfail=%u wr=%u ir=%u unc=%u vote=0\n",
          ok ? "ok" : "fail",
          rpmsharedport::rpmProductionHandshakeStageName(runner.stage()),
          unsigned(runner.peerVersionRequestSeen()),
          unsigned(runner.peerVersionAckSeen()),
          unsigned(runner.peerOpenRequestSeen()),
          unsigned(runner.peerOpenAckSeen()),
          unsigned(runner.localOpenSent()), unsigned(runner.readyObserved()),
          unsigned(clean), blocker, writes, irqs, unsigned(port_failed),
          unsigned(write_refused), unsigned(irq_refused),
          unsigned(uncertain));
}

void inputThread(void *context, wait_result_t)
{
    thread_set_thread_name(current_thread(), "cheeseburger-input");
    const uint32_t gates = context ? *static_cast<uint32_t *>(context) : 0U;
    IOService *resource = nullptr;
    if (!loadHidFamilyAndResource(&resource)) {
        IOLog("CB-IN init IOHIDResource unavailable\n");
        cheeseburger_rpm_trace_bundle_io::offer();
        w1RpmSessionEnd();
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
        cheeseburger_rpm_trace_bundle_io::offer();
        resource->release();
        w1RpmSessionEnd();
        thread_terminate(current_thread());
        return;
    }

    w1RpmDescDiagPhase("first", cheeseburger_rpm_ebs_io::diagnosticBootNonce(),
                        true);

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
    uint32_t rpmTocArg = 0u;
    const bool rpmTocArgPresent = PE_parse_boot_argn(
        "cb-rpm-toc", &rpmTocArg, sizeof(rpmTocArg)) != 0;
    uint32_t rpmDescArg = 0u;
    const bool rpmDescArgPresent = PE_parse_boot_argn(
        "cb-rpm-desc", &rpmDescArg, sizeof(rpmDescArg)) != 0;
    uint32_t rpmBundleArg = 0u;
    const bool rpmBundleArgPresent = PE_parse_boot_argn(
        "cb-rpm-bundle", &rpmBundleArg, sizeof(rpmBundleArg)) != 0;
    const bool rpmDiagArgPresent = rpmTocArgPresent || rpmDescArgPresent ||
                                   rpmBundleArgPresent;
    w1RpmDescDiagPhase("prelocal", cheeseburger_rpm_ebs_io::diagnosticBootNonce(),
                        true);
    cheeseburger_rpm_trace_bundle_io::offer();
    // Diagnostic only. Default-off Bluetooth selections: B2 = TLMM pin
    // snapshot, B3a = BLSP1/UART3 GCC read-only snapshot, B3b = reversible
    // UART3-only clock test, B3b2 = B3b plus UARTDM MR1/MR2 read, and B4status
    // = B3b clock window plus the bounded read-only UARTDM v1.4 status set
    // (all with B2+B3a pre/post).  Exactly one selection may be present;
    // conflicting selections are ignored.  B4status never powers WCN, changes
    // pinmux, reads RF, clears interrupts, or claims live link state.
    uint32_t btB2 = 0;
    uint32_t btB3a = 0;
    uint32_t btB3b = 0;
    uint32_t btB3b2 = 0;
    uint32_t btB4Status = 0;
    const bool btB2On = PE_parse_boot_argn("cb-bt-b2", &btB2, sizeof(btB2)) &&
                        btB2 == 1u;
    const bool btB3aOn = PE_parse_boot_argn("cb-bt-b3a", &btB3a, sizeof(btB3a)) &&
                         btB3a == 1u;
    const bool btB3bOn = PE_parse_boot_argn("cb-bt-b3b", &btB3b, sizeof(btB3b)) &&
                         btB3b == 1u;
    const bool btB3b2On = PE_parse_boot_argn("cb-bt-b3b2", &btB3b2,
                                             sizeof(btB3b2)) && btB3b2 == 1u;
    const bool btB4StatusOn = PE_parse_boot_argn("cb-bt-b4-status", &btB4Status,
                                                 sizeof(btB4Status)) &&
                              btB4Status == 1u;
    const unsigned btDiagCount = (btB2On ? 1u : 0u) + (btB3aOn ? 1u : 0u) +
                                 (btB3bOn ? 1u : 0u) + (btB3b2On ? 1u : 0u) +
                                 (btB4StatusOn ? 1u : 0u);
    if (!rpmDiagArgPresent) {
        if (btDiagCount > 1u) {
        IOLog("CB-BT diag conflict b2=%u b3a=%u b3b=%u b3b2=%u b4s=%u action=skip\n",
              btB2On ? 1u : 0u, btB3aOn ? 1u : 0u, btB3bOn ? 1u : 0u,
              btB3b2On ? 1u : 0u, btB4StatusOn ? 1u : 0u);
    } else if (btB4StatusOn) {
        btB2PinSnapshot();
        btB3aGccSnapshot();
        btB3bUart3ClockTest(false, true);
    } else if (btB3b2On) {
        btB2PinSnapshot();
        btB3aGccSnapshot();
        btB3bUart3ClockTest(true, false);
    } else if (btB3bOn) {
        btB2PinSnapshot();
        btB3aGccSnapshot();
        btB3bUart3ClockTest(false, false);
    } else if (btB3aOn) {
        btB2PinSnapshot();
        btB3aGccSnapshot();
    } else if (btB2On) {
        btB2PinSnapshot();
    }
    }
    // Diagnostic only. HID timers run independently after device startup.
    // Selecting the read-only A2b.14 preflight suppresses the raw W1/RPM path
    // even when both boot arguments are present; A2b.14's own gate then skips.
    uint32_t a2b14_guard = 0;
    const bool a2b14_guard_selected = gA2b24ProbePresent || gA2b26ProbePresent ||
        gA2b30ProbePresent ||
        (PE_parse_boot_argn("cb-gpu-a2b14", &a2b14_guard,
                            sizeof(a2b14_guard)) && a2b14_guard == 1U);
    if (rpmTocArgPresent) {
        bool otherDiag = btDiagCount > 0u || a2b14_guard_selected;
        const char *const conflictArgs[] = {
            "w1", "cb-rpm-desc", "cb-tp", "cb-ts", "cb-gpu-a1", "cb-gpu-a2a",
            "cb-gpu-a2a1", "cb-gpu-a2a2", "cb-gpu-a2a3", "cb-gpu-a2b",
            "cb-gpu-a2b3", "cb-gpu-a2b4", "cb-gpu-a2b7", "cb-gpu-a2b14",
            "cb-gpu-a2b24", "cb-gpu-a2b26", "cb-gpu-a2b30",
        };
        for (const char *name : conflictArgs) {
            if (probeArgPresent(name)) {
                otherDiag = true;
                break;
            }
        }
        const bool exactRequested = rpmTocArg == 1u &&
            RpmEbsBootArgIsOne(PE_boot_args(), "cb-rpm-toc");
        const bool cbReBs = RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs");
        const uint64_t nonce = cheeseburger_rpm_ebs_io::diagnosticBootNonce();
        const cheeseburger_rpm_toc_diag::GateInput gateInput = {
            exactRequested, cbReBs, nonce != 0u, otherDiag,
        };
        w1RpmTocDiagnosticOnce(gateInput, nonce);
    }

    uint32_t probe = 0;
    if (!a2b14_guard_selected && !rpmDiagArgPresent &&
        PE_parse_boot_argn("w1", &probe, sizeof(probe)) && (probe >= 1 && probe <= 36)) {
        if (probe == 36) {
            w1MssPlanPreflight();
            w1RpmSessionEnd();
            thread_terminate(current_thread());
            return;
        }
        // w1=18 is the isolated VERSION/OPEN handshake experiment.  Keep
        // shared Wi-Fi-kext, SMEM/GCC and service discovery out of it.
        const bool rpmHandshakeOnly = probe == 18;
        const char *classes[] = {"IOHIDDevice", "IONetworkController",
            "IONetworkInterface", "IO80211Controller", "IO80211Interface",
            "IO80211APIUserClient", "AppleBCMWLANCore"};
        // Bound the wait even if no visible frame ever arrives.
        auto observeMss = [](unsigned id) {
            IOLog("CB-WO n=%u peak=%u\n", id,
                  __atomic_load_n(&native_legacy_sample_dst_peak, __ATOMIC_ACQUIRE));
            w1Smem(id, 13);
            w1Restart(id);
        };
        for (unsigned sample = 0; sample < 5; ++sample) {
            if (sample == 1) {
                for (unsigned elapsed = 0; elapsed < 300; ++elapsed) {
                    if (__atomic_load_n(&native_legacy_sample_dst_peak, __ATOMIC_ACQUIRE)) break;
                    if (probe == 13 && cb_smem::preFrameProbe(elapsed))
                        observeMss(1000 + elapsed);
                    IOSleep(1000);
                }
            }
            if (sample > 1) IOSleep(20000);
            W1Processes seen = {};
            proc_iterate(1U /* PROC_ALLPROCLIST */, w1Visit, &seen, nullptr, nullptr);
            IOLog("CB-W1 sample=%u peak=%u sb=%d wifid=%d configd=%d\n",
                  sample, __atomic_load_n(&native_legacy_sample_dst_peak, __ATOMIC_ACQUIRE),
                  seen.springboard, seen.wifid, seen.configd);
            if (probe >= 5 && !rpmHandshakeOnly) {
                IOLog("CB-WG n=%u prefs=%d\n", sample, seen.preferences);
            }
            if (probe == 13) observeMss(sample);
            if (probe >= 2 && __atomic_load_n(&native_legacy_sample_dst_peak, __ATOMIC_ACQUIRE)) {
                const bool rpmDiagProbe = probe >= 17 && probe <= 35;
                const bool rpmDiagAllowed = !rpmDiagProbe || w1RpmSessionEnsure();
                if (rpmDiagAllowed) {
                    if (probe == 15 && sample == 2) w1RpmDirectory();
                    if (probe == 16 && sample >= 2) w1RpmDirectory(sample);
                    if (probe == 17 && sample >= 2) w1RpmVersion(sample);
                    if (probe == 18 && sample >= 2) w1RpmOpen(sample);
                    if (probe == 19 && sample >= 2) w1RpmOpen(sample);
                    if (probe == 19 && sample == 4) w1RpmRequest(sample);
                    if (probe == 20 && sample >= 2) w1RpmOpen(sample);
                    if (probe == 20 && sample == 4) w1RpmVote(sample);
                    if (probe == 21 && sample >= 2) w1RpmOpen(sample);
                    if (probe == 21 && sample == 4) w1RpmVote(sample);
                    if (probe == 21 && sample == 4) w1MssClockEnable(sample);
                    if (probe == 22 && sample >= 2) w1RpmOpen(sample);
                    if (probe == 22 && sample == 4) w1RpmVote(sample);
                    if (probe == 22 && sample == 4) w1MssClockEnable(sample);
                    if (probe == 22 && sample == 4) w1MssProxyClockVotes(sample);
                    const bool mbaStartMode = probe >= 23 && probe <= 35;
                    if (mbaStartMode && sample >= 2) w1RpmOpen(sample);
                    if (mbaStartMode && sample == 4) w1RpmVote(sample);
                    if (mbaStartMode && sample == 4) w1MssClockEnable(sample);
                    if (mbaStartMode && sample == 4) w1MssProxyClockVotes(sample);
                    if (mbaStartMode && sample == 4) {
                        const unsigned mdtAuthProfile = probe == 34 ? 1u :
                                                        (probe == 35 ? 2u : 0u);
                        w1MssMbaStart(sample, probe == 24 || probe == 29 || probe == 30,
                                      probe >= 25 && probe <= 27, probe == 26, probe == 27,
                                      probe == 28 || (probe >= 31 && probe <= 35),
                                      probe == 29 || probe == 30, probe == 30,
                                      probe >= 31 && probe <= 35,
                                      probe >= 32 && probe <= 35,
                                      probe == 33 || probe == 34 || probe == 35,
                                      mdtAuthProfile);
                    }
                    if (!rpmHandshakeOnly) {
                        w1Load(sample);
                        if (probe >= 3 && probe != 13 && sample >= 2) w1Smem(sample, probe);
                        if (probe >= 5 && probe != 13 && sample >= 2) w1Restart(sample);
                    }
                }
            }
            if (!rpmHandshakeOnly) {
                for (const char *name : classes) {
                    const OSSymbol *sym = OSSymbol::withCString(name);
                    if (!sym) continue;
                    bool registered = OSMetaClass::getMetaClassWithName(sym) != nullptr;
                    sym->release();
                    OSDictionary *query = registered ? IOService::serviceMatching(name) : nullptr;
                    IOService *service = query ? IOService::copyMatchingService(query) : nullptr;
                    IOLog("CB-W1 sample=%u name=%s meta=%u query=%u service=%u\n",
                          sample, name, unsigned(registered), unsigned(query != nullptr),
                          unsigned(service != nullptr));
                    if (service) service->release();
                    if (query) query->release();
                }
            }
        }
    }
    w1RpmSessionEnd();
    if (gA2b24GateResult.decision ==
        cheeseburger_gpu_a2b24::GateDecision::Run && !rpmDiagArgPresent)
        w1RpmA2b24HandshakeOnce();
    thread_terminate(current_thread());
}

}  // namespace

extern "C" void native_cheeseburger_input_start(void)
{
    uint32_t a2b26_probe = 0U;
    uint32_t a2b30_probe = 0U;
    gA2b26ProbePresent = PE_parse_boot_argn(
        "cb-gpu-a2b26", &a2b26_probe, sizeof(a2b26_probe)) != 0;
    gA2b30ProbePresent = PE_parse_boot_argn(
        "cb-gpu-a2b30", &a2b30_probe, sizeof(a2b30_probe)) != 0;
    cheeseburger_rpm_ebs_io::runOnce();
    cheeseburger_rpm_usb_diag_io::runOnce();
    cheeseburger_rpm_trace_bundle_io::begin();
    w1RpmDescDiagPhase("postebs",
                       cheeseburger_rpm_ebs_io::diagnosticBootNonce(), false);
    evaluateA2b24Gate();
    if (gA2b30ProbePresent)
        cheeseburger_gpu_a2b30_io::runGpuA2B30Once();
    else if (gA2b26ProbePresent)
        cheeseburger_gpu_a2b26_io::runGpuA2B26Once();
    // A2b.3/A2b.4/A2b.7/A2b.14 need the shared PMIC manager initialized by
    // the key instance, which happens later in inputThread.  When any is
    // selected, suppress all earlier GPU probes here; their gates still reject
    // mixed old arguments.
    uint32_t a2b3_requested = 0U;
    const bool a2b3_selected = PE_parse_boot_argn(
        "cb-gpu-a2b3", &a2b3_requested, sizeof(a2b3_requested)) != 0 &&
        a2b3_requested == 1U;
    uint32_t a2b4_requested = 0U;
    const bool a2b4_selected = PE_parse_boot_argn(
        "cb-gpu-a2b4", &a2b4_requested, sizeof(a2b4_requested)) != 0 &&
        a2b4_requested == 1U;
    uint32_t a2b7_requested = 0U;
    const bool a2b7_selected = PE_parse_boot_argn(
        "cb-gpu-a2b7", &a2b7_requested, sizeof(a2b7_requested)) != 0 &&
        a2b7_requested == 1U;
    uint32_t a2b14_requested = 0U;
    const bool a2b14_selected = PE_parse_boot_argn(
        "cb-gpu-a2b14", &a2b14_requested, sizeof(a2b14_requested)) != 0 &&
        a2b14_requested == 1U;
    if (!gA2b24ProbePresent && !gA2b26ProbePresent && !gA2b30ProbePresent) {
        if (!a2b3_selected) {
            if (!a2b4_selected) {
                if (!a2b7_selected) {
                    if (!a2b14_selected) {
                        cheeseburger_gpu_a2b_io::runGpuA2BOnce();
                        cheeseburger_gpu_a2a3_io::runGpuA2A3Once();
                        cheeseburger_gpu_a2a2_io::runGpuA2A2Once();
                        cheeseburger_gpu_a2a1_io::runGpuA2A1Once();
                        cheeseburger_gpu_a2_io::runGpuA2AOnce();
                        cheeseburger_gpu_a1_io::runGpuA1Once();
                    }
                }
            }
        }
    }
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
        w1RpmSessionEnd();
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
        w1RpmSessionEnd();
    }
}
