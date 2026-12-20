// SPDX-License-Identifier: BSD-2-Clause-Patent
// Minimal life-cycle integration of the pure-CPU 20G81 IOMobileFramebufferLegacy
// subclass on OnePlus 5. Called after IOMobileGraphicsFamily has loaded and
// again after IOKitBSDInit published the real IOSurface root.
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *);
extern "C" void native_legacy_display_static_init(void);
extern "C" IOService *native_legacy_display_allocate(void);
extern "C" int native_legacy_scaler_start(IOService *provider);
extern "C" void native_keystore_probe(void);
extern "C" void native_cheeseburger_input_start(void) __attribute__((weak_import));

extern "C" {
extern volatile uint32_t native_legacy_stage;
extern volatile int native_legacy_meta_status;
extern volatile uint32_t native_legacy_init_result;
extern volatile uint32_t native_legacy_probe_match;
extern volatile uint32_t native_legacy_start_result;
extern volatile uint32_t native_legacy_registration_calls;
extern volatile uint32_t native_legacy_client_calls;
extern volatile int native_legacy_client_status;
extern volatile uint32_t native_legacy_swap_validation_calls;
extern volatile uint32_t native_legacy_swap_validation_accepted;
extern volatile uint32_t native_legacy_transfer_calls;
extern volatile uint32_t native_legacy_transfer_ok;
extern volatile int native_legacy_transfer_status;
extern volatile uint64_t native_legacy_transfer_bytes;
extern volatile uint32_t native_legacy_retirement_calls;
extern volatile uint32_t native_legacy_vsync_calls;
extern volatile uint32_t native_legacy_pm_calls;
extern volatile int native_legacy_pm_status;
extern volatile uint64_t native_legacy_gop_base;
extern volatile uint64_t native_legacy_gop_bytes;
extern volatile uint32_t native_legacy_gop_width;
extern volatile uint32_t native_legacy_gop_height;
extern volatile uint64_t native_legacy_object;
extern volatile uint32_t native_legacy_object_size;
extern volatile uint32_t native_legacy_parent_match;
}

static IOService *pendingLegacyDisplay;
static IOService *activeLegacyDisplay;
static IOService *activeNub;

static bool validGopVideo(const PE_Video &video) {
    return video.v_baseAddr && video.v_width && video.v_height && video.v_depth == 32
        && !video.v_rotate && video.v_width <= 16384 && video.v_height <= 16384
        && video.v_rowBytes >= (uint64_t)video.v_width * 4
        && video.v_rowBytes <= UINT64_MAX / video.v_height;
}

extern "C" void native_legacy_display_probe(void) {
    unsigned enabled = 0;
    if (native_legacy_stage || !PE_parse_boot_argn("offline-legacy-register", &enabled, sizeof(enabled)) || enabled != 1) return;
    native_legacy_stage = 1;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) { native_legacy_stage = 2; return; }
    native_legacy_display_static_init();
    native_legacy_meta_status = OSMetaClass::postModLoad(handle);
    if (native_legacy_meta_status) { native_legacy_stage = 3; return; }
    PE_Video video = {};
    if (PE_current_console(&video) || !validGopVideo(video)) { native_legacy_stage = 4; return; }
    native_legacy_gop_base = video.v_baseAddr;
    native_legacy_gop_bytes = (uint64_t)video.v_rowBytes * video.v_height;
    native_legacy_gop_width = (uint32_t)video.v_width;
    native_legacy_gop_height = (uint32_t)video.v_height;
    IOService *display = native_legacy_display_allocate();
    if (!display) { native_legacy_stage = 5; return; }
    native_legacy_object = (uint64_t)(uintptr_t)display;
    native_legacy_object_size = display->getMetaClass()->getClassSize();
    native_legacy_parent_match = (display->metaCast("IOMobileFramebufferLegacy")
        && display->metaCast("IOMobileFramebuffer") && display->metaCast("IOService")) ? 1 : 0;
    native_legacy_init_result = display->init() ? 1 : 0;
    if (!native_legacy_init_result) { native_legacy_stage = 6; display->release(); return; }
    pendingLegacyDisplay = display;
    native_legacy_stage = 7;
}

extern "C" void native_legacy_display_late_probe(void) {
    native_keystore_probe();
    if (&native_cheeseburger_input_start) native_cheeseburger_input_start();
    if (!pendingLegacyDisplay) return;
    IOService *display = pendingLegacyDisplay;
    pendingLegacyDisplay = nullptr;
    native_legacy_stage = 8;
    (void)OSKextLoadKextWithIdentifier("com.apple.iokit.IOSurface");
    OSDictionary *matching = IOService::nameMatching("IOCoreSurfaceRoot");
    IOService *surface = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    const bool surfaceReady = surface != nullptr;
    OSSafeReleaseNULL(surface);
    OSSafeReleaseNULL(matching);
    if (!surfaceReady) { native_legacy_stage = 9; display->release(); return; }
    PE_Video video = {};
    if (PE_current_console(&video) || !validGopVideo(video)) {
        native_legacy_stage = 10;
        display->release();
        return;
    }
    native_legacy_gop_base = video.v_baseAddr;
    native_legacy_gop_bytes = (uint64_t)video.v_rowBytes * video.v_height;
    native_legacy_gop_width = (uint32_t)video.v_width;
    native_legacy_gop_height = (uint32_t)video.v_height;

    IOPlatformDevice *nub = new IOPlatformDevice;
    IOService *parent = IOService::getResourceService();
    IODeviceMemory *memory = IODeviceMemory::withRange(
        (IOPhysicalAddress)video.v_baseAddr, (IOByteCount)((uint64_t)video.v_rowBytes * video.v_height));
    OSArray *ranges = OSArray::withCapacity(1);
    IORegistryEntry *tree = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    const char type[] = "display-subsystem";
    OSData *typeData = OSData::withBytes(type, sizeof(type));
    unsigned pitch = 0;
    const bool havePitch = PE_parse_boot_argn("offline-legacy-dot-pitch", &pitch, sizeof(pitch)) && pitch != 0;
    bool nubAttached = false, nubStarted = false, treeAttached = false, attached = false, started = false;
    if (nub && parent && memory && ranges && tree && typeData && nub->init() && ranges->setObject(memory)) {
        nub->setDeviceMemory(ranges);
        nub->setName("NativeGOPFramebuffer");
        if (havePitch) {
            OSData *pitchData = OSData::withBytes(&pitch, sizeof(pitch));
            if (pitchData) { nub->setProperty("dot-pitch", pitchData); pitchData->release(); }
        }
        nubAttached = nub->attach(parent);
        if (nubAttached) nubStarted = nub->start(parent);
        if (nubStarted && nub->setProperty("device_type", typeData)) {
            nub->setName("gop-display", gIODTPlane);
            treeAttached = nub->attachToParent(tree, gIODTPlane);
        }
        SInt32 score = 0;
        native_legacy_probe_match = (treeAttached && display->probe(nub, &score) == display) ? 1 : 0;
        if (native_legacy_probe_match) attached = display->attach(nub);
        if (attached) {
            started = display->start(nub);
            native_legacy_start_result = started ? 1 : 0;
        }
    }
    if (started) {
        activeLegacyDisplay = display;
        activeNub = nub;
        /* Published only when offline-scaler-cpu=1.  The display remains
         * active even if the optional CPU accelerator cannot start. */
        (void)native_legacy_scaler_start(nub);
        native_legacy_stage = 11;
    } else {
        if (attached) display->detach(nub);
        if (treeAttached) nub->detachFromParent(tree, gIODTPlane);
        if (nubStarted) nub->stop(parent);
        if (nubAttached) nub->detach(parent);
        OSSafeReleaseNULL(nub);
        display->release();
        native_legacy_stage = 12;
    }
    OSSafeReleaseNULL(typeData);
    OSSafeReleaseNULL(tree);
    OSSafeReleaseNULL(ranges);
    OSSafeReleaseNULL(memory);
}
