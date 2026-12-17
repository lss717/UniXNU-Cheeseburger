// SPDX-License-Identifier: BSD-2-Clause-Patent
// OnePlus 5 board hooks for the owned AppleKeyStore state service.
//
// The iOS 16 userland MobileKeyBag registers event notifications by matching
// IOService "AppleKeyStore".  This board has no SEP, so publish the owned
// AppleKeyStoreState stand-in before launchd starts and expose the payload's
// /chosen/unique-chip-id for its software key wrapping.

#include <IOKit/IOService.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_keyevents_static_init(void) __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" IOService *native_keyevents_allocate(void);

extern "C" {
volatile uint32_t native_keyevents_stage;
volatile int native_keyevents_status = -1;
volatile uint64_t native_keyevents_service;
volatile uint32_t native_aks_opens;
volatile uint32_t native_aks_calls;
volatile uint32_t native_aks_refused_opens;

bool
native_aks_state_enabled(void)
{
    static int cached = -1;
    if (cached < 0) {
        unsigned int value = 0;
        if (PE_parse_boot_argn("sheng-aks-publish", &value, sizeof(value))) {
            cached = value != 0;
        } else if (PE_parse_boot_argn("offline-key-events", &value, sizeof(value))) {
            cached = value != 0;
        } else if (PE_parse_boot_argn("aks", &value, sizeof(value))) {
            cached = value != 0;
        } else {
            cached = 0;
        }
    }
    return cached == 1;
}

uint32_t
native_aks_lock_state(void)
{
    static int cached = -1;
    if (cached < 0) {
        unsigned int value = 0;
        if (!PE_parse_boot_argn("sheng-aks-sls", &value, sizeof(value)) &&
            !PE_parse_boot_argn("aks-sls", &value, sizeof(value))) {
            value = 0;
        }
        cached = value <= 7 ? (int)value : 0;
    }
    return (uint32_t)cached;
}

void
native_keyevents_open_refused(void)
{
    __atomic_fetch_add(&native_aks_refused_opens, 1U, __ATOMIC_RELAXED);
}

void
native_aks_opened(void)
{
    __atomic_fetch_add(&native_aks_opens, 1U, __ATOMIC_RELAXED);
}

void
native_aks_call(uint32_t selector, int32_t result)
{
    (void)selector;
    (void)result;
    __atomic_fetch_add(&native_aks_calls, 1U, __ATOMIC_RELAXED);
}

// Stable payload identity used by AppleKeyStoreState's software key wrapping.
size_t
native_aks_device_id(uint8_t *out, size_t capacity)
{
    if (!out || capacity < 8) {
        return 0;
    }
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *id = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
    size_t n = 0;
    if (id && id->getLength() >= 8 && id->getLength() <= capacity) {
        const uint8_t *bytes = static_cast<const uint8_t *>(id->getBytesNoCopy());
        bool nonzero = false;
        for (unsigned int i = 0; i < id->getLength(); ++i) {
            out[i] = bytes[i];
            nonzero |= bytes[i] != 0;
        }
        if (nonzero) {
            n = id->getLength();
        }
    }
    OSSafeReleaseNULL(chosen);
    return n;
}

static void
native_keyevents_probe(void)
{
    unsigned int original = 0;

    if (native_keyevents_stage) {
        return;
    }
    native_keyevents_stage = 1;
    PE_parse_boot_argn("offline-keystore", &original, sizeof(original));
    native_keyevents_status = kIOReturnNotPermitted;
    if (original) {
        return;
    }

    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (!chosen) {
        native_keyevents_status = kIOReturnNoDevice;
        return;
    }
    OSData *data = OSDynamicCast(OSData, chosen->getProperty("ephemeral-storage"));
    uint32_t ephemeral = 0;
    if (data && data->getLength() == sizeof(ephemeral)) {
        memcpy(&ephemeral, data->getBytesNoCopy(), sizeof(ephemeral));
    }
    OSSafeReleaseNULL(chosen);

    // A persistent Data volume still has no SEP: publish the owned state
    // service when the board enables the stand-in.  Ephemeral fixtures use it
    // unconditionally because there is no persistent key identity to protect.
    if ((ephemeral != 1 && !native_aks_state_enabled())) {
        return;
    }

    const OSSymbol *name = OSSymbol::withCString("AppleKeyStore");
    bool absent = name && !OSMetaClass::getMetaClassWithName(name);
    OSSafeReleaseNULL(name);
    if (!absent) {
        native_keyevents_status = kIOReturnSuccess;
        native_keyevents_stage = 3;
        return;
    }

    IOService *provider = IOService::getResourceService();
    if (!provider) {
        return;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        native_keyevents_status = kIOReturnError;
        return;
    }
    native_keyevents_static_init();
    native_keyevents_status = OSMetaClass::postModLoad(handle);
    if (native_keyevents_status) {
        return;
    }

    native_keyevents_stage = 2;
    IOService *service = native_keyevents_allocate();
    bool initialized = service && service->init();
    bool attached = initialized && service->attach(provider);
    bool started = attached && service->start(provider);
    if (!started) {
        if (attached) {
            service->detach(provider);
        }
        OSSafeReleaseNULL(service);
        native_keyevents_status = kIOReturnError;
        return;
    }
    native_keyevents_service = (uintptr_t)service;
    native_keyevents_status = kIOReturnSuccess;
    native_keyevents_stage = 3;
}

void
native_keystore_probe(void)
{
    native_keyevents_probe();
}
}  // extern "C"
