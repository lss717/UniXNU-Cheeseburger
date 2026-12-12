// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Minimal MSM8998 UFS platform discovery for OnePlus 5.
//
// This service binds to the real qcom,msm8998-ufshc and
// qcom,msm8998-qmp-ufs-phy platform nodes, maps their declared register
// windows, and publishes their addresses. It deliberately performs no MMIO
// reads or writes, allocates no command/DMA memory, and does not publish an
// IOBlockStorageDevice. Storage readiness must be established by a later
// transport implementation and measured independently.

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <string.h>
#include "CheeseburgerUfs.h"

extern "C" {
volatile uint32_t cheeseburger_ufs_probe_count = 0;
volatile uint32_t cheeseburger_ufs_controller_ready = 0;
volatile uint32_t cheeseburger_ufs_phy_ready = 0;
volatile uint32_t cheeseburger_ufs_failures = 0;
volatile uint64_t cheeseburger_ufs_controller_base = 0;
volatile uint64_t cheeseburger_ufs_controller_bytes = 0;
volatile uint64_t cheeseburger_ufs_phy_base = 0;
volatile uint64_t cheeseburger_ufs_phy_bytes = 0;
}

namespace {
enum class UfsNodeRole {
    Unknown,
    Controller,
    Phy,
};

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

UfsNodeRole nodeRole(IOService *provider)
{
    if (compatibleContains(provider, "qcom,msm8998-ufshc")) {
        return UfsNodeRole::Controller;
    }
    if (compatibleContains(provider, "qcom,msm8998-qmp-ufs-phy")) {
        return UfsNodeRole::Phy;
    }
    return UfsNodeRole::Unknown;
}

bool setNumberProperty(IOService *service, const char *key, uint64_t value)
{
    OSNumber *number = OSNumber::withNumber(value, 64);
    if (number == nullptr) {
        return false;
    }
    const bool result = service->setProperty(key, number);
    number->release();
    return result;
}
}

class CheeseburgerUfs : public IOService {
    OSDeclareDefaultStructors(CheeseburgerUfs)
private:
    UfsNodeRole role_ = UfsNodeRole::Unknown;
    IOMemoryMap *mapping_ = nullptr;
    uint64_t base_ = 0;
    uint64_t bytes_ = 0;

public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
};

OSDefineMetaClassAndStructors(CheeseburgerUfs, IOService)

IOService *CheeseburgerUfs::probe(IOService *provider, SInt32 *score)
{
    const UfsNodeRole role = nodeRole(provider);
    if (role == UfsNodeRole::Unknown) {
        return nullptr;
    }
    if (score != nullptr) {
        *score = 2000;
    }
    __atomic_fetch_add(&cheeseburger_ufs_probe_count, 1, __ATOMIC_RELAXED);
    return this;
}

bool CheeseburgerUfs::start(IOService *provider)
{
    if (!IOService::start(provider)) {
        return false;
    }

    role_ = nodeRole(provider);
    if (role_ == UfsNodeRole::Unknown) {
        ++cheeseburger_ufs_failures;
        IOService::stop(provider);
        return false;
    }

    // IOPlatformDevice resolves the node's reg through its DT parent. Reading
    // this resource does not touch the controller; it only proves the platform
    // node declared a usable physical window.
    IODeviceMemory *memory = getDeviceMemoryWithIndex(0);
    if (memory == nullptr || memory->getLength() == 0) {
        IOLog("CheeseburgerUfs: %s has no usable reg window\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy");
        ++cheeseburger_ufs_failures;
        IOService::stop(provider);
        return false;
    }

    base_ = memory->getPhysicalAddress();
    bytes_ = memory->getLength();
    if ((base_ & 0xfff) != 0 || bytes_ < 0x100) {
        IOLog("CheeseburgerUfs: %s window 0x%llx/0x%llx is not usable\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy",
              static_cast<unsigned long long>(base_),
              static_cast<unsigned long long>(bytes_));
        ++cheeseburger_ufs_failures;
        IOService::stop(provider);
        return false;
    }

    mapping_ = memory->map(kIOMapInhibitCache);
    if (mapping_ == nullptr || mapping_->getVirtualAddress() == nullptr) {
        IOLog("CheeseburgerUfs: %s window did not map\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy");
        ++cheeseburger_ufs_failures;
        IOService::stop(provider);
        return false;
    }

    setNumberProperty(this, "ufs-window-base", base_);
    setNumberProperty(this, "ufs-window-bytes", bytes_);
    setProperty("ufs-no-register-access", true);

    if (role_ == UfsNodeRole::Controller) {
        cheeseburger_ufs_controller_base = base_;
        cheeseburger_ufs_controller_bytes = bytes_;
        __atomic_store_n(&cheeseburger_ufs_controller_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "controller");
        IOLog("CheeseburgerUfs: controller mapped at 0x%llx/0x%llx; no register access\n",
              static_cast<unsigned long long>(base_),
              static_cast<unsigned long long>(bytes_));
    } else {
        cheeseburger_ufs_phy_base = base_;
        cheeseburger_ufs_phy_bytes = bytes_;
        __atomic_store_n(&cheeseburger_ufs_phy_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "phy");
        IOLog("CheeseburgerUfs: phy mapped at 0x%llx/0x%llx; no register access\n",
              static_cast<unsigned long long>(base_),
              static_cast<unsigned long long>(bytes_));
    }

    registerService();
    return true;
}

void CheeseburgerUfs::stop(IOService *provider)
{
    if (role_ == UfsNodeRole::Controller) {
        __atomic_store_n(&cheeseburger_ufs_controller_ready, 0, __ATOMIC_RELEASE);
        cheeseburger_ufs_controller_base = 0;
        cheeseburger_ufs_controller_bytes = 0;
    } else if (role_ == UfsNodeRole::Phy) {
        __atomic_store_n(&cheeseburger_ufs_phy_ready, 0, __ATOMIC_RELEASE);
        cheeseburger_ufs_phy_base = 0;
        cheeseburger_ufs_phy_bytes = 0;
    }
    if (mapping_ != nullptr) {
        mapping_->release();
        mapping_ = nullptr;
    }
    role_ = UfsNodeRole::Unknown;
    base_ = 0;
    bytes_ = 0;
    IOService::stop(provider);
}

void CheeseburgerUfs::free()
{
    if (mapping_ != nullptr) {
        mapping_->release();
        mapping_ = nullptr;
    }
    IOService::free();
}

extern "C" bool cheeseburger_ufs_controller_window(CheeseburgerUfsWindow *window)
{
    if (window == nullptr || !__atomic_load_n(&cheeseburger_ufs_controller_ready, __ATOMIC_ACQUIRE)) {
        return false;
    }
    window->base = cheeseburger_ufs_controller_base;
    window->bytes = cheeseburger_ufs_controller_bytes;
    return true;
}

extern "C" bool cheeseburger_ufs_phy_window(CheeseburgerUfsWindow *window)
{
    if (window == nullptr || !__atomic_load_n(&cheeseburger_ufs_phy_ready, __ATOMIC_ACQUIRE)) {
        return false;
    }
    window->base = cheeseburger_ufs_phy_base;
    window->bytes = cheeseburger_ufs_phy_bytes;
    return true;
}
