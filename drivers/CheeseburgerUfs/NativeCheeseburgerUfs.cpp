// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// MSM8998 UFS discovery and a bounded warm-link diagnostic write for OnePlus 5.
//
// Firmware leaves the UFS controller enabled. This driver first publishes the
// measured controller/PHY windows without MMIO. With cheeseburger-ufs-log=1 it
// adopts that live link using a private UTRL/UCD/DMA allocation, completes a
// NOP OUT, writes one 4 KiB diagnostic record into the reserved log page at the
// end of userdata_ios, and verifies it with READ(10). It never writes GPT,
// SHNGROOT, Android data, or any page outside that measured log page.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <kern/task.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include "CheeseburgerUfs.h"

extern "C" {
volatile uint32_t cheeseburger_ufs_probe_count = 0;
volatile uint32_t cheeseburger_ufs_controller_ready = 0;
volatile uint32_t cheeseburger_ufs_phy_ready = 0;
volatile uint32_t cheeseburger_ufs_failures = 0;
volatile uint32_t cheeseburger_ufs_transport_attempts = 0;
volatile uint32_t cheeseburger_ufs_link_ready = 0;
volatile uint32_t cheeseburger_ufs_nop_ready = 0;
volatile uint32_t cheeseburger_ufs_marker_write = 0;
volatile uint32_t cheeseburger_ufs_marker_readback = 0;
volatile uint32_t cheeseburger_ufs_transport_failure = 0;
volatile uint64_t cheeseburger_ufs_controller_base = 0;
volatile uint64_t cheeseburger_ufs_controller_bytes = 0;
volatile uint64_t cheeseburger_ufs_phy_base = 0;
volatile uint64_t cheeseburger_ufs_phy_bytes = 0;
volatile uint64_t cheeseburger_ufs_marker_lba = 0;
}

namespace {
enum class UfsNodeRole {
    Unknown,
    Controller,
    Phy,
};

constexpr uint32_t kUcdOffset = 0x1000;
constexpr uint32_t kResponseOffset = 0x200;
constexpr uint32_t kPrdtOffset = 0x400;
constexpr uint32_t kDataOffset = 0x2000;
constexpr uint32_t kDataBytes = 0x20000;
constexpr uint32_t kDmaBytes = kDataOffset + kDataBytes;

constexpr uint32_t kRegCapability = 0x00;
constexpr uint32_t kRegInterruptStatus = 0x20;
constexpr uint32_t kRegInterruptEnable = 0x24;
constexpr uint32_t kRegHostControllerStatus = 0x30;
constexpr uint32_t kRegHostControllerEnable = 0x34;
constexpr uint32_t kRegUtralBaseLow = 0x50;
constexpr uint32_t kRegUtralBaseHigh = 0x54;
constexpr uint32_t kRegUtralDoorbell = 0x58;
constexpr uint32_t kRegUtralRunStop = 0x60;
constexpr uint32_t kRegTaskDoorbell = 0x78;
constexpr uint32_t kFatalStatus = 0x71880;

// From the live 4 KiB GPT: userdata_ios occupies LBAs 16863040..29763578 and
// its final 8192 logical blocks are the existing SHLOG001 reservation. This
// diagnostic uses only the final block, leaving the GPT and SHNGROOT intact.
constexpr uint64_t kLogTailFirstLba = 29755387ULL;
constexpr uint32_t kLogTailBlocks = 8192;
constexpr uint64_t kMarkerLba = kLogTailFirstLba + kLogTailBlocks - 1;
constexpr uint32_t kLogicalBlockBytes = 4096;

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

uint32_t getBigEndian32(const uint8_t *bytes)
{
    return (static_cast<uint32_t>(bytes[0]) << 24) |
           (static_cast<uint32_t>(bytes[1]) << 16) |
           (static_cast<uint32_t>(bytes[2]) << 8) |
           static_cast<uint32_t>(bytes[3]);
}

void putBigEndian32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = static_cast<uint8_t>(value >> 24);
    bytes[1] = static_cast<uint8_t>(value >> 16);
    bytes[2] = static_cast<uint8_t>(value >> 8);
    bytes[3] = static_cast<uint8_t>(value);
}

void putLittleEndian32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = static_cast<uint8_t>(value);
    bytes[1] = static_cast<uint8_t>(value >> 8);
    bytes[2] = static_cast<uint8_t>(value >> 16);
    bytes[3] = static_cast<uint8_t>(value >> 24);
}

void putLittleEndian64(uint8_t *bytes, uint64_t value)
{
    putLittleEndian32(bytes, static_cast<uint32_t>(value));
    putLittleEndian32(bytes + 4, static_cast<uint32_t>(value >> 32));
}

bool validateScsiResponse(const uint8_t *response, uint32_t lun, uint8_t opcode,
                          uint32_t expectedBytes)
{
    if (response[0] != 0x21 || response[2] != lun || response[3] != 1 ||
        response[4] != 0 || response[6] != 0 || response[7] != 0 || response[8] != 0) {
        return false;
    }
    const uint32_t segment = (static_cast<uint32_t>(response[10]) << 8) | response[11];
    const uint32_t senseBytes = (static_cast<uint32_t>(response[32]) << 8) | response[33];
    if (segment > 512 - 32 || senseBytes > 18 ||
        (segment != 0 && segment < 2 + senseBytes) || (segment == 0 && senseBytes != 0)) {
        return false;
    }
    if (senseBytes != 0 || (response[1] & ~0x20U) != 0) {
        return false;
    }
    const uint32_t residual = getBigEndian32(response + 12);
    return residual == 0 && expectedBytes != 0;
}

void fillRead10(uint8_t cdb[16], uint64_t block, uint32_t count)
{
    bzero(cdb, 16);
    cdb[0] = 0x28;
    cdb[2] = static_cast<uint8_t>(block >> 24);
    cdb[3] = static_cast<uint8_t>(block >> 16);
    cdb[4] = static_cast<uint8_t>(block >> 8);
    cdb[5] = static_cast<uint8_t>(block);
    cdb[7] = static_cast<uint8_t>(count >> 8);
    cdb[8] = static_cast<uint8_t>(count);
}

void fillWrite10(uint8_t cdb[16], uint64_t block, uint32_t count)
{
    bzero(cdb, 16);
    cdb[0] = 0x2a;
    cdb[2] = static_cast<uint8_t>(block >> 24);
    cdb[3] = static_cast<uint8_t>(block >> 16);
    cdb[4] = static_cast<uint8_t>(block >> 8);
    cdb[5] = static_cast<uint8_t>(block);
    cdb[7] = static_cast<uint8_t>(count >> 8);
    cdb[8] = static_cast<uint8_t>(count);
    cdb[9] = 0x08; // FUA
}
}

class CheeseburgerUfs : public IOService {
    OSDeclareDefaultStructors(CheeseburgerUfs)
private:
    UfsNodeRole role_ = UfsNodeRole::Unknown;
    IOMemoryMap *mapping_ = nullptr;
    IOBufferMemoryDescriptor *dma_ = nullptr;
    IOLock *lock_ = nullptr;
    uint8_t *dmaBytes_ = nullptr;
    uint64_t dmaPhysical_ = 0;
    uintptr_t controller_ = 0;
    uint64_t base_ = 0;
    uint64_t bytes_ = 0;
    uint32_t oldRunStop_ = 0;
    uint32_t oldBaseLow_ = 0;
    uint32_t oldBaseHigh_ = 0;
    uint32_t oldInterruptEnable_ = 0;
    bool queueInstalled_ = false;

    uint32_t read32(uint32_t offset)
    {
        const uint32_t value = *reinterpret_cast<volatile uint32_t *>(controller_ + offset);
        __asm__ volatile("dmb oshld" ::: "memory");
        return value;
    }

    void write32(uint32_t offset, uint32_t value)
    {
        __asm__ volatile("dsb sy" ::: "memory");
        *reinterpret_cast<volatile uint32_t *>(controller_ + offset) = value;
        __asm__ volatile("dsb sy" ::: "memory");
    }

    static void syncDma(void *address, uint32_t length, bool invalidate)
    {
        __asm__ volatile("dsb sy" ::: "memory");
        for (uintptr_t at = reinterpret_cast<uintptr_t>(address);
             at < reinterpret_cast<uintptr_t>(address) + length; at += 64) {
            if (invalidate) {
                __asm__ volatile("dc ivac, %0" :: "r"(at) : "memory");
            } else {
                __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
            }
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }

    bool waitRegister(uint32_t offset, uint32_t mask, uint32_t expected)
    {
        for (unsigned attempt = 0; attempt < 1000; ++attempt) {
            if ((read32(offset) & mask) == expected) {
                return true;
            }
            IODelay(10);
        }
        return false;
    }

    bool submit(uint32_t direction, uint32_t transferBytes)
    {
        if (queueInstalled_ == false || (read32(kRegUtralDoorbell) & 1) != 0 ||
            (read32(kRegInterruptStatus) & kFatalStatus) != 0) {
            return false;
        }

        uint32_t *descriptor = reinterpret_cast<uint32_t *>(dmaBytes_);
        bzero(descriptor, 32);
        descriptor[0] = 0x10000000U | (direction << 25);
        descriptor[2] = 15;
        descriptor[4] = static_cast<uint32_t>(dmaPhysical_ + kUcdOffset);
        descriptor[5] = static_cast<uint32_t>((dmaPhysical_ + kUcdOffset) >> 32);
        descriptor[6] = (512U >> 2) | ((kResponseOffset >> 2) << 16);
        descriptor[7] = (transferBytes != 0 ? 1U : 0U) | ((kPrdtOffset >> 2) << 16);
        if (transferBytes != 0) {
            uint32_t *prdt = reinterpret_cast<uint32_t *>(dmaBytes_ + kUcdOffset + kPrdtOffset);
            prdt[0] = static_cast<uint32_t>(dmaPhysical_ + kDataOffset);
            prdt[1] = static_cast<uint32_t>((dmaPhysical_ + kDataOffset) >> 32);
            prdt[2] = 0;
            prdt[3] = transferBytes - 1;
        }

        syncDma(dmaBytes_, kDmaBytes, false);
        write32(kRegInterruptStatus, 1);
        write32(kRegUtralDoorbell, 1);

        for (unsigned attempt = 0; attempt < 50000; ++attempt) {
            const uint32_t status = read32(kRegInterruptStatus);
            if ((status & kFatalStatus) != 0) {
                return false;
            }
            if ((read32(kRegUtralDoorbell) & 1) == 0) {
                syncDma(dmaBytes_, 32, true);
                const uint32_t ocs = descriptor[2] & 0xffU;
                if (ocs != 15) {
                    return ocs == 0;
                }
            }
            IODelay(4);
        }
        return false;
    }

    bool issueRead(uint64_t block, void *destination)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x40;
        command[2] = 0;
        command[3] = 1;
        putLittleEndian32(command + 12, kLogicalBlockBytes);
        fillRead10(command + 16, block, 1);
        if (submit(2, kLogicalBlockBytes) == false) {
            return false;
        }
        if (validateScsiResponse(command + kResponseOffset, 0, 0x28, kLogicalBlockBytes) == false) {
            return false;
        }
        memcpy(destination, dmaBytes_ + kDataOffset, kLogicalBlockBytes);
        return true;
    }

    bool issueWrite(uint64_t block, const void *source)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        memcpy(dmaBytes_ + kDataOffset, source, kLogicalBlockBytes);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x20;
        command[2] = 0;
        command[3] = 1;
        putLittleEndian32(command + 12, kLogicalBlockBytes);
        fillWrite10(command + 16, block, 1);
        return submit(1, kLogicalBlockBytes) &&
               validateScsiResponse(command + kResponseOffset, 0, 0x2a, kLogicalBlockBytes);
    }

    void restoreQueue()
    {
        if (queueInstalled_ == false) {
            return;
        }
        write32(kRegUtralRunStop, 0);
        if (waitRegister(kRegUtralRunStop, 1, 0) && (read32(kRegUtralDoorbell) & 1) == 0) {
            write32(kRegUtralBaseLow, oldBaseLow_);
            write32(kRegUtralBaseHigh, oldBaseHigh_);
            write32(kRegUtralRunStop, oldRunStop_);
            write32(kRegInterruptEnable, oldInterruptEnable_);
        }
        queueInstalled_ = false;
    }

    bool startTransport()
    {
        if (mapping_ == nullptr || controller_ == 0) {
            return false;
        }
        __atomic_store_n(&cheeseburger_ufs_transport_attempts, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&cheeseburger_ufs_marker_lba, kMarkerLba, __ATOMIC_RELEASE);

        if ((read32(kRegHostControllerEnable) & 1) == 0 ||
            (read32(kRegInterruptStatus) & kFatalStatus) != 0 ||
            (read32(kRegUtralDoorbell) & 1) != 0 ||
            (read32(kRegTaskDoorbell) & 1) != 0) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 1, __ATOMIC_RELEASE);
            return false;
        }
        __atomic_store_n(&cheeseburger_ufs_link_ready, 1, __ATOMIC_RELEASE);

        dma_ = IOBufferMemoryDescriptor::inTaskWithOptions(
            kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous | kIOMemoryMapperNone,
            kDmaBytes, 4096);
        lock_ = IOLockAlloc();
        if (dma_ == nullptr || lock_ == nullptr) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 2, __ATOMIC_RELEASE);
            return false;
        }
        dmaBytes_ = static_cast<uint8_t *>(dma_->getBytesNoCopy());
        IOByteCount contiguous = 0;
        dmaPhysical_ = dma_->getPhysicalSegment(0, &contiguous, kIOMemoryMapperNone);
        if (dmaBytes_ == nullptr || dmaPhysical_ == 0 || (dmaPhysical_ & 0xfff) != 0 ||
            contiguous < kDmaBytes ||
            ((read32(kRegCapability) & (1U << 24)) == 0 && dmaPhysical_ + kDmaBytes > 0x100000000ULL)) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 3, __ATOMIC_RELEASE);
            return false;
        }
        bzero(dmaBytes_, kDmaBytes);
        syncDma(dmaBytes_, kDmaBytes, false);

        oldRunStop_ = read32(kRegUtralRunStop);
        oldBaseLow_ = read32(kRegUtralBaseLow);
        oldBaseHigh_ = read32(kRegUtralBaseHigh);
        oldInterruptEnable_ = read32(kRegInterruptEnable);
        write32(kRegUtralRunStop, 0);
        if (waitRegister(kRegUtralRunStop, 1, 0) == false || (read32(kRegUtralDoorbell) & 1) != 0) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 4, __ATOMIC_RELEASE);
            return false;
        }
        write32(kRegInterruptEnable, 0);
        write32(kRegUtralBaseLow, static_cast<uint32_t>(dmaPhysical_));
        write32(kRegUtralBaseHigh, static_cast<uint32_t>(dmaPhysical_ >> 32));
        queueInstalled_ = true;
        write32(kRegUtralRunStop, 1);
        if (waitRegister(kRegUtralRunStop, 1, 1) == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 5, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }

        bzero(dmaBytes_ + kUcdOffset, kDataOffset - kUcdOffset);
        dmaBytes_[kUcdOffset + 3] = 1;
        if (submit(0, 0) == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 6, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }
        const uint8_t *nop = dmaBytes_ + kUcdOffset + kResponseOffset;
        if (nop[0] != 0x20 || nop[3] != 1) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 7, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }
        __atomic_store_n(&cheeseburger_ufs_nop_ready, 1, __ATOMIC_RELEASE);

        uint8_t record[kLogicalBlockBytes];
        bzero(record, sizeof(record));
        memcpy(record, "CBUFSLOG", 8);
        putLittleEndian32(record + 8, 1);
        putLittleEndian32(record + 12, 2);
        putLittleEndian64(record + 16, 0x89ad155ULL);
        putLittleEndian64(record + 24, kMarkerLba);
        putLittleEndian32(record + 32, kLogicalBlockBytes);

        IOLockLock(lock_);
        const bool wrote = issueWrite(kMarkerLba, record);
        __atomic_store_n(&cheeseburger_ufs_marker_write, wrote ? 1U : 0U, __ATOMIC_RELEASE);
        uint8_t readback[kLogicalBlockBytes];
        const bool verified = wrote && issueRead(kMarkerLba, readback) &&
                              memcmp(readback, record, sizeof(record)) == 0;
        __atomic_store_n(&cheeseburger_ufs_marker_readback, verified ? 1U : 0U, __ATOMIC_RELEASE);
        IOLockUnlock(lock_);

        if (verified == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 8, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }
        setNumberProperty(this, "ufs-marker-lba", kMarkerLba);
        setProperty("ufs-marker-verified", true);
        IOLog("CheeseburgerUfs: diagnostic marker write/readback verified at LBA %llu\n",
              static_cast<unsigned long long>(kMarkerLba));
        return true;
    }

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
    if (mapping_ == nullptr || mapping_->getVirtualAddress() == 0) {
        IOLog("CheeseburgerUfs: %s window did not map\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy");
        ++cheeseburger_ufs_failures;
        IOService::stop(provider);
        return false;
    }

    setNumberProperty(this, "ufs-window-base", base_);
    setNumberProperty(this, "ufs-window-bytes", bytes_);

    if (role_ == UfsNodeRole::Controller) {
        cheeseburger_ufs_controller_base = base_;
        cheeseburger_ufs_controller_bytes = bytes_;
        controller_ = mapping_->getVirtualAddress();
        __atomic_store_n(&cheeseburger_ufs_controller_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "controller");

        uint32_t logProbe = 0;
        if (PE_parse_boot_argn("cheeseburger-ufs-log", &logProbe, sizeof(logProbe)) && logProbe == 1) {
            setProperty("ufs-log-requested", true);
            (void)startTransport();
        } else {
            setProperty("ufs-no-register-access", true);
        }
    } else {
        cheeseburger_ufs_phy_base = base_;
        cheeseburger_ufs_phy_bytes = bytes_;
        __atomic_store_n(&cheeseburger_ufs_phy_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "phy");
        setProperty("ufs-no-register-access", true);
    }

    registerService();
    return true;
}

void CheeseburgerUfs::stop(IOService *provider)
{
    restoreQueue();
    if (dma_ != nullptr) {
        dma_->release();
        dma_ = nullptr;
    }
    dmaBytes_ = nullptr;
    dmaPhysical_ = 0;
    controller_ = 0;
    if (lock_ != nullptr) {
        IOLockFree(lock_);
        lock_ = nullptr;
    }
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
    if (dma_ != nullptr) {
        dma_->release();
        dma_ = nullptr;
    }
    if (mapping_ != nullptr) {
        mapping_->release();
        mapping_ = nullptr;
    }
    if (lock_ != nullptr) {
        IOLockFree(lock_);
        lock_ = nullptr;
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
