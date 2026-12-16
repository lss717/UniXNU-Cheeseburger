// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// MSM8998 UFS discovery, read-only block publication and bounded challenge/response.
//
// Firmware leaves the UFS controller enabled. This driver first publishes the
// measured controller/PHY windows without MMIO. With
// cufs=<32 hex> it adopts the live link using a private UTRL/UCD/DMA allocation,
// completes a NOP OUT, reads
// and validates an exact challenge in the reserved diagnostic block, and only
// then writes a response carrying the build identity and the early topology
// stage. It verifies the response with READ(10). No other page is written.
// With cufsroot=1 it verifies READ CAPACITY(10) and publishes the whole LUN 0
// as a read-only IOBlockStorageDevice for IOStorageFamily and APFS discovery.

#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <kern/clock.h>
#include <kern/misc_protos.h>
#include <kern/sched_prim.h>
#include <kern/task.h>
#include <mach/mach_time.h>
#include <machine/machine_routines.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/crypto/sha2.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/msgbuf.h>
#include <sys/param.h>
#include <sys/types.h>
#include "CheeseburgerUfs.h"
#include "CheeseburgerUfsProtocol.h"
#include "../../kits/UniXNULog/UniXNULogFormat.h"
#include "../../kits/UniXNULog/UniXNULogPolicy.h"
#include "../../kits/UniXNULog/UniXNULogRuntime.h"

#ifndef CHEESEBURGER_UFS_BUILD_ID
#define CHEESEBURGER_UFS_BUILD_ID "unqualified"
#endif

extern "C" {
volatile uint32_t cheeseburger_ufs_owner_volume_scan_attempts = 0;
volatile uint32_t cheeseburger_ufs_owner_volume_media_seen = 0;
volatile uint32_t cheeseburger_ufs_owner_volume_uuid_matches = 0;
volatile uint32_t cheeseburger_ufs_owner_volume_window_matches = 0;
volatile uint32_t cheeseburger_ufs_owner_volume_device_matches = 0;
extern kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
    extern uint64_t early_random(void);
    extern bool ml_static_mfree_prepare(vm_offset_t, vm_size_t);
extern void thread_deallocate(thread_t);
extern thread_t current_thread(void);
extern kern_return_t thread_terminate(thread_t);
volatile uint32_t cheeseburger_ufs_probe_count = 0;
volatile uint32_t cheeseburger_ufs_controller_ready = 0;
volatile uint32_t cheeseburger_ufs_phy_ready = 0;
volatile uint32_t cheeseburger_ufs_failures = 0;
volatile uint32_t cheeseburger_ufs_transport_attempts = 0;
volatile uint32_t cheeseburger_ufs_link_ready = 0;
volatile uint32_t cheeseburger_ufs_nop_ready = 0;
volatile uint32_t cheeseburger_ufs_marker_write = 0;
volatile uint32_t cheeseburger_ufs_marker_readback = 0;
volatile uint32_t cheeseburger_ufs_challenge_valid = 0;
volatile uint32_t cheeseburger_ufs_response_stage = 0;
volatile uint32_t cheeseburger_ufs_transport_failure = 0;
volatile uint64_t cheeseburger_ufs_controller_base = 0;
volatile uint64_t cheeseburger_ufs_controller_bytes = 0;
volatile uint64_t cheeseburger_ufs_phy_base = 0;
volatile uint64_t cheeseburger_ufs_phy_bytes = 0;
volatile uint64_t cheeseburger_ufs_marker_lba = 0;
volatile uint64_t cheeseburger_ufs_media_requests = 0;
volatile uint64_t cheeseburger_ufs_media_blocks = 0;
volatile uint64_t cheeseburger_ufs_media_failures = 0;
volatile uint64_t cheeseburger_ufs_media_last_block = 0;
volatile uint64_t cheeseburger_ufs_media_last_blocks = 0;
volatile uint32_t cheeseburger_ufs_media_last_error = 0;
volatile uint32_t cheeseburger_ufs_shngroot_valid = 0;
volatile uint32_t cheeseburger_ufs_shngroot_windows = 0;
volatile uint32_t cheeseburger_ufs_shngroot_published = 0;
volatile uint64_t cheeseburger_ufs_window_requests = 0;
volatile uint64_t cheeseburger_ufs_window_sectors = 0;
volatile uint64_t cheeseburger_ufs_window_failures = 0;
extern volatile uint32_t cheeseburger_topology_return_stage;
extern size_t unixnu_msgbuf_snapshot(char *out, size_t capacity, uint64_t cursor,
    uint32_t *snapshot_flags, uint64_t *next_cursor, uint64_t *dropped_bytes);
}

namespace {
enum class UfsNodeRole {
    Unknown,
    Controller,
    Phy,
};

namespace ufs = cheeseburger_ufs_protocol;

constexpr char kBuildId[] = CHEESEBURGER_UFS_BUILD_ID;
bool gAllowUnverifiedRoot = false;

constexpr uint32_t kUcdOffset = 0x1000;
constexpr uint32_t kResponseOffset = 0x200;
constexpr uint32_t kPrdtOffset = 0x400;
constexpr uint32_t kDataOffset = 0x2000;
constexpr uint32_t kDataBytes = 0x20000;
constexpr uint32_t kDmaBytes = kDataOffset + kDataBytes;

constexpr uint32_t kRegCapability = 0x00;
constexpr uint32_t kRegInterruptStatus = 0x20;
constexpr uint32_t kRegInterruptEnable = 0x24;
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
constexpr uint64_t kMarkerLba = ufs::kTargetMarkerLba;
constexpr uint32_t kLogicalBlockBytes = ufs::kTargetBlockBytes;
constexpr uint32_t kMaxReadBlocks = kDataBytes / kLogicalBlockBytes;
constexpr uint32_t kRootWindowSectorBytes = ufs::kShngrootWindowBlockBytes;
constexpr uint32_t kRootWindowTransferSectors = 128;
constexpr uint32_t kMsgSnapshotFull = 1u << 0;
constexpr uint32_t kMsgSnapshotGap = 1u << 1;
constexpr uint32_t kLogMetadataBlocks = UNIXNU_LOG_METADATA_BLOCKS;
constexpr uint32_t kLogSlotBlocks = UNIXNU_LOG_SLOT_BLOCKS;
constexpr uint32_t kLogSlotBytes = UNIXNU_LOG_SLOT_BYTES;
constexpr uint64_t kPartitionFirstLba = ufs::kTargetPartitionFirstLba;
constexpr uint64_t kPartitionLastLba = ufs::kTargetPartitionLastLba;
constexpr uint64_t kPartitionBlocks = kPartitionLastLba - kPartitionFirstLba + 1;
static_assert(kMaxReadBlocks == 32, "read-only block transfer chunk changed");
static_assert(kLogSlotBytes == kDataBytes, "log slot must fit the UFS DMA payload buffer");
static_assert(kRootWindowSectorBytes == 512, "SHNGROOT window sector size changed");
static_assert(ufs::kTargetControllerBase == 0x1da4000ULL, "UFS controller base changed");
static_assert(ufs::kTargetControllerBytes == 0x2500ULL, "UFS controller window changed");
static_assert(ufs::kTargetLun == 0, "SCSI challenge transport expects LUN 0");

struct UniXNULogAdtConfig {
    uint32_t debug = 0;
    uint32_t sinks = 0;
    uint32_t interval_ms = 60000;
    uint32_t usb_attach_delay_ms = 60000;
    uint32_t usb_stable_ms = 2000;
    uint32_t usb_stall_ms = 1500;
    uint32_t usb_min_completions = 8;
    uint32_t panic_flush = 1;
    uint32_t stop_disk_after_desktop = 1;
    uint64_t ring_bytes = 32ULL << 20;
};

volatile uint32_t gLogDebug = 0;
volatile uint32_t gLogDiskReady = 0;
volatile uint32_t gLogDiskWrote = 0;
volatile uint32_t gLogDiskPaused = 0;
volatile uint32_t gLogDiskFault = 0;
volatile uint32_t gLogUsbConfigured = 0;
volatile uint32_t gLogUsbHostOpen = 0;
volatile uint32_t gLogUsbFault = 0;
volatile uint32_t gLogDesktopFirstFrame = 0;
volatile uint32_t gLogDesktopWithoutUsbStop = 0;
volatile uint32_t gLogUsbFrames = 0;
volatile uint64_t gLogUsbSession = 0;
volatile uint64_t gLogUsbCompletions = 0;
volatile uint64_t gLogUsbLastCompletionMs = 0;
volatile uint64_t gLogPolicyStableMs = BOOT_LOG_USB_STABLE_MS;
volatile uint64_t gLogPolicyStallMs = BOOT_LOG_USB_STALL_MS;
volatile uint64_t gLogPolicyMinCompletions = BOOT_LOG_USB_MIN_COMPLETIONS;
volatile uint64_t gLogDiskWrites = 0;
volatile uint64_t gLogDiskFailures = 0;
volatile uint32_t gLogStopAfterDesktopPolicy = 0;
volatile uint32_t gLogPanicFlushPolicy = 1;

bool readAdtU32(DTEntry entry, const char *name, uint32_t *value)
{
    const void *bytes = nullptr;
    unsigned int size = 0;
    if (value == nullptr || SecureDTGetProperty(entry, name, &bytes, &size) != kSuccess ||
        bytes == nullptr || size < sizeof(uint32_t)) {
        return false;
    }
    *value = unixnu_get_le32(static_cast<const uint8_t *>(bytes));
    return true;
}

bool readAdtU64(DTEntry entry, const char *name, uint64_t *value)
{
    const void *bytes = nullptr;
    unsigned int size = 0;
    if (value == nullptr || SecureDTGetProperty(entry, name, &bytes, &size) != kSuccess ||
        bytes == nullptr || size < sizeof(uint64_t)) {
        return false;
    }
    *value = unixnu_get_le64(static_cast<const uint8_t *>(bytes));
    return true;
}

UniXNULogAdtConfig readLoggingAdt()
{
    UniXNULogAdtConfig config;
    DTEntry entry = nullptr;
    if (SecureDTLookupEntry(nullptr, "/chosen/unixnu-log", &entry) != kSuccess || entry == nullptr) {
        config.debug = 0;
        return config;
    }
    if (!readAdtU32(entry, "debug", &config.debug) || config.debug == 0) {
        config.debug = 0;
        return config;
    }
    (void)readAdtU32(entry, "sinks", &config.sinks);
    (void)readAdtU32(entry, "interval-ms", &config.interval_ms);
    (void)readAdtU32(entry, "usb-attach-delay-ms", &config.usb_attach_delay_ms);
    (void)readAdtU32(entry, "usb-stable-ms", &config.usb_stable_ms);
    (void)readAdtU32(entry, "usb-stall-ms", &config.usb_stall_ms);
    (void)readAdtU32(entry, "usb-min-completions", &config.usb_min_completions);
    (void)readAdtU32(entry, "panic-flush", &config.panic_flush);
    (void)readAdtU32(entry, "stop-disk-after-desktop", &config.stop_disk_after_desktop);
    (void)readAdtU64(entry, "ring-bytes", &config.ring_bytes);
    if (config.interval_ms == 0) config.interval_ms = 60000;
    if (config.usb_stable_ms == 0) config.usb_stable_ms = 2000;
    if (config.usb_stall_ms == 0) config.usb_stall_ms = 1500;
    if (config.usb_min_completions == 0) config.usb_min_completions = 8;
    return config;
}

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

void fillReadCapacity10(uint8_t cdb[16])
{
    bzero(cdb, 16);
    cdb[0] = 0x25;
}

uint64_t fnv1a64(const uint8_t *bytes, size_t length)
{
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < length; ++i) {
        hash ^= bytes[i];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

unsigned matchingServiceCount(OSDictionary *matching)
{
    if (matching == nullptr) {
        return 0;
    }
    OSIterator *iterator = IOService::getMatchingServices(matching);
    matching->release();
    if (iterator == nullptr) {
        return 0;
    }
    unsigned count = 0;
    while (iterator->getNextObject() != nullptr) {
        ++count;
    }
    iterator->release();
    return count;
}

unsigned classServiceCount(const char *className)
{
    return matchingServiceCount(IOService::serviceMatching(className));
}

unsigned rootUuidMediaCount()
{
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSDictionary *properties = OSDictionary::withCapacity(1);
    OSString *uuid = OSString::withCString("6994ADCC-C7A6-4730-83E4-2A0685CE0D79");
    if (matching == nullptr || properties == nullptr || uuid == nullptr) {
        if (uuid != nullptr) uuid->release();
        if (properties != nullptr) properties->release();
        if (matching != nullptr) matching->release();
        return 0;
    }
    const bool ready = properties->setObject("UUID", uuid) &&
                       matching->setObject("IOPropertyMatch", properties);
    uuid->release();
    properties->release();
    if (!ready) {
        matching->release();
        return 0;
    }
    return matchingServiceCount(matching);
}

void rootMediaDiagnosticThread(void *argument, wait_result_t)
{
    (void)argument;
    unsigned delaySeconds = 0;
    if (!PE_parse_boot_argn("cufsroot", &delaySeconds, sizeof(delaySeconds)) ||
        delaySeconds < 2) {
        thread_terminate(current_thread());
    }
    if (delaySeconds > 300) {
        delaySeconds = 300;
    }
    IOSleep(delaySeconds * 1000);
    const unsigned drivers = classServiceCount("IOBlockStorageDriver");
    const unsigned media = classServiceCount("IOMedia");
    const unsigned apfsScheme = classServiceCount("AppleAPFSContainerScheme");
    const unsigned apfsContainer = classServiceCount("AppleAPFSContainer");
    const unsigned apfsVolume = classServiceCount("AppleAPFSVolume");
    const unsigned root = rootUuidMediaCount();
    panic("CUFSDIAG rq=%llu blks=%llu fail=%llu last=%llx n=%llu err=%x drv=%u media=%u apfs=%u/%u/%u root=%u shng=%u/%u",
          static_cast<unsigned long long>(__atomic_load_n(&cheeseburger_ufs_media_requests, __ATOMIC_ACQUIRE)),
          static_cast<unsigned long long>(__atomic_load_n(&cheeseburger_ufs_media_blocks, __ATOMIC_ACQUIRE)),
          static_cast<unsigned long long>(__atomic_load_n(&cheeseburger_ufs_media_failures, __ATOMIC_ACQUIRE)),
          static_cast<unsigned long long>(__atomic_load_n(&cheeseburger_ufs_media_last_block, __ATOMIC_ACQUIRE)),
          static_cast<unsigned long long>(__atomic_load_n(&cheeseburger_ufs_media_last_blocks, __ATOMIC_ACQUIRE)),
          static_cast<unsigned>(__atomic_load_n(&cheeseburger_ufs_media_last_error, __ATOMIC_ACQUIRE)),
          drivers, media, apfsScheme, apfsContainer, apfsVolume, root,
          static_cast<unsigned>(__atomic_load_n(&cheeseburger_ufs_shngroot_windows, __ATOMIC_ACQUIRE)),
          static_cast<unsigned>(__atomic_load_n(&cheeseburger_ufs_shngroot_published, __ATOMIC_ACQUIRE)));
    thread_terminate(current_thread());
}
}

bool cstring_equals(const char *left, const char *right)
{
    if (left == nullptr || right == nullptr) {
        return false;
    }
    while (*left != '\0' && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

void copy_cstring(char *destination, size_t bytes, const char *source)
{
    if (destination == nullptr || bytes == 0) {
        return;
    }
    size_t length = 0;
    if (source != nullptr) {
        while (length + 1 < bytes && source[length] != '\0') {
            destination[length] = source[length];
            ++length;
        }
    }
    destination[length] = '\0';
}

class CheeseburgerUfs;
static CheeseburgerUfs *gLogOwner = nullptr;

class CheeseburgerUfs : public IOBlockStorageDevice {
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
    bool challengeEnabled_ = false;
    bool readOnlyDiag_ = false;
    bool rootStorageEnabled_ = false;
    uint32_t rootDiagnosticSeconds_ = 0;
    bool online_ = false;
    uint64_t capacityBlocks_ = 0;
    uint32_t blockBytes_ = 0;
    char challengeNonce_[65] = {};
    ufs::ShngrootManifest shngroot_{};
    bool loggingEnabled_ = false;
    bool logThreadStarted_ = false;
    bool logDesktopStop_ = false;
    bool logStateInitialized_ = false;
    uint32_t logSinks_ = 0;
    uint32_t logRingBlocks_ = 0;
    uint32_t logSlotCount_ = 0;
    uint64_t logWindowFirstLba_ = 0;
    uint64_t logIntervalMs_ = 60000;
    uint64_t logBootId_ = 0;
    uint64_t logNextSequence_ = 1;
    uint32_t logNextSlot_ = 0;
    uint64_t logWriteSequence_ = 0;
    uint64_t logCursor_ = 0;
    BootLogSinkPolicy logPolicy_{};
    uint8_t *logSlot_ = nullptr;
    uint8_t *logMeta_ = nullptr;
    IOLock *logStateLock_ = nullptr;
    volatile uint32_t logStop_ = 0;

    bool readShngrootManifest();
    void publishRootWindows();
    static void publishRootWindowsThread(void *argument, wait_result_t);
    void configureLogging();
    bool allocateLogBuffers();
    bool initializeLogState();
    bool writeLogWindowBlocks(uint64_t block, uint32_t count, const void *source,
                              bool nonblocking);
    void writeLogSnapshot(bool panic, bool nonblocking);
    void logWorkerLoop();
    static void logWorkerThread(void *argument, wait_result_t);
    void panicLogFlush();
    friend void unixnu_log_panic_flush(void);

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
        descriptor[0] = 0x11000000U | (direction << 25); // UFS storage, interrupt on completion, direction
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

    bool issueReadBlocks(uint64_t block, uint32_t count, uint32_t lun)
    {
        if (count == 0 || count > kMaxReadBlocks || block > 0xffffffffULL ||
            block + count - 1 > 0xffffffffULL) {
            return false;
        }
        const uint32_t transferBytes = count * kLogicalBlockBytes;
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x40;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        putBigEndian32(command + 12, transferBytes);
        fillRead10(command + 16, block, count);
        if (submit(2, transferBytes) == false) {
            return false;
        }
        return validateScsiResponse(command + kResponseOffset, lun, 0x28, transferBytes);
    }

    bool issueRead(uint64_t block, void *destination, uint32_t lun)
    {
        if (!issueReadBlocks(block, 1, lun)) {
            return false;
        }
        memcpy(destination, dmaBytes_ + kDataOffset, kLogicalBlockBytes);
        return true;
    }

    bool issueWrite(uint64_t block, const void *source, uint32_t lun)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        memcpy(dmaBytes_ + kDataOffset, source, kLogicalBlockBytes);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x20;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        putBigEndian32(command + 12, kLogicalBlockBytes);
        fillWrite10(command + 16, block, 1);
        return submit(1, kLogicalBlockBytes) &&
               validateScsiResponse(command + kResponseOffset, 0, 0x2a, kLogicalBlockBytes);
    }

    bool issueWriteBlocksFromDma(uint64_t block, uint32_t count, uint32_t lun)
    {
        if (count == 0 || count > kMaxReadBlocks || block > 0xffffffffULL ||
            block + count - 1 > 0xffffffffULL) {
            return false;
        }
        const uint32_t transferBytes = count * kLogicalBlockBytes;
        bzero(dmaBytes_ + kUcdOffset, kDataOffset - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x20;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        putBigEndian32(command + 12, transferBytes);
        fillWrite10(command + 16, block, count);
        return submit(1, transferBytes) &&
               validateScsiResponse(command + kResponseOffset, lun, 0x2a, transferBytes);
    }

    bool issueReadCapacity(uint64_t *lastLba, uint32_t *blockBytes)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x40;
        command[2] = static_cast<uint8_t>(ufs::kTargetLun);
        command[3] = 1;
        putBigEndian32(command + 12, 8);
        fillReadCapacity10(command + 16);
        if (submit(2, 8) == false) {
            return false;
        }
        if (validateScsiResponse(command + kResponseOffset, 0, 0x25, 8) == false) {
            return false;
        }
        const uint8_t *data = dmaBytes_ + kDataOffset;
        *lastLba = getBigEndian32(data);
        *blockBytes = getBigEndian32(data + 4);
        return true;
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

    bool bringUpTransport()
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
        return true;
    }

    bool startTransport()
    {
        if (!bringUpTransport()) {
            return false;
        }

        uint8_t challenge[kLogicalBlockBytes];
        uint8_t response[kLogicalBlockBytes];
        uint8_t readback[kLogicalBlockBytes];

        IOLockLock(lock_);
        if (issueRead(kMarkerLba, challenge, ufs::kTargetLun) == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 9, __ATOMIC_RELEASE);
            IOLockUnlock(lock_);
            restoreQueue();
            return false;
        }
        if (ufs::challenge_valid(challenge, challengeNonce_, base_, bytes_) == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 10, __ATOMIC_RELEASE);
            IOLockUnlock(lock_);
            setProperty("ufs-challenge-rejected", true);
            setNumberProperty(this, "ufs-challenge-checksum", ufs::get_le32(challenge + ufs::kChecksumOffset));
            restoreQueue();
            return false;
        }
        __atomic_store_n(&cheeseburger_ufs_challenge_valid, 1, __ATOMIC_RELEASE);
        const uint32_t stage = __atomic_load_n(&cheeseburger_topology_return_stage, __ATOMIC_ACQUIRE);
        if (ufs::build_response(response, challenge, kBuildId, stage) == false ||
            issueWrite(kMarkerLba, response, ufs::kTargetLun) == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 11, __ATOMIC_RELEASE);
            IOLockUnlock(lock_);
            restoreQueue();
            return false;
        }
        __atomic_store_n(&cheeseburger_ufs_marker_write, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&cheeseburger_ufs_response_stage, stage, __ATOMIC_RELEASE);
        const bool verified = issueRead(kMarkerLba, readback, ufs::kTargetLun) &&
            memcmp(readback, response, sizeof(response)) == 0 &&
            ufs::response_valid(readback, challenge, kBuildId, stage, false);
        __atomic_store_n(&cheeseburger_ufs_marker_readback, verified ? 1U : 0U, __ATOMIC_RELEASE);
        IOLockUnlock(lock_);

        if (verified == false) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 12, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }
        setNumberProperty(this, "ufs-marker-lba", kMarkerLba);
        setNumberProperty(this, "ufs-response-stage", stage);
        setProperty("ufs-marker-verified", true);
        setProperty("ufs-response-written", true);
        IOLog("CheeseburgerUfs: challenge response verified at LBA %llu stage %x build %s\n",
              static_cast<unsigned long long>(kMarkerLba), stage, kBuildId);
        return true;
    }

    bool runReadOnlyDiagnostic()
    {
        if (!bringUpTransport()) {
            panic("CUFSRO FAIL bringup=%x", static_cast<unsigned>(cheeseburger_ufs_transport_failure));
        }
        uint64_t lastLba = 0;
        uint32_t blockBytes = 0;
        const bool capok = issueReadCapacity(&lastLba, &blockBytes);
        uint8_t block0[kLogicalBlockBytes];
        uint8_t block1[kLogicalBlockBytes];
        const bool read0 = issueRead(0, block0, ufs::kTargetLun);
        const bool read1 = issueRead(1, block1, ufs::kTargetLun);
        const uint64_t fnv0 = read0 ? fnv1a64(block0, kLogicalBlockBytes) : 0;
        const uint64_t fnv1 = read1 ? fnv1a64(block1, kLogicalBlockBytes) : 0;
        const unsigned status = (capok ? 1U : 0U) | (read0 ? 2U : 0U) | (read1 ? 4U : 0U);
        panic("CUFSRO st=%x last=%llx blk=%x fnv0=%llx fnv1=%llx",
              status,
              static_cast<unsigned long long>(lastLba),
              static_cast<unsigned>(blockBytes),
              static_cast<unsigned long long>(fnv0),
              static_cast<unsigned long long>(fnv1));
        return true;
    }

    bool configureRootStorage()
    {
        if (!bringUpTransport()) {
            return false;
        }
        uint64_t lastLba = 0;
        uint32_t blockBytes = 0;
        if (!issueReadCapacity(&lastLba, &blockBytes) ||
            blockBytes != kLogicalBlockBytes || lastLba < 2) {
            __atomic_store_n(&cheeseburger_ufs_transport_failure, 15, __ATOMIC_RELEASE);
            restoreQueue();
            return false;
        }
        capacityBlocks_ = lastLba + 1;
        blockBytes_ = blockBytes;
        setNumberProperty(this, "ufs-capacity-blocks", capacityBlocks_);
        setNumberProperty(this, "ufs-block-bytes", blockBytes_);
        setProperty("ufs-read-only-media", true);
        online_ = true;
        return true;
    }

public:
    bool readWindowSectors(uint64_t sector, uint32_t count,
                           IOMemoryDescriptor *buffer, uint64_t offset);
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Qualcomm"); }
    char *getProductString() override { return const_cast<char *>("Cheeseburger UFS read-only"); }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("MSM8998 UFSHCI 2.0, 4 KiB LUN 0"); }
    IOReturn reportBlockSize(UInt64 *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        if (!online_) {
            return kIOReturnNotReady;
        }
        *value = blockBytes_;
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn reportMaxValidBlock(UInt64 *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        if (!online_ || capacityBlocks_ == 0) {
            return kIOReturnNotReady;
        }
        *value = capacityBlocks_ - 1;
        return kIOReturnSuccess;
    }
    IOReturn reportMediaState(bool *present, bool *changed = nullptr) override
    {
        if (present == nullptr) {
            return kIOReturnBadArgument;
        }
        *present = online_;
        if (changed != nullptr) {
            *changed = false;
        }
        return kIOReturnSuccess;
    }
    IOReturn reportRemovability(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = true;
        return kIOReturnSuccess;
    }
    IOReturn getWriteCacheState(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doSynchronizeCache() override { return online_ ? kIOReturnSuccess : kIOReturnNotReady; }
    IOReturn doSynchronize(UInt64, UInt64, IOStorageSynchronizeOptions) override
    {
        return doSynchronizeCache();
    }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 nblks,
                              IOStorageAttributes *attributes, IOStorageCompletion *completion) override;
};

OSDefineMetaClassAndStructors(CheeseburgerUfs, IOBlockStorageDevice)

void CheeseburgerUfs::configureLogging()
{
    loggingEnabled_ = false;
    logSinks_ = 0;
    __atomic_store_n(&gLogDebug, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDiskReady, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDiskWrote, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDiskPaused, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDiskFault, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDesktopFirstFrame, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDesktopWithoutUsbStop, 0, __ATOMIC_RELEASE);

    const UniXNULogAdtConfig config = readLoggingAdt();
    if (config.debug == 0) {
        return;
    }
    __atomic_store_n(&gLogDebug, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogPolicyStableMs, static_cast<uint64_t>(config.usb_stable_ms), __ATOMIC_RELEASE);
    __atomic_store_n(&gLogPolicyStallMs, static_cast<uint64_t>(config.usb_stall_ms), __ATOMIC_RELEASE);
    __atomic_store_n(&gLogPolicyMinCompletions, static_cast<uint64_t>(config.usb_min_completions), __ATOMIC_RELEASE);
    __atomic_store_n(&gLogStopAfterDesktopPolicy, config.stop_disk_after_desktop, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogPanicFlushPolicy, config.panic_flush, __ATOMIC_RELEASE);
    logSinks_ = config.sinks;
    logIntervalMs_ = static_cast<uint64_t>(config.interval_ms);

    if ((config.ring_bytes % UNIXNU_LOG_BLOCK_BYTES) != 0 ||
        config.ring_bytes < static_cast<uint64_t>(kLogMetadataBlocks + kLogSlotBlocks) * UNIXNU_LOG_BLOCK_BYTES ||
        config.ring_bytes > kPartitionBlocks * UNIXNU_LOG_BLOCK_BYTES) {
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        return;
    }
    const uint64_t blocks = config.ring_bytes / UNIXNU_LOG_BLOCK_BYTES;
    if (blocks <= kLogMetadataBlocks || ((blocks - kLogMetadataBlocks) % kLogSlotBlocks) != 0 ||
        blocks > 0xffffffffULL) {
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        return;
    }
    const uint64_t firstLba = kPartitionLastLba + 1 - blocks;
    if (shngroot_.image_bytes == 0 || shngroot_.image_bytes + UNIXNU_LOG_BLOCK_BYTES > firstLba * UNIXNU_LOG_BLOCK_BYTES) {
        IOLog("UniXNULog: refusing window at LBA %llu: image_bytes=%llu guard failed\n",
              static_cast<unsigned long long>(firstLba),
              static_cast<unsigned long long>(shngroot_.image_bytes));
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        return;
    }
    logRingBlocks_ = static_cast<uint32_t>(blocks);
    logSlotCount_ = static_cast<uint32_t>((blocks - kLogMetadataBlocks) / kLogSlotBlocks);
    logWindowFirstLba_ = firstLba;
    loggingEnabled_ = true;
    if (logSinks_ & UNIXNU_LOG_SINK_DISK) {
        __atomic_store_n(&gLogDiskReady, 1, __ATOMIC_RELEASE);
    }
    setNumberProperty(this, "unixnu-log-window-first-lba", logWindowFirstLba_);
    setNumberProperty(this, "unixnu-log-window-bytes", config.ring_bytes);
    setNumberProperty(this, "unixnu-log-slot-count", static_cast<uint64_t>(logSlotCount_));
}

bool CheeseburgerUfs::allocateLogBuffers()
{
    if (logSlot_ == nullptr) {
        logSlot_ = static_cast<uint8_t *>(IOMalloc(UNIXNU_LOG_SLOT_BYTES));
    }
    if (logMeta_ == nullptr) {
        logMeta_ = static_cast<uint8_t *>(IOMalloc(UNIXNU_LOG_BLOCK_BYTES));
    }
    if (logStateLock_ == nullptr) {
        logStateLock_ = IOLockAlloc();
    }
    return logSlot_ != nullptr && logMeta_ != nullptr && logStateLock_ != nullptr;
}

bool CheeseburgerUfs::writeLogWindowBlocks(uint64_t block, uint32_t count, const void *source,
                                           bool nonblocking)
{
    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr || source == nullptr ||
        !loggingEnabled_ || logWindowFirstLba_ == 0 || count == 0 ||
        count > kMaxReadBlocks || logRingBlocks_ == 0 ||
        block < logWindowFirstLba_ ||
        block - logWindowFirstLba_ > logRingBlocks_ ||
        count > logRingBlocks_ - (block - logWindowFirstLba_)) {
        return false;
    }
    if (nonblocking) {
        if (!IOLockTryLock(lock_)) {
            return false;
        }
    } else {
        IOLockLock(lock_);
    }
    memcpy(dmaBytes_ + kDataOffset, source, static_cast<size_t>(count) * kLogicalBlockBytes);
    const bool ok = issueWriteBlocksFromDma(block, count, ufs::kTargetLun);
    IOLockUnlock(lock_);
    if (!ok) {
        __atomic_fetch_add(&gLogDiskFailures, 1ULL, __ATOMIC_RELAXED);
    }
    return ok;
}

bool CheeseburgerUfs::initializeLogState()
{
    if (!loggingEnabled_ || logSlot_ == nullptr || logMeta_ == nullptr || logStateLock_ == nullptr ||
        logWindowFirstLba_ == 0 || logSlotCount_ == 0) {
        return false;
    }
    uint8_t *copy0 = logSlot_ + UNIXNU_LOG_SLOT_HEADER_BYTES;
    uint8_t *copy1 = copy0 + UNIXNU_LOG_BLOCK_BYTES;
    IOLockLock(lock_);
    const bool read0 = issueRead(logWindowFirstLba_, copy0, ufs::kTargetLun);
    const bool read1 = issueRead(logWindowFirstLba_ + 1, copy1, ufs::kTargetLun);
    IOLockUnlock(lock_);

    const UniXNULogMetaHeader *h0 = reinterpret_cast<const UniXNULogMetaHeader *>(copy0);
    const UniXNULogMetaHeader *h1 = reinterpret_cast<const UniXNULogMetaHeader *>(copy1);
    auto headerValid = [this](bool read, const UniXNULogMetaHeader *header) {
        return read && unixnu_log_meta_valid(header) &&
            header->block_size == UNIXNU_LOG_BLOCK_BYTES &&
            header->total_blocks == logRingBlocks_ &&
            header->metadata_blocks == kLogMetadataBlocks &&
            header->slot_first_block == kLogMetadataBlocks &&
            header->slot_blocks == kLogSlotBlocks &&
            header->slot_count == logSlotCount_;
    };
    const bool valid0 = headerValid(read0, h0);
    const bool valid1 = headerValid(read1, h1);
    const UniXNULogMetaHeader *previous = nullptr;
    if (valid0 && valid1) {
        previous = h1->write_sequence > h0->write_sequence ? h1 : h0;
    } else if (valid0) {
        previous = h0;
    } else if (valid1) {
        previous = h1;
    }

    uint64_t previousBoot = 0;
    if (previous != nullptr) {
        previousBoot = previous->boot_id;
        logWriteSequence_ = previous->write_sequence + 1;
        logNextSlot_ = (previous->newest_slot + 1) % previous->slot_count;
    } else {
        logWriteSequence_ = 1;
        logNextSlot_ = 0;
    }

    const uint64_t seed = early_random() ^ mach_absolute_time() ^ reinterpret_cast<uintptr_t>(this);
    uint32_t boot = static_cast<uint32_t>(seed ^ (seed >> 32));
    if (boot == 0) boot = 1;
    if (static_cast<uint64_t>(boot) == previousBoot) boot++;
    if (boot == 0) boot = 1;
    logBootId_ = boot;
    logNextSequence_ = 1;
    logCursor_ = 0;
    logStateInitialized_ = true;
    return true;
}

void CheeseburgerUfs::writeLogSnapshot(bool panic, bool nonblocking)
{
    if (!loggingEnabled_ || !logStateInitialized_ || logSlot_ == nullptr || logMeta_ == nullptr ||
        logStateLock_ == nullptr || !online_) {
        return;
    }
    if (__atomic_load_n(&gLogDesktopWithoutUsbStop, __ATOMIC_ACQUIRE)) {
        logDesktopStop_ = true;
        return;
    }
    if (panic && __atomic_load_n(&gLogPanicFlushPolicy, __ATOMIC_ACQUIRE) == 0) {
        return;
    }
    if (nonblocking) {
        if (!IOLockTryLock(logStateLock_)) {
            return;
        }
    } else {
        IOLockLock(logStateLock_);
    }

    uint64_t uptime = 0;
    clock_get_uptime(&uptime);
    uint64_t uptimeNs = 0;
    absolutetime_to_nanoseconds(uptime, &uptimeNs);
    const uint64_t nowMs = uptimeNs / 1000000ULL;

    if (!panic) {
        BootLogUsbStatus usb = {};
        usb.session = __atomic_load_n(&gLogUsbSession, __ATOMIC_ACQUIRE);
        usb.completions = __atomic_load_n(&gLogUsbCompletions, __ATOMIC_ACQUIRE);
        usb.last_completion_ms = __atomic_load_n(&gLogUsbLastCompletionMs, __ATOMIC_ACQUIRE);
        usb.configured = __atomic_load_n(&gLogUsbConfigured, __ATOMIC_ACQUIRE) != 0;
        usb.host_open = __atomic_load_n(&gLogUsbHostOpen, __ATOMIC_ACQUIRE) != 0;
        usb.fault = __atomic_load_n(&gLogUsbFault, __ATOMIC_ACQUIRE) != 0;
        UniXNULogPolicyConfig policyConfig = {
            __atomic_load_n(&gLogPolicyStableMs, __ATOMIC_ACQUIRE),
            __atomic_load_n(&gLogPolicyStallMs, __ATOMIC_ACQUIRE),
            __atomic_load_n(&gLogPolicyMinCompletions, __ATOMIC_ACQUIRE),
        };
        if (!BootLogShouldWriteDiskConfigured(&logPolicy_, usb, nowMs, false, policyConfig)) {
            __atomic_store_n(&gLogDiskPaused, 1, __ATOMIC_RELEASE);
            IOLockUnlock(logStateLock_);
            return;
        }
        __atomic_store_n(&gLogDiskPaused, logPolicy_.disk_paused ? 1U : 0U, __ATOMIC_RELEASE);
    }

    bzero(logSlot_, UNIXNU_LOG_SLOT_BYTES);
    uint8_t *payload = logSlot_ + UNIXNU_LOG_SLOT_HEADER_BYTES;
    uint32_t snapshotFlags = 0;
    uint64_t nextCursor = logCursor_;
    uint64_t dropped = 0;
    const size_t length = unixnu_msgbuf_snapshot(
        reinterpret_cast<char *>(payload), UNIXNU_LOG_SLOT_PAYLOAD_MAX,
        panic ? 0 : logCursor_, &snapshotFlags, &nextCursor, &dropped);
    if (length == 0 && !panic) {
        IOLockUnlock(logStateLock_);
        return;
    }
    uint32_t slotFlags = 0;
    if (panic) {
        slotFlags |= UNIXNU_LOG_FLAG_PANIC | UNIXNU_LOG_FLAG_FULL;
    } else if (snapshotFlags & kMsgSnapshotFull) {
        slotFlags |= UNIXNU_LOG_FLAG_FULL;
    } else {
        slotFlags |= UNIXNU_LOG_FLAG_INCREMENTAL;
    }
    if (snapshotFlags & kMsgSnapshotGap) {
        slotFlags |= UNIXNU_LOG_FLAG_GAP;
    }

    UniXNULogSlotHeader *slot = reinterpret_cast<UniXNULogSlotHeader *>(logSlot_);
    memcpy(slot->magic, UNIXNU_LOG_SLOT_MAGIC, 8);
    slot->version = UNIXNU_LOG_SLOT_VERSION;
    slot->boot_id = logBootId_;
    slot->sequence = logNextSequence_;
    slot->uptime_ms = nowMs;
    slot->payload_offset = UNIXNU_LOG_SLOT_HEADER_BYTES;
    slot->flags = slotFlags;
    slot->dropped_bytes = dropped;
    unixnu_log_finalize_slot(slot, unixnu_log_crc32(payload, length), static_cast<uint32_t>(length));

    const uint64_t slotBlock = logWindowFirstLba_ + kLogMetadataBlocks +
        static_cast<uint64_t>(logNextSlot_) * kLogSlotBlocks;
    if (!writeLogWindowBlocks(slotBlock, kLogSlotBlocks, logSlot_, nonblocking)) {
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        IOLockUnlock(logStateLock_);
        return;
    }

    bzero(logMeta_, UNIXNU_LOG_BLOCK_BYTES);
    UniXNULogMetaHeader *meta = reinterpret_cast<UniXNULogMetaHeader *>(logMeta_);
    memcpy(meta->magic, UNIXNU_LOG_META_MAGIC, 8);
    meta->version = UNIXNU_LOG_RING_VERSION;
    meta->block_size = UNIXNU_LOG_BLOCK_BYTES;
    meta->total_blocks = logRingBlocks_;
    meta->metadata_blocks = kLogMetadataBlocks;
    meta->slot_first_block = kLogMetadataBlocks;
    meta->slot_blocks = kLogSlotBlocks;
    meta->slot_count = logSlotCount_;
    meta->boot_id = logBootId_;
    meta->write_sequence = logWriteSequence_;
    meta->newest_slot = logNextSlot_;
    meta->last_committed_seq = logNextSequence_;
    meta->flags = 0;
    unixnu_log_finalize_meta(meta);

    const bool headerA = writeLogWindowBlocks(logWindowFirstLba_, 1, logMeta_, nonblocking);
    const bool headerB = headerA && writeLogWindowBlocks(logWindowFirstLba_ + 1, 1, logMeta_, nonblocking);
    if (!headerA) {
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        IOLockUnlock(logStateLock_);
        return;
    }
    logWriteSequence_++;
    logNextSlot_ = (logNextSlot_ + 1) % logSlotCount_;
    logNextSequence_++;
    logCursor_ = nextCursor;
    __atomic_fetch_add(&gLogDiskWrites, 1ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&gLogDiskWrote, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogDiskFault, headerB ? 0U : 1U, __ATOMIC_RELEASE);
    IOLockUnlock(logStateLock_);
}

void CheeseburgerUfs::panicLogFlush()
{
    if (ml_at_interrupt_context()) {
        return;
    }
    writeLogSnapshot(true, true);
}

void CheeseburgerUfs::logWorkerLoop()
{
    if (!initializeLogState()) {
        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&gLogDiskReady, 0, __ATOMIC_RELEASE);
        return;
    }
    IOLog("UniXNULog: debug=1 sinks=%u ring=%u blocks slots=%u first-lba=%llu interval=%llu ms\n",
          logSinks_, logRingBlocks_, logSlotCount_,
          static_cast<unsigned long long>(logWindowFirstLba_),
          static_cast<unsigned long long>(logIntervalMs_));
    while (!__atomic_load_n(&logStop_, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&gLogDesktopWithoutUsbStop, __ATOMIC_ACQUIRE)) {
            logDesktopStop_ = true;
            break;
        }
        writeLogSnapshot(false, false);
        if (__atomic_load_n(&logStop_, __ATOMIC_ACQUIRE)) {
            break;
        }
        uint64_t waitMs = logIntervalMs_;
        if (__atomic_load_n(&gLogDiskFault, __ATOMIC_ACQUIRE) && waitMs < 5000) {
            waitMs = 5000;
        }
        if (waitMs == 0) waitMs = 60000;
        uint64_t delta = 0;
        nanoseconds_to_absolutetime(waitMs * 1000000ULL, &delta);
        const uint64_t deadline = mach_absolute_time() + delta;
        uint32_t *stopEvent = const_cast<uint32_t *>(&logStop_);
        assert_wait_deadline(reinterpret_cast<event_t>(stopEvent), THREAD_UNINT, deadline);
        (void)thread_block(THREAD_CONTINUE_NULL);
    }
    __atomic_store_n(&gLogDiskReady, 0, __ATOMIC_RELEASE);
}

void CheeseburgerUfs::logWorkerThread(void *argument, wait_result_t)
{
    CheeseburgerUfs *self = static_cast<CheeseburgerUfs *>(argument);
    if (self != nullptr) {
        self->logWorkerLoop();
        self->release();
    }
    thread_terminate(current_thread());
}
class CheeseburgerShngrootWindow : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(CheeseburgerShngrootWindow)
private:
    CheeseburgerUfs *parent_ = nullptr;
    uint64_t firstSector_ = 0;
    uint64_t sectorCount_ = 0;
    char label_[32] = {};

public:
    bool configure(CheeseburgerUfs *parent, uint64_t firstSector,
                   uint64_t sectorCount, const char *name)
    {
        if (parent == nullptr || sectorCount == 0 || name == nullptr ||
            firstSector > UINT64_MAX - sectorCount) {
            return false;
        }
        parent_ = parent;
        firstSector_ = firstSector;
        sectorCount_ = sectorCount;
        copy_cstring(label_, sizeof(label_), name);
        setProperty("SHNGROOTWindow", label_);
        setProperty("device-type", "Generic");
        return true;
    }

    bool start(IOService *provider) override
    {
        if (parent_ == nullptr || !IOBlockStorageDevice::start(provider)) {
            return false;
        }
        registerService();
        IOLog("CheeseburgerUfs: SHNGROOT window %s published at sector 0x%llx count 0x%llx\n",
              label_,
              static_cast<unsigned long long>(firstSector_),
              static_cast<unsigned long long>(sectorCount_));
        return true;
    }

    void stop(IOService *provider) override
    {
        IOBlockStorageDevice::stop(provider);
    }

    void free() override
    {
        parent_ = nullptr;
        IOBlockStorageDevice::free();
    }

    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Qualcomm"); }
    char *getProductString() override { return label_; }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override
    {
        return const_cast<char *>("Cheeseburger SHNGROOT read-only window");
    }
    IOReturn reportBlockSize(UInt64 *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = kRootWindowSectorBytes;
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn reportMaxValidBlock(UInt64 *value) override
    {
        if (value == nullptr || sectorCount_ == 0) {
            return kIOReturnBadArgument;
        }
        *value = sectorCount_ - 1;
        return kIOReturnSuccess;
    }
    IOReturn reportMediaState(bool *present, bool *changed = nullptr) override
    {
        if (present == nullptr) {
            return kIOReturnBadArgument;
        }
        *present = true;
        if (changed != nullptr) {
            *changed = false;
        }
        return kIOReturnSuccess;
    }
    IOReturn reportRemovability(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = true;
        return kIOReturnSuccess;
    }
    IOReturn getWriteCacheState(bool *value) override
    {
        if (value == nullptr) {
            return kIOReturnBadArgument;
        }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64, UInt64, IOStorageSynchronizeOptions) override
    {
        return kIOReturnSuccess;
    }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,
                              UInt64 nblks, IOStorageAttributes *,
                              IOStorageCompletion *completion) override
    {
        __atomic_fetch_add(&cheeseburger_ufs_window_requests, 1ULL, __ATOMIC_RELAXED);
        if (buffer == nullptr || completion == nullptr || completion->action == nullptr ||
            nblks == 0 || block >= sectorCount_ || nblks > sectorCount_ - block ||
            nblks > UINT64_MAX / kRootWindowSectorBytes ||
            static_cast<uint64_t>(buffer->getLength()) < nblks * kRootWindowSectorBytes) {
            __atomic_fetch_add(&cheeseburger_ufs_window_failures, 1ULL, __ATOMIC_RELAXED);
            return kIOReturnBadArgument;
        }
        if (buffer->getDirection() != kIODirectionIn) {
            __atomic_fetch_add(&cheeseburger_ufs_window_failures, 1ULL, __ATOMIC_RELAXED);
            return kIOReturnNotWritable;
        }
        IOReturn status = kIOReturnSuccess;
        uint64_t done = 0;
        while (done < nblks) {
            const uint64_t remaining = nblks - done;
            const uint32_t chunk = remaining > kRootWindowTransferSectors
                ? kRootWindowTransferSectors : static_cast<uint32_t>(remaining);
            if (!parent_->readWindowSectors(firstSector_ + block + done, chunk,
                                            buffer, done * kRootWindowSectorBytes)) {
                status = kIOReturnIOError;
                break;
            }
            done += chunk;
        }
        if (status != kIOReturnSuccess) {
            __atomic_fetch_add(&cheeseburger_ufs_window_failures, 1ULL, __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&cheeseburger_ufs_window_sectors, done, __ATOMIC_RELAXED);
        completion->action(completion->target, completion->parameter, status,
                           done * kRootWindowSectorBytes);
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(CheeseburgerShngrootWindow, IOBlockStorageDevice)

#if !defined(NATIVE_VERIFIED_BLOCK) || !NATIVE_VERIFIED_BLOCK
static bool mediaOnShngrootWindow(IORegistryEntry *media)
{
    for (IORegistryEntry *entry = media; entry != nullptr;
         entry = entry->getParentEntry(gIOServicePlane)) {
        if (OSDynamicCast(OSString, entry->getProperty("SHNGROOTWindow")) != nullptr) {
            return true;
        }
    }
    return false;
}

static bool mediaDevice(IORegistryEntry *media, dev_t *device, OSString **name)
{
    OSString *bsd = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    OSNumber *majorNumber = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *minorNumber = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (bsd == nullptr || majorNumber == nullptr || minorNumber == nullptr ||
        bsd->getLength() == 0 || majorNumber->unsigned64BitValue() > 255 ||
        minorNumber->unsigned64BitValue() > 0xffffff) {
        return false;
    }
    *device = static_cast<dev_t>(makedev(majorNumber->unsigned32BitValue(),
                                         minorNumber->unsigned32BitValue()));
    if (name != nullptr) {
        *name = bsd;
    }
    return true;
}

extern "C" int native_verified_block_root_authorized(dev_t device)
{
    if (!gAllowUnverifiedRoot || device == NODEV) {
        return 0;
    }
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSIterator *iterator = matching != nullptr ? IOService::getMatchingServices(matching) : nullptr;
    if (matching != nullptr) {
        matching->release();
    }
    if (iterator == nullptr) {
        return 0;
    }
    int found = 0;
    while (OSObject *object = iterator->getNextObject()) {
        IORegistryEntry *media = OSDynamicCast(IORegistryEntry, object);
        dev_t candidate = NODEV;
        if (media != nullptr && mediaDevice(media, &candidate, nullptr) && candidate == device) {
            found = mediaOnShngrootWindow(media) ? 1 : 0;
            break;
        }
    }
    iterator->release();
    return found;
}

extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device,
                                                    char *path, size_t size)
{
    if (!gAllowUnverifiedRoot || uuid == nullptr || device == nullptr || path == nullptr ||
        size < 6 || strlen(uuid) != 36) {
        return 0;
    }
    *device = NODEV;
    path[0] = '\0';
    __atomic_store_n(&cheeseburger_ufs_owner_volume_scan_attempts, 0, __ATOMIC_RELEASE);
    // APFS publishes the SystemOS volume asynchronously after the underlying
    // SHNGROOT block window starts. launchd is loaded immediately after the OS
    // root mount, so wait for that publication instead of treating the first
    // empty registry scan as a permanent UUID mismatch.
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        __atomic_store_n(&cheeseburger_ufs_owner_volume_scan_attempts, attempt + 1,
                         __ATOMIC_RELEASE);
        OSDictionary *matching = IOService::serviceMatching("IOMedia");
        OSDictionary *properties = OSDictionary::withCapacity(1);
        OSString *wanted = OSString::withCString(uuid);
        const bool ready = matching != nullptr && properties != nullptr && wanted != nullptr &&
            properties->setObject("UUID", wanted) &&
            matching->setObject("IOPropertyMatch", properties);
        if (wanted != nullptr) wanted->release();
        if (properties != nullptr) properties->release();
        OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
        if (matching != nullptr) matching->release();
        if (iterator == nullptr) {
            if (attempt + 1 < 100) IOSleep(100);
            continue;
        }

        unsigned mediaSeen = 0;
        unsigned uuidMatches = 0;
        unsigned windowMatches = 0;
        unsigned deviceMatches = 0;
        dev_t candidate = NODEV;
        char candidatePath[64] = {};
        while (OSObject *object = iterator->getNextObject()) {
            IORegistryEntry *media = OSDynamicCast(IORegistryEntry, object);
            if (media == nullptr) continue;
            ++mediaSeen;
            OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
            if (identity == nullptr || identity->getCStringNoCopy() == nullptr ||
                strcmp(identity->getCStringNoCopy(), uuid) != 0) continue;
            ++uuidMatches;
            if (!mediaOnShngrootWindow(media)) continue;
            ++windowMatches;
            OSString *name = nullptr;
            if (!mediaDevice(media, &candidate, &name) ||
                name->getLength() >= sizeof(candidatePath) - 6 ||
                name->getLength() >= size - 6) {
                candidate = NODEV;
                continue;
            }
            ++deviceMatches;
            snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
        }
        iterator->release();
        __atomic_store_n(&cheeseburger_ufs_owner_volume_media_seen, mediaSeen,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&cheeseburger_ufs_owner_volume_uuid_matches, uuidMatches,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&cheeseburger_ufs_owner_volume_window_matches, windowMatches,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&cheeseburger_ufs_owner_volume_device_matches, deviceMatches,
                         __ATOMIC_RELEASE);
        if (uuidMatches == 1 && candidate != NODEV && deviceMatches == 1) {
            *device = candidate;
            copy_cstring(path, size, candidatePath);
            IOLog("CheeseburgerUfs: unverified volume %s at %s after %u scan(s)\n",
                  uuid, candidatePath, attempt + 1);
            return 1;
        }
        if (attempt + 1 < 100) IOSleep(100);
    }
    return 0;
}

extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid,
                                                      uint8_t digest[48])
{
    static const char tag[] = "UniXNU.cheeseburger.unverified-volume.v1";
    if (digest == nullptr) {
        return 0;
    }
    bzero(digest, 48);
    if (!gAllowUnverifiedRoot || uuid == nullptr || strlen(uuid) != 36 || device == NODEV) {
        return 0;
    }
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSIterator *iterator = matching != nullptr ? IOService::getMatchingServices(matching) : nullptr;
    if (matching != nullptr) matching->release();
    if (iterator == nullptr) return 0;
    bool found = false;
    while (OSObject *object = iterator->getNextObject()) {
        IORegistryEntry *media = OSDynamicCast(IORegistryEntry, object);
        dev_t candidate = NODEV;
        if (media == nullptr || !mediaDevice(media, &candidate, nullptr) || candidate != device) {
            continue;
        }
        OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
        found = identity != nullptr && identity->getCStringNoCopy() != nullptr &&
            strcmp(identity->getCStringNoCopy(), uuid) == 0 && mediaOnShngrootWindow(media);
        break;
    }
    iterator->release();
    if (!found) return 0;
    SHA384_CTX context;
    SHA384_Init(&context);
    SHA384_Update(&context, tag, sizeof(tag));
    SHA384_Update(&context, uuid, 36);
    SHA384_Final(digest, &context);
    return 1;
}
#endif



bool CheeseburgerUfs::readShngrootManifest()
{
    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr || blockBytes_ != kLogicalBlockBytes) {
        __atomic_store_n(&cheeseburger_ufs_transport_failure, 20, __ATOMIC_RELEASE);
        return false;
    }
    uint8_t manifest[ufs::kShngrootManifestBytes];
    IOLockLock(lock_);
    const bool read = issueRead(ufs::kTargetPartitionFirstLba, manifest, ufs::kTargetLun);
    IOLockUnlock(lock_);
    if (!read) {
        __atomic_store_n(&cheeseburger_ufs_transport_failure, 20, __ATOMIC_RELEASE);
        return false;
    }
    SHA256_CTX context;
    uint8_t digest[32];
    SHA256_Init(&context);
    SHA256_Update(&context, manifest, ufs::kShngrootDigestOffset);
    SHA256_Final(digest, &context);
    if (memcmp(digest, manifest + ufs::kShngrootDigestOffset, sizeof(digest)) != 0) {
        __atomic_store_n(&cheeseburger_ufs_transport_failure, 21, __ATOMIC_RELEASE);
        return false;
    }
    const uint64_t userdataBytes =
        (ufs::kTargetPartitionLastLba - ufs::kTargetPartitionFirstLba + 1) * kLogicalBlockBytes;
    if (!ufs::parse_shngroot_manifest(manifest, userdataBytes, &shngroot_)) {
        __atomic_store_n(&cheeseburger_ufs_transport_failure, 22, __ATOMIC_RELEASE);
        return false;
    }
    __atomic_store_n(&cheeseburger_ufs_shngroot_valid, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&cheeseburger_ufs_shngroot_windows, shngroot_.window_count, __ATOMIC_RELEASE);
    setNumberProperty(this, "ufs-shngroot-version", shngroot_.version);
    setNumberProperty(this, "ufs-shngroot-windows", shngroot_.window_count);
    setProperty("ufs-shngroot-valid", true);
    IOLog("CheeseburgerUfs: SHNGROOT v%u with %u block window(s)\n",
          shngroot_.version, shngroot_.window_count);
    return true;
}

void CheeseburgerUfs::publishRootWindows()
{
    static const char *const order[] = {"SystemOS", "OS"};
    uint32_t published = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (uint32_t i = 0; i < shngroot_.window_count; ++i) {
            const ufs::ShngrootWindow &window = shngroot_.windows[i];
            if (!cstring_equals(window.name, order[pass])) {
                continue;
            }
            const uint64_t firstSector = ufs::kTargetPartitionFirstLba *
                (kLogicalBlockBytes / kRootWindowSectorBytes) +
                window.offset / kRootWindowSectorBytes;
            const uint64_t sectorCount = window.bytes / kRootWindowSectorBytes;
            auto *block = OSTypeAlloc(CheeseburgerShngrootWindow);
            if (block == nullptr) {
                continue;
            }
            if (!block->init(nullptr) ||
                !block->configure(this, firstSector, sectorCount, window.name) ||
                !block->attach(this) ||
                !block->start(this)) {
                block->release();
                continue;
            }
            ++published;
        }
    }
    __atomic_store_n(&cheeseburger_ufs_shngroot_published, published, __ATOMIC_RELEASE);
    setNumberProperty(this, "ufs-shngroot-published", published);
    IOLog("CheeseburgerUfs: published %u SHNGROOT window block device(s)\n", published);
}

void CheeseburgerUfs::publishRootWindowsThread(void *argument, wait_result_t)
{
    auto *owner = static_cast<CheeseburgerUfs *>(argument);
    owner->publishRootWindows();
    owner->release();
}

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
    if (!IOBlockStorageDevice::start(provider)) {
        return false;
    }

    role_ = nodeRole(provider);
    if (role_ == UfsNodeRole::Unknown) {
        ++cheeseburger_ufs_failures;
        IOBlockStorageDevice::stop(provider);
        return false;
    }

    IODeviceMemory *memory = provider != nullptr ? provider->getDeviceMemoryWithIndex(0) : nullptr;
    if (memory == nullptr || memory->getLength() == 0) {
        IOLog("CheeseburgerUfs: %s has no usable reg window\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy");
        ++cheeseburger_ufs_failures;
        IOBlockStorageDevice::stop(provider);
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
        IOBlockStorageDevice::stop(provider);
        return false;
    }

    mapping_ = memory->map(kIOMapInhibitCache);
    if (mapping_ == nullptr || mapping_->getVirtualAddress() == 0) {
        IOLog("CheeseburgerUfs: %s window did not map\n",
              role_ == UfsNodeRole::Controller ? "controller" : "phy");
        ++cheeseburger_ufs_failures;
        IOBlockStorageDevice::stop(provider);
        return false;
    }

    setNumberProperty(this, "ufs-window-base", base_);
    setNumberProperty(this, "ufs-window-bytes", bytes_);

    challengeEnabled_ = PE_parse_boot_arg_str("cufs", challengeNonce_, sizeof(challengeNonce_));
    if (challengeEnabled_ && !ufs::valid_nonce(challengeNonce_)) {
        challengeEnabled_ = false;
        challengeNonce_[0] = '\0';
        __atomic_store_n(&cheeseburger_ufs_transport_failure, 13, __ATOMIC_RELEASE);
        setProperty("ufs-challenge-request-invalid", true);
    }
    setProperty("ufs-challenge-requested", challengeEnabled_);
    unsigned readOnlyDiag = 0;
    if (PE_parse_boot_argn("cufsro", &readOnlyDiag, sizeof(readOnlyDiag))) {
        readOnlyDiag_ = readOnlyDiag != 0;
    }
    setProperty("ufs-readonly-requested", readOnlyDiag_);
    unsigned rootStorage = 0;
    if (PE_parse_boot_argn("cufsroot", &rootStorage, sizeof(rootStorage))) {
        rootStorageEnabled_ = rootStorage != 0;
        rootDiagnosticSeconds_ = rootStorage >= 2 ? rootStorage : 0;
    }
    setProperty("ufs-root-storage-requested", rootStorageEnabled_);
    unsigned unverifiedRoot = 0;
    gAllowUnverifiedRoot = PE_parse_boot_argn("cb-skip-cs", &unverifiedRoot,
        sizeof(unverifiedRoot)) && unverifiedRoot != 0;
    setProperty("ufs-unverified-root-allowed", gAllowUnverifiedRoot);

    if (role_ == UfsNodeRole::Controller) {
        cheeseburger_ufs_controller_base = base_;
        cheeseburger_ufs_controller_bytes = bytes_;
        controller_ = mapping_->getVirtualAddress();
        __atomic_store_n(&cheeseburger_ufs_controller_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "controller");

        if (readOnlyDiag_) {
            (void)runReadOnlyDiagnostic();
        } else if (challengeEnabled_) {
            (void)startTransport();
        } else if (rootStorageEnabled_) {
            if (!configureRootStorage() || !readShngrootManifest()) {
                ++cheeseburger_ufs_failures;
                panic("CUFSROOT FAIL code=%x", static_cast<unsigned>(cheeseburger_ufs_transport_failure));
            }
            configureLogging();
        }
        registerService();
        if (rootStorageEnabled_) {
            retain();
            thread_t windowThread = nullptr;
            if (kernel_thread_start(&CheeseburgerUfs::publishRootWindowsThread, this,
                                    &windowThread) == KERN_SUCCESS) {
                thread_deallocate(windowThread);
            } else {
                release();
            }
            if (loggingEnabled_ && (logSinks_ & UNIXNU_LOG_SINK_DISK) && !logThreadStarted_) {
                if (!allocateLogBuffers()) {
                    __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
                } else {
                    gLogOwner = this;
                    retain();
                    thread_t logThread = nullptr;
                    if (kernel_thread_start(&CheeseburgerUfs::logWorkerThread, this,
                                            &logThread) == KERN_SUCCESS) {
                        logThreadStarted_ = true;
                        thread_deallocate(logThread);
                    } else {
                        gLogOwner = nullptr;
                        release();
                        __atomic_store_n(&gLogDiskFault, 1, __ATOMIC_RELEASE);
                    }
                }
            }
        }
        if (rootStorageEnabled_ && rootDiagnosticSeconds_ >= 2) {
            thread_t thread = nullptr;
            if (kernel_thread_start(&rootMediaDiagnosticThread, nullptr, &thread) == KERN_SUCCESS) {
                thread_deallocate(thread);
            }
        }
    } else {
        cheeseburger_ufs_phy_base = base_;
        cheeseburger_ufs_phy_bytes = bytes_;
        __atomic_store_n(&cheeseburger_ufs_phy_ready, 1, __ATOMIC_RELEASE);
        setProperty("ufs-node-role", "phy");
        setProperty("ufs-no-register-access", true);
    }

    return true;
}


bool CheeseburgerUfs::readWindowSectors(uint64_t sector, uint32_t count,
                                         IOMemoryDescriptor *buffer, uint64_t offset)
{
    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr || buffer == nullptr ||
        count == 0 || blockBytes_ != kLogicalBlockBytes || blockBytes_ == 0 ||
        sector > UINT64_MAX / kRootWindowSectorBytes) {
        return false;
    }
    const uint64_t bytePosition = sector * kRootWindowSectorBytes;
    const uint32_t skip = static_cast<uint32_t>(bytePosition % blockBytes_);
    const uint64_t deviceBlock = bytePosition / blockBytes_;
    const uint64_t totalBytes = static_cast<uint64_t>(count) * kRootWindowSectorBytes;
    if ((skip % kRootWindowSectorBytes) != 0 || totalBytes == 0 ||
        skip > UINT32_MAX - totalBytes) {
        return false;
    }
    const uint64_t blocksWanted =
        (static_cast<uint64_t>(skip) + totalBytes + blockBytes_ - 1) / blockBytes_;
    if (blocksWanted == 0 || blocksWanted > kMaxReadBlocks ||
        deviceBlock >= capacityBlocks_ || blocksWanted > capacityBlocks_ - deviceBlock) {
        return false;
    }
    IOLockLock(lock_);
    const bool read = issueReadBlocks(deviceBlock, static_cast<uint32_t>(blocksWanted),
                                      ufs::kTargetLun);
    const IOByteCount written = read
        ? buffer->writeBytes(offset, dmaBytes_ + kDataOffset + skip,
                             static_cast<IOByteCount>(totalBytes))
        : 0;
    IOLockUnlock(lock_);
    return read && written == totalBytes;
}

IOReturn CheeseburgerUfs::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 nblks,
                                           IOStorageAttributes *attributes, IOStorageCompletion *completion)
{
    __atomic_fetch_add(&cheeseburger_ufs_media_requests, 1ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&cheeseburger_ufs_media_last_block, static_cast<uint64_t>(block), __ATOMIC_RELEASE);
    __atomic_store_n(&cheeseburger_ufs_media_last_blocks, static_cast<uint64_t>(nblks), __ATOMIC_RELEASE);
    if (buffer == nullptr || completion == nullptr || completion->action == nullptr || nblks == 0 ||
        blockBytes_ == 0 || block >= capacityBlocks_ || nblks > capacityBlocks_ - block ||
        nblks > UINT64_MAX / blockBytes_) {
        __atomic_store_n(&cheeseburger_ufs_media_last_error,
                         static_cast<uint32_t>(kIOReturnBadArgument), __ATOMIC_RELEASE);
        return kIOReturnBadArgument;
    }
    if (buffer->getDirection() != kIODirectionIn) {
        __atomic_store_n(&cheeseburger_ufs_media_last_error,
                         static_cast<uint32_t>(kIOReturnNotWritable), __ATOMIC_RELEASE);
        return kIOReturnNotWritable;
    }
    const uint64_t requestedBytes = nblks * blockBytes_;
    if (static_cast<uint64_t>(buffer->getLength()) < requestedBytes) {
        __atomic_store_n(&cheeseburger_ufs_media_last_error,
                         static_cast<uint32_t>(kIOReturnBadArgument), __ATOMIC_RELEASE);
        return kIOReturnBadArgument;
    }
    if (!online_ || lock_ == nullptr) {
        __atomic_store_n(&cheeseburger_ufs_media_last_error,
                         static_cast<uint32_t>(kIOReturnNotReady), __ATOMIC_RELEASE);
        return kIOReturnNotReady;
    }

    IOReturn status = kIOReturnSuccess;
    uint64_t doneBlocks = 0;
    IOLockLock(lock_);
    while (doneBlocks < nblks) {
        const uint64_t remaining = nblks - doneBlocks;
        const uint32_t chunk = remaining > kMaxReadBlocks ? kMaxReadBlocks : static_cast<uint32_t>(remaining);
        if (!issueReadBlocks(block + doneBlocks, chunk, ufs::kTargetLun)) {
            status = kIOReturnIOError;
            break;
        }
        const IOByteCount offset = static_cast<IOByteCount>(doneBlocks) * blockBytes_;
        const IOByteCount bytes = static_cast<IOByteCount>(chunk) * blockBytes_;
        if (buffer->writeBytes(offset, dmaBytes_ + kDataOffset, bytes) != bytes) {
            status = kIOReturnIOError;
            break;
        }
        doneBlocks += chunk;
    }
    IOLockUnlock(lock_);
    __atomic_fetch_add(&cheeseburger_ufs_media_blocks, doneBlocks, __ATOMIC_RELAXED);
    if (status != kIOReturnSuccess) {
        __atomic_fetch_add(&cheeseburger_ufs_media_failures, 1ULL, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&cheeseburger_ufs_media_last_error,
                     status == kIOReturnSuccess ? 0U : static_cast<uint32_t>(status),
                     __ATOMIC_RELEASE);
    completion->action(completion->target, completion->parameter, status,
                       static_cast<UInt64>(doneBlocks) * blockBytes_);
    return kIOReturnSuccess;
}

void CheeseburgerUfs::stop(IOService *provider)
{
    __atomic_store_n(&logStop_, 1, __ATOMIC_RELEASE);
    thread_wakeup(reinterpret_cast<event_t>(const_cast<uint32_t *>(&logStop_)));
    __atomic_store_n(&gLogDiskReady, 0, __ATOMIC_RELEASE);
    online_ = false;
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
    IOBlockStorageDevice::stop(provider);
}

void CheeseburgerUfs::free()
{
    if (gLogOwner == this) {
        gLogOwner = nullptr;
    }
    if (logSlot_ != nullptr) {
        IOFree(logSlot_, UNIXNU_LOG_SLOT_BYTES);
        logSlot_ = nullptr;
    }
    if (logMeta_ != nullptr) {
        IOFree(logMeta_, UNIXNU_LOG_BLOCK_BYTES);
        logMeta_ = nullptr;
    }
    if (logStateLock_ != nullptr) {
        IOLockFree(logStateLock_);
        logStateLock_ = nullptr;
    }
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
    IOBlockStorageDevice::free();
}

extern "C" int unixnu_log_get_status(struct UniXNULogRuntimeStatus *status)
{
    if (status == nullptr) {
        return -1;
    }
    status->debug = __atomic_load_n(&gLogDebug, __ATOMIC_ACQUIRE);
    status->disk_ready = __atomic_load_n(&gLogDiskReady, __ATOMIC_ACQUIRE);
    status->disk_wrote = __atomic_load_n(&gLogDiskWrote, __ATOMIC_ACQUIRE);
    status->disk_paused = __atomic_load_n(&gLogDiskPaused, __ATOMIC_ACQUIRE);
    status->disk_fault = __atomic_load_n(&gLogDiskFault, __ATOMIC_ACQUIRE);
    status->usb_configured = __atomic_load_n(&gLogUsbConfigured, __ATOMIC_ACQUIRE);
    status->usb_host_open = __atomic_load_n(&gLogUsbHostOpen, __ATOMIC_ACQUIRE);
    status->usb_fault = __atomic_load_n(&gLogUsbFault, __ATOMIC_ACQUIRE);
    status->desktop_first_frame = __atomic_load_n(&gLogDesktopFirstFrame, __ATOMIC_ACQUIRE);
    status->desktop_without_usb_stop = __atomic_load_n(&gLogDesktopWithoutUsbStop, __ATOMIC_ACQUIRE);
    status->usb_session = __atomic_load_n(&gLogUsbSession, __ATOMIC_ACQUIRE);
    status->usb_completions = __atomic_load_n(&gLogUsbCompletions, __ATOMIC_ACQUIRE);
    status->usb_last_completion_ms = __atomic_load_n(&gLogUsbLastCompletionMs, __ATOMIC_ACQUIRE);
    status->policy_stable_ms = __atomic_load_n(&gLogPolicyStableMs, __ATOMIC_ACQUIRE);
    status->policy_stall_ms = __atomic_load_n(&gLogPolicyStallMs, __ATOMIC_ACQUIRE);
    status->policy_min_completions = __atomic_load_n(&gLogPolicyMinCompletions, __ATOMIC_ACQUIRE);
    status->disk_writes = __atomic_load_n(&gLogDiskWrites, __ATOMIC_ACQUIRE);
    status->disk_failures = __atomic_load_n(&gLogDiskFailures, __ATOMIC_ACQUIRE);
    status->usb_frames = __atomic_load_n(&gLogUsbFrames, __ATOMIC_ACQUIRE);
    return 0;
}

extern "C" void unixnu_log_note_desktop_first_frame(void)
{
    if (__atomic_load_n(&gLogDebug, __ATOMIC_ACQUIRE) == 0) {
        return;
    }
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gLogDesktopFirstFrame, &expected, 1U, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    const bool connected = __atomic_load_n(&gLogUsbConfigured, __ATOMIC_ACQUIRE) != 0 &&
        __atomic_load_n(&gLogUsbHostOpen, __ATOMIC_ACQUIRE) != 0 &&
        __atomic_load_n(&gLogUsbFault, __ATOMIC_ACQUIRE) == 0;
    if (__atomic_load_n(&gLogStopAfterDesktopPolicy, __ATOMIC_ACQUIRE) != 0 && !connected) {
        __atomic_store_n(&gLogDesktopWithoutUsbStop, 1, __ATOMIC_RELEASE);
    }
}

extern "C" void unixnu_log_panic_flush(void)
{
    if (gLogOwner != nullptr) {
        gLogOwner->panicLogFlush();
    }
}

extern "C" void unixnu_log_usb_publish_status(uint64_t session, uint64_t completions,
    uint64_t last_completion_ms, int configured, int host_open, int fault)
{
    __atomic_store_n(&gLogUsbSession, session, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogUsbCompletions, completions, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogUsbLastCompletionMs, last_completion_ms, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogUsbConfigured, configured ? 1U : 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogUsbHostOpen, host_open ? 1U : 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gLogUsbFault, fault ? 1U : 0U, __ATOMIC_RELEASE);
}

extern "C" void unixnu_log_usb_note_bulk_in(uint64_t)
{
    if (__atomic_load_n(&gLogDebug, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&gLogUsbFrames, 1U, __ATOMIC_RELAXED);
    }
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

/* This board uses a packed, read-only Data seed (persistent_data=false).
 * NativeRamBlock's persistence hooks are declared weak_import; provide
 * explicit mode=0 functions so the kernel link resolves them while keeping
 * the Data volume volatile and never touching a persistent store window. */
extern "C" unsigned native_ufs_store_mode(void)
{
    return 0;
}

extern "C" int native_ufs_store_open(uint64_t, uint64_t *, const char **)
{
    return 0;
}

extern "C" int native_ufs_store_read(uint64_t, uint32_t, void *)
{
    return 0;
}

extern "C" int native_ufs_store_write(uint64_t, uint32_t, const void *)
{
    return 0;
}

extern "C" int native_ufs_store_write_cached(uint64_t, uint32_t, const void *)
{
    return 0;
}

extern "C" int native_ufs_store_sync(void)
{
    return 0;
}

extern "C" unsigned native_ufs_store_gpt_check(void)
{
    return 0;
}

/* The iOS 16.6.1 profile does not carry payload-addon-release.patch; return
 * false so NativeRamBlock keeps the packed seed pages resident. */
extern "C" bool ml_static_mfree_prepare(vm_offset_t, vm_size_t)
{
    return false;
}
