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
// With cufsmodem=1 it also runs a bounded, default-off read-only check of the
// verified LUN 4 modem GPT, FAT16 BPB, directory entries and build-ID file.
// With cufsmodemverify=1 (and cufsroot/cufsmodem already enabled), a detached
// diagnostic thread reads all 25 audited 200908 segment files through the same
// LUN 4 transport and verifies each length and SHA-256 in bounded ordinary memory.
// With cufsmodeminspect=1, a separate default-off diagnostic inventories all
// available metadata and hashes without changing the strict A3 verifier.
// With cufsmodemrehearse=1, a separate default-off diagnostic reads the exact
// 200908 bundle and rehearses the 28 A5 load entries in one bounded segment
// window (31,154,240 bytes including guard). It never maps or writes the real
// 112 MiB target, issues secure-monitor calls or starts Q6.

#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/crypto/sha2.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/param.h>
#include <sys/types.h>
#include "CheeseburgerUfs.h"
#include "CheeseburgerUfsProtocol.h"
#include "CheeseburgerModemManifest.h"
#include "CheeseburgerModemInspect.h"
#include "../CheeseburgerInput/CheeseburgerMssRehearsalCore.h"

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
}

namespace {
enum class UfsNodeRole {
    Unknown,
    Controller,
    Phy,
};

namespace ufs = cheeseburger_ufs_protocol;
namespace modem = cheeseburger_ufs_modem_manifest;
namespace inspect = cheeseburger_ufs_modem_inspect;
namespace mssauth = cheeseburger_mss_auth;
namespace mssplan = cheeseburger_mss_plan;
namespace rehearsal = cheeseburger_mss_rehearsal;

constexpr char kBuildId[] = CHEESEBURGER_UFS_BUILD_ID;
bool gAllowUnverifiedRoot = false;

constexpr uint32_t kUcdOffset = 0x1000;
constexpr uint32_t kResponseOffset = 0x200;
constexpr uint32_t kPrdtOffset = 0x400;
constexpr uint32_t kDataOffset = 0x2000;
constexpr uint32_t kDataBytes = 0x20000;
constexpr uint32_t kDmaBytes = kDataOffset + kDataBytes;
constexpr uint32_t kModemDiagnosticScratchBytes = ufs::kModemFatClusterBytes;
constexpr uint32_t kModemMaxDiagnosticReads = 12U;
constexpr uint64_t kModemMaxDiagnosticBlocks = 24ULL;
constexpr uint32_t kModemPrimaryEntryBytes =
    ufs::kModemGptEntryCount * ufs::kModemGptEntrySize;
static_assert(kModemPrimaryEntryBytes * 2U == kModemDiagnosticScratchBytes,
    "modem GPT primary/backup scratch layout changed");
constexpr uint32_t kModemVerifyFatBytes =
    ufs::kModemFatSizeSectors * ufs::kModemFatSectorBytes;
constexpr uint32_t kModemVerifyFatTablesBytes =
    ufs::kModemFatCount * kModemVerifyFatBytes;
constexpr uint32_t kModemVerifyDirectoryBytes = ufs::kModemFatClusterBytes;
constexpr uint64_t kModemVerifyPeakBufferBytes =
    static_cast<uint64_t>(kModemVerifyFatTablesBytes) +
    kModemVerifyDirectoryBytes + modem::kMaxFileBytes;
constexpr uint32_t kModemVerifyMaxReads = 4096U;
constexpr uint64_t kModemVerifyMaxBlocks = 16384ULL;
constexpr uint32_t kModemVerifyMaxImageDirClusters = 64U;
static_assert(kModemVerifyFatTablesBytes == 32768U,
    "modem FAT mirror buffer changed");
static_assert(kModemVerifyDirectoryBytes == 16384U,
    "modem directory buffer changed");
static_assert(kModemVerifyPeakBufferBytes == 18910000ULL,
    "modem verification peak buffer changed");
constexpr uint32_t kModemInspectMdtBufferBytes = 16384U;
constexpr uint32_t kModemInspectB00B01BufferBytes = 16384U;
constexpr uint32_t kModemInspectPeakBufferBytes =
    kModemVerifyFatTablesBytes + kModemVerifyDirectoryBytes +
    kModemInspectMdtBufferBytes + kModemInspectB00B01BufferBytes;
static_assert(kModemInspectPeakBufferBytes == 81920U,
    "modem inspection buffer budget changed");
constexpr uint32_t kModemRehearseWindowBytes = rehearsal::kWindowBytes;
constexpr uint32_t kModemRehearseAllocationBytes = rehearsal::kAllocationBytes;
constexpr uint64_t kModemRehearsePeakBufferBytes =
    static_cast<uint64_t>(kModemVerifyFatTablesBytes) +
    kModemVerifyDirectoryBytes + kModemInspectMdtBufferBytes +
    kModemInspectB00B01BufferBytes + kModemRehearseAllocationBytes;
static_assert(kModemRehearseWindowBytes == 31154176U,
    "modem rehearsal window must cover only the largest segment");
static_assert(kModemRehearsePeakBufferBytes == 31236160ULL,
    "modem rehearsal buffer budget changed");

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

// From the live 4 KiB GPT: userdata_ios occupies LBAs 16863040..29763578.
// This opt-in diagnostic uses only the final block, leaving the GPT and
// SHNGROOT intact; the image builder no longer reserves a log tail.
constexpr uint64_t kMarkerLba = ufs::kTargetMarkerLba;
constexpr uint32_t kLogicalBlockBytes = ufs::kTargetBlockBytes;
constexpr uint32_t kModemInspectMaxStreamBytes =
    kModemVerifyMaxBlocks * kLogicalBlockBytes;
constexpr uint32_t kMaxReadBlocks = kDataBytes / kLogicalBlockBytes;
constexpr uint32_t kRootWindowSectorBytes = ufs::kShngrootWindowBlockBytes;
constexpr uint32_t kRootWindowTransferSectors = 128;
static_assert(kMaxReadBlocks == 32, "read-only block transfer chunk changed");
static_assert(kRootWindowSectorBytes == 512, "SHNGROOT window sector size changed");
static_assert(ufs::kTargetControllerBase == 0x1da4000ULL, "UFS controller base changed");
static_assert(ufs::kTargetControllerBytes == 0x2500ULL, "UFS controller window changed");
static_assert(ufs::kTargetLun == 0, "SCSI challenge transport expects LUN 0");

constexpr uint64_t kUserdataPartitionBlocks =
    ufs::kTargetPartitionLastLba - ufs::kTargetPartitionFirstLba + 1;
constexpr uint64_t kDefaultStoreReserveBlocks = 1024ULL * 256ULL; // 1 GiB
constexpr uint64_t kStoreImageGuardBlocks = 1024ULL;              // 4 MiB

unsigned dataStoreMode()
{
    uint32_t value = 0;
    if (!PE_parse_boot_argn("sheng-data-persist", &value, sizeof(value)) || value > 2U)
        return 0U;
    return value == 1U || value == 2U ? static_cast<unsigned>(value) : 0U;
}

uint64_t dataStoreReserveBlocks()
{
    uint32_t mib = 1024U;
    if (!PE_parse_boot_argn("sheng-log-reserve", &mib, sizeof(mib)) || mib > 16384U)
        return kDefaultStoreReserveBlocks;
    return static_cast<uint64_t>(mib) * 256ULL;
}

uint32_t getLe32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
        (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t getLe64(const uint8_t *p)
{
    return static_cast<uint64_t>(getLe32(p)) |
        (static_cast<uint64_t>(getLe32(p + 4)) << 32);
}

uint32_t gptCrc32(const uint8_t *data, size_t length)
{
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < length; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8U; ++bit)
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
    return ~crc;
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
    (void)expectedBytes;
    return residual == 0;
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

void fillWrite10(uint8_t cdb[16], uint64_t block, uint32_t count, bool fua = true)
{
    bzero(cdb, 16);
    cdb[0] = 0x2a;
    cdb[2] = static_cast<uint8_t>(block >> 24);
    cdb[3] = static_cast<uint8_t>(block >> 16);
    cdb[4] = static_cast<uint8_t>(block >> 8);
    cdb[5] = static_cast<uint8_t>(block);
    cdb[7] = static_cast<uint8_t>(count >> 8);
    cdb[8] = static_cast<uint8_t>(count);
    cdb[9] = fua ? 0x08 : 0x00; // FUA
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

constexpr int kModemInspectReadStructure = -1;
constexpr int kModemInspectReadBudget = 0;
constexpr int kModemInspectReadOk = 1;
constexpr uint32_t kModemInspectHighCluster = 1U << 0;
constexpr uint32_t kModemInspectSizeDiff = 1U << 1;
constexpr uint32_t kModemInspectHashRead = 1U << 2;
constexpr uint32_t kModemInspectHashOk = 1U << 3;
constexpr uint32_t kModemInspectPrefixOk = 1U << 4;
constexpr uint32_t kModemInspectUnread = 1U << 5;

struct ModemInspectTarget {
    const char *name;
    const char *short_name;
    const uint8_t *expected_hash;
    uint32_t expected_size;
    uint32_t program_header_index;
    uint32_t expected_memsz;
    uint8_t kind;
};

struct ModemInspectResult {
    uint32_t matches;
    uint32_t attributes;
    uint32_t first_cluster;
    uint32_t size;
    uint32_t flags;
    uint32_t clusters;
    uint64_t elapsed_us;
    uint8_t digest[32];
};

void formatSha256Hex(const uint8_t digest[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    for (unsigned index = 0; index < 32U; ++index) {
        out[index * 2U] = hex[(digest[index] >> 4) & 0x0fU];
        out[index * 2U + 1U] = hex[digest[index] & 0x0fU];
    }
    out[64] = '\0';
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
    bool modemCheckEnabled_ = false;
    bool modemCheckPassed_ = false;
    bool modemVerifyEnabled_ = false;
    uint32_t modemVerifyStarted_ = 0;
    bool modemInspectEnabled_ = false;
    uint32_t modemInspectStarted_ = 0;
    bool modemRehearseEnabled_ = false;
    uint32_t modemRehearseStarted_ = 0;
    uint32_t rootDiagnosticSeconds_ = 0;
    bool online_ = false;
    uint64_t capacityBlocks_ = 0;
    uint32_t blockBytes_ = 0;
    char challengeNonce_[65] = {};
    ufs::ShngrootManifest shngroot_{};
    uint64_t storeFirst_ = 0;
    uint64_t storeBlocks_ = 0;
    bool storeOpened_ = false;
    bool storeWritable_ = false;
    bool storeFault_ = false;

    bool readShngrootManifest();
    bool readModemBlocks(uint64_t lba, uint32_t blocks, uint8_t *destination,
                         size_t destinationBytes, uint32_t *reads,
                         uint64_t *blocksRead);
    bool runModemPartitionCheck(uint32_t *stage, uint32_t *reads, uint64_t *blocksRead);
    bool readModemVerifyBlocks(uint64_t lba, uint32_t blocks, uint8_t *destination,
                               size_t destinationBytes, uint32_t *reads,
                               uint64_t *blocksRead);
    bool runModemVerify();
    void startModemVerifyIfRequested();
    static void modemVerifyThread(void *argument, wait_result_t);
    int readModemInspectFile(const ufs::Fat16Geometry &geometry,
                             const uint8_t *fatTable, uint32_t fatBytes,
                             uint32_t firstCluster, uint32_t logicalSize,
                             uint8_t *clusterBuffer, uint32_t clusterBufferBytes,
                             uint8_t *captureBuffer, uint32_t captureBytes,
                             uint32_t *reads, uint64_t *blocksRead,
                             uint8_t digest[32], uint64_t *elapsedUs,
                             uint32_t *clustersRead, const char **reason);
    bool runModemInspect();
    void startModemInspectIfRequested();
    static void modemInspectThread(void *argument, wait_result_t);
    int readModemRehearsalFile(const ufs::Fat16Geometry &geometry,
                               const uint8_t *fatTable, uint32_t fatBytes,
                               uint32_t firstCluster, uint32_t logicalSize,
                               uint8_t *clusterBuffer, uint32_t clusterBufferBytes,
                               rehearsal::LoadRehearsal *machine,
                               uint32_t *reads, uint64_t *blocksRead,
                               uint8_t digest[32], uint64_t *elapsedUs,
                               uint32_t *clustersRead, const char **reason);
    bool runModemRehearsal();
    void startModemRehearsalIfRequested();
    static void modemRehearsalThread(void *argument, wait_result_t);
    void publishRootWindows();
    static void publishRootWindowsThread(void *argument, wait_result_t);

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

    bool issueWriteBlocks(uint64_t block, uint32_t count, const void *source,
                          uint32_t lun, bool fua)
    {
        if (count == 0U || count > kMaxReadBlocks || block > 0xffffffffULL ||
            block + count - 1U > 0xffffffffULL || source == nullptr)
            return false;
        const uint32_t transferBytes = count * kLogicalBlockBytes;
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        memcpy(dmaBytes_ + kDataOffset, source, transferBytes);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x20;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        putBigEndian32(command + 12, transferBytes);
        fillWrite10(command + 16, block, count, fua);
        return submit(1, transferBytes) &&
               validateScsiResponse(command + kResponseOffset, lun, 0x2a, transferBytes);
    }

    bool issueWrite(uint64_t block, const void *source, uint32_t lun)
    {
        return issueWriteBlocks(block, 1U, source, lun, true);
    }

    bool issueSynchronizeCache(uint32_t lun)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x00;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        command[16] = 0x35; // SYNCHRONIZE CACHE(10)
        return submit(0, 0) &&
               validateScsiResponse(command + kResponseOffset, lun, 0x35, 0);
    }

    bool issueReadCapacity(uint32_t lun, uint64_t *lastLba, uint32_t *blockBytes)
    {
        bzero(dmaBytes_ + kUcdOffset, kDmaBytes - kUcdOffset);
        uint8_t *command = dmaBytes_ + kUcdOffset;
        command[0] = 1;
        command[1] = 0x40;
        command[2] = static_cast<uint8_t>(lun);
        command[3] = 1;
        putBigEndian32(command + 12, 8);
        fillReadCapacity10(command + 16);
        if (submit(2, 8) == false) {
            return false;
        }
        if (validateScsiResponse(command + kResponseOffset, lun, 0x25, 8) == false) {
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
        const bool capok = issueReadCapacity(ufs::kTargetLun, &lastLba, &blockBytes);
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
        if (!issueReadCapacity(ufs::kTargetLun, &lastLba, &blockBytes) ||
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
    bool dataStoreOpen(uint64_t blocks, uint64_t *first, const char **why);
    bool dataStoreRead(uint64_t relativeBlock, uint32_t blocks, void *dst);
    bool dataStoreWrite(uint64_t relativeBlock, uint32_t blocks, const void *src, bool fua);
    bool dataStoreSync();
    unsigned dataStoreGptCheck();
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

bool CheeseburgerUfs::readModemBlocks(uint64_t lba, uint32_t blocks,
                                      uint8_t *destination, size_t destinationBytes,
                                      uint32_t *reads, uint64_t *blocksRead)
{
    if (lock_ == nullptr || dmaBytes_ == nullptr || destination == nullptr ||
        reads == nullptr || blocksRead == nullptr || blocks == 0U ||
        blocks > kMaxReadBlocks || lba > 0xffffffffULL ||
        static_cast<uint64_t>(blocks - 1U) > 0xffffffffULL - lba ||
        *reads >= kModemMaxDiagnosticReads ||
        *blocksRead > kModemMaxDiagnosticBlocks ||
        static_cast<uint64_t>(blocks) > kModemMaxDiagnosticBlocks - *blocksRead) {
        return false;
    }
    const uint64_t bytes = static_cast<uint64_t>(blocks) * kLogicalBlockBytes;
    if (bytes > destinationBytes) {
        return false;
    }
    ++*reads;
    *blocksRead += blocks;
    IOLockLock(lock_);
    const bool ok = issueReadBlocks(lba, blocks, ufs::kModemLun);
    if (ok) {
        memcpy(destination, dmaBytes_ + kDataOffset, static_cast<size_t>(bytes));
    }
    IOLockUnlock(lock_);
    return ok;
}

bool CheeseburgerUfs::runModemPartitionCheck(uint32_t *outStage, uint32_t *outReads,
                                             uint64_t *outBlocksRead)
{
    uint32_t stage = 9U;
    uint32_t reads = 0U;
    uint64_t blocksRead = 0ULL;
    bool gptOk = false;
    bool fatOk = false;
    bool versionOk = false;
    bool ok = false;
    uint8_t *scratch = nullptr;
    ufs::GptHeader primary = {};
    ufs::GptHeader backup = {};
    ufs::GptModemEntry modem = {};
    ufs::Fat16Geometry geometry = {};
    ufs::Fat16Entry verinfo = {};
    ufs::Fat16Entry versionFile = {};
    uint64_t lastLba = 0ULL;
    uint32_t blockBytes = 0U;
    uint32_t entryBlocks = 0U;
    uint64_t lba = 0ULL;

    do {
        if (lock_ == nullptr || dmaBytes_ == nullptr || dmaPhysical_ == 0ULL) {
            stage = 9U;
            break;
        }

        IOLockLock(lock_);
        const bool capacityRead =
            issueReadCapacity(ufs::kModemLun, &lastLba, &blockBytes);
        IOLockUnlock(lock_);
        ++reads;
        if (!capacityRead || blockBytes != kLogicalBlockBytes ||
            lastLba + 1ULL != ufs::kModemDiskBlocks) {
            stage = 1U;
            break;
        }

        scratch = static_cast<uint8_t *>(IOMalloc(kModemDiagnosticScratchBytes));
        if (scratch == nullptr) {
            stage = 9U;
            break;
        }

        if (!readModemBlocks(1ULL, 1U, scratch, kModemDiagnosticScratchBytes,
                             &reads, &blocksRead) ||
            !ufs::gpt_parse_header(scratch, kLogicalBlockBytes, &primary)) {
            stage = 2U;
            break;
        }
        entryBlocks = ufs::gpt_entry_blocks(primary, kLogicalBlockBytes);
        if (entryBlocks == 0U ||
            static_cast<uint64_t>(entryBlocks) * kLogicalBlockBytes !=
                kModemPrimaryEntryBytes ||
            primary.my_lba != 1ULL ||
            primary.alternate_lba != ufs::kModemDiskBlocks - 1ULL ||
            primary.entries_lba < 2ULL ||
            primary.entries_lba >= primary.first_usable_lba ||
            static_cast<uint64_t>(entryBlocks) >
                primary.first_usable_lba - primary.entries_lba) {
            stage = 2U;
            break;
        }

        if (!readModemBlocks(primary.entries_lba, entryBlocks, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            ufs::crc32_bytes(scratch, kModemPrimaryEntryBytes) != primary.entries_crc) {
            stage = 3U;
            break;
        }
        memcpy(scratch + kModemPrimaryEntryBytes, scratch, kModemPrimaryEntryBytes);

        if (!readModemBlocks(ufs::kModemDiskBlocks - 1ULL, 1U, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            !ufs::gpt_parse_header(scratch, kLogicalBlockBytes, &backup) ||
            !ufs::gpt_headers_form_verified_pair(primary, backup,
                                                  ufs::kModemDiskBlocks,
                                                  kLogicalBlockBytes)) {
            stage = 4U;
            break;
        }
        entryBlocks = ufs::gpt_entry_blocks(backup, kLogicalBlockBytes);
        if (entryBlocks == 0U ||
            static_cast<uint64_t>(entryBlocks) * kLogicalBlockBytes !=
                kModemPrimaryEntryBytes ||
            !readModemBlocks(backup.entries_lba, entryBlocks, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            memcmp(scratch, scratch + kModemPrimaryEntryBytes,
                   kModemPrimaryEntryBytes) != 0 ||
            ufs::crc32_bytes(scratch, kModemPrimaryEntryBytes) != backup.entries_crc ||
            !ufs::gpt_entries_verify_and_find_modem(
                scratch + kModemPrimaryEntryBytes, kModemPrimaryEntryBytes,
                primary, &modem)) {
            stage = 4U;
            break;
        }
        gptOk = true;

        if (!readModemBlocks(ufs::kModemPartitionFirstLba, 1U, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            !ufs::fat16_parse_modem_bpb(scratch, kLogicalBlockBytes,
                                        ufs::kModemPartitionBlocks, &geometry)) {
            stage = 5U;
            break;
        }
        if (geometry.root_dir_sectors != ufs::kModemFatRootDirSectors ||
            geometry.sectors_per_cluster != ufs::kModemFatSectorsPerCluster ||
            geometry.bytes_per_sector != kLogicalBlockBytes ||
            !readModemBlocks(ufs::kModemPartitionFirstLba +
                                 geometry.root_dir_start_sector,
                             geometry.root_dir_sectors, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            !ufs::fat16_find_unique_short_entry(
                scratch,
                static_cast<size_t>(geometry.root_dir_sectors) * kLogicalBlockBytes,
                ufs::kModemVerInfoShortName, &verinfo) ||
            (verinfo.attributes & 0x18U) != 0x10U || verinfo.size != 0U ||
            !ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    verinfo.first_cluster, &lba)) {
            stage = 6U;
            break;
        }
        if (!readModemBlocks(lba, geometry.sectors_per_cluster, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            !ufs::fat16_find_unique_short_entry(
                scratch,
                static_cast<size_t>(geometry.sectors_per_cluster) * kLogicalBlockBytes,
                ufs::kModemVersionFileShortName, &versionFile) ||
            (versionFile.attributes & 0x18U) != 0U || versionFile.size == 0U ||
            versionFile.size > geometry.cluster_bytes ||
            !ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    versionFile.first_cluster, &lba)) {
            stage = 7U;
            break;
        }
        fatOk = true;
        if (!readModemBlocks(lba, geometry.sectors_per_cluster, scratch,
                             kModemDiagnosticScratchBytes, &reads, &blocksRead) ||
            !ufs::modem_version_text_valid(scratch, versionFile.size)) {
            stage = 8U;
            break;
        }
        versionOk = true;
        stage = 0U;
        ok = true;
    } while (false);

    if (scratch != nullptr) {
        IOFree(scratch, kModemDiagnosticScratchBytes);
    }
    setNumberProperty(this, "ufs-modem-check-stage", stage);
    setProperty("ufs-modem-gpt-ok", gptOk);
    setProperty("ufs-modem-fat-ok", fatOk);
    setProperty("ufs-modem-version-ok", versionOk);
    setProperty("ufs-modem-read-only", true);
    IOLog("CheeseburgerUfs: CUFSMODEM ok=%u stage=%u reads=%u blocks=%llu gpt=%u fat=%u ver=%u build=%s\n",
          ok ? 1U : 0U, stage, reads,
          static_cast<unsigned long long>(blocksRead),
          gptOk ? 1U : 0U, fatOk ? 1U : 0U, versionOk ? 1U : 0U,
          versionOk ? ufs::kModemExpectedBuildId : "unverified");
    if (outStage != nullptr) *outStage = stage;
    if (outReads != nullptr) *outReads = reads;
    if (outBlocksRead != nullptr) *outBlocksRead = blocksRead;
    return ok;
}

bool CheeseburgerUfs::readModemVerifyBlocks(uint64_t lba, uint32_t blocks,
                                             uint8_t *destination,
                                             size_t destinationBytes,
                                             uint32_t *reads,
                                             uint64_t *blocksRead)
{
    if (lock_ == nullptr || dmaBytes_ == nullptr || destination == nullptr ||
        reads == nullptr || blocksRead == nullptr || blocks == 0U ||
        blocks > kMaxReadBlocks || lba < ufs::kModemPartitionFirstLba ||
        lba > ufs::kModemPartitionLastLba ||
        static_cast<uint64_t>(blocks - 1U) >
            ufs::kModemPartitionLastLba - lba ||
        *reads >= kModemVerifyMaxReads ||
        *blocksRead > kModemVerifyMaxBlocks ||
        static_cast<uint64_t>(blocks) > kModemVerifyMaxBlocks - *blocksRead) {
        return false;
    }
    const uint64_t bytes = static_cast<uint64_t>(blocks) * kLogicalBlockBytes;
    if (bytes > destinationBytes) {
        return false;
    }
    ++*reads;
    *blocksRead += blocks;
    IOLockLock(lock_);
    const bool ok = issueReadBlocks(lba, blocks, ufs::kModemLun);
    if (ok) {
        memcpy(destination, dmaBytes_ + kDataOffset, static_cast<size_t>(bytes));
    }
    IOLockUnlock(lock_);
    return ok;
}

bool CheeseburgerUfs::runModemVerify()
{
    const uint64_t started = mach_absolute_time();
    uint32_t stage = 1U;
    uint32_t reads = 0U;
    uint64_t blocksRead = 0ULL;
    uint32_t completedFiles = 0U;
    uint32_t failedFile = 0U;
    uint32_t failedAttributes = 0U;
    uint32_t failedSize = 0U;
    uint32_t failedCluster = 0U;
    uint32_t expectedSize = 0U;
    uint32_t clusterMax = 0U;
    uint32_t metadataFailureMask = 0U;
    uint64_t verifiedBytes = 0ULL;
    bool ok = false;
    const char *reason = "prerequisite";
    uint8_t *fatTables = nullptr;
    uint8_t *directory = nullptr;
    uint8_t *staging = nullptr;
    ufs::Fat16Geometry geometry = {};
    ufs::Fat16Entry imageDirectory = {};
    ufs::Fat16Entry targets[modem::kFileCount] = {};
    bool seen[modem::kFileCount] = {};
    uint32_t fatBytes = 0U;
    uint32_t rootBytes = 0U;
    uint32_t imageCluster = 0U;
    uint64_t imageLba = 0ULL;
    bool imageDone = false;

    IOLog("CheeseburgerUfs: CUFSMODVFY start files=%u bytes=%llu peak=%llu max-reads=%u max-blocks=%llu\n",
          modem::kFileCount, static_cast<unsigned long long>(modem::kTotalBytes),
          static_cast<unsigned long long>(kModemVerifyPeakBufferBytes),
          kModemVerifyMaxReads,
          static_cast<unsigned long long>(kModemVerifyMaxBlocks));

    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr ||
        !rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_) {
        stage = 1U;
        reason = "prerequisite";
        goto done;
    }

    stage = 2U;
    fatTables = static_cast<uint8_t *>(IOMalloc(kModemVerifyFatTablesBytes));
    directory = static_cast<uint8_t *>(IOMalloc(kModemVerifyDirectoryBytes));
    staging = static_cast<uint8_t *>(IOMalloc(modem::kMaxFileBytes));
    if (fatTables == nullptr || directory == nullptr || staging == nullptr) {
        reason = "alloc";
        goto done;
    }

    stage = 3U;
    if (!readModemVerifyBlocks(ufs::kModemPartitionFirstLba, 1U, directory,
                               kModemVerifyDirectoryBytes, &reads, &blocksRead) ||
        !ufs::fat16_parse_modem_bpb(directory, kLogicalBlockBytes,
                                    ufs::kModemPartitionBlocks, &geometry)) {
        reason = "bpb";
        goto done;
    }
    fatBytes = geometry.fat_size_sectors * geometry.bytes_per_sector;
    if (fatBytes != kModemVerifyFatBytes ||
        geometry.bytes_per_sector != kLogicalBlockBytes ||
        geometry.sectors_per_cluster != ufs::kModemFatSectorsPerCluster) {
        reason = "fat-geometry";
        goto done;
    }
    if (!readModemVerifyBlocks(
            ufs::kModemPartitionFirstLba + geometry.reserved_sectors,
            geometry.fat_count * geometry.fat_size_sectors,
            fatTables, kModemVerifyFatTablesBytes, &reads, &blocksRead)) {
        reason = "fat-read";
        goto done;
    }
    if (memcmp(fatTables, fatTables + fatBytes, fatBytes) != 0) {
        reason = "fat-mirror";
        goto done;
    }

    stage = 4U;
    rootBytes = geometry.root_dir_sectors * kLogicalBlockBytes;
    if (rootBytes > kModemVerifyDirectoryBytes ||
        !readModemVerifyBlocks(
            ufs::kModemPartitionFirstLba + geometry.root_dir_start_sector,
            geometry.root_dir_sectors, directory, kModemVerifyDirectoryBytes,
            &reads, &blocksRead) ||
        !ufs::fat16_find_unique_short_entry(
            directory, rootBytes, ufs::kModemImageDirectoryShortName,
            &imageDirectory) ||
        (imageDirectory.attributes & 0x18U) != 0x10U ||
        imageDirectory.size != 0U || imageDirectory.first_cluster < 2U ||
        imageDirectory.first_cluster >= geometry.data_clusters + 2U) {
        reason = "root-image";
        goto done;
    }

    stage = 5U;
    imageCluster = imageDirectory.first_cluster;
    for (uint32_t step = 0; step < kModemVerifyMaxImageDirClusters; ++step) {
        if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    imageCluster, &imageLba) ||
            !readModemVerifyBlocks(imageLba, geometry.sectors_per_cluster,
                                   directory, kModemVerifyDirectoryBytes,
                                   &reads, &blocksRead)) {
            reason = "image-read";
            goto done;
        }
        const uint32_t directoryBytes =
            geometry.sectors_per_cluster * kLogicalBlockBytes;
        for (uint32_t index = 0; index < modem::kFileCount; ++index) {
            ufs::Fat16Entry entry = {};
            if (!ufs::fat16_find_unique_short_entry(
                    directory, directoryBytes, modem::kFiles[index].short_name,
                    &entry)) {
                continue;
            }
            if (seen[index]) {
                failedFile = index + 1U;
                stage = 6U;
                reason = "duplicate-target";
                goto done;
            }
            const uint32_t failure = ufs::fat16_target_metadata_failure_mask(
                entry, modem::kFiles[index].size, geometry.data_clusters);
            if (failure != 0U) {
                failedFile = index + 1U;
                failedAttributes = entry.attributes;
                failedSize = entry.size;
                failedCluster = entry.first_cluster;
                expectedSize = modem::kFiles[index].size;
                clusterMax = geometry.data_clusters + 1U;
                metadataFailureMask = failure;
                stage = 6U;
                reason = (failure & 1U) != 0U ? "target-attrs" :
                    ((failure & 2U) != 0U ? "target-size" : "target-cluster");
                IOLog("CheeseburgerUfs: CUFSMODVFY detail f=%02u name=%s attr=0x%02x attr-bad=%u size=%u expected-size=%u size-bad=%u cluster=%u cluster-max=%u cluster-bad=%u mask=%u\n",
                      index + 1U, modem::kFiles[index].name,
                      failedAttributes, (failure & 1U) != 0U ? 1U : 0U,
                      failedSize, expectedSize, (failure & 2U) != 0U ? 1U : 0U,
                      failedCluster, clusterMax, (failure & 4U) != 0U ? 1U : 0U,
                      metadataFailureMask);
                goto done;
            }
            targets[index] = entry;
            seen[index] = true;
        }
        uint32_t next = 0U;
        bool eoc = false;
        if (!ufs::fat16_table_next_cluster(fatTables, fatBytes, imageCluster,
                                           &next, &eoc)) {
            reason = "image-fat";
            goto done;
        }
        if (eoc) {
            imageDone = true;
            break;
        }
        imageCluster = next;
    }
    if (!imageDone) {
        reason = "image-loop";
        goto done;
    }
    for (uint32_t index = 0; index < modem::kFileCount; ++index) {
        if (!seen[index]) {
            failedFile = index + 1U;
            stage = 6U;
            reason = "missing-target";
            goto done;
        }
    }

    stage = 7U;
    for (uint32_t index = 0; index < modem::kFileCount; ++index) {
        const modem::FileRequirement &requirement = modem::kFiles[index];
        const uint64_t fileStarted = mach_absolute_time();
        const uint32_t fileReadsStarted = reads;
        const uint64_t fileBlocksStarted = blocksRead;
        uint32_t clustersNeeded = 0U;
        if (!ufs::fat16_cluster_count_for_size(requirement.size,
                                               geometry.cluster_bytes,
                                               &clustersNeeded)) {
            failedFile = index + 1U;
            reason = "cluster-count";
            goto done;
        }
        uint32_t cluster = targets[index].first_cluster;
        uint32_t remaining = requirement.size;
        uint32_t staged = 0U;
        SHA256_CTX context;
        uint8_t digest[32] = {};
        SHA256_Init(&context);
        for (uint32_t step = 0; step < clustersNeeded; ++step) {
            uint64_t block = 0ULL;
            if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                        cluster, &block) ||
                !readModemVerifyBlocks(block, geometry.sectors_per_cluster,
                                       directory, kModemVerifyDirectoryBytes,
                                       &reads, &blocksRead)) {
                failedFile = index + 1U;
                stage = 7U;
                reason = "file-read";
                goto done;
            }
            const uint32_t take = remaining > geometry.cluster_bytes ?
                geometry.cluster_bytes : remaining;
            memcpy(staging + staged, directory, take);
            SHA256_Update(&context, directory, take);
            staged += take;
            remaining -= take;

            uint32_t next = 0U;
            bool eoc = false;
            if (!ufs::fat16_table_next_cluster(fatTables, fatBytes, cluster,
                                               &next, &eoc)) {
                failedFile = index + 1U;
                stage = 7U;
                reason = "file-fat";
                goto done;
            }
            if (step + 1U < clustersNeeded) {
                if (eoc) {
                    failedFile = index + 1U;
                    stage = 7U;
                    reason = "chain-short";
                    goto done;
                }
                cluster = next;
            } else if (!eoc) {
                failedFile = index + 1U;
                stage = 7U;
                reason = "chain-long";
                goto done;
            }
            if ((reads & 0x3fU) == 0U) {
                IOSleep(1);
            }
        }
        if (remaining != 0U || staged != requirement.size) {
            failedFile = index + 1U;
            stage = 7U;
            reason = "file-shape";
            goto done;
        }
        SHA256_Final(digest, &context);
        uint64_t fileNs = 0ULL;
        absolutetime_to_nanoseconds(mach_absolute_time() - fileStarted, &fileNs);
        const uint64_t fileUs = (fileNs + 500ULL) / 1000ULL;
        if (memcmp(digest, requirement.sha256, sizeof(digest)) != 0) {
            failedFile = index + 1U;
            stage = 8U;
            reason = "sha256";
            goto done;
        }
        ++completedFiles;
        verifiedBytes += requirement.size;
        IOLog("CheeseburgerUfs: CUFSMODVFY f=%02u name=%s size=%u clusters=%u bytes=%u reads=%u blocks=%llu us=%llu hash=1\n",
              index + 1U, requirement.name, requirement.size, clustersNeeded,
              staged, reads - fileReadsStarted,
              static_cast<unsigned long long>(blocksRead - fileBlocksStarted),
              static_cast<unsigned long long>(fileUs));
    }

    stage = 0U;
    reason = "ok";
    ok = true;

done:
    if (fatTables != nullptr) IOFree(fatTables, kModemVerifyFatTablesBytes);
    if (directory != nullptr) IOFree(directory, kModemVerifyDirectoryBytes);
    if (staging != nullptr) IOFree(staging, modem::kMaxFileBytes);
    uint64_t totalNs = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time() - started, &totalNs);
    const uint64_t totalUs = (totalNs + 500ULL) / 1000ULL;
    setNumberProperty(this, "ufs-modem-verify-stage", stage);
    setProperty("ufs-modem-verify-ok", ok);
    setNumberProperty(this, "ufs-modem-verify-files", completedFiles);
    setNumberProperty(this, "ufs-modem-verify-bytes", verifiedBytes);
    setNumberProperty(this, "ufs-modem-verify-reads", reads);
    setNumberProperty(this, "ufs-modem-verify-blocks", blocksRead);
    setNumberProperty(this, "ufs-modem-verify-elapsed-us", totalUs);
    setNumberProperty(this, "ufs-modem-verify-peak-bytes", kModemVerifyPeakBufferBytes);
    setNumberProperty(this, "ufs-modem-verify-failed-file", failedFile);
    setNumberProperty(this, "ufs-modem-verify-failed-attributes", failedAttributes);
    setNumberProperty(this, "ufs-modem-verify-failed-size", failedSize);
    setNumberProperty(this, "ufs-modem-verify-failed-cluster", failedCluster);
    setNumberProperty(this, "ufs-modem-verify-expected-size", expectedSize);
    setNumberProperty(this, "ufs-modem-verify-cluster-max", clusterMax);
    setNumberProperty(this, "ufs-modem-verify-metadata-mask", metadataFailureMask);
    IOLog("CheeseburgerUfs: CUFSMODVFY done ok=%u stage=%u files=%u/%u bytes=%llu reads=%u blocks=%llu us=%llu peak=%llu failed=%u reason=%s\n",
          ok ? 1U : 0U, stage, completedFiles, modem::kFileCount,
          static_cast<unsigned long long>(verifiedBytes), reads,
          static_cast<unsigned long long>(blocksRead),
          static_cast<unsigned long long>(totalUs),
          static_cast<unsigned long long>(kModemVerifyPeakBufferBytes),
          failedFile, reason);
    return ok;
}

void CheeseburgerUfs::startModemVerifyIfRequested()
{
    if (!modemVerifyEnabled_) {
        return;
    }
    if (!rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_ ||
        !online_ || lock_ == nullptr || dmaBytes_ == nullptr) {
        setProperty("ufs-modem-verify-skipped", true);
        setNumberProperty(this, "ufs-modem-verify-stage", 1U);
        setProperty("ufs-modem-verify-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODVFY skip reason=prerequisite\n");
        return;
    }
    if (__atomic_exchange_n(&modemVerifyStarted_, 1U, __ATOMIC_ACQ_REL) != 0U) {
        return;
    }
    retain();
    thread_t thread = nullptr;
    if (kernel_thread_start(&CheeseburgerUfs::modemVerifyThread, this,
                            &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        __atomic_store_n(&modemVerifyStarted_, 0U, __ATOMIC_RELEASE);
        setProperty("ufs-modem-verify-skipped", true);
        setNumberProperty(this, "ufs-modem-verify-stage", 9U);
        setProperty("ufs-modem-verify-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODVFY skip reason=thread-start\n");
        release();
    }
}

void CheeseburgerUfs::modemVerifyThread(void *argument, wait_result_t)
{
    auto *owner = static_cast<CheeseburgerUfs *>(argument);
    // Let the root/Data services settle after the published windows before
    // issuing the full read-only sweep from a normal yielding context.
    IOSleep(5000);
    owner->runModemVerify();
    owner->release();
}

int CheeseburgerUfs::readModemInspectFile(
    const ufs::Fat16Geometry &geometry, const uint8_t *fatTable, uint32_t fatBytes,
    uint32_t firstCluster, uint32_t logicalSize, uint8_t *clusterBuffer,
    uint32_t clusterBufferBytes, uint8_t *captureBuffer, uint32_t captureBytes,
    uint32_t *reads, uint64_t *blocksRead, uint8_t digest[32],
    uint64_t *elapsedUs, uint32_t *clustersRead, const char **reason)
{
    if (geometry.cluster_bytes == 0U || geometry.sectors_per_cluster == 0U ||
        fatTable == nullptr || clusterBuffer == nullptr ||
        clusterBufferBytes < geometry.cluster_bytes || reads == nullptr ||
        blocksRead == nullptr || digest == nullptr || elapsedUs == nullptr ||
        clustersRead == nullptr || reason == nullptr || logicalSize == 0U ||
        firstCluster < 2U || firstCluster >= geometry.data_clusters + 2U) {
        if (reason != nullptr) *reason = "arguments";
        return kModemInspectReadStructure;
    }
    if (captureBuffer != nullptr && logicalSize > captureBytes) {
        *reason = "capture-bounds";
        return kModemInspectReadStructure;
    }
    uint32_t clustersNeeded = 0U;
    if (!ufs::fat16_cluster_count_for_size(logicalSize, geometry.cluster_bytes,
                                           &clustersNeeded)) {
        *reason = "cluster-count";
        return kModemInspectReadStructure;
    }
    if (!ufs::fat16_chain_shape_valid(fatTable, fatBytes, firstCluster,
                                      clustersNeeded, geometry.data_clusters)) {
        *reason = "chain-shape";
        return kModemInspectReadStructure;
    }
    const uint64_t blocksNeeded =
        static_cast<uint64_t>(clustersNeeded) * geometry.sectors_per_cluster;
    if (*reads > kModemVerifyMaxReads || *blocksRead > kModemVerifyMaxBlocks ||
        clustersNeeded > kModemVerifyMaxReads - *reads ||
        blocksNeeded > kModemVerifyMaxBlocks - *blocksRead) {
        *reason = "budget";
        return kModemInspectReadBudget;
    }

    const uint64_t began = mach_absolute_time();
    SHA256_CTX context;
    uint8_t localDigest[32] = {};
    SHA256_Init(&context);
    uint32_t cluster = firstCluster;
    uint32_t remaining = logicalSize;
    uint32_t staged = 0U;
    for (uint32_t step = 0U; step < clustersNeeded; ++step) {
        uint64_t block = 0ULL;
        if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    cluster, &block)) {
            *reason = "cluster";
            return kModemInspectReadStructure;
        }
        if (!readModemVerifyBlocks(block, geometry.sectors_per_cluster,
                                   clusterBuffer, clusterBufferBytes,
                                   reads, blocksRead)) {
            *reason = "read";
            return kModemInspectReadStructure;
        }
        const uint32_t take = remaining > geometry.cluster_bytes ?
            geometry.cluster_bytes : remaining;
        if (captureBuffer != nullptr) {
            memcpy(captureBuffer + staged, clusterBuffer, take);
        }
        SHA256_Update(&context, clusterBuffer, take);
        staged += take;
        remaining -= take;
        uint32_t next = 0U;
        bool eoc = false;
        if (!ufs::fat16_table_next_cluster(fatTable, fatBytes, cluster,
                                           &next, &eoc)) {
            *reason = "fat";
            return kModemInspectReadStructure;
        }
        if (step + 1U < clustersNeeded) {
            if (eoc) {
                *reason = "chain-short";
                return kModemInspectReadStructure;
            }
            cluster = next;
        } else if (!eoc) {
            *reason = "chain-long";
            return kModemInspectReadStructure;
        }
        if ((*reads & 0x3fU) == 0U) {
            IOSleep(1);
        }
    }
    if (remaining != 0U || staged != logicalSize) {
        *reason = "file-shape";
        return kModemInspectReadStructure;
    }
    SHA256_Final(localDigest, &context);
    uint64_t ns = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
    memcpy(digest, localDigest, sizeof(localDigest));
    *elapsedUs = (ns + 500ULL) / 1000ULL;
    *clustersRead = clustersNeeded;
    *reason = "ok";
    return kModemInspectReadOk;
}

int CheeseburgerUfs::readModemRehearsalFile(
    const ufs::Fat16Geometry &geometry, const uint8_t *fatTable,
    uint32_t fatBytes, uint32_t firstCluster, uint32_t logicalSize,
    uint8_t *clusterBuffer, uint32_t clusterBufferBytes,
    rehearsal::LoadRehearsal *machine, uint32_t *reads, uint64_t *blocksRead,
    uint8_t digest[32], uint64_t *elapsedUs, uint32_t *clustersRead,
    const char **reason)
{
    if (geometry.cluster_bytes == 0U || geometry.sectors_per_cluster == 0U ||
        fatTable == nullptr || clusterBuffer == nullptr ||
        clusterBufferBytes < geometry.cluster_bytes || machine == nullptr ||
        reads == nullptr || blocksRead == nullptr || digest == nullptr ||
        elapsedUs == nullptr || clustersRead == nullptr || reason == nullptr ||
        logicalSize == 0U || firstCluster < 2U ||
        firstCluster >= geometry.data_clusters + 2U) {
        if (reason != nullptr) *reason = "arguments";
        return kModemInspectReadStructure;
    }
    uint32_t clustersNeeded = 0U;
    if (!ufs::fat16_cluster_count_for_size(logicalSize, geometry.cluster_bytes,
                                           &clustersNeeded)) {
        *reason = "cluster-count";
        return kModemInspectReadStructure;
    }
    if (!ufs::fat16_chain_shape_valid(fatTable, fatBytes, firstCluster,
                                      clustersNeeded, geometry.data_clusters)) {
        *reason = "chain-shape";
        return kModemInspectReadStructure;
    }
    const uint64_t blocksNeeded =
        static_cast<uint64_t>(clustersNeeded) * geometry.sectors_per_cluster;
    if (*reads > kModemVerifyMaxReads || *blocksRead > kModemVerifyMaxBlocks ||
        clustersNeeded > kModemVerifyMaxReads - *reads ||
        blocksNeeded > kModemVerifyMaxBlocks - *blocksRead) {
        *reason = "budget";
        return kModemInspectReadBudget;
    }

    const uint64_t began = mach_absolute_time();
    SHA256_CTX context;
    uint8_t localDigest[32] = {};
    SHA256_Init(&context);
    uint32_t cluster = firstCluster;
    uint32_t remaining = logicalSize;
    uint32_t staged = 0U;
    for (uint32_t step = 0U; step < clustersNeeded; ++step) {
        uint64_t block = 0ULL;
        if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    cluster, &block)) {
            *reason = "cluster";
            return kModemInspectReadStructure;
        }
        if (!readModemVerifyBlocks(block, geometry.sectors_per_cluster,
                                   clusterBuffer, clusterBufferBytes,
                                   reads, blocksRead)) {
            *reason = "read";
            return kModemInspectReadStructure;
        }
        const uint32_t take = remaining > geometry.cluster_bytes ?
            geometry.cluster_bytes : remaining;
        const rehearsal::RehearsalError writeError =
            machine->writeSourceChunk(clusterBuffer, take);
        if (writeError != rehearsal::RehearsalError::Ok) {
            *reason = rehearsal::rehearsalErrorName(writeError);
            return kModemInspectReadStructure;
        }
        SHA256_Update(&context, clusterBuffer, take);
        staged += take;
        remaining -= take;
        uint32_t next = 0U;
        bool eoc = false;
        if (!ufs::fat16_table_next_cluster(fatTable, fatBytes, cluster,
                                           &next, &eoc)) {
            *reason = "fat";
            return kModemInspectReadStructure;
        }
        if (step + 1U < clustersNeeded) {
            if (eoc) {
                *reason = "chain-short";
                return kModemInspectReadStructure;
            }
            cluster = next;
        } else if (!eoc) {
            *reason = "chain-long";
            return kModemInspectReadStructure;
        }
        if ((*reads & 0x3fU) == 0U) IOSleep(1);
    }
    if (remaining != 0U || staged != logicalSize) {
        *reason = "file-shape";
        return kModemInspectReadStructure;
    }
    SHA256_Final(localDigest, &context);
    uint64_t ns = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
    memcpy(digest, localDigest, sizeof(localDigest));
    *elapsedUs = (ns + 500ULL) / 1000ULL;
    *clustersRead = clustersNeeded;
    *reason = "ok";
    return kModemInspectReadOk;
}

bool CheeseburgerUfs::runModemInspect()
{
    const uint64_t started = mach_absolute_time();
    uint32_t stage = 1U;
    uint32_t reads = 0U;
    uint64_t blocksRead = 0ULL;
    uint32_t completedFiles = 0U;
    uint32_t unreadCount = 0U;
    uint32_t sizeDiffCount = 0U;
    uint32_t digestDiffCount = 0U;
    uint32_t failedTarget = 0U;
    const char *failedName = "none";
    const char *reason = "prerequisite";
    bool ok = false;
    uint8_t *fatTables = nullptr;
    uint8_t *directory = nullptr;
    uint8_t *mdtBuffer = nullptr;
    uint8_t *b00b01Buffer = nullptr;
    ufs::Fat16Geometry geometry = {};
    ufs::Fat16Entry imageDirectory = {};
    bool imageDone = false;
    uint32_t fatBytes = 0U;
    uint32_t rootBytes = 0U;
    uint32_t imageCluster = 0U;
    uint64_t imageLba = 0ULL;
    uint32_t ph14Filesz = 0U;
    uint32_t ph14Memsz = 0U;
    bool mdtConcatChecked = false;
    bool mdtConcatOk = false;
    ModemInspectTarget targets[modem::kFileCount + inspect::kAuxiliaryFileCount];
    ModemInspectResult results[modem::kFileCount + inspect::kAuxiliaryFileCount] = {};
    uint32_t order[modem::kFileCount + inspect::kAuxiliaryFileCount] = {};
    uint32_t orderCount = 0U;
    constexpr uint32_t kTargetCount =
        modem::kFileCount + inspect::kAuxiliaryFileCount;
    for (uint32_t i = 0U; i < modem::kFileCount; ++i) {
        targets[i] = {modem::kFiles[i].name, modem::kFiles[i].short_name,
                      modem::kFiles[i].sha256, modem::kFiles[i].size,
                      modem::kFiles[i].program_header_index,
                      modem::kFiles[i].mem_size, 0U};
    }
    for (uint32_t i = 0U; i < inspect::kAuxiliaryFileCount; ++i) {
        targets[modem::kFileCount + i] = {
            inspect::kAuxiliaryFiles[i].name,
            inspect::kAuxiliaryFiles[i].short_name,
            inspect::kAuxiliaryFiles[i].sha256,
            inspect::kAuxiliaryFiles[i].size,
            inspect::kAuxiliaryFiles[i].program_header_index < 0 ?
                0xffffffffU : static_cast<uint32_t>(inspect::kAuxiliaryFiles[i].program_header_index),
            0U, static_cast<uint8_t>(i + 1U)};
    }
    order[orderCount++] = modem::kFileCount + inspect::kAuxiliaryMbaIndex;
    order[orderCount++] = modem::kFileCount + inspect::kAuxiliaryMdtIndex;
    order[orderCount++] = modem::kFileCount + inspect::kAuxiliaryB00Index;
    order[orderCount++] = modem::kFileCount + inspect::kAuxiliaryB01Index;
    order[orderCount++] = inspect::kB14ManifestIndex;
    for (uint32_t i = 0U; i < modem::kFileCount; ++i) {
        if (i != inspect::kB14ManifestIndex) {
            order[orderCount++] = i;
        }
    }
    order[orderCount++] = modem::kFileCount + inspect::kAuxiliaryWlanIndex;

    IOLog("CheeseburgerUfs: CUFSMODINV start seg=%u aux=%u total=%u peak=%u max-reads=%u max-blocks=%llu max-stream=%u\n",
          modem::kFileCount, inspect::kAuxiliaryFileCount, kTargetCount,
          kModemInspectPeakBufferBytes, kModemVerifyMaxReads,
          static_cast<unsigned long long>(kModemVerifyMaxBlocks),
          kModemInspectMaxStreamBytes);

    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr ||
        !rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_) {
        stage = 1U;
        reason = "prerequisite";
        goto done;
    }

    stage = 2U;
    fatTables = static_cast<uint8_t *>(IOMalloc(kModemVerifyFatTablesBytes));
    directory = static_cast<uint8_t *>(IOMalloc(kModemVerifyDirectoryBytes));
    mdtBuffer = static_cast<uint8_t *>(IOMalloc(kModemInspectMdtBufferBytes));
    b00b01Buffer = static_cast<uint8_t *>(IOMalloc(kModemInspectB00B01BufferBytes));
    if (fatTables == nullptr || directory == nullptr || mdtBuffer == nullptr ||
        b00b01Buffer == nullptr) {
        reason = "alloc";
        goto done;
    }

    stage = 3U;
    if (!readModemVerifyBlocks(ufs::kModemPartitionFirstLba, 1U, directory,
                               kModemVerifyDirectoryBytes, &reads, &blocksRead) ||
        !ufs::fat16_parse_modem_bpb(directory, kLogicalBlockBytes,
                                    ufs::kModemPartitionBlocks, &geometry)) {
        reason = "bpb";
        goto done;
    }
    fatBytes = geometry.fat_size_sectors * geometry.bytes_per_sector;
    if (fatBytes != kModemVerifyFatBytes ||
        geometry.bytes_per_sector != kLogicalBlockBytes ||
        geometry.sectors_per_cluster != ufs::kModemFatSectorsPerCluster ||
        !readModemVerifyBlocks(
            ufs::kModemPartitionFirstLba + geometry.reserved_sectors,
            geometry.fat_count * geometry.fat_size_sectors,
            fatTables, kModemVerifyFatTablesBytes, &reads, &blocksRead) ||
        memcmp(fatTables, fatTables + fatBytes, fatBytes) != 0) {
        reason = "fat";
        goto done;
    }

    stage = 4U;
    rootBytes = geometry.root_dir_sectors * kLogicalBlockBytes;
    if (rootBytes > kModemVerifyDirectoryBytes ||
        !readModemVerifyBlocks(
            ufs::kModemPartitionFirstLba + geometry.root_dir_start_sector,
            geometry.root_dir_sectors, directory, kModemVerifyDirectoryBytes,
            &reads, &blocksRead) ||
        !ufs::fat16_find_unique_short_entry(
            directory, rootBytes, ufs::kModemImageDirectoryShortName,
            &imageDirectory) ||
        (imageDirectory.attributes & 0x18U) != 0x10U ||
        imageDirectory.size != 0U || imageDirectory.first_cluster < 2U ||
        imageDirectory.first_cluster >= geometry.data_clusters + 2U) {
        reason = "root-image";
        goto done;
    }

    stage = 5U;
    imageCluster = imageDirectory.first_cluster;
    for (uint32_t step = 0U; step < kModemVerifyMaxImageDirClusters; ++step) {
        if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    imageCluster, &imageLba) ||
            !readModemVerifyBlocks(imageLba, geometry.sectors_per_cluster,
                                   directory, kModemVerifyDirectoryBytes,
                                   &reads, &blocksRead)) {
            reason = "image-read";
            goto done;
        }
        const uint32_t directoryBytes =
            geometry.sectors_per_cluster * kLogicalBlockBytes;
        for (uint32_t i = 0U; i < kTargetCount; ++i) {
            ufs::Fat16DirectoryMatch match = {};
            if (!ufs::fat16_scan_short_name(directory, directoryBytes,
                                            targets[i].short_name, &match)) {
                reason = "dir-scan";
                goto done;
            }
            if (match.count == 0U) {
                continue;
            }
            if (results[i].matches == 0U) {
                results[i].attributes = match.first.attributes;
                results[i].first_cluster = match.first.first_cluster;
                results[i].size = match.first.size;
            }
            if (match.high_cluster_nonzero) {
                results[i].flags |= kModemInspectHighCluster;
            }
            results[i].matches += match.count;
        }
        uint32_t next = 0U;
        bool eoc = false;
        if (!ufs::fat16_table_next_cluster(fatTables, fatBytes, imageCluster,
                                           &next, &eoc)) {
            reason = "image-fat";
            goto done;
        }
        if (eoc) {
            imageDone = true;
            break;
        }
        imageCluster = next;
    }
    if (!imageDone) {
        reason = "image-loop";
        goto done;
    }

    stage = 6U;
    for (uint32_t i = 0U; i < kTargetCount; ++i) {
        const uint32_t sizeDiff = results[i].matches == 1U &&
            results[i].size != targets[i].expected_size ? 1U : 0U;
        if (sizeDiff != 0U) {
            sizeDiffCount++;
        }
        if (i < modem::kFileCount) {
            IOLog("CheeseburgerUfs: CUFSMODINV meta n=%02u name=%s matches=%u attr=0x%02x cluster=%u size=%u expected=%u size-diff=%u\n",
                  i + 1U, targets[i].name, results[i].matches,
                  results[i].attributes, results[i].first_cluster,
                  results[i].size, targets[i].expected_size, sizeDiff);
        } else {
            IOLog("CheeseburgerUfs: CUFSMODINV auxmeta n=%02u name=%s matches=%u attr=0x%02x cluster=%u size=%u expected=%u size-diff=%u\n",
                  i - modem::kFileCount + 1U, targets[i].name,
                  results[i].matches, results[i].attributes,
                  results[i].first_cluster, results[i].size,
                  targets[i].expected_size, sizeDiff);
        }
    }

    for (uint32_t i = 0U; i < kTargetCount; ++i) {
        if (failedTarget != 0U) {
            break;
        }
        const ModemInspectResult &result = results[i];
        const ModemInspectTarget &target = targets[i];
        if (result.matches == 0U) {
            failedTarget = i + 1U;
            failedName = target.name;
            reason = "missing-target";
            break;
        }
        if (result.matches > 1U) {
            failedTarget = i + 1U;
            failedName = target.name;
            reason = "duplicate-target";
            break;
        }
        if ((result.attributes & 0x18U) != 0U) {
            failedTarget = i + 1U;
            failedName = target.name;
            reason = "target-attrs";
            break;
        }
        bool sizeSafe = false;
        if (target.kind == 2U) {
            sizeSafe = result.size >= 52U &&
                result.size <= kModemInspectMdtBufferBytes;
        } else if (target.kind == 3U || target.kind == 4U) {
            sizeSafe = result.size != 0U &&
                result.size <= kModemInspectB00B01BufferBytes;
        } else {
            sizeSafe = result.size != 0U &&
                result.size <= kModemInspectMaxStreamBytes;
        }
        if (!sizeSafe) {
            failedTarget = i + 1U;
            failedName = target.name;
            reason = "size-bounds";
            break;
        }
        if ((result.flags & kModemInspectHighCluster) != 0U ||
            result.first_cluster < 2U ||
            result.first_cluster >= geometry.data_clusters + 2U) {
            failedTarget = i + 1U;
            failedName = target.name;
            reason = "target-cluster";
            break;
        }
    }
    if (failedTarget == 0U &&
        results[modem::kFileCount + inspect::kAuxiliaryB00Index].size +
            results[modem::kFileCount + inspect::kAuxiliaryB01Index].size >
            kModemInspectB00B01BufferBytes) {
        failedTarget = modem::kFileCount + inspect::kAuxiliaryB01Index + 1U;
        failedName = "MODEM.B01";
        reason = "b00b01-bounds";
    }
    if (failedTarget != 0U) {
        goto done;
    }

    stage = 7U;
    for (uint32_t oi = 0U; oi < orderCount; ++oi) {
        const uint32_t t = order[oi];
        const ModemInspectTarget &target = targets[t];
        ModemInspectResult &result = results[t];
        uint8_t *capture = nullptr;
        uint32_t captureBytes = 0U;
        if (target.kind == 2U) {
            capture = mdtBuffer;
            captureBytes = kModemInspectMdtBufferBytes;
        } else if (target.kind == 3U) {
            capture = b00b01Buffer;
            captureBytes = kModemInspectB00B01BufferBytes;
        } else if (target.kind == 4U) {
            const uint32_t b00Size =
                results[modem::kFileCount + inspect::kAuxiliaryB00Index].size;
            capture = b00b01Buffer + b00Size;
            captureBytes = kModemInspectB00B01BufferBytes - b00Size;
        }
        uint8_t digest[32] = {};
        uint64_t elapsedUs = 0ULL;
        uint32_t clusters = 0U;
        const char *readReason = "ok";
        const int readStatus = readModemInspectFile(
            geometry, fatTables, fatBytes, result.first_cluster, result.size,
            directory, kModemVerifyDirectoryBytes, capture, captureBytes,
            &reads, &blocksRead, digest, &elapsedUs, &clusters, &readReason);
        if (readStatus == kModemInspectReadBudget) {
            result.flags |= kModemInspectUnread;
            unreadCount++;
            IOLog("CheeseburgerUfs: CUFSMODINV unread n=%02u name=%s size=%u expected=%u reason=budget\n",
                  t < modem::kFileCount ? t + 1U : t - modem::kFileCount + 1U,
                  target.name, result.size, target.expected_size);
            continue;
        }
        if (readStatus != kModemInspectReadOk) {
            stage = 7U;
            reason = readReason;
            failedTarget = t + 1U;
            failedName = target.name;
            goto done;
        }
        result.flags |= kModemInspectHashRead;
        result.clusters = clusters;
        result.elapsed_us = elapsedUs;
        memcpy(result.digest, digest, sizeof(digest));
        const bool sizeOk = result.size == target.expected_size;
        const bool hashOk = sizeOk && memcmp(digest, target.expected_hash, 32U) == 0;
        if (!sizeOk) {
            result.flags |= kModemInspectSizeDiff;
        }
        if (hashOk) {
            result.flags |= kModemInspectHashOk;
        } else {
            digestDiffCount++;
        }
        completedFiles++;

        char digestHex[65];
        formatSha256Hex(digest, digestHex);
        if (t < modem::kFileCount) {
            IOLog("CheeseburgerUfs: CUFSMODINV hash n=%02u name=%s size=%u expected=%u digest=%s hash-ok=%u\n",
                  t + 1U, target.name, result.size, target.expected_size,
                  digestHex, hashOk ? 1U : 0U);
        } else {
            IOLog("CheeseburgerUfs: CUFSMODINV auxhash n=%02u name=%s size=%u expected=%u digest=%s hash-ok=%u\n",
                  t - modem::kFileCount + 1U, target.name, result.size,
                  target.expected_size, digestHex, hashOk ? 1U : 0U);
        }

        if (t == inspect::kB14ManifestIndex) {
            const bool prefixOk = result.size == inspect::kB14PrefixSize &&
                memcmp(digest, inspect::kOfflineB14Prefix1188Sha256, 32U) == 0;
            if (prefixOk) {
                result.flags |= kModemInspectPrefixOk;
            }
            char prefixHex[65];
            formatSha256Hex(inspect::kOfflineB14Prefix1188Sha256, prefixHex);
            IOLog("CheeseburgerUfs: CUFSMODINV b14 size=%u offline-full=%u digest=%s prefix-size=%u prefix-sha256=%s prefix-ok=%u full-ok=%u\n",
                  result.size, inspect::kOfflineB14Size, digestHex,
                  inspect::kB14PrefixSize, prefixHex, prefixOk ? 1U : 0U,
                  hashOk ? 1U : 0U);
        }

        if (t == modem::kFileCount + inspect::kAuxiliaryMdtIndex) {
            ufs::Elf32Layout layout = {};
            if (!ufs::elf32_parse_layout(mdtBuffer, result.size, &layout)) {
                stage = 8U;
                reason = "mdt-elf";
                failedTarget = t + 1U;
                failedName = target.name;
                goto done;
            }
            for (uint32_t index = 0U; index < layout.program_header_count; ++index) {
                ufs::Elf32ProgramHeader ph = {};
                if (!ufs::elf32_program_header(mdtBuffer, result.size, layout,
                                               index, &ph)) {
                    stage = 8U;
                    reason = "mdt-ph";
                    failedTarget = t + 1U;
                    failedName = target.name;
                    goto done;
                }
                IOLog("CheeseburgerUfs: CUFSMODINV ph i=%02u type=%u offset=%u paddr=0x%08x filesz=%u memsz=%u flags=0x%08x align=%u\n",
                      index, ph.type, ph.offset, ph.paddr, ph.filesz, ph.memsz,
                      ph.flags, ph.align);
            }
            if (layout.program_header_count <= inspect::kB14ProgramHeaderIndex) {
                stage = 8U;
                reason = "mdt-ph14-missing";
                failedTarget = t + 1U;
                failedName = target.name;
                goto done;
            }
            ufs::Elf32ProgramHeader ph14 = {};
            if (!ufs::elf32_program_header(mdtBuffer, result.size, layout,
                                           inspect::kB14ProgramHeaderIndex, &ph14)) {
                stage = 8U;
                reason = "mdt-ph14";
                failedTarget = t + 1U;
                failedName = target.name;
                goto done;
            }
            ph14Filesz = ph14.filesz;
            ph14Memsz = ph14.memsz;
            const uint32_t liveB14 =
                results[inspect::kB14ManifestIndex].size;
            IOLog("CheeseburgerUfs: CUFSMODINV ph14 p-filesz=%u p-memsz=%u live-b14=%u expected-filesz=%u expected-memsz=%u filesz-live-ok=%u filesz-expected-ok=%u memsz-expected-ok=%u\n",
                  ph14Filesz, ph14Memsz, liveB14,
                  inspect::kOfflineMdtPh14Filesz,
                  inspect::kOfflineMdtPh14Memsz,
                  ph14Filesz == liveB14 ? 1U : 0U,
                  ph14Filesz == inspect::kOfflineMdtPh14Filesz ? 1U : 0U,
                  ph14Memsz == inspect::kOfflineMdtPh14Memsz ? 1U : 0U);
            for (uint32_t i = 0U; i < modem::kFileCount; ++i) {
                const uint32_t phIndex = modem::kFiles[i].program_header_index;
                if (phIndex >= layout.program_header_count) {
                    stage = 8U;
                    reason = "mdt-ph-index";
                    failedTarget = i + 1U;
                    failedName = modem::kFiles[i].name;
                    goto done;
                }
                ufs::Elf32ProgramHeader ph = {};
                if (!ufs::elf32_program_header(mdtBuffer, result.size, layout,
                                               phIndex, &ph)) {
                    stage = 8U;
                    reason = "mdt-ph-read";
                    failedTarget = i + 1U;
                    failedName = modem::kFiles[i].name;
                    goto done;
                }
                IOLog("CheeseburgerUfs: CUFSMODINV phmap n=%02u name=%s ph=%u filesz=%u memsz=%u live=%u expected=%u filesz-live-ok=%u filesz-expected-ok=%u memsz-expected-ok=%u\n",
                      i + 1U, modem::kFiles[i].name, phIndex,
                      ph.filesz, ph.memsz, results[i].size,
                      modem::kFiles[i].size,
                      ph.filesz == results[i].size ? 1U : 0U,
                      ph.filesz == modem::kFiles[i].size ? 1U : 0U,
                      ph.memsz == modem::kFiles[i].mem_size ? 1U : 0U);
            }
        }

        if (t == modem::kFileCount + inspect::kAuxiliaryB01Index) {
            const uint32_t mdtIndex =
                modem::kFileCount + inspect::kAuxiliaryMdtIndex;
            const uint32_t b00Index =
                modem::kFileCount + inspect::kAuxiliaryB00Index;
            const uint32_t b01Index =
                modem::kFileCount + inspect::kAuxiliaryB01Index;
            const bool allRead =
                (results[mdtIndex].flags & kModemInspectHashRead) != 0U &&
                (results[b00Index].flags & kModemInspectHashRead) != 0U &&
                (results[b01Index].flags & kModemInspectHashRead) != 0U;
            if (allRead) {
                mdtConcatChecked = true;
                const uint32_t total =
                    results[b00Index].size + results[b01Index].size;
                const bool lengthOk = total == results[mdtIndex].size;
                const bool bytesOk = lengthOk &&
                    memcmp(b00b01Buffer, mdtBuffer, total) == 0;
                mdtConcatOk = bytesOk;
                IOLog("CheeseburgerUfs: CUFSMODINV concat b00=%u b01=%u total=%u mdt=%u length-ok=%u bytes-ok=%u\n",
                      results[b00Index].size, results[b01Index].size, total,
                      results[mdtIndex].size, lengthOk ? 1U : 0U,
                      bytesOk ? 1U : 0U);
            }
        }
    }

    stage = 0U;
    reason = "complete";
    ok = true;

done:
    if (fatTables != nullptr) IOFree(fatTables, kModemVerifyFatTablesBytes);
    if (directory != nullptr) IOFree(directory, kModemVerifyDirectoryBytes);
    if (mdtBuffer != nullptr) IOFree(mdtBuffer, kModemInspectMdtBufferBytes);
    if (b00b01Buffer != nullptr) IOFree(b00b01Buffer, kModemInspectB00B01BufferBytes);
    uint64_t totalNs = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time() - started, &totalNs);
    const uint64_t totalUs = (totalNs + 500ULL) / 1000ULL;
    const bool b14Read =
        (results[inspect::kB14ManifestIndex].flags & kModemInspectHashRead) != 0U;
    const bool b14PrefixOk =
        (results[inspect::kB14ManifestIndex].flags & kModemInspectPrefixOk) != 0U;
    char b14DigestHex[65] = "unread";
    if (b14Read) {
        formatSha256Hex(results[inspect::kB14ManifestIndex].digest, b14DigestHex);
    }
    setProperty("ufs-modem-inspect-ok", ok);
    setNumberProperty(this, "ufs-modem-inspect-stage", stage);
    setNumberProperty(this, "ufs-modem-inspect-read", completedFiles);
    setNumberProperty(this, "ufs-modem-inspect-total", kTargetCount);
    setNumberProperty(this, "ufs-modem-inspect-unread", unreadCount);
    setNumberProperty(this, "ufs-modem-inspect-size-diffs", sizeDiffCount);
    setNumberProperty(this, "ufs-modem-inspect-digest-diffs", digestDiffCount);
    setNumberProperty(this, "ufs-modem-inspect-reads", reads);
    setNumberProperty(this, "ufs-modem-inspect-blocks", blocksRead);
    setNumberProperty(this, "ufs-modem-inspect-elapsed-us", totalUs);
    setNumberProperty(this, "ufs-modem-inspect-peak-bytes", kModemInspectPeakBufferBytes);
    setNumberProperty(this, "ufs-modem-inspect-failed", failedTarget);
    setNumberProperty(this, "ufs-modem-inspect-b14-size", results[inspect::kB14ManifestIndex].size);
    setProperty("ufs-modem-inspect-b14-prefix-ok", b14PrefixOk);
    setProperty("ufs-modem-inspect-b14-digest", b14DigestHex);
    setNumberProperty(this, "ufs-modem-inspect-ph14-filesz", ph14Filesz);
    setNumberProperty(this, "ufs-modem-inspect-ph14-memsz", ph14Memsz);
    setProperty("ufs-modem-inspect-mdt-concat-ok", mdtConcatOk);
    IOLog("CheeseburgerUfs: CUFSMODINV done ok=%u stage=%u read=%u/%u unread=%u size-diffs=%u digest-diffs=%u reads=%u blocks=%llu us=%llu peak=%u b14-prefix-ok=%u mdt-concat-checked=%u mdt-concat-ok=%u ph14-filesz=%u ph14-memsz=%u failed=%u name=%s reason=%s\n",
          ok ? 1U : 0U, stage, completedFiles, kTargetCount, unreadCount,
          sizeDiffCount, digestDiffCount, reads,
          static_cast<unsigned long long>(blocksRead),
          static_cast<unsigned long long>(totalUs),
          kModemInspectPeakBufferBytes, b14PrefixOk ? 1U : 0U,
          mdtConcatChecked ? 1U : 0U, mdtConcatOk ? 1U : 0U,
          ph14Filesz, ph14Memsz, failedTarget, failedName, reason);
    return ok;
}

void CheeseburgerUfs::startModemInspectIfRequested()
{
    if (!modemInspectEnabled_) {
        return;
    }
    if (modemVerifyEnabled_) {
        setProperty("ufs-modem-inspect-skipped", true);
        setNumberProperty(this, "ufs-modem-inspect-stage", 1U);
        setProperty("ufs-modem-inspect-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODINV skip reason=strict-selected\n");
        return;
    }
    if (!rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_ ||
        !online_ || lock_ == nullptr || dmaBytes_ == nullptr) {
        setProperty("ufs-modem-inspect-skipped", true);
        setNumberProperty(this, "ufs-modem-inspect-stage", 1U);
        setProperty("ufs-modem-inspect-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODINV skip reason=prerequisite\n");
        return;
    }
    if (__atomic_exchange_n(&modemInspectStarted_, 1U, __ATOMIC_ACQ_REL) != 0U) {
        return;
    }
    retain();
    thread_t thread = nullptr;
    if (kernel_thread_start(&CheeseburgerUfs::modemInspectThread, this,
                            &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        __atomic_store_n(&modemInspectStarted_, 0U, __ATOMIC_RELEASE);
        setProperty("ufs-modem-inspect-skipped", true);
        setNumberProperty(this, "ufs-modem-inspect-stage", 9U);
        setProperty("ufs-modem-inspect-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODINV skip reason=thread-start\n");
        release();
    }
}

void CheeseburgerUfs::modemInspectThread(void *argument, wait_result_t)
{
    auto *owner = static_cast<CheeseburgerUfs *>(argument);
    IOSleep(5000);
    owner->runModemInspect();
    owner->release();
}

bool CheeseburgerUfs::runModemRehearsal()
{
    constexpr uint32_t kAuxCount = 4U;
    constexpr uint32_t kTargetCount = modem::kFileCount + kAuxCount;
    const uint64_t started = mach_absolute_time();
    uint32_t stage = 1U;
    uint32_t reads = 0U;
    uint64_t blocksRead = 0ULL;
    uint32_t completedSegments = 0U;
    uint32_t completedFiles = 0U;
    uint32_t completedZero = 0U;
    uint32_t failedPh = 0U;
    uint64_t completedFileBytes = 0ULL;
    uint64_t completedMemBytes = 0ULL;
    uint64_t completedTailZero = 0ULL;
    uint64_t completedGapBytes = 0ULL;
    const char *failedName = "none";
    const char *reason = "prerequisite";
    const char *readReason = "ok";
    bool ok = false;
    bool cleanupOk = false;
    uint32_t allocations = 0U;
    uint32_t frees = 0U;
    uint8_t *fatTables = nullptr;
    uint8_t *directory = nullptr;
    uint8_t *mdtBuffer = nullptr;
    uint8_t *b00b01Buffer = nullptr;
    uint8_t *segmentWindow = nullptr;
    ufs::Fat16Geometry geometry = {};
    ufs::Fat16Entry imageDirectory = {};
    ModemInspectTarget targets[kTargetCount];
    ModemInspectResult results[kTargetCount] = {};
    mssplan::LoadPlan plan = {};
    rehearsal::LoadRehearsal machine;
    mssplan::PlanError planError = mssplan::PlanError::Ok;
    rehearsal::RehearsalError machineError = rehearsal::RehearsalError::Ok;
    uint32_t b00Size = 0U;
    uint32_t b01Size = 0U;
    uint32_t mdtSize = 0U;
    uint32_t fatBytes = 0U;
    uint32_t rootBytes = 0U;
    uint32_t imageCluster = 0U;
    uint64_t imageLba = 0ULL;
    bool imageDone = false;

    IOLog("CheeseburgerUfs: CUFSMODRHY start profile=200908 targets=29 segs=28 files=25 zero=3 peak=%llu window=%u max-reads=%u max-blocks=%llu ordinary=1\n",
          static_cast<unsigned long long>(kModemRehearsePeakBufferBytes),
          kModemRehearseWindowBytes, kModemVerifyMaxReads,
          static_cast<unsigned long long>(kModemVerifyMaxBlocks));

    if (!online_ || lock_ == nullptr || dmaBytes_ == nullptr ||
        !rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_) {
        stage = 1U;
        reason = "prerequisite";
        goto done;
    }

    stage = 2U;
    fatTables = static_cast<uint8_t *>(IOMalloc(kModemVerifyFatTablesBytes));
    if (fatTables != nullptr) ++allocations;
    directory = static_cast<uint8_t *>(IOMalloc(kModemVerifyDirectoryBytes));
    if (directory != nullptr) ++allocations;
    mdtBuffer = static_cast<uint8_t *>(IOMalloc(kModemInspectMdtBufferBytes));
    if (mdtBuffer != nullptr) ++allocations;
    b00b01Buffer = static_cast<uint8_t *>(IOMalloc(kModemInspectB00B01BufferBytes));
    if (b00b01Buffer != nullptr) ++allocations;
    segmentWindow = static_cast<uint8_t *>(IOMalloc(kModemRehearseAllocationBytes));
    if (segmentWindow != nullptr) ++allocations;
    if (fatTables == nullptr || directory == nullptr || mdtBuffer == nullptr ||
        b00b01Buffer == nullptr || segmentWindow == nullptr) {
        reason = "alloc";
        goto done;
    }

    stage = 3U;
    if (!readModemVerifyBlocks(ufs::kModemPartitionFirstLba, 1U, directory,
                               kModemVerifyDirectoryBytes, &reads, &blocksRead) ||
        !ufs::fat16_parse_modem_bpb(directory, kLogicalBlockBytes,
                                    ufs::kModemPartitionBlocks, &geometry)) {
        reason = "bpb";
        goto done;
    }
    fatBytes = geometry.fat_size_sectors * geometry.bytes_per_sector;
    if (fatBytes != kModemVerifyFatBytes ||
        geometry.bytes_per_sector != kLogicalBlockBytes ||
        geometry.sectors_per_cluster != ufs::kModemFatSectorsPerCluster) {
        reason = "fat-geometry";
        goto done;
    }
    if (!readModemVerifyBlocks(ufs::kModemPartitionFirstLba + geometry.reserved_sectors,
                               geometry.fat_count * geometry.fat_size_sectors,
                               fatTables, kModemVerifyFatTablesBytes,
                               &reads, &blocksRead)) {
        reason = "fat-read";
        goto done;
    }
    if (memcmp(fatTables, fatTables + fatBytes, fatBytes) != 0) {
        reason = "fat-mirror";
        goto done;
    }

    stage = 4U;
    rootBytes = geometry.root_dir_sectors * kLogicalBlockBytes;
    if (rootBytes > kModemVerifyDirectoryBytes ||
        !readModemVerifyBlocks(ufs::kModemPartitionFirstLba + geometry.root_dir_start_sector,
                               geometry.root_dir_sectors, directory, kModemVerifyDirectoryBytes,
                               &reads, &blocksRead) ||
        !ufs::fat16_find_unique_short_entry(directory, rootBytes,
                                            ufs::kModemImageDirectoryShortName,
                                            &imageDirectory) ||
        (imageDirectory.attributes & 0x18U) != 0x10U ||
        imageDirectory.size != 0U || imageDirectory.first_cluster < 2U ||
        imageDirectory.first_cluster >= geometry.data_clusters + 2U) {
        reason = "root-image";
        goto done;
    }

    for (uint32_t i = 0U; i < modem::kFileCount; ++i) {
        targets[i] = {modem::kFiles[i].name, modem::kFiles[i].short_name,
                      modem::kFiles[i].sha256, modem::kFiles[i].size,
                      modem::kFiles[i].program_header_index,
                      modem::kFiles[i].mem_size, 0U};
    }
    for (uint32_t i = 0U; i < kAuxCount; ++i) {
        targets[modem::kFileCount + i] = {
            inspect::kAuxiliaryFiles[i].name,
            inspect::kAuxiliaryFiles[i].short_name,
            inspect::kAuxiliaryFiles[i].sha256,
            inspect::kAuxiliaryFiles[i].size,
            inspect::kAuxiliaryFiles[i].program_header_index < 0 ? 0xffffffffU :
                static_cast<uint32_t>(inspect::kAuxiliaryFiles[i].program_header_index),
            0U, static_cast<uint8_t>(i + 1U)};
    }

    stage = 5U;
    imageCluster = imageDirectory.first_cluster;
    for (uint32_t step = 0U; step < kModemVerifyMaxImageDirClusters; ++step) {
        if (!ufs::fat16_cluster_lba(geometry, ufs::kModemPartitionFirstLba,
                                    imageCluster, &imageLba) ||
            !readModemVerifyBlocks(imageLba, geometry.sectors_per_cluster,
                                   directory, kModemVerifyDirectoryBytes,
                                   &reads, &blocksRead)) {
            reason = "image-read";
            goto done;
        }
        const uint32_t directoryBytes =
            geometry.sectors_per_cluster * kLogicalBlockBytes;
        for (uint32_t i = 0U; i < kTargetCount; ++i) {
            ufs::Fat16DirectoryMatch match = {};
            if (!ufs::fat16_scan_short_name(directory, directoryBytes,
                                            targets[i].short_name, &match)) {
                reason = "dir-scan";
                failedName = targets[i].name;
                goto done;
            }
            if (match.count == 0U) continue;
            if (results[i].matches == 0U) {
                results[i].attributes = match.first.attributes;
                results[i].first_cluster = match.first.first_cluster;
                results[i].size = match.first.size;
            }
            if (match.high_cluster_nonzero) results[i].flags |= kModemInspectHighCluster;
            results[i].matches += match.count;
        }
        uint32_t next = 0U;
        bool eoc = false;
        if (!ufs::fat16_table_next_cluster(fatTables, fatBytes, imageCluster,
                                           &next, &eoc)) {
            reason = "image-fat";
            goto done;
        }
        if (eoc) {
            imageDone = true;
            break;
        }
        imageCluster = next;
    }
    if (!imageDone) {
        reason = "image-loop";
        goto done;
    }

    stage = 6U;
    for (uint32_t i = 0U; i < kTargetCount; ++i) {
        const ModemInspectResult &result = results[i];
        const ModemInspectTarget &target = targets[i];
        if (result.matches != 1U) {
            failedName = target.name;
            reason = result.matches == 0U ? "missing-target" : "duplicate-target";
            goto done;
        }
        if ((result.flags & kModemInspectHighCluster) != 0U) {
            failedName = target.name;
            reason = "high-cluster";
            goto done;
        }
        ufs::Fat16Entry entry = {};
        entry.attributes = static_cast<uint8_t>(result.attributes);
        entry.first_cluster = result.first_cluster;
        entry.size = result.size;
        const uint32_t failure = ufs::fat16_target_metadata_failure_mask(
            entry, target.expected_size, geometry.data_clusters);
        if (failure != 0U) {
            failedName = target.name;
            reason = (failure & 1U) != 0U ? "target-attrs" :
                ((failure & 2U) != 0U ? "target-size" : "target-cluster");
            goto done;
        }
    }

    stage = 7U;
    for (uint32_t i = 0U; i < kAuxCount; ++i) {
        const uint32_t targetIndex = modem::kFileCount + i;
        const ModemInspectTarget &target = targets[targetIndex];
        ModemInspectResult &result = results[targetIndex];
        uint8_t *capture = nullptr;
        uint32_t captureBytes = 0U;
        if (i == inspect::kAuxiliaryMdtIndex) {
            capture = mdtBuffer;
            captureBytes = kModemInspectMdtBufferBytes;
        } else if (i == inspect::kAuxiliaryB00Index) {
            capture = b00b01Buffer;
            captureBytes = kModemInspectB00B01BufferBytes;
        } else if (i == inspect::kAuxiliaryB01Index) {
            const uint32_t b00CaptureSize =
                inspect::kAuxiliaryFiles[inspect::kAuxiliaryB00Index].size;
            capture = b00b01Buffer + b00CaptureSize;
            captureBytes = kModemInspectB00B01BufferBytes - b00CaptureSize;
        }
        const int readStatus = readModemInspectFile(
            geometry, fatTables, fatBytes, result.first_cluster, result.size,
            directory, kModemVerifyDirectoryBytes, capture, captureBytes,
            &reads, &blocksRead, result.digest, &result.elapsed_us,
            &result.clusters, &readReason);
        if (readStatus != kModemInspectReadOk) {
            failedName = target.name;
            reason = readReason;
            goto done;
        }
        if (memcmp(result.digest, target.expected_hash, 32U) != 0) {
            failedName = target.name;
            reason = "aux-digest";
            goto done;
        }
        result.flags |= kModemInspectHashRead | kModemInspectHashOk;
    }

    b00Size = inspect::kAuxiliaryFiles[inspect::kAuxiliaryB00Index].size;
    b01Size = inspect::kAuxiliaryFiles[inspect::kAuxiliaryB01Index].size;
    mdtSize = inspect::kAuxiliaryFiles[inspect::kAuxiliaryMdtIndex].size;
    if (b00Size + b01Size != mdtSize ||
        memcmp(b00b01Buffer, mdtBuffer, mdtSize) != 0) {
        failedName = "MODEM.B00+MODEM.B01";
        reason = "b00b01-mismatch";
        goto done;
    }

    stage = 8U;
    planError = mssplan::compileLoadPlan(
        mdtBuffer, mdtSize, mssauth::kFirmware200908Profile, &plan);
    if (planError != mssplan::PlanError::Ok) {
        reason = mssplan::planErrorName(planError);
        goto done;
    }
    IOLog("CheeseburgerUfs: CUFSMODRHY plan ph=%u load=%u files=%u zero=%u meta=%u file-bytes=%llu mem-bytes=%llu tail-zero=%llu gaps=%llu span=%llu\n",
          plan.summary.programHeaders, plan.summary.loadableSegments,
          plan.summary.fileSegments, plan.summary.zeroSegments,
          plan.summary.metadataHeaders,
          static_cast<unsigned long long>(plan.summary.fileBytes),
          static_cast<unsigned long long>(plan.summary.memBytes),
          static_cast<unsigned long long>(plan.summary.tailZeroBytes),
          static_cast<unsigned long long>(plan.summary.gapBytes),
          static_cast<unsigned long long>(plan.summary.spanBytes));

    machineError = machine.init(plan, segmentWindow, kModemRehearseAllocationBytes);
    if (machineError != rehearsal::RehearsalError::Ok) {
        reason = rehearsal::rehearsalErrorName(machineError);
        goto done;
    }

    stage = 9U;
    for (uint32_t index = 2U; index < mssplan::kProgramHeaders; ++index) {
        const mssplan::PlanEntry &entry = plan.entries[index];
        failedPh = index;
        machineError = machine.beginSegment();
        if (machineError != rehearsal::RehearsalError::Ok) {
            failedName = entry.file != nullptr ? entry.file : "zero";
            reason = rehearsal::rehearsalErrorName(machineError);
            goto done;
        }
        const uint64_t targetOffset = entry.header.paddr - mssplan::kTargetBase;
        if (entry.action == mssplan::PlanAction::Copy) {
            const ModemInspectTarget &target = targets[entry.manifestIndex];
            uint8_t sourceDigest[32] = {};
            uint8_t destinationDigest[32] = {};
            uint64_t elapsedUs = 0ULL;
            uint32_t clusters = 0U;
            const int readStatus = readModemRehearsalFile(
                geometry, fatTables, fatBytes, results[entry.manifestIndex].first_cluster,
                entry.header.filesz, directory, kModemVerifyDirectoryBytes,
                &machine, &reads, &blocksRead, sourceDigest, &elapsedUs,
                &clusters, &readReason);
            if (readStatus != kModemInspectReadOk) {
                failedName = target.name;
                reason = readReason;
                goto done;
            }
            if (memcmp(sourceDigest, target.expected_hash, 32U) != 0) {
                failedName = target.name;
                reason = "source-digest";
                goto done;
            }
            machineError = machine.zeroTail();
            if (machineError != rehearsal::RehearsalError::Ok) {
                failedName = target.name;
                reason = rehearsal::rehearsalErrorName(machineError);
                goto done;
            }
            SHA256_CTX destinationHash;
            SHA256_Init(&destinationHash);
            SHA256_Update(&destinationHash, segmentWindow, entry.header.filesz);
            SHA256_Final(destinationDigest, &destinationHash);
            machineError = machine.finishCopy(sourceDigest, destinationDigest,
                                              target.expected_hash);
            if (machineError != rehearsal::RehearsalError::Ok) {
                failedName = target.name;
                reason = rehearsal::rehearsalErrorName(machineError);
                goto done;
            }
            char digestHex[65];
            formatSha256Hex(sourceDigest, digestHex);
            ++completedSegments;
            ++completedFiles;
            completedFileBytes += entry.header.filesz;
            completedMemBytes += entry.header.memsz;
            completedTailZero += entry.tailZero;
            completedGapBytes += entry.gapBefore;
            IOLog("CheeseburgerUfs: CUFSMODRHY seg=%02u ph=%02u copy file=%s off=%llx fs=%u ms=%u tz=%u gp=%u ok=1\n",
                  index - 1U, index, target.name,
                  static_cast<unsigned long long>(targetOffset),
                  entry.header.filesz, entry.header.memsz, entry.tailZero,
                  entry.gapBefore);
            IOLog("CheeseburgerUfs: CUFSMODRHY seg=%02u ph=%02u sha256=%s hash=1 dst=1 zero=1 clusters=%u us=%llu ok=1\n",
                  index - 1U, index, digestHex, clusters,
                  static_cast<unsigned long long>(elapsedUs));
        } else if (entry.action == mssplan::PlanAction::Zero) {
            machineError = machine.zeroTail();
            if (machineError != rehearsal::RehearsalError::Ok) {
                failedName = "zero";
                reason = rehearsal::rehearsalErrorName(machineError);
                goto done;
            }
            machineError = machine.finishZero();
            if (machineError != rehearsal::RehearsalError::Ok) {
                failedName = "zero";
                reason = rehearsal::rehearsalErrorName(machineError);
                goto done;
            }
            ++completedSegments;
            ++completedZero;
            completedMemBytes += entry.header.memsz;
            completedTailZero += entry.tailZero;
            completedGapBytes += entry.gapBefore;
            IOLog("CheeseburgerUfs: CUFSMODRHY seg=%02u ph=%02u zero file=- off=%llx fs=0 ms=%u tz=%u gp=%u ok=1\n",
                  index - 1U, index,
                  static_cast<unsigned long long>(targetOffset),
                  entry.header.memsz, entry.tailZero, entry.gapBefore);
            IOLog("CheeseburgerUfs: CUFSMODRHY seg=%02u ph=%02u sha256=zero hash=1 dst=1 zero=1 clusters=0 us=0 ok=1\n",
                  index - 1U, index);
        } else {
            failedName = entry.file != nullptr ? entry.file : "invalid";
            reason = "segment-kind";
            goto done;
        }
        failedPh = 0U;
    }

    machineError = machine.finish();
    if (machineError != rehearsal::RehearsalError::Ok) {
        reason = rehearsal::rehearsalErrorName(machineError);
        goto done;
    }
    stage = 0U;
    reason = "ok";
    ok = true;

done:
    if (fatTables != nullptr) { IOFree(fatTables, kModemVerifyFatTablesBytes); ++frees; }
    if (directory != nullptr) { IOFree(directory, kModemVerifyDirectoryBytes); ++frees; }
    if (mdtBuffer != nullptr) { IOFree(mdtBuffer, kModemInspectMdtBufferBytes); ++frees; }
    if (b00b01Buffer != nullptr) { IOFree(b00b01Buffer, kModemInspectB00B01BufferBytes); ++frees; }
    if (segmentWindow != nullptr) { IOFree(segmentWindow, kModemRehearseAllocationBytes); ++frees; }
    cleanupOk = frees == allocations;
    uint64_t totalNs = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time() - started, &totalNs);
    const uint64_t totalUs = (totalNs + 500ULL) / 1000ULL;
    setNumberProperty(this, "ufs-modem-rehearse-stage", stage);
    setProperty("ufs-modem-rehearse-ok", ok);
    setProperty("ufs-modem-rehearse-cleanup-ok", cleanupOk);
    setNumberProperty(this, "ufs-modem-rehearse-segments", completedSegments);
    setNumberProperty(this, "ufs-modem-rehearse-files", completedFiles);
    setNumberProperty(this, "ufs-modem-rehearse-zero", completedZero);
    setNumberProperty(this, "ufs-modem-rehearse-bytes", completedFileBytes);
    setNumberProperty(this, "ufs-modem-rehearse-mem-bytes", completedMemBytes);
    setNumberProperty(this, "ufs-modem-rehearse-tail-zero", completedTailZero);
    setNumberProperty(this, "ufs-modem-rehearse-gaps", completedGapBytes);
    setNumberProperty(this, "ufs-modem-rehearse-reads", reads);
    setNumberProperty(this, "ufs-modem-rehearse-blocks", blocksRead);
    setNumberProperty(this, "ufs-modem-rehearse-elapsed-us", totalUs);
    setNumberProperty(this, "ufs-modem-rehearse-peak-bytes", kModemRehearsePeakBufferBytes);
    setNumberProperty(this, "ufs-modem-rehearse-window-bytes", kModemRehearseWindowBytes);
    setNumberProperty(this, "ufs-modem-rehearse-failed-ph", failedPh);
    setProperty("ufs-modem-rehearse-failed-name", failedName);
    setProperty("ufs-modem-rehearse-reason", reason);
    IOLog("CheeseburgerUfs: CUFSMODRHY done ok=%u stage=%u reason=%s cleanup=%u segs=%u files=%u zero=%u failed-ph=%u name=%s\n",
          ok ? 1U : 0U, stage, reason, cleanupOk ? 1U : 0U,
          completedSegments, completedFiles, completedZero,
          failedPh, failedName);
    IOLog("CheeseburgerUfs: CUFSMODRHY bytes file=%llu mem=%llu tail=%llu gaps=%llu span=%llu\n",
          static_cast<unsigned long long>(completedFileBytes),
          static_cast<unsigned long long>(completedMemBytes),
          static_cast<unsigned long long>(completedTailZero),
          static_cast<unsigned long long>(completedGapBytes),
          static_cast<unsigned long long>(plan.summary.spanBytes));
    IOLog("CheeseburgerUfs: CUFSMODRHY res peak=%u win=%u reads=%u blocks=%llu us=%llu\n",
          static_cast<unsigned>(kModemRehearsePeakBufferBytes),
          kModemRehearseWindowBytes, reads,
          static_cast<unsigned long long>(blocksRead),
          static_cast<unsigned long long>(totalUs));
    return ok;
}

void CheeseburgerUfs::startModemRehearsalIfRequested()
{
    if (!modemRehearseEnabled_) return;
    if (modemVerifyEnabled_ || modemInspectEnabled_) {
        setProperty("ufs-modem-rehearse-skipped", true);
        setNumberProperty(this, "ufs-modem-rehearse-stage", 1U);
        setProperty("ufs-modem-rehearse-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODRHY skip reason=diagnostic-selected\n");
        return;
    }
    if (!rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_ ||
        !online_ || lock_ == nullptr || dmaBytes_ == nullptr) {
        setProperty("ufs-modem-rehearse-skipped", true);
        setNumberProperty(this, "ufs-modem-rehearse-stage", 1U);
        setProperty("ufs-modem-rehearse-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODRHY skip reason=prerequisite\n");
        return;
    }
    if (__atomic_exchange_n(&modemRehearseStarted_, 1U, __ATOMIC_ACQ_REL) != 0U)
        return;
    retain();
    thread_t thread = nullptr;
    if (kernel_thread_start(&CheeseburgerUfs::modemRehearsalThread, this,
                            &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        __atomic_store_n(&modemRehearseStarted_, 0U, __ATOMIC_RELEASE);
        setProperty("ufs-modem-rehearse-skipped", true);
        setNumberProperty(this, "ufs-modem-rehearse-stage", 9U);
        setProperty("ufs-modem-rehearse-ok", false);
        IOLog("CheeseburgerUfs: CUFSMODRHY skip reason=thread-start\n");
        release();
    }
}

void CheeseburgerUfs::modemRehearsalThread(void *argument, wait_result_t)
{
    auto *owner = static_cast<CheeseburgerUfs *>(argument);
    IOSleep(5000);
    owner->runModemRehearsal();
    owner->release();
}

static CheeseburgerUfs *gRootStorage = nullptr;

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
    owner->startModemVerifyIfRequested();
    owner->startModemInspectIfRequested();
    owner->startModemRehearsalIfRequested();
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
    unsigned modemCheck = 0;
    if (PE_parse_boot_argn("cufsmodem", &modemCheck, sizeof(modemCheck))) {
        modemCheckEnabled_ = modemCheck != 0U;
    }
    setProperty("ufs-modem-check-requested", modemCheckEnabled_);
    unsigned modemVerify = 0;
    if (PE_parse_boot_argn("cufsmodemverify", &modemVerify, sizeof(modemVerify))) {
        modemVerifyEnabled_ = modemVerify != 0U;
    }
    setProperty("ufs-modem-verify-requested", modemVerifyEnabled_);
    unsigned modemInspect = 0;
    if (PE_parse_boot_argn("cufsmodeminspect", &modemInspect, sizeof(modemInspect))) {
        modemInspectEnabled_ = modemInspect != 0U;
    }
    setProperty("ufs-modem-inspect-requested", modemInspectEnabled_);
    unsigned modemRehearse = 0;
    if (PE_parse_boot_argn("cufsmodemrehearse", &modemRehearse, sizeof(modemRehearse))) {
        modemRehearseEnabled_ = modemRehearse != 0U;
    }
    setProperty("ufs-modem-rehearse-requested", modemRehearseEnabled_);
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
        if (modemVerifyEnabled_ && !rootStorageEnabled_) {
            setProperty("ufs-modem-verify-skipped", true);
            IOLog("CheeseburgerUfs: CUFSMODVFY skip reason=requires-cufsroot-cufsmodem\n");
        }
        if (modemInspectEnabled_ && !rootStorageEnabled_) {
            setProperty("ufs-modem-inspect-skipped", true);
            IOLog("CheeseburgerUfs: CUFSMODINV skip reason=requires-cufsroot-cufsmodem\n");
        }
        if (modemRehearseEnabled_ && !rootStorageEnabled_) {
            setProperty("ufs-modem-rehearse-skipped", true);
            IOLog("CheeseburgerUfs: CUFSMODRHY skip reason=requires-cufsroot-cufsmodem\n");
        }

        if (readOnlyDiag_) {
            (void)runReadOnlyDiagnostic();
        } else if (challengeEnabled_) {
            (void)startTransport();
        } else {
            bool transportReady = false;
            if (rootStorageEnabled_) {
                if (!configureRootStorage() || !readShngrootManifest()) {
                    ++cheeseburger_ufs_failures;
                    panic("CUFSROOT FAIL code=%x", static_cast<unsigned>(cheeseburger_ufs_transport_failure));
                }
                gRootStorage = this;
                transportReady = true;
            }
            if (modemCheckEnabled_) {
                if (!transportReady) {
                    transportReady = bringUpTransport();
                }
                if (!transportReady) {
                    setNumberProperty(this, "ufs-modem-check-stage", 10U);
                    setProperty("ufs-modem-gpt-ok", false);
                    setProperty("ufs-modem-fat-ok", false);
                    setProperty("ufs-modem-version-ok", false);
                    IOLog("CheeseburgerUfs: CUFSMODEM ok=0 stage=10 reads=0 blocks=0 gpt=0 fat=0 ver=0 transport=%x\n",
                          static_cast<unsigned>(cheeseburger_ufs_transport_failure));
                } else {
                    uint32_t modemStage = 0;
                    uint32_t modemReads = 0;
                    uint64_t modemBlocks = 0;
                    modemCheckPassed_ = runModemPartitionCheck(&modemStage, &modemReads, &modemBlocks);
                    if (!rootStorageEnabled_) {
                        restoreQueue();
                    }
                }
            }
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
    if (gRootStorage == this) gRootStorage = nullptr;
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
    if (gRootStorage == this) gRootStorage = nullptr;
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

// The packed seed remains the immutable base on every boot.  Persistent Data
// is an authenticated overlay inside the tail-reserved window of userdata_ios:
// the root image, GPT and diagnostic marker never overlap it.
bool CheeseburgerUfs::dataStoreOpen(uint64_t blocks, uint64_t *first, const char **why)
{
    const char *reason = "";
    const unsigned mode = dataStoreMode();
    if (mode == 0U) reason = "disabled";
    else if (!online_ || shngroot_.image_bytes == 0U || lock_ == nullptr || dmaBytes_ == nullptr)
        reason = "root storage not ready";
    else if (storeOpened_) reason = "already open";
    else if (blocks == 0U || blocks > 0x7fffffffULL) reason = "invalid size";
    else {
        const uint64_t imageBlocks =
            (shngroot_.image_bytes + kLogicalBlockBytes - 1U) / kLogicalBlockBytes;
        const uint64_t reserve = dataStoreReserveBlocks();
        if (reserve >= kUserdataPartitionBlocks ||
            blocks > kUserdataPartitionBlocks - reserve) {
            reason = "window exceeds userdata_ios";
        } else if (kUserdataPartitionBlocks - reserve - blocks <
                   imageBlocks + kStoreImageGuardBlocks) {
            reason = "window overlaps root image";
        } else {
            const uint64_t start = ufs::kTargetPartitionLastLba + 1ULL - reserve - blocks;
            if (start <= ufs::kTargetPartitionFirstLba || start + blocks > ufs::kTargetPartitionLastLba + 1ULL) {
                reason = "window bounds";
            } else {
                storeFirst_ = start;
                storeBlocks_ = blocks;
                storeOpened_ = true;
                storeWritable_ = mode == 2U;
                storeFault_ = false;
                if (first) *first = storeFirst_;
                setNumberProperty(this, "ufs-data-store-first-lba", storeFirst_);
                setNumberProperty(this, "ufs-data-store-blocks", storeBlocks_);
                setNumberProperty(this, "ufs-data-store-mode", mode);
                IOLog("CheeseburgerUfs: Data store mode=%u lba=%llu blocks=%llu bytes=%llu\n",
                      mode, static_cast<unsigned long long>(storeFirst_),
                      static_cast<unsigned long long>(storeBlocks_),
                      static_cast<unsigned long long>(storeBlocks_ * kLogicalBlockBytes));
                reason = storeWritable_ ? "read-write" : "read-only";
            }
        }
    }
    if (why) *why = reason;
    return storeOpened_ && (mode == 1U || mode == 2U);
}

bool CheeseburgerUfs::dataStoreRead(uint64_t relativeBlock, uint32_t blocks, void *dst)
{
    if (!storeOpened_ || dst == nullptr || blocks == 0U || relativeBlock >= storeBlocks_ ||
        blocks > storeBlocks_ - relativeBlock || lock_ == nullptr)
        return false;
    bool ok = true;
    IOLockLock(lock_);
    while (blocks != 0U) {
        const uint32_t chunk = blocks > kMaxReadBlocks ? kMaxReadBlocks : blocks;
        if (!issueReadBlocks(storeFirst_ + relativeBlock, chunk, ufs::kTargetLun)) {
            ok = false;
            break;
        }
        memcpy(dst, dmaBytes_ + kDataOffset,
               static_cast<size_t>(chunk) * kLogicalBlockBytes);
        dst = static_cast<uint8_t *>(dst) + static_cast<size_t>(chunk) * kLogicalBlockBytes;
        relativeBlock += chunk;
        blocks -= chunk;
    }
    IOLockUnlock(lock_);
    return ok;
}

bool CheeseburgerUfs::dataStoreWrite(uint64_t relativeBlock, uint32_t blocks,
                                     const void *src, bool fua)
{
    if (!storeOpened_ || !storeWritable_ || storeFault_ || src == nullptr || blocks == 0U ||
        relativeBlock >= storeBlocks_ || blocks > storeBlocks_ - relativeBlock ||
        lock_ == nullptr || dataStoreMode() != 2U)
        return false;
    bool ok = true;
    IOLockLock(lock_);
    while (blocks != 0U) {
        const uint32_t chunk = blocks > kMaxReadBlocks ? kMaxReadBlocks : blocks;
        if (!issueWriteBlocks(storeFirst_ + relativeBlock, chunk, src,
                              ufs::kTargetLun, fua)) {
            storeFault_ = true;
            ok = false;
            break;
        }
        src = static_cast<const uint8_t *>(src) +
            static_cast<size_t>(chunk) * kLogicalBlockBytes;
        relativeBlock += chunk;
        blocks -= chunk;
    }
    IOLockUnlock(lock_);
    return ok;
}

bool CheeseburgerUfs::dataStoreSync()
{
    if (!storeOpened_ || !storeWritable_ || storeFault_ || lock_ == nullptr ||
        dataStoreMode() != 2U)
        return false;
    IOLockLock(lock_);
    const bool ok = issueSynchronizeCache(ufs::kTargetLun);
    if (!ok) storeFault_ = true;
    IOLockUnlock(lock_);
    return ok;
}

unsigned CheeseburgerUfs::dataStoreGptCheck()
{
    if (!storeOpened_ || lock_ == nullptr || dmaBytes_ == nullptr) return 1U;
    uint8_t header[kLogicalBlockBytes] = {};
    IOLockLock(lock_);
    const bool read = issueReadBlocks(1U, 1U, ufs::kTargetLun);
    if (read) memcpy(header, dmaBytes_ + kDataOffset, sizeof(header));
    IOLockUnlock(lock_);
    if (!read) return 2U;
    if (memcmp(header, "EFI PART", 8) != 0) return 3U;
    const uint32_t headerBytes = getLe32(header + 12);
    if (headerBytes < 92U || headerBytes > kLogicalBlockBytes) return 4U;
    const uint32_t expectedHeaderCrc = getLe32(header + 16);
    uint8_t scratch[kLogicalBlockBytes] = {};
    memcpy(scratch, header, headerBytes);
    memset(scratch + 16, 0, 4);
    if (gptCrc32(scratch, headerBytes) != expectedHeaderCrc) return 5U;
    const uint64_t entriesLba = getLe64(header + 72);
    const uint32_t entryCount = getLe32(header + 80);
    const uint32_t entrySize = getLe32(header + 84);
    const uint32_t expectedEntriesCrc = getLe32(header + 88);
    if (entryCount == 0U || entryCount > 4096U || entrySize < 128U || entrySize > 512U ||
        entryCount > UINT32_MAX / entrySize)
        return 6U;
    const uint64_t entryBytes = static_cast<uint64_t>(entryCount) * entrySize;
    const uint32_t entryBlocks = static_cast<uint32_t>(
        (entryBytes + kLogicalBlockBytes - 1U) / kLogicalBlockBytes);
    if (entryBlocks == 0U || entryBlocks > kMaxReadBlocks) return 7U;
    IOLockLock(lock_);
    const bool entriesRead = issueReadBlocks(entriesLba, entryBlocks, ufs::kTargetLun);
    const uint32_t entriesCrc = entriesRead ?
        gptCrc32(dmaBytes_ + kDataOffset, static_cast<size_t>(entryBytes)) : 0U;
    IOLockUnlock(lock_);
    if (!entriesRead) return 8U;
    return entriesCrc == expectedEntriesCrc ? 0U : 9U;
}

extern "C" unsigned native_ram_block_volatile_big(void)
{
    // With persistence unavailable the large disk remains writable in memory;
    // when the UFS store opens, NativeRamBlock switches to direct mode instead.
    return 1;
}

extern "C" unsigned native_ufs_store_mode(void)
{
    return dataStoreMode();
}

extern "C" int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why)
{
    return gRootStorage && gRootStorage->dataStoreOpen(blocks, first, why) ? 1 : 0;
}

extern "C" int native_ufs_store_read(uint64_t relativeBlock, uint32_t blocks, void *dst)
{
    return gRootStorage && gRootStorage->dataStoreRead(relativeBlock, blocks, dst) ? 1 : 0;
}

extern "C" int native_ufs_store_write(uint64_t relativeBlock, uint32_t blocks, const void *src)
{
    return gRootStorage && gRootStorage->dataStoreWrite(relativeBlock, blocks, src, true) ? 1 : 0;
}

extern "C" int native_ufs_store_write_cached(uint64_t relativeBlock, uint32_t blocks,
                                                const void *src)
{
    return gRootStorage && gRootStorage->dataStoreWrite(relativeBlock, blocks, src, false) ? 1 : 0;
}

extern "C" int native_ufs_store_sync(void)
{
    return gRootStorage && gRootStorage->dataStoreSync() ? 1 : 0;
}

extern "C" unsigned native_ufs_store_gpt_check(void)
{
    return gRootStorage ? gRootStorage->dataStoreGptCheck() : 1U;
}

/* The iOS 16.6.1 profile does not carry payload-addon-release.patch; return
 * false so NativeRamBlock keeps the packed seed pages resident. */
extern "C" bool ml_static_mfree_prepare(vm_offset_t, vm_size_t)
{
    return false;
}
