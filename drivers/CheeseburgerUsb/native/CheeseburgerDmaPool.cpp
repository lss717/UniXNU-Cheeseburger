// SPDX-License-Identifier: BSD-2-Clause
#include "CheeseburgerDmaPool.h"
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryMap.h>
#include <stdint.h>
#include <string.h>

namespace {
constexpr uint64_t kPageBytes = 4096;
constexpr uint64_t kAddressLimit = UINT64_C(1) << 32;
constexpr unsigned kMaxEntries = 256;
struct Entry {
    IOMemoryDescriptor *memory;
    uint64_t offset;
    uint32_t length;
};
IOLock *gLock = nullptr;
IOMemoryMap *gMap = nullptr;
uint64_t gBase = 0, gBytes = 0;
uint8_t *gVA = nullptr;
Entry gEntries[kMaxEntries]{};
}

namespace CheeseburgerDmaPool {

bool configured()
{
    return gMap != nullptr && gVA != nullptr && gLock != nullptr;
}

bool configure(uint64_t physicalAddress, uint64_t bytes)
{
    if (configured()) {
        return physicalAddress == gBase && bytes == gBytes;
    }
    if (physicalAddress == 0 || bytes < kPageBytes || bytes > UINT64_C(32) * 1024 * 1024 ||
        (physicalAddress & (kPageBytes - 1)) != 0 || (bytes & (kPageBytes - 1)) != 0 ||
        physicalAddress >= kAddressLimit || bytes > kAddressLimit - physicalAddress) {
        return false;
    }
    IOLock *lock = IOLockAlloc();
    if (lock == nullptr) return false;
    IODeviceMemory *range = IODeviceMemory::withRange(physicalAddress, bytes);
    if (range == nullptr) {
        IOLockFree(lock);
        return false;
    }
    IOMemoryMap *map = range->map(kIOMapAnywhere | kIOMapInhibitCache);
    range->release();
    if (map == nullptr || map->getVirtualAddress() == 0) {
        OSSafeReleaseNULL(map);
        IOLockFree(lock);
        return false;
    }
    // The pool is outside the XNU managed window. Keep it mapped uncached;
    // DarwinBoot flushed the physical range before the kernel handoff.
    gLock = lock;
    gMap = map;
    gBase = physicalAddress;
    gBytes = bytes;
    gVA = reinterpret_cast<uint8_t *>(map->getVirtualAddress());
    return true;
}

IOMemoryDescriptor *allocate(uint32_t length, unsigned alignment)
{
    if (!configured() || length == 0 || alignment == 0 ||
        (alignment & (alignment - 1)) != 0) {
        return nullptr;
    }
    IOMemoryDescriptor *memory = nullptr;
    IOLockLock(gLock);
    uint64_t candidate = 0;
    for (;;) {
        const uint64_t mask = uint64_t(alignment - 1);
        if (candidate > UINT64_MAX - mask) break;
        const uint64_t aligned = (candidate + mask) & ~mask;
        if (aligned > gBytes || length > gBytes - aligned) break;
        bool overlap = false;
        uint64_t next = 0;
        for (const auto &entry : gEntries) {
            if (entry.memory == nullptr) continue;
            const uint64_t end = entry.offset + entry.length;
            if (entry.offset < aligned + length && aligned < end) {
                if (end > next) next = end;
                overlap = true;
            }
        }
        if (overlap) {
            candidate = next;
            continue;
        }
        unsigned slot = kMaxEntries;
        for (unsigned i = 0; i < kMaxEntries; ++i) {
            if (gEntries[i].memory == nullptr) { slot = i; break; }
        }
        if (slot == kMaxEntries) break;
        memory = IOMemoryDescriptor::withPhysicalAddress(
            gBase + aligned, length, kIODirectionInOut);
        if (memory != nullptr) {
            gEntries[slot] = {memory, aligned, length};
        }
        break;
    }
    IOLockUnlock(gLock);
    return memory;
}

void *address(IOMemoryDescriptor *memory)
{
    if (!configured() || memory == nullptr) return nullptr;
    void *result = nullptr;
    IOLockLock(gLock);
    for (const auto &entry : gEntries) {
        if (entry.memory == memory) {
            result = gVA + entry.offset;
            break;
        }
    }
    IOLockUnlock(gLock);
    return result;
}

bool release(IOMemoryDescriptor *memory)
{
    if (!configured() || memory == nullptr) return false;
    bool found = false;
    IOLockLock(gLock);
    for (auto &entry : gEntries) {
        if (entry.memory == memory) {
            entry = {};
            found = true;
            break;
        }
    }
    IOLockUnlock(gLock);
    if (found) memory->release();
    return found;
}

}  // namespace CheeseburgerDmaPool
