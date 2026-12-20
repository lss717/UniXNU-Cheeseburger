// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOMapper.h>
#include <string.h>
#include "USBDMA.h"
#include "DMACommandState.h"
#include "CheeseburgerDmaPool.h"

namespace USB {
inline Result memoryResult(IOReturn result) {
    if (result == kIOReturnSuccess) return Result::Success;
    if (result == kIOReturnNoMemory || result == kIOReturnNoResources || result == kIOReturnNotReady) return Result::NotReady;
    if (result == kIOReturnTimeout) return Result::Timeout;
    if (result == kIOReturnBusy) return Result::Busy;
    if (result == kIOReturnBadArgument || result == kIOReturnNotAligned) return Result::Invalid;
    if (result == kIOReturnUnsupported) return Result::Unsupported;
    return Result::HardwareError;
}

// MSM8998 fastboot hands off the controller with its physical 32-bit DMA route.
// Keep the Family's descriptors and bounce buffers below 4 GiB and translate
// them through IODMACommand's unmapped path. No second mapper is created here.
class IOMemoryAPI {
    PlatformContract contract;
public:
    using Memory = IOMemoryDescriptor;
    UInt64 preparationDiagnostic[6]{};
    UInt32 allocationStage = 0;
    UInt32 allocationResult = 0;
    static constexpr bool CompleteFailurePreservesPreparation = false;
    static bool retirementReady(IOMapper *) { return false; }
    struct Command { IODMACommand *object = nullptr; DMACommandState completion; };
    explicit IOMemoryAPI(IOMapper *, PlatformContract resources) : contract(resources) {}
    bool coherent() const { return contract.valid(); }
    bool mapped() const { return false; }
    bool bypass() const { return true; }
    unsigned addressBits() const { return contract.addressBits; }
    Memory *allocate(uint32_t length, unsigned alignment) {
        if (!coherent() || !length || !alignment || (alignment & (alignment - 1)) ||
            addressBits() < 32 || addressBits() > 40) return nullptr;
        allocationStage = 30; allocationResult = 0;
        if (CheeseburgerDmaPool::configured()) {
            Memory *pooled = CheeseburgerDmaPool::allocate(length, alignment);
            allocationStage = pooled != nullptr ? 30 : 31;
            return pooled;
        }
        // Legacy fallback for a boot image without the low physical pool.
        // Do not put kIOMemoryMapperNone in allocation options: bit 0x800 is
        // shared with the cache-mode field. Never copy the private iOS-sagit
        // HostPhysicalMask option into this XNU.
        uint64_t mask = (UINT64_C(1) << addressBits()) - 1;
        IOOptionBits options = kIODirectionInOut | kIOMemoryHostPhysicallyContiguous |
            kIOMapWriteCombineCache;
        allocationStage = 1;
        Memory *memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task, options, length, mask);
        if (memory != nullptr) { allocationStage = 2; return memory; }
        Memory *held[32]{};
        const uint64_t limit = UINT64_C(1) << addressBits();
        for (unsigned i = 0; i < 32; ++i) {
            Memory *candidate = IOBufferMemoryDescriptor::inTaskWithOptions(
                kernel_task, options, length, 4096);
            if (candidate == nullptr) break;
            held[i] = candidate;
            IOByteCount segment = 0;
            const uint64_t pa = candidate->getPhysicalSegment(0, &segment, kIOMemoryMapperNone);
            if (pa != 0 && segment >= length && pa + length - 1 < limit) {
                for (unsigned j = 0; j < 32; ++j) if (held[j] && held[j] != candidate) held[j]->release();
                allocationStage = 20; return candidate;
            }
        }
        for (unsigned i = 0; i < 32; ++i) if (held[i]) held[i]->release();
        allocationStage = 21; return nullptr;
    }
    void retainMemory(Memory *m) { m->retain(); }
    void releaseMemory(Memory *m) {
        if (!CheeseburgerDmaPool::release(m)) m->release();
    }
    uint64_t length(Memory *m) { return m->getLength(); }
    Result prepare(Memory *m, bool writes, bool reads) {
        allocationStage = 3; allocationResult = 0;
        IODirection direction = IODirection((writes ? kIODirectionIn : 0) | (reads ? kIODirectionOut : 0));
        const auto actual = m->getDirection();
        preparationDiagnostic[0] = 1; preparationDiagnostic[2] = m->getLength();
        preparationDiagnostic[3] = actual; preparationDiagnostic[4] = direction; preparationDiagnostic[5] = 0;
        const auto result = (actual & direction) != direction ? kIOReturnBadArgument : m->prepare(direction);
        preparationDiagnostic[1] = UInt32(result); allocationResult = UInt32(result);
        if (result != kIOReturnSuccess) return memoryResult(result);
        allocationStage = 4; return memoryResult(result);
    }
    Result complete(Memory *m) { return memoryResult(m->complete()); }
    void *bytes(Memory *m) {
        if (void *pooled = CheeseburgerDmaPool::address(m)) return pooled;
        auto *buffer = OSDynamicCast(IOBufferMemoryDescriptor, m);
        return buffer != nullptr ? buffer->getBytesNoCopy() : nullptr;
    }
    // The DMA pool is mapped uncached. memmove/bcopy paths end in stp/ldp
    // pairs whose unaligned tail faults on that mapping whenever a copy
    // length is not 8-byte aligned (a 67-byte configuration descriptor did
    // exactly that). Move pool bytes with byte accesses or through a normal
    // kernel staging buffer so the alignment never reaches the mapping.
    static void copyFromPool(void *dst, const void *src, unsigned size) {
        const volatile uint8_t *s = static_cast<const volatile uint8_t *>(src);
        uint8_t *d = static_cast<uint8_t *>(dst);
        for (unsigned i = 0; i < size; ++i) d[i] = s[i];
    }
    static void copyToPool(void *dst, const void *src, unsigned size) {
        volatile uint8_t *d = static_cast<volatile uint8_t *>(dst);
        const uint8_t *s = static_cast<const uint8_t *>(src);
        for (unsigned i = 0; i < size; ++i) d[i] = s[i];
    }
    uint64_t read(Memory *m, void *dst, unsigned size, uint64_t offset = 0) {
        if (!m || !dst || !size) return 0;
        if (void *pooled = CheeseburgerDmaPool::address(m)) {
            if (offset > m->getLength() || size > m->getLength() - offset) return 0;
            copyFromPool(dst, static_cast<uint8_t *>(pooled) + offset, size);
            return size;
        }
        uint8_t staging[256];
        unsigned done = 0;
        while (done < size) {
            unsigned chunk = size - done;
            if (chunk > sizeof(staging)) chunk = sizeof(staging);
            const uint64_t got = m->readBytes(offset + done, staging, chunk);
            copyToPool(static_cast<uint8_t *>(dst) + done, staging, static_cast<unsigned>(got));
            done += static_cast<unsigned>(got);
            if (got != chunk) break;
        }
        return done;
    }
    uint64_t write(Memory *m, const void *src, unsigned size, uint64_t offset = 0) {
        if (!m || !src || !size) return 0;
        if (void *pooled = CheeseburgerDmaPool::address(m)) {
            if (offset > m->getLength() || size > m->getLength() - offset) return 0;
            copyToPool(static_cast<uint8_t *>(pooled) + offset, src, size);
            return size;
        }
        uint8_t staging[256];
        unsigned done = 0;
        while (done < size) {
            unsigned chunk = size - done;
            if (chunk > sizeof(staging)) chunk = sizeof(staging);
            copyFromPool(staging, static_cast<const uint8_t *>(src) + done, chunk);
            const uint64_t put = m->writeBytes(offset + done, staging, chunk);
            done += static_cast<unsigned>(put);
            if (put != chunk) break;
        }
        return done;
    }
    Command *createCommand(uint32_t bytes, unsigned alignment) {
        allocationStage = 5; allocationResult = 0;
        if (!coherent() || !bytes || !alignment || (alignment & (alignment - 1))) return nullptr;
        auto *command = new Command;
        if (!command) return nullptr;
        command->object = IODMACommand::withSpecification(IODMACommand::OutputHost64,
            static_cast<UInt8>(addressBits()), bytes,
            IODMACommand::kUnmapped, bytes, alignment, nullptr);
        if (!command->object) { delete command; return nullptr; }
        allocationStage = 6; return command;
    }
    Result bind(Command *c, Memory *m) {
        allocationStage = 7; allocationResult = 0;
        const auto result = c->object->setMemoryDescriptor(m, false);
        preparationDiagnostic[0] = 2; preparationDiagnostic[1] = UInt32(result);
        preparationDiagnostic[2] = m->getLength(); preparationDiagnostic[3] = 0;
        preparationDiagnostic[4] = preparationDiagnostic[5] = 0;
        allocationResult = UInt32(result);
        if (result != kIOReturnSuccess) return memoryResult(result);
        allocationStage = 8;
        const auto nativePrepared = c->object->prepare();
        preparationDiagnostic[4] = UInt32(nativePrepared); allocationResult = UInt32(nativePrepared);
        const auto prepared = memoryResult(nativePrepared);
        c->completion.prepared(prepared, false);
        if (prepared != Result::Success) return prepared;
        if (c->object->getIOMemoryDescriptor() != m) { allocationResult = kIOReturnUnsupported; return Result::Unsupported; }
        allocationStage = 9; return Result::Success;
    }
    Result range(Command *c, uint64_t &address, uint64_t &size) {
        IODMACommand::Segment64 segment{}; UInt64 offset = 0; UInt32 count = 1;
        allocationStage = 10; allocationResult = 0;
        auto result = c->object->gen64IOVMSegments(&offset, &segment, &count);
        preparationDiagnostic[0] = 3; preparationDiagnostic[1] = UInt32(result);
        preparationDiagnostic[2] = count; preparationDiagnostic[3] = offset;
        preparationDiagnostic[4] = segment.fIOVMAddr; preparationDiagnostic[5] = segment.fLength;
        allocationResult = UInt32(result);
        if (result != kIOReturnSuccess) return memoryResult(result);
        allocationStage = 11;
        if (count != 1 || offset != segment.fLength) { allocationResult = kIOReturnBadArgument; return Result::Invalid; }
        address = segment.fIOVMAddr; size = segment.fLength;
        allocationStage = 12; return Result::Success;
    }
    Result clear(Command *c) {
        return c->completion.clear([&] { return memoryResult(c->object->complete()); },
            [&] { return memoryResult(c->object->clearMemoryDescriptor(false)); });
    }
    void releaseCommand(Command *c) { c->object->release(); delete c; }
};
}
