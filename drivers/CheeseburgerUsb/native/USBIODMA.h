// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOMapper.h>
#include "USBDMA.h"
#include "DMACommandState.h"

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
        // IOBufferMemoryDescriptor::inTaskWithPhysicalMask expects a full
        // low-bit address mask (32-bit devices use 0x00000000ffffffff).
        // Clearing the page offset bits makes XNU derive a bogus alignment.
        uint64_t mask = (UINT64_C(1) << addressBits()) - 1;
        IOOptionBits options = kIODirectionInOut | kIOMemoryPhysicallyContiguous |
            kIOMemoryMapperNone | kIOMapWriteCombineCache;
        return IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task, options, length, mask);
    }
    void retainMemory(Memory *m) { m->retain(); }
    void releaseMemory(Memory *m) { m->release(); }
    uint64_t length(Memory *m) { return m->getLength(); }
    Result prepare(Memory *m, bool writes, bool reads) {
        IODirection direction = IODirection((writes ? kIODirectionIn : 0) | (reads ? kIODirectionOut : 0));
        const auto actual = m->getDirection();
        preparationDiagnostic[0] = 1; preparationDiagnostic[2] = m->getLength();
        preparationDiagnostic[3] = actual; preparationDiagnostic[4] = direction; preparationDiagnostic[5] = 0;
        const auto result = (actual & direction) != direction ? kIOReturnBadArgument : m->prepare(direction);
        preparationDiagnostic[1] = UInt32(result);
        return memoryResult(result);
    }
    Result complete(Memory *m) { return memoryResult(m->complete()); }
    void *bytes(Memory *m) { return static_cast<IOBufferMemoryDescriptor *>(m)->getBytesNoCopy(); }
    uint64_t read(Memory *m, void *dst, unsigned size, uint64_t offset = 0) { return m->readBytes(offset, dst, size); }
    uint64_t write(Memory *m, const void *src, unsigned size, uint64_t offset = 0) { return m->writeBytes(offset, src, size); }
    Command *createCommand(uint32_t bytes, unsigned alignment) {
        if (!coherent() || !bytes || !alignment || (alignment & (alignment - 1))) return nullptr;
        auto *command = new Command;
        if (!command) return nullptr;
        command->object = IODMACommand::withSpecification(IODMACommand::OutputHost64,
            static_cast<UInt8>(addressBits()), bytes,
            IODMACommand::kUnmapped, bytes, alignment, nullptr);
        if (!command->object) { delete command; return nullptr; }
        return command;
    }
    Result bind(Command *c, Memory *m) {
        const auto result = c->object->setMemoryDescriptor(m, false);
        preparationDiagnostic[0] = 2; preparationDiagnostic[1] = UInt32(result);
        preparationDiagnostic[2] = m->getLength(); preparationDiagnostic[3] = 0;
        preparationDiagnostic[4] = preparationDiagnostic[5] = 0;
        if (result != kIOReturnSuccess) return memoryResult(result);
        const auto nativePrepared = c->object->prepare();
        preparationDiagnostic[4] = UInt32(nativePrepared);
        const auto prepared = memoryResult(nativePrepared);
        c->completion.prepared(prepared, false);
        if (prepared != Result::Success) return prepared;
        return c->object->getIOMemoryDescriptor() == m ? Result::Success : Result::Unsupported;
    }
    Result range(Command *c, uint64_t &address, uint64_t &size) {
        IODMACommand::Segment64 segment{}; UInt64 offset = 0; UInt32 count = 1;
        auto result = c->object->gen64IOVMSegments(&offset, &segment, &count);
        preparationDiagnostic[0] = 3; preparationDiagnostic[1] = UInt32(result);
        preparationDiagnostic[2] = count; preparationDiagnostic[3] = offset;
        preparationDiagnostic[4] = segment.fIOVMAddr; preparationDiagnostic[5] = segment.fLength;
        if (result != kIOReturnSuccess) return memoryResult(result);
        if (count != 1 || offset != segment.fLength) return Result::Invalid;
        address = segment.fIOVMAddr; size = segment.fLength;
        return Result::Success;
    }
    Result clear(Command *c) {
        return c->completion.clear([&] { return memoryResult(c->object->complete()); },
            [&] { return memoryResult(c->object->clearMemoryDescriptor(false)); });
    }
    void releaseCommand(Command *c) { c->object->release(); delete c; }
};
}
