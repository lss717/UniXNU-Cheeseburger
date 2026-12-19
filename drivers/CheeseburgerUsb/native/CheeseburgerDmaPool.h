// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOMemoryDescriptor.h>

namespace CheeseburgerDmaPool {
bool configured();
bool configure(uint64_t physicalAddress, uint64_t bytes);
IOMemoryDescriptor *allocate(uint32_t length, unsigned alignment);
void *address(IOMemoryDescriptor *memory);
bool release(IOMemoryDescriptor *memory);
}  // namespace CheeseburgerDmaPool
