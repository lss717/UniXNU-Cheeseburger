// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// On-demand 4 KiB modified pages for a large RAM-backed Data disk. The seed stays immutable; reads prefer the modified page,
// then the seed page, then zero. The page index is an open-addressed table whose growth and page count are both bounded.
// Callers serialize access to one disk (NativeRamBlock's gate does this for non-direct I/O).
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "SeedDisk.h"

struct BigVolatileDisk {
  struct Slot {
    uint64_t index;
    uint8_t *page;
  };
  enum : uint64_t {
    kPageBytes = 4096,
    kMaxPages = 1ULL << 18,       // 1 GiB of modified pages, allocated only when written
    kMaxSlots = 1ULL << 19,       // load stays at or below 50% at the page limit
    kInitialSlots = 16
  };
  Slot *slots = nullptr;
  uint64_t slotCount = 0, count = 0, resident = 0, limit = kMaxPages;

  static uint64_t hashIndex(uint64_t x) {
    x ^= x >> 33;
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x *= UINT64_C(0xc4ceb9fe1a85ec53);
    return x ^ (x >> 33);
  }

  const uint8_t *find(uint64_t index) const {
    if (!slots || !slotCount) return nullptr;
    const uint64_t mask = slotCount - 1;
    uint64_t at = hashIndex(index) & mask;
    while (slots[at].page) {
      if (slots[at].index == index) return slots[at].page;
      at = (at + 1) & mask;
    }
    return nullptr;
  }

  // Ops.allocateTable(bytes) and Ops.allocatePage() must return zeroed memory; freeTable/freePage release it.
  template<class Ops>
  bool ensureCapacityForOne(Ops &ops) {
    const uint64_t next = count + 1;
    if (next > limit || next > kMaxPages) return false;
    if (slotCount && next * 10 <= slotCount * 7) return true;
    uint64_t wanted = slotCount ? slotCount * 2 : kInitialSlots;
    while (wanted < kMaxSlots && next * 10 > wanted * 7) wanted *= 2;
    if (wanted > kMaxSlots || next * 10 > wanted * 7) return false;
    Slot *fresh = static_cast<Slot *>(ops.allocateTable(wanted * sizeof(Slot)));
    if (!fresh) return false;
    if (slots) {
      const uint64_t mask = wanted - 1;
      for (uint64_t i = 0; i < slotCount; ++i) {
        if (!slots[i].page) continue;
        uint64_t at = hashIndex(slots[i].index) & mask;
        while (fresh[at].page) at = (at + 1) & mask;
        fresh[at] = slots[i];
      }
      ops.freeTable(slots, slotCount * sizeof(Slot));
    }
    slots = fresh;
    slotCount = wanted;
    return true;
  }

  template<class Ops>
  uint8_t *writable(uint64_t index, const uint8_t *seedPage, Ops &ops, bool &noMemory) {
    uint8_t *existing = const_cast<uint8_t *>(find(index));
    if (existing) return existing;
    if (!ensureCapacityForOne(ops)) {
      noMemory = true;
      return nullptr;
    }
    uint8_t *page = ops.allocatePage();
    if (!page) {
      noMemory = true;
      return nullptr;
    }
    if (seedPage) memcpy(page, seedPage, kPageBytes);
    const uint64_t mask = slotCount - 1;
    uint64_t at = hashIndex(index) & mask;
    while (slots[at].page) at = (at + 1) & mask;
    slots[at].index = index;
    slots[at].page = page;
    ++count;
    resident += kPageBytes;
    return page;
  }

  template<class Ops>
  void clear(Ops &ops) {
    if (!slots) return;
    for (uint64_t i = 0; i < slotCount; ++i) if (slots[i].page) ops.freePage(slots[i].page);
    ops.freeTable(slots, slotCount * sizeof(Slot));
    slots = nullptr;
    slotCount = count = resident = 0;
  }
};

// One request over the immutable seed and its volatile modified pages. Ops has read(at,dst,n) for a write request and
// copy(at,src,n) for a read request, plus the allocations above. A short descriptor copy returns the truthful byte count.
template<class Seed, class Ops, class Buf>
static uint64_t bigVolatileIO(const Seed &seed, BigVolatileDisk &modified, bool write, uint64_t offset, uint64_t length,
                              Buf &buf, Ops &ops, bool &noMemory)
{
  static const uint8_t zero[4096] = {};
  noMemory = false;
  if (!length || offset > seed.bytes || length > seed.bytes - offset) return 0;
  uint64_t done = 0;
  while (done < length) {
    const uint64_t at = offset + done;
    const uint64_t index = at / 4096;
    const uint64_t skip = at & 4095;
    uint64_t n = 4096 - skip;
    if (n > length - done) n = length - done;
    if (write) {
      uint8_t *page = const_cast<uint8_t *>(modified.find(index));
      if (!page) {
        page = modified.writable(index, seed.find(index), ops, noMemory);
        if (!page) break;
      }
      const uint64_t actual = buf.read(done, page + skip, n);
      if (actual > n) break;
      done += actual;
      if (actual != n) break;
    } else {
      const uint8_t *page = modified.find(index);
      if (!page) page = seed.find(index);
      const uint64_t actual = buf.copy(done, (page ? page : zero) + skip, n);
      if (actual > n) break;
      done += actual;
      if (actual != n) break;
    }
  }
  return done;
}
