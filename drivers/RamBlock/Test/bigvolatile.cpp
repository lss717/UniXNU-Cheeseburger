// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host test for on-demand large volatile disks: 40 GiB logical disk, sparse immutable seed, modified-page lookup,
// partial/cross-page writes, short copies, OOM, rebuild, and serialized concurrent callers.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <thread>
#include <vector>
#include "../BigVolatileDisk.h"

static void put64(std::vector<uint8_t> &out, size_t at, uint64_t v) { memcpy(&out[at], &v, 8); }
static void put32(std::vector<uint8_t> &out, size_t at, uint32_t v) { memcpy(&out[at], &v, 4); }

static std::vector<uint8_t> packedSeed(uint64_t logical, const std::map<uint64_t, std::vector<uint8_t>> &pages) {
  std::vector<uint8_t> out(32 + pages.size() * 16);
  memcpy(out.data(), "DBRDISK1", 8);
  put32(out, 8, 1);
  put32(out, 12, 4096);
  put64(out, 16, logical);
  put64(out, 24, pages.size());
  size_t k = 0;
  for (const auto &entry : pages) {
    put64(out, 32 + k * 16, entry.first * 4096);
    put64(out, 40 + k * 16, 4096);
    ++k;
  }
  for (const auto &entry : pages) out.insert(out.end(), entry.second.begin(), entry.second.end());
  return out;
}

struct SeedOps {
  uint8_t *allocate() { return static_cast<uint8_t *>(calloc(1, 4096)); }
};

struct TestOps {
  uint32_t pageBudget = 0xffffffffu, tableBudget = 0xffffffffu;
  uint64_t pageAllocs = 0, pageFrees = 0, tableAllocs = 0, tableFrees = 0;
  uint64_t livePageBytes = 0, liveTableBytes = 0;
  uint8_t *allocatePage() {
    if (!pageBudget) return nullptr;
    --pageBudget;
    uint8_t *p = static_cast<uint8_t *>(calloc(1, 4096));
    if (p) { ++pageAllocs; livePageBytes += 4096; }
    return p;
  }
  void freePage(uint8_t *p) { if (!p) return; ++pageFrees; livePageBytes -= 4096; free(p); }
  void *allocateTable(size_t n) {
    if (!tableBudget) return nullptr;
    --tableBudget;
    void *p = calloc(1, n);
    if (p) { ++tableAllocs; liveTableBytes += n; }
    return p;
  }
  void freeTable(void *p, size_t n) { if (!p) return; ++tableFrees; liveTableBytes -= n; free(p); }
};

struct Buffer {
  std::vector<uint8_t> &data;
  uint64_t limit = UINT64_MAX;
  uint64_t read(uint64_t at, void *p, uint64_t n) {
    if (at >= limit) return 0;
    if (n > limit - at) n = limit - at;
    memcpy(p, data.data() + at, static_cast<size_t>(n));
    return n;
  }
  uint64_t copy(uint64_t at, const void *p, uint64_t n) {
    if (at >= limit) return 0;
    if (n > limit - at) n = limit - at;
    memcpy(data.data() + at, p, static_cast<size_t>(n));
    return n;
  }
};

static std::vector<uint8_t> seedPageData(uint64_t index) {
  std::vector<uint8_t> page(4096);
  for (size_t i = 0; i < page.size(); ++i) page[i] = static_cast<uint8_t>((index * 13 + i * 7 + 3) & 0xff);
  page[0] |= 1;
  return page;
}

static std::vector<uint8_t> pattern(uint64_t n, uint64_t seed) {
  std::vector<uint8_t> out(static_cast<size_t>(n));
  for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>((seed + i * 29 + (i >> 8) * 3) & 0xff);
  return out;
}

static void expectRange(const SeedDisk &seed, const BigVolatileDisk &mod,
                        const std::map<uint64_t, std::vector<uint8_t>> &oracle,
                        uint64_t offset, uint64_t length) {
  static const uint8_t zero[4096] = {};
  std::vector<uint8_t> expected(static_cast<size_t>(length));
  for (uint64_t k = 0; k < length;) {
    uint64_t at = offset + k, index = at / 4096, skip = at & 4095;
    uint64_t n = std::min<uint64_t>(4096 - skip, length - k);
    auto it = oracle.find(index);
    const uint8_t *src = it != oracle.end() ? it->second.data() : seed.find(index);
    memcpy(expected.data() + k, (src ? src : zero) + skip, static_cast<size_t>(n));
    k += n;
  }
  std::vector<uint8_t> got(static_cast<size_t>(length), 0xee);
  Buffer buf{got};
  TestOps noAlloc; // reads never allocate
  bool oom = false;
  assert(bigVolatileIO(seed, const_cast<BigVolatileDisk &>(mod), false, offset, length, buf, noAlloc, oom) == length);
  assert(!oom && got == expected);
}

static uint64_t writeRange(const SeedDisk &seed, BigVolatileDisk &mod,
                           std::map<uint64_t, std::vector<uint8_t>> &oracle,
                           uint64_t offset, const std::vector<uint8_t> &data,
                           TestOps &ops, bool &oom, uint64_t limit = UINT64_MAX) {
  static const uint8_t zero[4096] = {};
  Buffer buf{const_cast<std::vector<uint8_t> &>(data)};
  buf.limit = limit;
  uint64_t actual = bigVolatileIO(seed, mod, true, offset, data.size(), buf, ops, oom);
  for (uint64_t k = 0; k < actual;) {
    uint64_t at = offset + k, index = at / 4096, skip = at & 4095;
    uint64_t n = std::min<uint64_t>(4096 - skip, actual - k);
    if (!oracle.count(index)) {
      const uint8_t *src = seed.find(index);
      oracle[index] = src ? std::vector<uint8_t>(src, src + 4096) : std::vector<uint8_t>(zero, zero + 4096);
    }
    memcpy(oracle[index].data() + skip, data.data() + k, static_cast<size_t>(n));
    k += n;
  }
  return actual;
}

int main() {
  const uint64_t logical = 40ULL << 30;
  const uint64_t pages = logical / 4096;
  std::map<uint64_t, std::vector<uint8_t>> seedMap;
  const uint64_t indexes[] = {0, 1, 17, pages / 2, pages - 2, pages - 1};
  for (uint64_t i : indexes) seedMap[i] = seedPageData(i);
  std::vector<uint8_t> packed = packedSeed(logical, seedMap);

  uint64_t nonzero = 0;
  uint64_t parsed = 0;
  assert(ramPackedLayout(packed.data(), packed.size(), &parsed) && parsed == logical);
  assert(seedCountNonzero(packed.data(), packed.size(), &nonzero) && nonzero == seedMap.size());
  SeedDisk seed;
  seed.bytes = logical;
  seed.capacity = nonzero;
  std::vector<uint64_t> seedIndex(static_cast<size_t>(nonzero));
  std::vector<uint8_t *> seedPages(static_cast<size_t>(nonzero));
  seed.index = seedIndex.data();
  seed.page = seedPages.data();
  SeedOps seedOps;
  assert(seedImportSparse(seed, packed.data(), packed.size(), seedOps));
  assert(seed.count == nonzero);
  std::map<uint64_t, std::vector<uint8_t>> original;
  for (const auto &e : seedMap) original[e.first].assign(seed.find(e.first), seed.find(e.first) + 4096);

  TestOps ops;
  BigVolatileDisk mod;
  std::map<uint64_t, std::vector<uint8_t>> oracle;

  // Seed, hole, first and last LBA reads.
  expectRange(seed, mod, oracle, 0, 512);
  expectRange(seed, mod, oracle, pages * 4096 - 512, 512);
  expectRange(seed, mod, oracle, 17ULL * 4096, 4096);
  expectRange(seed, mod, oracle, 2ULL * 4096, 4096);
  {
    std::vector<uint8_t> invalid(1, 0);
    Buffer invalidBuffer{invalid};
    bool invalidOom = false;
    assert(bigVolatileIO(seed, mod, false, logical, 1, invalidBuffer, ops, invalidOom) == 0 && !invalidOom);
    assert(bigVolatileIO(seed, mod, false, UINT64_MAX, 1, invalidBuffer, ops, invalidOom) == 0 && !invalidOom);
    assert(bigVolatileIO(seed, mod, false, 0, 0, invalidBuffer, ops, invalidOom) == 0 && !invalidOom);
  }

  // Partial write into a seeded page preserves the rest of the seed page and never changes the seed.
  uint64_t off = 17ULL * 4096 + 123;
  auto v512 = pattern(512, 0x51);
  bool oom = false;
  assert(writeRange(seed, mod, oracle, off, v512, ops, oom) == 512 && !oom);
  expectRange(seed, mod, oracle, 17ULL * 4096, 4096);
  assert(!memcmp(seed.find(17), original[17].data(), 4096));

  // Partial write into a hole starts from zero.
  auto v1000 = pattern(1000, 0x72);
  assert(writeRange(seed, mod, oracle, 20ULL * 4096 + 7, v1000, ops, oom) == 1000 && !oom);
  expectRange(seed, mod, oracle, 20ULL * 4096, 4096);

  // Cross-page write.
  auto cross = pattern(80, 0x93);
  assert(writeRange(seed, mod, oracle, 1ULL * 4096 + 4080, cross, ops, oom) == 80 && !oom);
  expectRange(seed, mod, oracle, 4090, 40 * 2);

  // First and last LBA writes (512 bytes each).
  auto first = pattern(512, 0xa4);
  auto last = pattern(512, 0xb5);
  assert(writeRange(seed, mod, oracle, 0, first, ops, oom) == 512 && !oom);
  assert(writeRange(seed, mod, oracle, logical - 512, last, ops, oom) == 512 && !oom);
  expectRange(seed, mod, oracle, 0, 512);
  expectRange(seed, mod, oracle, logical - 512, 512);

  // Short descriptor copies are reported truthfully and leave only the copied bytes modified.
  {
    TestOps shortOps;
    BigVolatileDisk shortMod;
    std::map<uint64_t, std::vector<uint8_t>> shortOracle;
    auto page = pattern(4096, 0xc6);
    bool shortOom = false;
    assert(writeRange(seed, shortMod, shortOracle, 30ULL * 4096, page, shortOps, shortOom, 100) == 100 && !shortOom);
    expectRange(seed, shortMod, shortOracle, 30ULL * 4096, 4096);
    std::vector<uint8_t> out(512, 0xee);
    Buffer shortRead{out}; shortRead.limit = 77;
    bool ro = false;
    assert(bigVolatileIO(seed, shortMod, false, 17ULL * 4096, 512, shortRead, shortOps, ro) == 77 && !ro);
    assert(shortOps.pageAllocs == 1 && shortOps.livePageBytes == 4096);
    shortMod.clear(shortOps);
    assert(shortOps.pageAllocs == shortOps.pageFrees && shortOps.tableAllocs == shortOps.tableFrees);
    assert(shortOps.livePageBytes == 0 && shortOps.liveTableBytes == 0);
  }

  // Capacity and allocation failures: no partial page, truthful short count, no seed mutation.
  {
    TestOps capOps;
    BigVolatileDisk capMod;
    capMod.limit = 2;
    auto three = pattern(3 * 4096, 0xd7);
    std::map<uint64_t, std::vector<uint8_t>> capOracle;
    bool capOom = false;
    assert(writeRange(seed, capMod, capOracle, 100ULL * 4096, three, capOps, capOom) == 2 * 4096 && capOom);
    assert(capMod.count == 2 && capMod.resident == 2 * 4096);
    expectRange(seed, capMod, capOracle, 100ULL * 4096, 3 * 4096);
    capMod.clear(capOps);
    assert(capOps.livePageBytes == 0 && capOps.liveTableBytes == 0);
  }
  {
    TestOps tableOps;
    tableOps.tableBudget = 0;
    BigVolatileDisk tableMod;
    auto data = pattern(4096, 0xe8);
    std::map<uint64_t, std::vector<uint8_t>> dummy;
    bool tableOom = false;
    assert(writeRange(seed, tableMod, dummy, 0, data, tableOps, tableOom) == 0 && tableOom);
    assert(tableOps.pageAllocs == 0 && tableMod.count == 0);
    expectRange(seed, tableMod, dummy, 0, 4096);
    tableMod.clear(tableOps);
    assert(tableOps.liveTableBytes == 0);
  }
  {
    TestOps pageOps;
    pageOps.pageBudget = 0;
    BigVolatileDisk pageMod;
    auto data = pattern(4096, 0xf9);
    std::map<uint64_t, std::vector<uint8_t>> dummy;
    bool pageOom = false;
    assert(writeRange(seed, pageMod, dummy, 0, data, pageOps, pageOom) == 0 && pageOom);
    assert(pageOps.tableAllocs == 1 && pageOps.pageAllocs == 0 && pageMod.count == 0);
    expectRange(seed, pageMod, dummy, 0, 4096);
    pageMod.clear(pageOps);
    assert(pageOps.livePageBytes == 0 && pageOps.liveTableBytes == 0);
  }
  {
    TestOps growOps;
    growOps.tableBudget = 1; // initial 16-slot table succeeds; the 12th page needs a growth allocation and fails
    BigVolatileDisk growMod;
    auto twelve = pattern(12 * 4096, 0x1a);
    std::map<uint64_t, std::vector<uint8_t>> growOracle;
    bool growOom = false;
    assert(writeRange(seed, growMod, growOracle, 200ULL * 4096, twelve, growOps, growOom) == 11 * 4096 && growOom);
    assert(growMod.count == 11);
    expectRange(seed, growMod, growOracle, 200ULL * 4096, 12 * 4096);
    growOps.tableBudget = 1;
    assert(writeRange(seed, growMod, growOracle, 200ULL * 4096, twelve, growOps, growOom) == 12 * 4096 && !growOom);
    assert(growMod.count == 12);
    expectRange(seed, growMod, growOracle, 200ULL * 4096, 12 * 4096);
    growMod.clear(growOps);
    assert(growOps.livePageBytes == 0 && growOps.liveTableBytes == 0);
  }

  // Rebuild after release: modified pages are gone and the original seed reads back unchanged.
  assert(mod.count > 0);
  mod.clear(ops);
  assert(ops.livePageBytes == 0 && ops.liveTableBytes == 0);
  BigVolatileDisk rebuilt;
  expectRange(seed, rebuilt, {}, 0, 512);
  expectRange(seed, rebuilt, {}, 1ULL * 4096, 4096);
  expectRange(seed, rebuilt, {}, 17ULL * 4096, 4096);
  expectRange(seed, rebuilt, {}, 20ULL * 4096, 4096);
  expectRange(seed, rebuilt, {}, logical - 512, 512);
  for (const auto &e : original) assert(!memcmp(seed.find(e.first), e.second.data(), 4096));

  // Differential random workload over seed pages, holes, middle and both ends.
  {
    TestOps randomOps;
    BigVolatileDisk randomMod;
    std::map<uint64_t, std::vector<uint8_t>> randomOracle;
    uint64_t rng = UINT64_C(0x9e3779b97f4a7c15);
    auto next = [&]() { rng = rng * 6364136223846793005ULL + 1442695040888963407ULL; return rng; };
    const uint64_t hotspots[] = {0, 1, 2, 17, pages / 2 - 1, pages / 2, pages / 2 + 1, pages - 2, pages - 1};
    for (int op = 0; op < 4000; ++op) {
      uint64_t r = next();
      uint64_t page = (r & 3) ? hotspots[(r >> 8) % (sizeof(hotspots) / sizeof(hotspots[0]))] : ((r >> 16) % pages);
      uint64_t offset = page * 4096 + ((next() >> 20) & 4095);
      uint64_t length = 1 + (next() % 12000);
      if (length > logical - offset) length = logical - offset;
      bool write = (next() & 1) != 0;
      if (write) {
        auto data = pattern(length, next());
        bool opOom = false;
        assert(writeRange(seed, randomMod, randomOracle, offset, data, randomOps, opOom) == length && !opOom);
      } else {
        expectRange(seed, randomMod, randomOracle, offset, length);
      }
      if ((op % 100) == 99) {
        for (const auto &e : randomOracle) {
          if ((e.first + static_cast<uint64_t>(op)) % 37 != 0) continue;
          expectRange(seed, randomMod, randomOracle, e.first * 4096, 4096);
        }
      }
    }
    for (const auto &e : randomOracle) expectRange(seed, randomMod, randomOracle, e.first * 4096, 4096);
    for (const auto &e : original) assert(!memcmp(seed.find(e.first), e.second.data(), 4096));
    randomMod.clear(randomOps);
    assert(randomOps.livePageBytes == 0 && randomOps.liveTableBytes == 0);
  }

  // Concurrency: NativeRamBlock serializes non-direct requests with its gate. Exercise the same serialized caller model here.
  {
    TestOps threadOps;
    BigVolatileDisk threadMod;
    std::mutex gate;
    std::atomic<bool> failed(false);
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 4; ++t) {
      threads.emplace_back([&, t]() {
        for (unsigned i = 0; i < 64; ++i) {
          uint64_t page = 1000 + t * 256 + i;
          auto data = pattern(4096, t * 1000 + i);
          std::vector<uint8_t> out(4096, 0);
          bool opOom = false;
          std::lock_guard<std::mutex> hold(gate);
          Buffer wb{data};
          if (bigVolatileIO(seed, threadMod, true, page * 4096, 4096, wb, threadOps, opOom) != 4096 || opOom) failed = true;
          Buffer rb{out};
          if (bigVolatileIO(seed, threadMod, false, page * 4096, 4096, rb, threadOps, opOom) != 4096 || opOom || out != data) failed = true;
        }
      });
    }
    for (auto &th : threads) th.join();
    assert(!failed && threadMod.count == 4 * 64);
    threadMod.clear(threadOps);
    assert(threadOps.livePageBytes == 0 && threadOps.liveTableBytes == 0);
  }

  for (uint64_t i = 0; i < seed.count; ++i) free(seed.page[i]);
  puts("PASS: 40 GiB BigVolatileDisk read/write, holes, cross-page, boundaries, short copies, OOM, rebuild and serialized concurrency");
  return 0;
}
