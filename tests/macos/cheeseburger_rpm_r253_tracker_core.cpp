// R2.53 host test for the isolated 512-entry tracker capacity.
#define RPM_ALLOC_TRACKER_CAPACITY 512u
#include <cassert>
#include <cstdint>
#include <cstdio>

#include "RpmAllocTracker.h"

static uint64_t addr(uint32_t i) { return 0x10000000ull + (uint64_t)i * 0x100ull; }

static int add(RPM_ALLOC_TRACKER &t, uint32_t i, uint64_t tick = 0) {
  return RpmAllocTrackRecordAlloc(&t, addr(i), 0x2cu,
                                  RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                                  0x1111u, 0x2222u, 0x3333u, tick ? tick : i + 1u, nullptr);
}

static void test_267_candidates_fit(void) {
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, 0x5232353352504d00ull);
  for (uint32_t i = 0; i < 267u; ++i) { assert(add(t, i) == 1); }
  assert(t.AllocSuccess == 267u && t.LiveCount == 267u && t.PeakLive == 267u);
  assert(t.FailClosed == 0u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE);
  assert(t.RecordReject == 0u && t.DuplicateLive == 0u && t.EvictedTombstones == 0u);
  assert(RpmAllocTrackUsable(&t) == 1);
}

static void test_capacity_overflows_only_after_512_live(void) {
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, 0x5232353352504d00ull);
  for (uint32_t i = 0; i < 512u; ++i) { assert(add(t, i) == 1); }
  assert(t.AllocSuccess == 512u && t.LiveCount == 512u && t.PeakLive == 512u);
  assert(t.FailClosed == 0u && t.RecordReject == 0u);
  assert(add(t, 512u) == 0);
  assert(t.FailClosed == 1u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
  assert(t.RecordReject == 1u && t.DuplicateLive == 0u && t.EvictedTombstones == 0u);
  assert(t.LiveCount == 512u && t.PeakLive == 512u);
  assert(add(t, 513u) == 0);
  assert(t.RecordReject == 2u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
  RPM_ALLOC_VALIDATION v;
  assert(RpmAllocTrackValidate(&t, addr(0), 0x2cu, 4u, 0x2222u, 0x3333u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_FAIL_CLOSED);
}

static void test_duplicate_live_is_distinct_from_capacity(void) {
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, 0x5232353352504d00ull);
  for (uint32_t i = 0; i < 128u; ++i) { assert(add(t, i) == 1); }
  assert(add(t, 0u) == 0);
  assert(t.FailClosed == 1u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
  assert(t.DuplicateLive == 1u && t.RecordReject == 1u);
  assert(t.AllocSuccess == 128u && t.LiveCount == 128u && t.PeakLive == 128u);
  assert(add(t, 129u) == 0);
  assert(t.RecordReject == 2u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
}

static void test_release_and_reuse_never_evict_live(void) {
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, 0x5232353352504d00ull);
  for (uint32_t i = 0; i < 512u; ++i) { assert(add(t, i) == 1); }
  assert(RpmAllocTrackRecordFree(&t, addr(7), 0, 1000u) == 1);
  assert(t.LiveCount == 511u && t.FreeSuccess == 1u);
  assert(add(t, 1000u, 1001u) == 1);
  assert(t.FailClosed == 0u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE);
  assert(t.LiveCount == 512u && t.PeakLive == 512u && t.EvictedTombstones == 1u);
  RPM_ALLOC_VALIDATION v;
  assert(RpmAllocTrackValidate(&t, addr(0), 0x2cu, 4u, 0x2222u, 0x3333u, 0u, &v) == 1);
  assert(RpmAllocTrackValidate(&t, addr(511), 0x2cu, 4u, 0x2222u, 0x3333u, 0u, &v) == 1);

  RPM_ALLOC_TRACKER r;
  RpmAllocTrackInit(&r, 0x5232353352504d00ull);
  for (uint32_t i = 0; i < 128u; ++i) { assert(add(r, i) == 1); }
  assert(RpmAllocTrackRecordFree(&r, addr(3), 0, 100u) == 1);
  assert(add(r, 3u, 101u) == 1);
  assert(r.ReuseDetected == 1u && r.FailClosed == 0u && r.CloseReason == 0u);
  assert(r.LiveCount == 128u && r.PeakLive == 128u);
  uint32_t gen = 0;
  assert(RpmAllocTrackValidate(&r, addr(3), 0x2cu, 4u, 0x2222u, 0x3333u,
                               r.Entries[3].Generation, &v) == 1);
  (void)gen;
}

static void test_counter_boundary_reason(void) {
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, 0x5232353352504d00ull);
  t.NextSequence = 0u;
  assert(add(t, 0u, 1u) == 0);
  assert(t.FailClosed == 1u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_COUNTER);
  assert(t.RecordReject == 1u && t.LiveCount == 0u);
}

int main() {
  static_assert(RPM_ALLOC_TRACKER_CAPACITY == 512u, "isolated tracker capacity");
  static_assert(sizeof(RPM_ALLOC_ENTRY) == 72u, "tracker entry ABI");
  static_assert(sizeof(RPM_ALLOC_TRACKER) == 36944u, "isolated tracker allocation budget");
  std::printf("R2.53 tracker: entry=%zu tracker=%zu capacity=%u\n",
              sizeof(RPM_ALLOC_ENTRY), sizeof(RPM_ALLOC_TRACKER),
              unsigned(RPM_ALLOC_TRACKER_CAPACITY));
  test_267_candidates_fit();
  test_capacity_overflows_only_after_512_live();
  test_duplicate_live_is_distinct_from_capacity();
  test_release_and_reuse_never_evict_live();
  test_counter_boundary_reason();
  std::puts("PASS: R2.53 isolated 512-entry tracker");
  return 0;
}
