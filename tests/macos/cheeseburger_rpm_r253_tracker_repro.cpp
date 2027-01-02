#include <cstdint>
#include <cstdio>
#include <cassert>
#include <cstring>

#include "RpmAllocTracker.h"

static uint64_t addr(uint32_t i) { return 0x10000000ull + (uint64_t)i * 0x100ull; }
static void rec(RPM_ALLOC_TRACKER &t, uint64_t a, uint32_t i, int *out) {
  *out = RpmAllocTrackRecordAlloc(&t, a, 0x2cu, RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                                  0x1111ull, 0x2222ull, 0x3333ull, i, nullptr);
}
static void zero(RPM_ALLOC_TRACKER &t) { RpmAllocTrackInit(&t, 0xdeadbeefcafebabeull); }

int main() {
  const uint32_t cap = RPM_ALLOC_TRACKER_CAPACITY;
  RPM_ALLOC_TRACKER t; int ok = 0;

  zero(t);
  for (uint32_t i = 0; i < cap; ++i) { rec(t, addr(i), i, &ok); if (!ok) return 2; }
  const uint32_t pre_success = t.AllocSuccess;
  const uint32_t pre_fail_closed = t.FailClosed;
  const uint32_t pre_duplicate = t.DuplicateLive;
  const uint32_t pre_evicted = t.EvictedTombstones;
  rec(t, addr(cap), cap, &ok);
  const uint32_t capacity_result = ok;
  const uint32_t capacity_success_after = t.AllocSuccess;
  const uint32_t capacity_fail_after = t.FailClosed;
  const uint32_t capacity_dup_after = t.DuplicateLive;
  const uint32_t capacity_evicted_after = t.EvictedTombstones;

  zero(t);
  for (uint32_t i = 0; i < cap; ++i) { rec(t, addr(i), i, &ok); if (!ok) return 3; }
  rec(t, addr(0), cap, &ok);
  const uint32_t duplicate_result = ok;
  const uint32_t duplicate_success = t.AllocSuccess;
  const uint32_t duplicate_fail = t.FailClosed;
  const uint32_t duplicate_count = t.DuplicateLive;
  const uint32_t duplicate_evicted = t.EvictedTombstones;

  zero(t);
  for (uint32_t i = 0; i < cap; ++i) { rec(t, addr(i), i, &ok); if (!ok) return 4; }
  const uint32_t free_one = RpmAllocTrackRecordFree(&t, addr(0), 0, cap + 1);
  rec(t, addr(cap + 1), cap + 1, &ok);
  const uint32_t release_result = ok;
  const uint32_t release_fail = t.FailClosed;
  const uint32_t release_evicted = t.EvictedTombstones;
  const uint32_t release_alloc = t.AllocSuccess;

  zero(t);
  rec(t, addr(0), 0, &ok);
  const uint32_t free_same = RpmAllocTrackRecordFree(&t, addr(0), 0, 1);
  rec(t, addr(0), 1, &ok);
  const uint32_t reuse_result = ok;
  const uint32_t reuse_count = t.ReuseDetected;
  const uint32_t reuse_fail = t.FailClosed;
  const uint32_t reuse_alloc = t.AllocSuccess;

  // Models constrained by the R2.52 aggregate values: 128 records, fail-closed,
  // with 139 rejected candidate calls. These are synthetic accounting models,
  // not a reconstruction of the real address order.
  zero(t);
  for (uint32_t i = 0; i < 128u; ++i) { rec(t, addr(i), i, &ok); if (!ok) return 5; }
  uint32_t rejected = 0u;
  for (uint32_t i = 128u; i < 267u; ++i) { rec(t, addr(i), i, &ok); if (!ok) ++rejected; }
  const uint32_t model_capacity = rejected;
  const uint32_t model_capacity_dup = t.DuplicateLive;
  const uint32_t model_capacity_evicted = t.EvictedTombstones;

  zero(t);
  for (uint32_t i = 0; i < 128u; ++i) { rec(t, addr(i), i, &ok); if (!ok) return 6; }
  rec(t, addr(0), 128u, &ok);
  if (!ok) rejected = 1u; else rejected = 0u;
  for (uint32_t i = 129u; i < 267u; ++i) { rec(t, addr(i), i, &ok); if (!ok) ++rejected; }
  const uint32_t model_duplicate = rejected;
  const uint32_t model_duplicate_dup = t.DuplicateLive;
  const uint32_t model_duplicate_evicted = t.EvictedTombstones;

  assert(cap == 128u);
  assert(capacity_result == 0u && capacity_fail_after == 1u &&
         capacity_dup_after == 0u && capacity_success_after == 128u);
  assert(duplicate_result == 0u && duplicate_fail == 1u && duplicate_count == 1u);
  assert(free_one == 1u && release_result == 1u && release_fail == 0u &&
         release_evicted == 1u && release_alloc == 129u);
  assert(free_same == 1u && reuse_result == 1u && reuse_count == 1u &&
         reuse_fail == 0u && reuse_alloc == 2u);
  assert(model_capacity == 139u && model_capacity_dup == 0u &&
         model_capacity_evicted == 0u);
  assert(model_duplicate == 139u && model_duplicate_dup == 1u &&
         model_duplicate_evicted == 0u);

  std::printf("{\n");
  std::printf("  \"capacity\": %u,\n", cap);
  std::printf("  \"pre_capacity\": {\"alloc_success\": %u, \"fail_closed\": %u, \"duplicate_live\": %u, \"evicted\": %u},\n",
              pre_success, pre_fail_closed, pre_duplicate, pre_evicted);
  std::printf("  \"capacity_overflow\": {\"record_ok\": %u, \"alloc_success\": %u, \"fail_closed\": %u, \"duplicate_live\": %u, \"evicted\": %u},\n",
              capacity_result, capacity_success_after, capacity_fail_after, capacity_dup_after, capacity_evicted_after);
  std::printf("  \"duplicate_live\": {\"record_ok\": %u, \"alloc_success\": %u, \"fail_closed\": %u, \"duplicate_live\": %u, \"evicted\": %u},\n",
              duplicate_result, duplicate_success, duplicate_fail, duplicate_count, duplicate_evicted);
  std::printf("  \"release_then_new\": {\"free_ok\": %u, \"record_ok\": %u, \"fail_closed\": %u, \"evicted\": %u, \"alloc_success\": %u},\n",
              free_one, release_result, release_fail, release_evicted, release_alloc);
  std::printf("  \"free_reuse_same\": {\"free_ok\": %u, \"record_ok\": %u, \"reuse_detected\": %u, \"fail_closed\": %u, \"alloc_success\": %u},\n",
              free_same, reuse_result, reuse_count, reuse_fail, reuse_alloc);
  std::printf("  \"summary_models\": {\n");
  std::printf("    \"capacity_full_then_rejects\": {\"alloc_success\": 128, \"fail_closed\": 1, \"rejected\": %u, \"duplicate_live\": %u, \"evicted\": %u},\n",
              model_capacity, model_capacity_dup, model_capacity_evicted);
  std::printf("    \"duplicate_at_129_then_rejects\": {\"alloc_success\": 128, \"fail_closed\": 1, \"rejected\": %u, \"duplicate_live\": %u, \"evicted\": %u}\n",
              model_duplicate, model_duplicate_dup, model_duplicate_evicted);
  std::printf("  }\n}\n");
  std::printf("PASS: R2.53 legacy-128 aggregate models\n");
  return 0;
}
