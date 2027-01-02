// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.38 host regression: passive allocation lifecycle tracker and the
// NPA allocation-validated RpmEbsCapture boundary prototype. Offline only.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#include "RpmAllocTracker.h"
#include "RpmEbsAllocSample.h"
#include "RpmEbsCapture.h"

static constexpr uint64_t kNpaBase = 0x0000000070000000ull;
static constexpr uint64_t kDalsysBase = 0x0000000071000000ull;
static constexpr uint64_t kBootNonce = 0x5232333852504D00ull;

static constexpr uint64_t kCtxAlloc = 0x0000000060000000ull; // tracked base, user P = +4
static constexpr uint64_t kCtxUser = kCtxAlloc + 4u;
static constexpr uint64_t kListAlloc[4] = {
  0x0000000061000000ull, 0x0000000061001000ull,
  0x0000000061002000ull, 0x0000000061003000ull
};

struct FakeMemory {
  std::map<uint64_t, uint8_t> Bytes;
  std::vector<uint64_t> Reads;
  uint64_t FailAddress = 0;
  uint64_t ReadCount = 0;

  void Write32(uint64_t addr, uint32_t v) {
    for (unsigned i = 0; i < 4u; i++) Bytes[addr + i] = static_cast<uint8_t>(v >> (i * 8u));
  }
  void Write64(uint64_t addr, uint64_t v) {
    for (unsigned i = 0; i < 8u; i++) Bytes[addr + i] = static_cast<uint8_t>(v >> (i * 8u));
  }
  bool Read32Raw(uint64_t addr, uint32_t *out) {
    Reads.push_back(addr);
    ReadCount++;
    if (addr == FailAddress) return false;
    uint32_t v = 0;
    for (unsigned i = 0; i < 4u; i++) {
      auto it = Bytes.find(addr + i);
      if (it == Bytes.end()) return false;
      v |= static_cast<uint32_t>(it->second) << (i * 8u);
    }
    *out = v;
    return true;
  }
  bool Read64Raw(uint64_t addr, uint64_t *out) {
    Reads.push_back(addr);
    ReadCount++;
    if (addr == FailAddress) return false;
    uint64_t v = 0;
    for (unsigned i = 0; i < 8u; i++) {
      auto it = Bytes.find(addr + i);
      if (it == Bytes.end()) return false;
      v |= static_cast<uint64_t>(it->second) << (i * 8u);
    }
    *out = v;
    return true;
  }
};

static int FakeRead32(void *ctx, RPM_ALLOC_U64 addr, RPM_ALLOC_U32 *out) {
  return static_cast<FakeMemory *>(ctx)->Read32Raw(addr, out) ? 1 : 0;
}
static int FakeRead64(void *ctx, RPM_ALLOC_U64 addr, RPM_ALLOC_U64 *out) {
  return static_cast<FakeMemory *>(ctx)->Read64Raw(addr, out) ? 1 : 0;
}

static void add_npa_alloc(RPM_ALLOC_TRACKER &t, uint64_t base, uint32_t size,
                         uint64_t callsite_rva, uint64_t tick) {
  assert(RpmAllocTrackRecordAlloc(&t, base, size,
                                  RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                                  kDalsysBase + 0x36f0u,
                                  kNpaBase + 0x12040u,
                                  kNpaBase + callsite_rva,
                                  tick, nullptr) == 1);
}

static void build_fake_npa(FakeMemory &mem, bool add_to_tracker,
                           RPM_ALLOC_TRACKER &t) {
  // NPA image words used by the sampler.
  mem.Write64(kNpaBase + 0x18c00u, kCtxUser);      // NpaDxe+0x18c00 MQ context pointer
  mem.Write32(kNpaBase + 0x18c60u, 7u);            // waiter activity
  mem.Write32(kCtxUser, 41u);                      // context next msg id
  // Context allocation: base header = requested size 0x28, then 4 list pointers.
  mem.Write32(kCtxAlloc, 0x28u);
  static const uint32_t queue_offset[4] = {0x18u, 0x10u, 0x08u, 0x20u};
  static const uint32_t queue_count[4] = {1u, 2u, 3u, 50u}; // holding, in_flight, completed, free
  for (unsigned i = 0; i < 4u; i++) {
    mem.Write64(kCtxUser + queue_offset[i], kListAlloc[i] + 4u);
    mem.Write32(kListAlloc[i], 0x18u);             // list header size header
    mem.Write32(kListAlloc[i] + 4u + 4u, queue_count[i]); // count at user list+4 = alloc+8
  }
  if (add_to_tracker) {
    add_npa_alloc(t, kCtxAlloc, 0x2cu, 0xdec8u, 10u);
    for (unsigned i = 0; i < 4u; i++)
      add_npa_alloc(t, kListAlloc[i], 0x1cu, 0xff54u, 11u + i);
  }
}

static void test_tracker_lifecycle_and_fail_closed() {
  RPM_ALLOC_TRACKER t;
  RPM_ALLOC_VALIDATION v;
  RpmAllocTrackInit(&t, kBootNonce);
  assert(t.Ready == 1u && t.NextGeneration == 1u);
  assert(t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE && t.LiveCount == 0u && t.PeakLive == 0u);

  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x1111u, 0x2222u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_NOT_FOUND);

  uint32_t gen1 = 0;
  assert(RpmAllocTrackRecordAlloc(&t, 0x1000u, 0x2cu, 4u, 0x1111u, 0x2222u, 0x3333u, 1u, &gen1) == 1);
  assert(gen1 == 1u && t.AllocSuccess == 1u && t.NextGeneration == 2u);
  assert(t.LiveCount == 1u && t.PeakLive == 1u && t.RecordReject == 0u);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x3333u, gen1, &v) == 1);
  assert(v.Valid == 1u && v.Generation == 1u && v.Sequence == 1u && v.ReuseCount == 0u);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x28u, 4u, 0x2222u, 0x3333u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_SIZE_MISMATCH);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 3u, 0x2222u, 0x3333u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_TYPE_MISMATCH);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x9999u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_OWNER_MISMATCH);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x3333u, gen1 + 1u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_GENERATION_MISMATCH);

  RpmAllocTrackRecordFailure(&t, 0x2cu, 4u);
  assert(t.AllocFailure == 1u);

  assert(RpmAllocTrackRecordFree(&t, 0x1000u, 0xaaaa0000u, 2u) == 1);
  assert(t.FreeSuccess == 1u && t.LiveCount == 0u && t.PeakLive == 1u);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x3333u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_FREED);
  assert(RpmAllocTrackRecordFree(&t, 0x1000u, 0xaaaa0000u, 3u) == 0);
  assert(t.FreeDouble == 1u && t.FreeUnknown == 1u);

  // Same address/size again: same-address reuse must produce a new generation.
  uint32_t gen2 = 0;
  assert(RpmAllocTrackRecordAlloc(&t, 0x1000u, 0x2cu, 4u, 0x1111u, 0x2222u, 0x3333u, 4u, &gen2) == 1);
  assert(gen2 == gen1 + 1u && t.ReuseDetected == 1u);
  assert(t.LiveCount == 1u && t.PeakLive == 1u && t.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x3333u, gen1, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_GENERATION_MISMATCH);
  assert(RpmAllocTrackValidate(&t, 0x1000u, 0x2cu, 4u, 0x2222u, 0x3333u, gen2, &v) == 1);

  // Duplicate live address is a tracker invariant violation -> fail closed.
  RPM_ALLOC_TRACKER dup;
  RpmAllocTrackInit(&dup, kBootNonce);
  assert(RpmAllocTrackRecordAlloc(&dup, 0x2000u, 0x2cu, 4u, 1u, 2u, 3u, 1u, nullptr) == 1);
  assert(RpmAllocTrackRecordAlloc(&dup, 0x2000u, 0x2cu, 4u, 1u, 2u, 3u, 2u, nullptr) == 0);
  assert(dup.DuplicateLive == 1u && dup.FailClosed == 1u);
  assert(dup.CloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE && dup.RecordReject == 1u);
  assert(dup.LiveCount == 1u && dup.PeakLive == 1u);
  assert(RpmAllocTrackValidate(&dup, 0x2000u, 0x2cu, 4u, 2u, 3u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_FAIL_CLOSED);

  // Fill every slot; the next allocation must overflow and fail closed.
  RPM_ALLOC_TRACKER full;
  RpmAllocTrackInit(&full, kBootNonce);
  for (uint32_t i = 0; i < RPM_ALLOC_TRACKER_CAPACITY; i++) {
    assert(RpmAllocTrackRecordAlloc(&full, 0x100000u + i * 0x100u, 0x2cu, 4u,
                                    0x1111u, 0x2222u, 0x3333u, i, nullptr) == 1);
  }
  assert(full.AllocSuccess == RPM_ALLOC_TRACKER_CAPACITY && full.FailClosed == 0u);
  assert(full.LiveCount == RPM_ALLOC_TRACKER_CAPACITY && full.PeakLive == RPM_ALLOC_TRACKER_CAPACITY);
  assert(full.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE && full.RecordReject == 0u);
  assert(RpmAllocTrackRecordAlloc(&full, 0x900000u, 0x2cu, 4u, 0x1111u, 0x2222u, 0x3333u,
                                  RPM_ALLOC_TRACKER_CAPACITY, nullptr) == 0);
  assert(full.FailClosed == 1u && full.CloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
  assert(full.RecordReject == 1u && full.LiveCount == RPM_ALLOC_TRACKER_CAPACITY);
  assert(RpmAllocTrackValidate(&full, 0x100000u, 0x2cu, 4u, 0x2222u, 0x3333u, 0u, &v) == 0);
  assert(v.Status == RPM_ALLOC_VALIDATE_FAIL_CLOSED);

  // Generation exhaustion also latches fail-closed after the last legal value.
  RPM_ALLOC_TRACKER exh;
  RpmAllocTrackInit(&exh, kBootNonce);
  exh.NextGeneration = RPM_ALLOC_TRACKER_MAX_GENERATION;
  assert(RpmAllocTrackRecordAlloc(&exh, 0x3000u, 0x2cu, 4u, 1u, 2u, 3u, 1u, nullptr) == 1);
  assert(exh.FailClosed == 1u && exh.CloseReason == RPM_ALLOC_TRACKER_CLOSE_COUNTER);
  assert(exh.LiveCount == 1u && exh.PeakLive == 1u);

  // Releasing a record permits bounded tombstone reuse without evicting LIVE
  // entries. The live high-water mark remains unchanged.
  RPM_ALLOC_TRACKER recycle;
  RpmAllocTrackInit(&recycle, kBootNonce);
  for (uint32_t i = 0; i < RPM_ALLOC_TRACKER_CAPACITY; i++) {
    assert(RpmAllocTrackRecordAlloc(&recycle, 0x200000u + i * 0x100u, 0x2cu, 4u,
                                    0x1111u, 0x2222u, 0x3333u, i, nullptr) == 1);
  }
  assert(RpmAllocTrackRecordFree(&recycle, 0x200000u, 0xaaaa0000u, 900u) == 1);
  assert(RpmAllocTrackRecordAlloc(&recycle, 0x900000u, 0x2cu, 4u, 0x1111u, 0x2222u, 0x3333u,
                                  901u, nullptr) == 1);
  assert(recycle.FailClosed == 0u && recycle.CloseReason == RPM_ALLOC_TRACKER_CLOSE_NONE);
  assert(recycle.EvictedTombstones == 1u && recycle.LiveCount == RPM_ALLOC_TRACKER_CAPACITY);
  assert(recycle.PeakLive == RPM_ALLOC_TRACKER_CAPACITY && recycle.RecordReject == 0u);

  // Sequence zero is a counter-boundary rejection, not a capacity close.
  RPM_ALLOC_TRACKER seqbad;
  RpmAllocTrackInit(&seqbad, kBootNonce);
  seqbad.NextSequence = 0u;
  assert(RpmAllocTrackRecordAlloc(&seqbad, 0x4000u, 0x2cu, 4u, 1u, 2u, 3u, 1u, nullptr) == 0);
  assert(seqbad.FailClosed == 1u && seqbad.CloseReason == RPM_ALLOC_TRACKER_CLOSE_COUNTER);
  assert(seqbad.RecordReject == 1u && seqbad.LiveCount == 0u);
}

static void test_token_capture_and_allocation_validated_sampling() {
  FakeMemory mem;
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, kBootNonce);
  build_fake_npa(mem, true, t);

  RPM_EBS_ALLOC_TOKEN token;
  assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
  assert(token.Valid == 1u && token.Context == kCtxUser && token.ListPresentMask == 0x0fu);
  assert(token.ContextGeneration == 1u && token.ListGeneration[0] == 2u);
  assert(mem.Reads.front() == kNpaBase + 0x18c00u);

  mem.Reads.clear();
  RPM_EBS_ALLOC_SAMPLE s;
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_BEFORE,
                           FakeRead32, &mem, &s) == 1);
  assert(s.Valid == 1u && s.FailureReason == RPM_EBS_ALLOC_FAIL_NONE);
  assert(s.Reads.ContextValid == 1u && s.Reads.Context == kCtxUser);
  assert(s.Reads.ListValidMask == 0x0fu && s.Reads.ScalarValidMask == 0x03u);
  // RPM_EBS_QUEUE_* order is holding/in_flight/completed/free.
  assert(s.Reads.CountFirst[0] == 1u && s.Reads.CountSecond[0] == 1u);
  assert(s.Reads.CountFirst[1] == 2u && s.Reads.CountSecond[1] == 2u);
  assert(s.Reads.CountFirst[2] == 3u && s.Reads.CountSecond[2] == 3u);
  assert(s.Reads.CountFirst[3] == 50u && s.Reads.CountSecond[3] == 50u);
  assert(s.Reads.WaiterFirst == 7u && s.Reads.MessageIdFirst == 41u);

  // Feed the sampled reads into the existing RpmEbsCapture record/assessor.
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  static const RPM_EBS_U8 npa_hash[32] = {1};
  static const RPM_EBS_U8 glink_hash[32] = {2};
  assert(RpmEbsCaptureInit(record, kBootNonce, kNpaBase, RPM_EBS_NPA_IMAGE_SIZE,
                           npa_hash, kNpaBase + 0x100000u, RPM_EBS_GLINK_IMAGE_SIZE,
                           glink_hash) == 1);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
                                     kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
                                     &s.Reads) == 1);
  RPM_EBS_ALLOC_SAMPLE after;
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                           FakeRead32, &mem, &after) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 102u,
                                     kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
                                     &after.Reads) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 103u,
                                     kNpaBase + 0x100000u,
                                     kNpaBase + 0x100000u + RPM_EBS_GLINK_CALLBACK_RVA,
                                     1u, nullptr) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u,
                                     kNpaBase + 0x100000u,
                                     kNpaBase + 0x100000u + RPM_EBS_GLINK_CALLBACK_RVA,
                                     1u, nullptr) == 1);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1);
  assert(RpmEbsCaptureSeal(record) == 1);
  RPM_EBS_ASSESSMENT a;
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa_hash, glink_hash, &a) == 1);
  assert(a.CaptureComplete == 1u && a.NpaAfterSnapshotValid == 1u);
  assert(a.NpaAfterCounts[0] == 1u && a.NpaAfterCounts[1] == 2u &&
         a.NpaAfterCounts[2] == 3u && a.NpaAfterCounts[3] == 50u);
  assert(a.NpaUnfinishedObserved == 1u && a.NpaQueuesEmptyObserved == 0u);
  assert(a.NpaDrainProven == 0u && a.RemoteResetProven == 0u &&
         a.GlobalExclusionProven == 0u);
  assert((a.Blockers & RPM_EBS_BLOCK_NPA_UNFINISHED) != 0u);
}

static void test_unproven_pointers_are_never_read_and_unknown_is_not_zero() {
  // Wrong owner: only the NpaDxe global pointer may be read; no user bytes.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    // Replace the context allocation ownership with a wrong caller.
    RPM_ALLOC_TRACKER bad;
    RpmAllocTrackInit(&bad, kBootNonce);
    add_npa_alloc(bad, kCtxAlloc, 0x2cu, 0x1111u, 1u);  // wrong callsite
    for (unsigned i = 0; i < 4u; i++) add_npa_alloc(bad, kListAlloc[i], 0x1cu, 0xff54u, 2u + i);
    mem.Reads.clear();
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&bad, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 0);
    assert(token.FailureReason == RPM_EBS_ALLOC_FAIL_CONTEXT_OWNER);
    assert(mem.Reads.size() == 1u && mem.Reads[0] == kNpaBase + 0x18c00u);
  }
  // Untracked pointer: same rule.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, false, t);
    mem.Reads.clear();
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 0);
    assert(token.FailureReason == RPM_EBS_ALLOC_FAIL_CONTEXT_ALLOCATION);
    assert(mem.Reads.size() == 1u && mem.Reads[0] == kNpaBase + 0x18c00u);
  }
  // One invalid list: its bytes are not read; token is rejected.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    // Remove the 3rd list allocation from the tracker (address reuse not modeled).
    RPM_ALLOC_TRACKER bad;
    RpmAllocTrackInit(&bad, kBootNonce);
    add_npa_alloc(bad, kCtxAlloc, 0x2cu, 0xdec8u, 1u);
    add_npa_alloc(bad, kListAlloc[0], 0x1cu, 0xff54u, 2u);
    add_npa_alloc(bad, kListAlloc[1], 0x1cu, 0xff54u, 3u);
    add_npa_alloc(bad, kListAlloc[3], 0x1cu, 0xff54u, 4u);
    mem.Reads.clear();
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&bad, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 0);
    assert(token.FailureReason == RPM_EBS_ALLOC_FAIL_LIST_ALLOCATION);
    bool touched_invalid_list = false;
    for (uint64_t a : mem.Reads) {
      if (a >= kListAlloc[2] && a < kListAlloc[2] + 0x100u) touched_invalid_list = true;
    }
    assert(!touched_invalid_list);
  }
  // Captured token then freed/reallocated at the same address: stale, no reads.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
    assert(RpmAllocTrackRecordFree(&t, kCtxAlloc, 0x1234u, 20u) == 1);
    uint32_t reused = 0;
    assert(RpmAllocTrackRecordAlloc(&t, kCtxAlloc, 0x2cu, 4u, kDalsysBase + 0x36f0u,
                                    kNpaBase + 0x12040u, kNpaBase + 0xdec8u, 21u, &reused) == 1);
    assert(reused != token.ContextGeneration && reused > token.ContextGeneration);
    mem.ReadCount = 0;
    mem.Reads.clear();
    RPM_EBS_ALLOC_SAMPLE s;
    assert(RpmEbsAllocSample(&t, 0u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                             FakeRead32, &mem, &s) == 0); // identity off first
    assert(mem.ReadCount == 0u);
    assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                             FakeRead32, &mem, &s) == 0);
    assert(s.FailureReason == RPM_EBS_ALLOC_FAIL_TOKEN_STALE);
    assert(mem.ReadCount == 0u);
    assert(s.Reads.ContextValid == 0u && s.Reads.ListValidMask == 0u);
    for (unsigned i = 0; i < 4u; i++)
      assert(s.Reads.CountFirst[i] == RPM_EBS_CAPTURE_COUNT_UNKNOWN);
  }
  // Non-boundary stage (a claim about the inside of close) is rejected with zero reads.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
    mem.ReadCount = 0;
    RPM_EBS_ALLOC_SAMPLE s;
    assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, 0x00000100u, FakeRead32, &mem, &s) == 0);
    assert(s.FailureReason == RPM_EBS_ALLOC_FAIL_STAGE_NOT_BOUNDARY);
    assert(mem.ReadCount == 0u);
    assert(RpmEbsAllocStageIsBoundary(RPM_EBS_STAGE_NPA_BEFORE) == 1);
    assert(RpmEbsAllocStageIsBoundary(RPM_EBS_STAGE_NPA_AFTER) == 1);
    assert(RpmEbsAllocStageIsBoundary(RPM_EBS_STAGE_GLINK_BEFORE) == 0);
  }
  // Cross-boot token is rejected before any read.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
    RpmAllocTrackInit(&t, kBootNonce + 1u);
    build_fake_npa(mem, true, t);
    mem.ReadCount = 0;
    RPM_EBS_ALLOC_SAMPLE s;
    assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                             FakeRead32, &mem, &s) == 0);
    assert(s.FailureReason == RPM_EBS_ALLOC_FAIL_BOOT_MISMATCH);
    assert(mem.ReadCount == 0u);
  }
  // Read failure on one count yields UNKNOWN and invalid snapshot, not zero.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
    mem.FailAddress = kListAlloc[1] + 4u + 4u;
    RPM_EBS_ALLOC_SAMPLE s;
    assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                             FakeRead32, &mem, &s) == 0);
    assert(s.FailureReason == RPM_EBS_ALLOC_FAIL_COUNT_READ);
    assert((s.Reads.ListValidMask & (1u << 1)) == 0u);
    RPM_EBS_SNAPSHOT snap;
    RpmEbsCaptureNormalizeSnapshot(&s.Reads, &snap);
    assert(snap.SnapshotValid == 0u);
    assert(snap.FailureReason == RPM_EBS_FAILURE_LIST_INVALID);
    assert(RpmEbsCaptureEffectiveCount(&snap, RPM_EBS_QUEUE_IN_FLIGHT) ==
           RPM_EBS_CAPTURE_COUNT_UNKNOWN);
  }
  // Unstable first/second reads: allocation still valid, capture normalizer
  // rejects with COUNT_CHANGED and never turns it into zero.
  {
    FakeMemory mem;
    RPM_ALLOC_TRACKER t;
    RpmAllocTrackInit(&t, kBootNonce);
    build_fake_npa(mem, true, t);
    RPM_EBS_ALLOC_TOKEN token;
    assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token) == 1);
    // Bump the free count between first and second read by using a custom reader.
    static int toggle_calls = 0;
    toggle_calls = 0;
    struct Toggle {
      static int Read32(void *ctx, RPM_ALLOC_U64 addr, RPM_ALLOC_U32 *out) {
        FakeMemory *m = static_cast<FakeMemory *>(ctx);
        if (!m->Read32Raw(addr, out)) return 0;
        if (addr == kListAlloc[3] + 4u + 4u) (*out) += static_cast<uint32_t>(++toggle_calls);
        return 1;
      }
    };
    RPM_EBS_ALLOC_SAMPLE s;
    assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token, RPM_EBS_STAGE_NPA_AFTER,
                             Toggle::Read32, &mem, &s) == 1);
    assert(s.Reads.CountFirst[3] != s.Reads.CountSecond[3]);
    RPM_EBS_SNAPSHOT snap;
    RpmEbsCaptureNormalizeSnapshot(&s.Reads, &snap);
    assert(snap.SnapshotValid == 0u);
    assert(snap.FailureReason == RPM_EBS_FAILURE_COUNT_CHANGED);
    assert(RpmEbsCaptureEffectiveCount(&snap, RPM_EBS_QUEUE_FREE) ==
           RPM_EBS_CAPTURE_COUNT_UNKNOWN);
  }
}


static void test_owner_gate_matches_actual_a_instruction_words() {
  // Exact A words from DALSys 0x36e0..0x36f0, NpaDxe 0x12034..0x12040,
  // and the three NpaDxe call sites of 0x1201c (0xdec4, 0xff50, 0xdf24).
  FakeMemory mem;
  const uint64_t ra0 = 0x00000000710036f0ull;
  const uint64_t ra1 = 0x0000000070012040ull;
  const uint64_t ra2_ctx = 0x000000007000dec8ull;
  const uint64_t ra2_list = 0x000000007000ff54ull;
  const uint64_t ra2_node = 0x000000007000df28ull;
  mem.Write32(ra0 - 4u, 0xd63f0120u); mem.Write32(ra0 - 8u, 0xf9402149u);
  mem.Write32(ra0 - 12u, 0xaa0803e2u); mem.Write32(ra0 - 16u, 0x321e03e0u);
  mem.Write32(ra1 - 4u, 0x94000423u); mem.Write32(ra1 - 8u, 0x910023e1u);
  mem.Write32(ra1 - 12u, 0x11001260u);
  mem.Write32(ra2_ctx - 4u, 0x94001056u);   // bl 0x1201c from 0xdec4
  mem.Write32(ra2_list - 4u, 0x94000833u);  // bl 0x1201c from 0xff50
  mem.Write32(ra2_node - 4u, 0x9400103eu);  // bl 0x1201c from 0xdf24
  uint32_t fail = 0;
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_ctx, FakeRead32, &mem, &fail) == 1);
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_list, FakeRead32, &mem, &fail) == 1);
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_node, FakeRead32, &mem, &fail) == 1);

  // Wrong wrapper word / wrong RA0 word / wrong call target must fail closed.
  mem.Write32(ra1 - 8u, 0x910023e2u);
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_ctx, FakeRead32, &mem, &fail) == 0);
  assert(fail == RPM_EBS_ALLOC_FAIL_GATE_CALLER1);
  mem.Write32(ra1 - 8u, 0x910023e1u);
  mem.Write32(ra0 - 8u, 0xf9402148u);
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_ctx, FakeRead32, &mem, &fail) == 0);
  assert(fail == RPM_EBS_ALLOC_FAIL_GATE_CALLER0);
  mem.Write32(ra0 - 8u, 0xf9402149u);
  mem.Write32(ra2_ctx - 4u, 0x94001055u);
  assert(RpmEbsAllocGateCode(ra0, ra1, ra2_ctx, FakeRead32, &mem, &fail) == 0);
  assert(fail == RPM_EBS_ALLOC_FAIL_GATE_CALLER2);
  mem.Write32(ra2_ctx - 4u, 0x94001056u);
  // Unmapped call word -> read failure, never a pass.
  mem.Write32(ra2_node - 4u, 0x9400103eu);
  assert(RpmEbsAllocGateCode(ra0, ra1, 0x0000000070000000ull, FakeRead32, &mem, &fail) == 0);
  assert(fail == RPM_EBS_ALLOC_FAIL_GATE_READ);
}

static void test_ebs_retry_uses_fresh_generation_and_last_attempt() {
  FakeMemory mem;
  RPM_ALLOC_TRACKER t;
  RpmAllocTrackInit(&t, kBootNonce);
  build_fake_npa(mem, true, t);

  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  static const RPM_EBS_U8 npa_hash[32] = {3};
  static const RPM_EBS_U8 glink_hash[32] = {4};
  assert(RpmEbsCaptureInit(record, kBootNonce, kNpaBase, RPM_EBS_NPA_IMAGE_SIZE,
                           npa_hash, kNpaBase + 0x100000u, RPM_EBS_GLINK_IMAGE_SIZE,
                           glink_hash) == 1);

  // Attempt 1 captures a token, then the allocation is freed/reused and the
  // attempt fails. Attempt 2 must use a fresh token and pass.
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1);
  RPM_EBS_ALLOC_TOKEN token1;
  assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token1) == 1);
  RPM_EBS_ALLOC_SAMPLE s1;
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token1, RPM_EBS_STAGE_NPA_BEFORE,
                           FakeRead32, &mem, &s1) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
                                     kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
                                     &s1.Reads) == 1);
  // Free + reallocate same address before attempt 2; generation changes.
  assert(RpmAllocTrackRecordFree(&t, kCtxAlloc, 0x55u, 105u) == 1);
  uint32_t newgen = 0;
  assert(RpmAllocTrackRecordAlloc(&t, kCtxAlloc, 0x2cu, 4u, kDalsysBase + 0x36f0u,
                                  kNpaBase + 0x12040u, kNpaBase + 0xdec8u, 106u, &newgen) == 1);
  // Attempt 1 cannot continue with the stale token.
  RPM_EBS_ALLOC_SAMPLE stale;
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token1, RPM_EBS_STAGE_NPA_AFTER,
                           FakeRead32, &mem, &stale) == 0);
  assert(stale.FailureReason == RPM_EBS_ALLOC_FAIL_TOKEN_STALE);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 0u, 107u, 0x80000002u) == 1);

  assert(RpmEbsCaptureBeginAttempt(record, 2u, 200u) == 1);
  RPM_EBS_ALLOC_TOKEN token2;
  assert(RpmEbsAllocCaptureToken(&t, 1u, kNpaBase, FakeRead64, FakeRead32, &mem, &token2) == 1);
  assert(token2.ContextGeneration == newgen && newgen != token1.ContextGeneration);
  RPM_EBS_ALLOC_SAMPLE b2, a2;
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token2, RPM_EBS_STAGE_NPA_BEFORE,
                           FakeRead32, &mem, &b2) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 2u, RPM_EBS_STAGE_NPA_BEFORE, 201u,
                                     kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
                                     &b2.Reads) == 1);
  assert(RpmEbsAllocSample(&t, 1u, kNpaBase, &token2, RPM_EBS_STAGE_NPA_AFTER,
                           FakeRead32, &mem, &a2) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 2u, RPM_EBS_STAGE_NPA_AFTER, 202u,
                                     kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
                                     &a2.Reads) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 2u, RPM_EBS_STAGE_GLINK_BEFORE, 203u,
                                     kNpaBase + 0x100000u,
                                     kNpaBase + 0x100000u + RPM_EBS_GLINK_CALLBACK_RVA,
                                     1u, nullptr) == 1);
  assert(RpmEbsCaptureRecordBoundary(record, 2u, RPM_EBS_STAGE_GLINK_AFTER, 204u,
                                     kNpaBase + 0x100000u,
                                     kNpaBase + 0x100000u + RPM_EBS_GLINK_CALLBACK_RVA,
                                     1u, nullptr) == 1);
  assert(RpmEbsCaptureFinishAttempt(record, 2u, 1u, 210u, 0u) == 1);
  assert(RpmEbsCaptureSeal(record) == 1);
  RPM_EBS_ASSESSMENT a;
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa_hash, glink_hash, &a) == 1);
  assert(a.CaptureComplete == 1u && a.SuccessAttempt == 2u && a.AttemptsUsed == 2u);
  assert(a.NpaAfterSnapshotValid == 1u && a.NpaContextStable == 1u);
  assert(a.NpaDrainProven == 0u && a.RemoteResetProven == 0u &&
         a.GlobalExclusionProven == 0u);
}

int main() {
  test_tracker_lifecycle_and_fail_closed();
  test_token_capture_and_allocation_validated_sampling();
  test_unproven_pointers_are_never_read_and_unknown_is_not_zero();
  test_owner_gate_matches_actual_a_instruction_words();
  test_ebs_retry_uses_fresh_generation_and_last_attempt();
  std::puts("PASS: R2.38 passive allocation tracker and allocation-validated NPA EBS boundary prototype");
  return 0;
}
