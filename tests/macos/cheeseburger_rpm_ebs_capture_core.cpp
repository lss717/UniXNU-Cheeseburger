// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"
#include "RpmEbsHandoff.h"

static constexpr uint64_t kNpaBase = 0x0000000070000000ull;
static constexpr uint64_t kGlinkBase = 0x0000000070100000ull;
static constexpr uint64_t kBootNonce = 0x1122334455667788ull;

static void parse_hex32(const char *hex, RPM_EBS_U8 out[32])
{
    for (unsigned int i = 0; i < 32u; ++i) {
        auto nibble = [](char c) -> unsigned int {
            if (c >= '0' && c <= '9') return static_cast<unsigned int>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<unsigned int>(c - 'a' + 10);
            assert(false);
            return 0u;
        };
        out[i] = static_cast<RPM_EBS_U8>((nibble(hex[i * 2u]) << 4) |
                                         nibble(hex[i * 2u + 1u]));
    }
}

static void actual_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
    parse_hex32("c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5", npa);
    parse_hex32("7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba", glink);
}

static RPM_EBS_READ_SET empty_reads()
{
    RPM_EBS_READ_SET r = {};
    r.ContextValid = 1u;
    r.Context = 0x123456789abcdef0ull;
    r.ListValidMask = 0x0fu;
    r.CountFirst[0] = 0u;
    r.CountFirst[1] = 0u;
    r.CountFirst[2] = 0u;
    r.CountFirst[3] = 50u;
    for (unsigned int i = 0; i < 4u; ++i)
        r.CountSecond[i] = r.CountFirst[i];
    r.WaiterFirst = r.WaiterSecond = 0u;
    r.MessageIdFirst = r.MessageIdSecond = 42u;
    r.ScalarValidMask = 0x03u;
    return r;
}

static RPM_EBS_READ_SET read_set(uint32_t holding, uint32_t inflight,
                                 uint32_t completed, uint32_t free,
                                 uint32_t waiter = 0u, uint32_t next_id = 42u)
{
    RPM_EBS_READ_SET r = empty_reads();
    r.CountFirst[0] = r.CountSecond[0] = holding;
    r.CountFirst[1] = r.CountSecond[1] = inflight;
    r.CountFirst[2] = r.CountSecond[2] = completed;
    r.CountFirst[3] = r.CountSecond[3] = free;
    r.WaiterFirst = r.WaiterSecond = waiter;
    r.MessageIdFirst = r.MessageIdSecond = next_id;
    return r;
}

static void init_record(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE],
                        const RPM_EBS_U8 npa_hash[32],
                        const RPM_EBS_U8 glink_hash[32])
{
    assert(RpmEbsCaptureInit(record, kBootNonce, kNpaBase, RPM_EBS_NPA_IMAGE_SIZE,
                             npa_hash, kGlinkBase, RPM_EBS_GLINK_IMAGE_SIZE,
                             glink_hash) == 1u);
}

static void boundary(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE], uint32_t attempt,
                     uint32_t stage, uint64_t tick, const RPM_EBS_READ_SET *reads)
{
    uint64_t base = (stage == RPM_EBS_STAGE_NPA_BEFORE || stage == RPM_EBS_STAGE_NPA_AFTER)
                      ? kNpaBase : kGlinkBase;
    uint64_t rva = (base == kNpaBase) ? RPM_EBS_NPA_CALLBACK_RVA
                                      : RPM_EBS_GLINK_CALLBACK_RVA;
    assert(RpmEbsCaptureRecordBoundary(record, attempt, stage, tick, base,
                                       base + rva, 1u, reads) == 1u);
}

static void build_standard(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE],
                           bool npa_first, const RPM_EBS_READ_SET &after_reads,
                           const RPM_EBS_U8 npa_hash[32],
                           const RPM_EBS_U8 glink_hash[32])
{
    init_record(record, npa_hash, glink_hash);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    const RPM_EBS_READ_SET before_reads = empty_reads();
    if (npa_first) {
        boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u, &before_reads);
        boundary(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 102u, &after_reads);
        boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 103u, nullptr);
        boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u, nullptr);
    } else {
        boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 101u, nullptr);
        boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 102u, nullptr);
        boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 103u, &before_reads);
        boundary(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 104u, &after_reads);
    }
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
}

static void test_empty_queue_observation_and_order(const RPM_EBS_U8 npa[32],
                                                   const RPM_EBS_U8 glink[32])
{
    RPM_EBS_U8 full[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_ASSESSMENT a;

    const RPM_EBS_READ_SET empty = empty_reads();
    build_standard(full, true, empty, npa, glink);
    assert(RpmEbsCaptureAssess(full, kBootNonce, npa, glink, &a) == 1u);
    assert(a.FormatValid == 1u && a.Sealed == 1u && a.CrcValid == 1u);
    assert(a.ImageIdentityValid == 1u && a.CaptureComplete == 1u);
    assert(a.CallbackOrderNpaBeforeGlink == 1u);
    assert(a.NpaBeforeSnapshotValid == 1u && a.NpaAfterSnapshotValid == 1u);
    assert(a.NpaContextStable == 1u);
    assert(a.NpaAfterCounts[RPM_EBS_QUEUE_HOLDING] == 0u);
    assert(a.NpaAfterCounts[RPM_EBS_QUEUE_IN_FLIGHT] == 0u);
    assert(a.NpaAfterCounts[RPM_EBS_QUEUE_COMPLETED_UNRETIRED] == 0u);
    assert(a.NpaAfterCounts[RPM_EBS_QUEUE_FREE] == 50u);
    assert(a.NpaQueuesEmptyObserved == 1u);
    assert(a.NpaUnfinishedObserved == 0u);
    assert(a.NpaCompletedUnretiredObserved == 0u);
    assert(a.NpaDrainProven == 0u);
    assert(a.RemoteResetProven == 0u);
    assert(a.GlobalExclusionProven == 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED) != 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED) != 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED) != 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_NPA_UNFINISHED) == 0u);

    build_standard(full, false, empty, npa, glink);
    assert(RpmEbsCaptureAssess(full, kBootNonce, npa, glink, &a) == 1u);
    assert(a.CaptureComplete == 1u);
    assert(a.CallbackOrderNpaBeforeGlink == 0u);
}

static void test_pending_states_are_separate_raw_counts(const RPM_EBS_U8 npa[32],
                                                        const RPM_EBS_U8 glink[32])
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_ASSESSMENT a;
    const RPM_EBS_READ_SET pending = read_set(1u, 2u, 3u, 44u, 1u, 77u);
    build_standard(record, true, pending, npa, glink);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert(a.NpaAfterSnapshotValid == 1u);
    assert(a.NpaAfterCounts[0] == 1u);
    assert(a.NpaAfterCounts[1] == 2u);
    assert(a.NpaAfterCounts[2] == 3u);
    assert(a.NpaAfterCounts[3] == 44u);
    assert(a.NpaWaiterActivity == 1u);
    assert(a.NpaMessageIdNext == 77u);
    assert(a.NpaQueuesEmptyObserved == 0u);
    assert(a.NpaUnfinishedObserved == 1u);
    assert(a.NpaCompletedUnretiredObserved == 1u);
    assert(a.NpaWaiterActiveObserved == 1u);
    assert((a.Blockers & RPM_EBS_BLOCK_NPA_UNFINISHED) != 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_NPA_COMPLETED_UNRETIRED) != 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_NPA_WAITER_ACTIVE) != 0u);
    assert(a.NpaDrainProven == 0u);
    assert(a.RemoteResetProven == 0u);
    assert(a.GlobalExclusionProven == 0u);
}

static void test_snapshot_failures_never_become_zero(const RPM_EBS_U8 npa[32],
                                                     const RPM_EBS_U8 glink[32])
{
    RPM_EBS_READ_SET bad = empty_reads();
    RPM_EBS_SNAPSHOT s;
    bad.ContextValid = 0u;
    bad.Context = 0u;
    bad.CountFirst[0] = 0u;
    bad.CountSecond[0] = 0u;
    RpmEbsCaptureNormalizeSnapshot(&bad, &s);
    assert(s.SnapshotValid == 0u);
    assert(s.FailureReason == RPM_EBS_FAILURE_CONTEXT_INVALID);
    for (unsigned int i = 0; i < 4u; ++i) {
        assert(s.CountFirst[i] == RPM_EBS_CAPTURE_COUNT_UNKNOWN);
        assert(s.CountSecond[i] == RPM_EBS_CAPTURE_COUNT_UNKNOWN);
        assert(RpmEbsCaptureEffectiveCount(&s, i) == RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    }

    bad = read_set(0u, 1u, 0u, 50u);
    bad.CountSecond[RPM_EBS_QUEUE_IN_FLIGHT] = 9u;
    RpmEbsCaptureNormalizeSnapshot(&bad, &s);
    assert(s.SnapshotValid == 0u);
    assert(s.FailureReason == RPM_EBS_FAILURE_COUNT_CHANGED);
    assert(s.CountFirst[RPM_EBS_QUEUE_IN_FLIGHT] == 1u);
    assert(s.CountSecond[RPM_EBS_QUEUE_IN_FLIGHT] == 9u);
    assert(RpmEbsCaptureEffectiveCount(&s, RPM_EBS_QUEUE_IN_FLIGHT) ==
           RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    assert(RpmEbsCaptureEffectiveCount(&s, RPM_EBS_QUEUE_HOLDING) == 0u);

    bad = read_set(0u, 0u, 0u, 50u);
    bad.ListValidMask &= ~RPM_EBS_QUEUE_MASK_FREE;
    RpmEbsCaptureNormalizeSnapshot(&bad, &s);
    assert(s.SnapshotValid == 0u);
    assert(s.FailureReason == RPM_EBS_FAILURE_LIST_INVALID);
    assert(RpmEbsCaptureEffectiveCount(&s, RPM_EBS_QUEUE_FREE) ==
           RPM_EBS_CAPTURE_COUNT_UNKNOWN);

    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_ASSESSMENT a;
    build_standard(record, true, bad, npa, glink);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert(a.NpaAfterSnapshotValid == 0u);
    assert(a.NpaAfterCounts[RPM_EBS_QUEUE_FREE] ==
           RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    assert((a.Blockers & RPM_EBS_BLOCK_NPA_POST_SNAPSHOT) != 0u);
}

static void test_missing_corrupt_cross_boot_and_retry(const RPM_EBS_U8 npa[32],
                                                      const RPM_EBS_U8 glink[32])
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_ASSESSMENT a;
    const RPM_EBS_READ_SET before = empty_reads();
    const RPM_EBS_READ_SET after = empty_reads();

    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u, &before);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 102u, nullptr);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 103u, nullptr);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert(a.CaptureComplete == 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_MISSING_STAGE) != 0u);

    build_standard(record, true, after, npa, glink);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert(a.CrcValid == 1u);
    assert(RpmEbsCaptureAssess(record, kBootNonce + 1u, npa, glink, &a) == 1u);
    assert((a.Blockers & RPM_EBS_BLOCK_CROSS_BOOT) != 0u);

    build_standard(record, true, after, npa, glink);
    record[300] ^= 0x5au;
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 0u);
    assert(a.CrcValid == 0u);
    assert((a.Blockers & RPM_EBS_BLOCK_CRC) != 0u);

    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 0u, 101u, 0x80000002u) == 1u);
    assert(RpmEbsCaptureBeginAttempt(record, 2u, 200u) == 1u);
    boundary(record, 2u, RPM_EBS_STAGE_NPA_BEFORE, 201u, &before);
    boundary(record, 2u, RPM_EBS_STAGE_NPA_AFTER, 202u, &after);
    boundary(record, 2u, RPM_EBS_STAGE_GLINK_BEFORE, 203u, nullptr);
    boundary(record, 2u, RPM_EBS_STAGE_GLINK_AFTER, 204u, nullptr);
    assert(RpmEbsCaptureFinishAttempt(record, 2u, 1u, 210u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert(a.AttemptsUsed == 2u);
    assert(a.SuccessAttempt == 2u);
    assert(a.CaptureComplete == 1u);
    assert(a.NpaAfterSnapshotValid == 1u);
}

static void test_order_duplicates_identity_and_monotonic(const RPM_EBS_U8 npa[32],
                                                         const RPM_EBS_U8 glink[32])
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_ASSESSMENT a;
    const RPM_EBS_READ_SET before = empty_reads();
    const RPM_EBS_READ_SET after = empty_reads();

    // NPA and GLINK callbacks may occur in either order, but not interleave.
    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u, &before);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 102u, nullptr);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 103u, &after);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u, nullptr);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert((a.Blockers & RPM_EBS_BLOCK_CALLBACK_ORDER) != 0u);
    assert(a.CallbackOrderNpaBeforeGlink == RPM_EBS_CAPTURE_COUNT_UNKNOWN);

    // Duplicate NPA-before is visible as duplicate rather than silently folded.
    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u, &before);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 102u, &before);
    boundary(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 103u, &after);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 104u, nullptr);
    boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 105u, nullptr);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
    assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
    assert((a.Blockers & RPM_EBS_BLOCK_DUPLICATE_STAGE) != 0u);

    // A wrong callback address is recorded with failure and cannot become valid.
    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
                                       kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA + 1u,
                                       1u, &before) == 1u);
    RPM_EBS_EVENT ev;
    assert(RpmEbsCaptureReadEvent(record, 1u, &ev) == 1u);
    assert((ev.Flags & RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK) == 0u);
    assert(ev.FailureReason == RPM_EBS_FAILURE_CALLBACK_IDENTITY);
    assert(ev.CountFirst[0] == RPM_EBS_CAPTURE_COUNT_UNKNOWN);

    // Non-monotonic ticks are rejected and set the capture failure bit.
    init_record(record, npa, glink);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 99u,
                                       kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA,
                                       1u, &before) == 0u);
    RPM_EBS_HEADER h;
    assert(RpmEbsCaptureReadHeader(record, &h) == 1u);
    assert((h.CaptureFailures & RPM_EBS_CAPTURE_FAIL_NON_MONOTONIC) != 0u);
}


static void test_glink_registered_entry_and_trampoline(const RPM_EBS_U8 npa[32],
                                                       const RPM_EBS_U8 glink[32])
{
  assert(RPM_EBS_GLINK_CALLBACK_RVA == 0x1464u);
  assert(RPM_EBS_GLINK_ENTRY_RVA == 0x1464u);
  assert(RPM_EBS_GLINK_BODY_RVA == 0x4c18u);
  assert(RpmEbsGlinkEntryIsTrampoline(0x14000dedu) == 1u);
  assert(RpmEbsGlinkEntryIsTrampoline(0x00000000u) == 0u);
  // The existing standard builder uses RPM_EBS_GLINK_CALLBACK_RVA and must
  // continue to represent the registered entry (0x1464), not the body.
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_ASSESSMENT a;
  build_standard(record, true, empty_reads(), npa, glink);
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
  assert(a.CaptureComplete == 1u && a.CallbackOrderNpaBeforeGlink == 1u);
}

static void test_allocation_generation_and_failure_events(const RPM_EBS_U8 npa[32],
                                                          const RPM_EBS_U8 glink[32])
{
  const RPM_EBS_READ_SET empty = empty_reads();
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_ASSESSMENT a;

  init_record(record, npa, glink);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmEbsCaptureRecordBoundaryAllocation(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u, &empty, 7u, 99u) == 1u);
  assert(RpmEbsCaptureRecordBoundaryAllocation(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 102u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u, &empty, 7u, 99u) == 1u);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 103u, nullptr);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u, nullptr);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
  assert(a.NpaAllocationVerified == 1u && a.NpaAfterSnapshotValid == 1u);
  RPM_EBS_EVENT ev;
  assert(RpmEbsCaptureReadEvent(record, 1u, &ev) == 1u);
  assert((ev.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) != 0u);
  assert(ev.AllocationGeneration == 7u && ev.AllocationSequence == 99u);

  // Different generation between before/after: snapshots stay valid but the
  // allocation identity is NOT accepted as verified.
  init_record(record, npa, glink);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmEbsCaptureRecordBoundaryAllocation(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u, &empty, 7u, 99u) == 1u);
  assert(RpmEbsCaptureRecordBoundaryAllocation(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 102u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u, &empty, 8u, 100u) == 1u);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 103u, nullptr);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u, nullptr);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
  assert(a.NpaAllocationVerified == 0u && a.NpaAfterSnapshotValid == 1u);

  // Explicit ownership failure: no snapshot, raw counts UNKNOWN, specific reason.
  init_record(record, npa, glink);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmEbsCaptureRecordBoundaryFailure(record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 101u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
      RPM_EBS_FAILURE_OWNER_UNVERIFIED) == 1u);
  assert(RpmEbsCaptureRecordBoundaryAllocation(record, 1u, RPM_EBS_STAGE_NPA_AFTER, 102u,
      kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u, &empty, 7u, 99u) == 1u);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 103u, nullptr);
  boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 104u, nullptr);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 110u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);
  assert(RpmEbsCaptureReadEvent(record, 1u, &ev) == 1u);
  assert(ev.FailureReason == RPM_EBS_FAILURE_OWNER_UNVERIFIED);
  assert((ev.Flags & RPM_EBS_EVENT_FLAG_SNAPSHOT_VALID) == 0u);
  for (unsigned i = 0; i < 4u; i++) assert(ev.CountFirst[i] == RPM_EBS_CAPTURE_COUNT_UNKNOWN);
  assert(RpmEbsCaptureAssess(record, kBootNonce, npa, glink, &a) == 1u);
  assert(a.NpaBeforeSnapshotValid == 0u);
  assert((a.Blockers & RPM_EBS_BLOCK_NPA_PRE_SNAPSHOT) != 0u);
  assert(a.NpaAllocationVerified == 0u);
}

static void test_handoff_validate_and_copy(const RPM_EBS_U8 npa[32], const RPM_EBS_U8 glink[32])
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 dest[RPM_EBS_CAPTURE_SIZE];
  build_standard(record, true, empty_reads(), npa, glink);
  RPM_EBS_CAPTURE_PROTOCOL proto = {};
  proto.Signature = RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE;
  proto.Version = RPM_EBS_CAPTURE_PROTOCOL_VERSION;
  proto.Size = RPM_EBS_CAPTURE_SIZE;
  proto.State = RPM_EBS_PROTOCOL_STATE_SEALED;
  proto.RecordAddress = (RPM_EBS_P_U64)(unsigned long long)(std::uintptr_t)record;
  proto.BootNonce = kBootNonce;
  std::memset(dest, 0xa5, sizeof(dest));
  assert(RpmEbsHandoffValidateAndCopy(dest, sizeof(dest), &proto, record) == 1u);
  assert(std::memcmp(dest, record, sizeof(dest)) == 0);

  // Tampered sealed record: zero destination, reject.
  RPM_EBS_U8 bad[RPM_EBS_CAPTURE_SIZE];
  std::memcpy(bad, record, sizeof(bad)); bad[300] ^= 0x5au;
  std::memset(dest, 0xa5, sizeof(dest));
  assert(RpmEbsHandoffValidateAndCopy(dest, sizeof(dest), &proto, bad) == 0u);
  for (unsigned i = 0; i < sizeof(dest); i++) assert(dest[i] == 0u);

  // Wrong boot nonce: reject.
  proto.BootNonce = kBootNonce + 1u;
  assert(RpmEbsHandoffValidateAndCopy(dest, sizeof(dest), &proto, record) == 0u);
  proto.BootNonce = kBootNonce;

  // Unsealed record: reject.
  init_record(bad, npa, glink);
  assert(RpmEbsCaptureBeginAttempt(bad, 1u, 100u) == 1u);
  assert(RpmEbsHandoffValidateAndCopy(dest, sizeof(dest), &proto, bad) == 0u);
}

int main()
{
    RPM_EBS_U8 npa[32];
    RPM_EBS_U8 glink[32];
    actual_hashes(npa, glink);
    test_empty_queue_observation_and_order(npa, glink);
    test_pending_states_are_separate_raw_counts(npa, glink);
    test_snapshot_failures_never_become_zero(npa, glink);
    test_missing_corrupt_cross_boot_and_retry(npa, glink);
    test_order_duplicates_identity_and_monotonic(npa, glink);
    test_glink_registered_entry_and_trampoline(npa, glink);
    test_allocation_generation_and_failure_events(npa, glink);
    test_handoff_validate_and_copy(npa, glink);
    std::puts("PASS: R2.37 RPM EBS capture record, queue snapshot, retry and validation regressions");
    return 0;
}