// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "RpmGlinkHandoffRecord.h"

namespace {

constexpr RPM_EBS_U64 kBootNonce = 0x9f329ae61a37580bULL;
constexpr RPM_EBS_U64 kNpaBase = 0x00100000ULL;
constexpr RPM_EBS_U64 kGlinkBase = 0x00200000ULL;
constexpr RPM_EBS_U64 kGlinkEntry = kGlinkBase + RPM_EBS_GLINK_ENTRY_RVA;
constexpr RPM_EBS_U64 kGlinkBody = kGlinkBase + RPM_EBS_GLINK_BODY_RVA;

static void make_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        npa[i] = static_cast<RPM_EBS_U8>(0x10u + i);
        glink[i] = static_cast<RPM_EBS_U8>(0x80u + i);
    }
}

static void init_record(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE])
{
    RPM_EBS_U8 npa[32];
    RPM_EBS_U8 glink[32];
    make_hashes(npa, glink);
    assert(RpmEbsCaptureInit(record, kBootNonce, kNpaBase,
                             RPM_EBS_NPA_IMAGE_SIZE, npa, kGlinkBase,
                             RPM_EBS_GLINK_IMAGE_SIZE, glink) == 1u);
}

static void append_boundary(RPM_EBS_U8 *record, RPM_EBS_U32 stage,
                            RPM_EBS_U64 tick)
{
    const RPM_EBS_U64 callback = (stage == RPM_EBS_STAGE_GLINK_BEFORE ||
                                  stage == RPM_EBS_STAGE_GLINK_AFTER)
                                   ? kGlinkEntry : 0u;
    assert(RpmEbsCaptureRecordBoundary(record, 1u, stage, tick, kGlinkBase,
                                       callback, 1u,
                                       (const RPM_EBS_READ_SET *)0) == 1u);
}

static void append_custom(RPM_EBS_U8 *record, RPM_EBS_U32 stage,
                          RPM_EBS_U32 flags, RPM_EBS_U64 tick,
                          const RPM_EBS_U32 payload[8])
{
    assert(RpmGlinkHandoffAppendEvent(record, 1u, stage, flags, tick,
                                      kGlinkBase, kGlinkBody, payload, 0u) == 1u);
}

static void append_enter(RPM_EBS_U8 *record, RPM_EBS_U32 history,
                         RPM_EBS_U32 prior_open_ok, bool coverage)
{
    RPM_EBS_U32 payload[8] = {history, prior_open_ok, 0u, 1u, 0u, 0u, 0u, 0u};
    RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP;
    if (coverage) flags |= RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID;
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER, flags, 110u,
                  payload);
}

static void append_wrapper_enter(RPM_EBS_U8 *record)
{
    RPM_EBS_U32 payload[8] = {
       RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, 0u, 1u,
       RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER, 0u, 0u, 0u
    };
    assert(RpmGlinkHandoffAppendEvent(
             record, 1u, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER,
             RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP |
             RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER,
             110u, kGlinkBase, kGlinkEntry, payload, 0u) == 1u);
}

static void append_open(RPM_EBS_U8 *record, RPM_EBS_U32 calls,
                        RPM_EBS_U32 returns, RPM_EBS_U32 result,
                        RPM_EBS_U32 failures)
{
    RPM_EBS_U32 payload[8] = {calls, returns, result, failures, 0u, 0u, 0u, 0u};
    RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_OPEN_CALLED;
    if (result == 0u) flags |= RPM_GLINK_HANDOFF_FLAG_OPEN_SUCCEEDED;
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT, flags, 120u,
                  payload);
}

static void append_tx(RPM_EBS_U8 *record, RPM_EBS_U32 attempts,
                      RPM_EBS_U32 published, RPM_EBS_U32 failures,
                      RPM_EBS_U32 tx_read, RPM_EBS_U32 tx_write,
                      RPM_EBS_U32 rx_read, RPM_EBS_U32 rx_write)
{
    RPM_EBS_U32 payload[8] = {attempts, published, 0u, failures,
                              tx_read, tx_write, rx_read, rx_write};
    RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID;
    if (published != 0u) flags |= RPM_GLINK_HANDOFF_FLAG_TX_PUBLISHED;
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_TX_PUBLISH, flags, 130u,
                  payload);
}

static void append_wait(RPM_EBS_U8 *record, RPM_EBS_U32 scans,
                        RPM_EBS_U32 zero_seen, RPM_EBS_U32 timeout,
                        RPM_EBS_U32 nonzero_mask, RPM_EBS_U64 tick = 140u)
{
    RPM_EBS_U32 payload[8] = {scans, zero_seen, timeout, nonzero_mask,
                              0u, 0u, 0u, 0u};
    RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_WAIT_ENTERED |
                        RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID;
    if (zero_seen != 0u) flags |= RPM_GLINK_HANDOFF_FLAG_WAIT_ALL_ZERO;
    if (timeout != 0u) flags |= RPM_GLINK_HANDOFF_FLAG_WAIT_TIMEOUT;
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_WAIT_RESULT, flags, tick,
                  payload);
}

static void append_post(RPM_EBS_U8 *record, RPM_EBS_U32 count)
{
    RPM_EBS_U32 payload[8] = {count, 1u, 0u, 0u, 0u, 0u, 0u, 0u};
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_POST_ACCESS,
                  RPM_GLINK_HANDOFF_FLAG_POST_ACCESS |
                  RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID,
                  150u, payload);
}

static void append_exit(RPM_EBS_U8 *record, bool coverage,
                        RPM_EBS_U32 open_calls, RPM_EBS_U32 open_failures,
                        RPM_EBS_U32 tx_published, RPM_EBS_U32 wait_scans,
                        RPM_EBS_U32 zero_seen, RPM_EBS_U32 post_access)
{
    RPM_EBS_U32 payload[8] = {coverage ? 1u : 0u, open_calls, open_failures,
                              tx_published, wait_scans, zero_seen, post_access,
                              0u};
    RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_PROBE_COMPLETE;
    if (coverage) flags |= RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID;
    append_custom(record, RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT, flags, 160u,
                  payload);
}

static void append_boundary_ex(RPM_EBS_U8 *record, RPM_EBS_U32 stage,
                               RPM_EBS_U32 flags, RPM_EBS_U32 failure,
                               RPM_EBS_U64 tick, RPM_EBS_U64 image_base,
                               RPM_EBS_U64 callback)
{
    assert(RpmEbsCaptureAppendEvent(record, 1u, stage, flags, tick, image_base,
                                    callback, 0u,
                                    (const RPM_EBS_SNAPSHOT *)0,
                                    failure) == 1u);
}

static void finish_attempt_only(RPM_EBS_U8 *record, RPM_EBS_U32 attempt = 1u)
{
    assert(RpmEbsCaptureFinishAttempt(record, attempt, 1u, 180u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
}

static void finish_ok(RPM_EBS_U8 *record, RPM_EBS_U32 attempt = 1u)
{
    append_boundary(record, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(record, attempt);
}

static void assess(const RPM_EBS_U8 *record, RPM_GLINK_HANDOFF_ASSESSMENT &out)
{
    RpmGlinkHandoffAssess(record, kBootNonce, nullptr, kGlinkBase, &out);
}

static void test_established_local_complete()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.FormatValid == 1u);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
    assert(out.CoverageValid == 1u);
    assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);
    assert(out.Attempt == 1u && out.OpenCalls == 1u && out.TxAttempts == 1u &&
           out.TxPublished == 1u && out.TxFailures == 0u);
    assert(out.WaitScans == 1u && out.ZeroSeen == 1u && out.PostAccess == 0u);
    assert(out.LocalPathComplete == 1u);
    assert(out.RemoteResetProven == 0u && out.GlobalExclusionProven == 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_REMOTE_UNOBSERVED) != 0u);
}

static void test_callback_envelope_missing_or_partial()
{
    RPM_EBS_U8 no_boundary[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(no_boundary);
    assert(RpmEbsCaptureBeginAttempt(no_boundary, 1u, 100u) == 1u);
    append_enter(no_boundary, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(no_boundary, 1u, 1u, 0u, 0u);
    append_tx(no_boundary, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(no_boundary, 1u, 1u, 0u, 0u);
    append_exit(no_boundary, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_attempt_only(no_boundary);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(no_boundary, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(out.FormatValid == 0u);
    assert(out.LocalPathComplete == 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT) != 0u);

    RPM_EBS_U8 before_only[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(before_only);
    assert(RpmEbsCaptureBeginAttempt(before_only, 1u, 100u) == 1u);
    append_boundary(before_only, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(before_only, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(before_only, 1u, 1u, 0u, 0u);
    append_tx(before_only, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(before_only, 1u, 1u, 0u, 0u);
    append_exit(before_only, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_attempt_only(before_only);
    RPM_GLINK_HANDOFF_ASSESSMENT before_out{};
    assess(before_only, before_out);
    assert(before_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(before_out.FormatValid == 0u);
    assert(before_out.LocalPathComplete == 0u);

    RPM_EBS_U8 after_only[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(after_only);
    assert(RpmEbsCaptureBeginAttempt(after_only, 1u, 100u) == 1u);
    append_enter(after_only, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(after_only, 1u, 1u, 0u, 0u);
    append_tx(after_only, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(after_only, 1u, 1u, 0u, 0u);
    append_exit(after_only, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_boundary(after_only, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(after_only);
    RPM_GLINK_HANDOFF_ASSESSMENT after_out{};
    assess(after_only, after_out);
    assert(after_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(after_out.FormatValid == 0u);
    assert(after_out.LocalPathComplete == 0u);
}

static void test_cleanup_only_history_is_distinct()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED, 0u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.FormatValid == 1u);
    assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE);
    assert(out.Outcome != RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
    assert(out.LocalPathComplete == 1u);
    assert(out.RemoteResetProven == 0u && out.GlobalExclusionProven == 0u);
}

static void test_callback_envelope_order_identity_and_return()
{
    RPM_EBS_U8 early_enter[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(early_enter);
    assert(RpmEbsCaptureBeginAttempt(early_enter, 1u, 100u) == 1u);
    append_enter(early_enter, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_boundary(early_enter, RPM_EBS_STAGE_GLINK_BEFORE, 115u);
    append_open(early_enter, 1u, 1u, 0u, 0u);
    append_tx(early_enter, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(early_enter, 1u, 1u, 0u, 0u);
    append_exit(early_enter, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_boundary(early_enter, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(early_enter);
    RPM_GLINK_HANDOFF_ASSESSMENT early_out{};
    assess(early_enter, early_out);
    assert(early_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(early_out.FormatValid == 0u);
    assert((early_out.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);

    RPM_EBS_U8 no_return[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(no_return);
    assert(RpmEbsCaptureBeginAttempt(no_return, 1u, 100u) == 1u);
    append_boundary(no_return, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(no_return, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(no_return, 1u, 1u, 0u, 0u);
    append_tx(no_return, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(no_return, 1u, 1u, 0u, 0u);
    append_exit(no_return, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_boundary_ex(no_return, RPM_EBS_STAGE_GLINK_AFTER,
                       RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK, 0u, 170u,
                       kGlinkBase, kGlinkEntry);
    finish_attempt_only(no_return);
    RPM_GLINK_HANDOFF_ASSESSMENT no_return_out{};
    assess(no_return, no_return_out);
    assert(no_return_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(no_return_out.FormatValid == 0u);
    assert((no_return_out.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);

    RPM_EBS_U8 wrong_instance[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(wrong_instance);
    assert(RpmEbsCaptureBeginAttempt(wrong_instance, 1u, 100u) == 1u);
    append_boundary_ex(wrong_instance, RPM_EBS_STAGE_GLINK_BEFORE,
                       RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK, 0u, 105u,
                       kGlinkBase + 0x1000u, kGlinkEntry);
    append_enter(wrong_instance, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(wrong_instance, 1u, 1u, 0u, 0u);
    append_tx(wrong_instance, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(wrong_instance, 1u, 1u, 0u, 0u);
    append_exit(wrong_instance, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_boundary(wrong_instance, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(wrong_instance);
    RPM_GLINK_HANDOFF_ASSESSMENT wrong_out{};
    assess(wrong_instance, wrong_out);
    assert(wrong_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(wrong_out.FormatValid == 0u);
    assert((wrong_out.Blockers & RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY) != 0u);

    RPM_EBS_U8 duplicate_boundary[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(duplicate_boundary);
    assert(RpmEbsCaptureBeginAttempt(duplicate_boundary, 1u, 100u) == 1u);
    append_boundary(duplicate_boundary, RPM_EBS_STAGE_GLINK_BEFORE, 104u);
    append_boundary(duplicate_boundary, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(duplicate_boundary, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(duplicate_boundary, 1u, 1u, 0u, 0u);
    append_tx(duplicate_boundary, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(duplicate_boundary, 1u, 1u, 0u, 0u);
    append_exit(duplicate_boundary, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_boundary(duplicate_boundary, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(duplicate_boundary);
    RPM_GLINK_HANDOFF_ASSESSMENT dup_boundary_out{};
    assess(duplicate_boundary, dup_boundary_out);
    assert(dup_boundary_out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(dup_boundary_out.FormatValid == 0u);
    assert((dup_boundary_out.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);
}

static void test_history_conflict_is_rejected()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 0u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(out.FormatValid == 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);
}

static void test_never_established_requires_coverage()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED, 0u, true);
    append_exit(record, true, 0u, 0u, 0u, 0u, 0u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_NEVER_ESTABLISHED);
    assert(out.LocalPathComplete == 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_REMOTE_UNOBSERVED) != 0u);

    RPM_EBS_U8 uncovered[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(uncovered);
    assert(RpmEbsCaptureBeginAttempt(uncovered, 1u, 100u) == 1u);
    append_enter(uncovered, RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED, 0u, false);
    append_exit(uncovered, false, 0u, 0u, 0u, 0u, 0u, 0u);
    finish_ok(uncovered);
    RPM_GLINK_HANDOFF_ASSESSMENT no_cov{};
    assess(uncovered, no_cov);
    assert(no_cov.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((no_cov.Blockers & RPM_GLINK_HANDOFF_BLOCK_COVERAGE) != 0u);
}

static void test_cleanup_open_failed_not_never_established()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0xfffffffdu, 1u);
    append_exit(record, true, 1u, 1u, 0u, 0u, 0u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_OPEN_FAILED);
    assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);
    assert(out.OpenCalls == 1u && out.OpenFailures == 1u);
}

static void test_published_incomplete()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 8u, 0u, 0u);
    append_wait(record, 1u, 0u, 1u, 0x0fu);
    append_exit(record, true, 1u, 0u, 1u, 1u, 0u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_PUBLISHED_INCOMPLETE);
    assert(out.TxPublished == 1u && out.ZeroSeen == 0u);
}

static void test_post_cleanup_access()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_post(record, 1u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 1u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_POST_CLEANUP_ACCESS);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_POST_ACCESS) != 0u);
}

static void test_history_unknown_is_not_promoted()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_UNKNOWN, 0u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert(out.LocalPathComplete == 1u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_HISTORY_UNKNOWN) != 0u);
}

static void test_missing_exit_duplicate_and_cross_boot()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    finish_ok(record); /* no PROBE_EXIT */
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT) != 0u);

    RPM_GLINK_HANDOFF_ASSESSMENT cross{};
    RpmGlinkHandoffAssess(record, kBootNonce + 1u, nullptr, kGlinkBase, &cross);
    assert(cross.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((cross.Blockers & RPM_GLINK_HANDOFF_BLOCK_CROSS_BOOT) != 0u);

    RPM_EBS_U8 duplicate[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(duplicate);
    assert(RpmEbsCaptureBeginAttempt(duplicate, 1u, 100u) == 1u);
    append_enter(duplicate, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_enter(duplicate, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_exit(duplicate, true, 0u, 0u, 0u, 0u, 0u, 0u);
    finish_ok(duplicate);
    RPM_GLINK_HANDOFF_ASSESSMENT dupout{};
    assess(duplicate, dupout);
    assert((dupout.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);

    RPM_EBS_U8 out_of_order[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(out_of_order);
    assert(RpmEbsCaptureBeginAttempt(out_of_order, 1u, 100u) == 1u);
    append_enter(out_of_order, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(out_of_order, 1u, 1u, 0u, 0u);
    append_tx(out_of_order, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_exit(out_of_order, true, 1u, 0u, 1u, 1u, 1u, 0u);
    append_wait(out_of_order, 1u, 1u, 0u, 0u, 170u);
    finish_ok(out_of_order);
    RPM_GLINK_HANDOFF_ASSESSMENT orderout{};
    assess(out_of_order, orderout);
    assert(orderout.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((orderout.Blockers & RPM_GLINK_HANDOFF_BLOCK_CONFLICT) != 0u);
}

static void test_same_attempt_binding_and_crc()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 0u, 180u, 1u) == 1u);
    assert(RpmEbsCaptureBeginAttempt(record, 2u, 200u) == 1u);
    assert(RpmEbsCaptureFinishAttempt(record, 2u, 1u, 210u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Attempt == 2u);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT) != 0u);

    RPM_EBS_U8 corrupt[RPM_EBS_CAPTURE_SIZE] = {};
    std::memcpy(corrupt, record, sizeof(corrupt));
    corrupt[300] ^= 0x01u;
    RPM_GLINK_HANDOFF_ASSESSMENT bad{};
    assess(corrupt, bad);
    assert(bad.FormatValid == 0u);
    assert((bad.Blockers & RPM_GLINK_HANDOFF_BLOCK_CRC) != 0u);
}

static void test_dxe_wrapper_probe_is_not_body_coverage()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_wrapper_enter(record);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);
    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.FormatValid == 1u);
    assert(out.CoverageValid == 0u);
    assert(out.LocalPathComplete == 0u);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY) != 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_COVERAGE) != 0u);
}

static void test_r2107_wrapper_only_shape_stays_unresolved()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    /* R2.107 observed this exact wrapper-only shape: stage 0x100 with
       PRESENT|APSS_CLEANUP|DXE_WRAPPER_ENTER and no body event. */
    RPM_EBS_U32 payload[8] = {
        RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, 0u, 1u,
        RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER, 0u, 0u, 0u
    };
    assert(RpmGlinkHandoffAppendEvent(
             record, 1u, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER,
             RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP |
             RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER,
             110u, kGlinkBase, kGlinkEntry, payload, 0u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_AFTER, 170u);
    finish_attempt_only(record, 1u);

    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.FormatValid == 1u);
    assert(out.CoverageValid == 0u);
    assert(out.LocalPathComplete == 0u);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY) != 0u);
    assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_COVERAGE) != 0u);
}

static void test_sealed_record_rejects_late_event_without_change()
{
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    init_record(record);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    append_boundary(record, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
    append_enter(record, RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED, 1u, true);
    append_open(record, 1u, 1u, 0u, 0u);
    append_tx(record, 1u, 1u, 0u, 0u, 0u, 0u, 0u);
    append_wait(record, 1u, 1u, 0u, 0u);
    append_exit(record, true, 1u, 0u, 1u, 1u, 1u, 0u);
    finish_ok(record);

    RPM_EBS_U8 before[RPM_EBS_CAPTURE_SIZE];
    std::memcpy(before, record, sizeof(before));
    RPM_EBS_U32 payload[8] = {1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    assert(RpmGlinkHandoffAppendEvent(
             record, 1u, RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT,
             RPM_GLINK_HANDOFF_FLAG_OPEN_CALLED, 190u,
             kGlinkBase, kGlinkBody, payload, 0u) == 0u);
    assert(std::memcmp(before, record, sizeof(before)) == 0);

    RPM_GLINK_HANDOFF_ASSESSMENT out{};
    assess(record, out);
    assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
}

static bool parse_hex_sha256(const char *text, RPM_EBS_U8 out[32])
{
    if (text == nullptr || std::strlen(text) != 64u) return false;
    for (unsigned i = 0; i < 32u; ++i) {
        char pair[3] = {text[i * 2u], text[i * 2u + 1u], 0};
        char *end = nullptr;
        const unsigned long value = std::strtoul(pair, &end, 16);
        if (end == pair || *end != 0 || value > 0xffu) return false;
        out[i] = static_cast<RPM_EBS_U8>(value);
    }
    return true;
}

static bool load_record_for_cli(const char *path,
                                RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE])
{
    std::FILE *file = std::fopen(path, "rb");
    if (file == nullptr) return false;
    const size_t got = std::fread(record, 1u, RPM_EBS_CAPTURE_SIZE, file);
    const int extra = std::fgetc(file);
    std::fclose(file);
    return got == RPM_EBS_CAPTURE_SIZE && extra == EOF;
}

} // namespace

int main(int argc, char **argv)
{
    if ((argc == 3 || argc == 6) &&
        (std::strcmp(argv[1], "--assess-record") == 0)) {
        RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
        RPM_EBS_U8 expected_sha[32] = {};
        const RPM_EBS_U8 *expected_sha_ptr = nullptr;
        RPM_EBS_U64 expected_nonce = 0u;
        RPM_EBS_U64 expected_base = 0u;
        if (argc == 6) {
            char *end = nullptr;
            expected_nonce = std::strtoull(argv[3], &end, 16);
            if (end == argv[3] || *end != 0 ||
                !parse_hex_sha256(argv[4], expected_sha)) {
                std::printf("{\"valid_file\":false}\n");
                return 2;
            }
            expected_base = std::strtoull(argv[5], &end, 16);
            if (end == argv[5] || *end != 0) {
                std::printf("{\"valid_file\":false}\n");
                return 2;
            }
            expected_sha_ptr = expected_sha;
        }
        if (!load_record_for_cli(argv[2], record)) {
            std::printf("{\"valid_file\":false}\n");
            return 2;
        }
        RPM_GLINK_HANDOFF_ASSESSMENT out{};
        RpmGlinkHandoffAssess(record, expected_nonce, expected_sha_ptr,
                              expected_base, &out);
        std::printf(
            "{\"valid_file\":true,\"format\":%u,\"outcome\":%u,\"blockers\":%u,"
            "\"history\":%u,\"coverage\":%u,\"open_calls\":%u,"
            "\"open_failures\":%u,\"tx_published\":%u,\"wait_scans\":%u,"
            "\"zero_seen\":%u,\"post_access\":%u,\"local_path_complete\":%u,"
            "\"remote_reset_proven\":%u,\"global_exclusion_proven\":%u}\n",
            out.FormatValid, out.Outcome, out.Blockers, out.HistoryState,
            out.CoverageValid, out.OpenCalls, out.OpenFailures,
            out.TxPublished, out.WaitScans, out.ZeroSeen, out.PostAccess,
            out.LocalPathComplete, out.RemoteResetProven,
            out.GlobalExclusionProven);
        return 0;
    }
    test_established_local_complete();
    test_callback_envelope_missing_or_partial();
    test_cleanup_only_history_is_distinct();
    test_callback_envelope_order_identity_and_return();
    test_history_conflict_is_rejected();
    test_never_established_requires_coverage();
    test_cleanup_open_failed_not_never_established();
    test_published_incomplete();
    test_post_cleanup_access();
    test_history_unknown_is_not_promoted();
    test_missing_exit_duplicate_and_cross_boot();
    test_same_attempt_binding_and_crc();
    test_dxe_wrapper_probe_is_not_body_coverage();
    test_r2107_wrapper_only_shape_stays_unresolved();
    test_sealed_record_rejects_late_event_without_change();
    std::printf("PASS: R2.68\n");
    std::printf("PASS: R2.69\n");
    return 0;
}
