// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmGlinkPreEbsHistory.h"

namespace {

constexpr RPM_EBS_U64 kBootNonce = 0x123456789abcdef0ULL;
constexpr RPM_EBS_U64 kNpaBase = 0x00100000ULL;
constexpr RPM_EBS_U64 kGlinkBase = 0x00200000ULL;
constexpr RPM_EBS_U64 kGlinkEntry = kGlinkBase + RPM_EBS_GLINK_ENTRY_RVA;
constexpr RPM_EBS_U64 kGlinkBody = kGlinkBase + RPM_EBS_GLINK_BODY_RVA;

static void make_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
  for (unsigned i = 0; i < 32u; ++i) {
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

static void append_boundary(RPM_EBS_U8 *record, RPM_EBS_U32 attempt,
                            RPM_EBS_U32 stage, RPM_EBS_U64 tick)
{
  const RPM_EBS_U64 callback = (stage == RPM_EBS_STAGE_GLINK_BEFORE ||
                                stage == RPM_EBS_STAGE_GLINK_AFTER)
                                 ? kGlinkEntry : 0u;
  assert(RpmEbsCaptureRecordBoundary(record, attempt, stage, tick, kGlinkBase,
                                     callback, 1u,
                                     (const RPM_EBS_READ_SET *)0) == 1u);
}

static void append_custom(RPM_EBS_U8 *record, RPM_EBS_U32 attempt,
                          RPM_EBS_U32 stage, RPM_EBS_U32 flags,
                          RPM_EBS_U64 tick, const RPM_EBS_U32 payload[8])
{
  assert(RpmGlinkHandoffAppendEvent(record, attempt, stage, flags, tick,
                                    kGlinkBase, kGlinkBody, payload, 0u) == 1u);
}

static void append_open(RPM_EBS_U8 *record, RPM_EBS_U32 attempt,
                        RPM_EBS_U64 tick, RPM_EBS_U32 result = 0u)
{
  RPM_EBS_U32 payload[8] = {1u, 1u, result, result == 0u ? 0u : 1u,
                            0u, 0u, 0u, 0u};
  RPM_EBS_U32 flags = RPM_GLINK_HANDOFF_FLAG_OPEN_CALLED;
  if (result == 0u) flags |= RPM_GLINK_HANDOFF_FLAG_OPEN_SUCCEEDED;
  append_custom(record, attempt, RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT,
                flags, tick, payload);
}

static void append_tx(RPM_EBS_U8 *record, RPM_EBS_U32 attempt, RPM_EBS_U64 tick)
{
  RPM_EBS_U32 payload[8] = {1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u};
  append_custom(record, attempt, RPM_GLINK_HANDOFF_STAGE_TX_PUBLISH,
                RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID |
                RPM_GLINK_HANDOFF_FLAG_TX_PUBLISHED,
                tick, payload);
}

static void append_wait(RPM_EBS_U8 *record, RPM_EBS_U32 attempt, RPM_EBS_U64 tick)
{
  RPM_EBS_U32 payload[8] = {1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u};
  append_custom(record, attempt, RPM_GLINK_HANDOFF_STAGE_WAIT_RESULT,
                RPM_GLINK_HANDOFF_FLAG_WAIT_ENTERED |
                RPM_GLINK_HANDOFF_FLAG_WAIT_ALL_ZERO |
                RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID,
                tick, payload);
}

static void append_exit(RPM_EBS_U8 *record, RPM_EBS_U32 attempt, RPM_EBS_U64 tick)
{
  RPM_EBS_U32 payload[8] = {1u, 1u, 0u, 1u, 1u, 1u, 0u, 0u};
  append_custom(record, attempt, RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT,
                RPM_GLINK_HANDOFF_FLAG_PROBE_COMPLETE |
                RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID,
                tick, payload);
}

static void complete_successful_cleanup(RPM_EBS_U8 *record,
                                        RPM_EBS_U32 attempt,
                                        RPM_EBS_U64 tick)
{
  append_open(record, attempt, tick);
  append_tx(record, attempt, tick + 10u);
  append_wait(record, attempt, tick + 20u);
  append_exit(record, attempt, tick + 30u);
  append_boundary(record, attempt, RPM_EBS_STAGE_GLINK_AFTER, tick + 40u);
  assert(RpmEbsCaptureFinishAttempt(record, attempt, 1u, tick + 50u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);
}

static void init_history(RPM_GLINK_PRE_EBS_HISTORY *history)
{
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  make_hashes(npa, glink);
  RpmGlinkPreEbsHistoryInit(history, kBootNonce, kGlinkBase,
                            RPM_EBS_GLINK_IMAGE_SIZE, glink);
  (void)npa;
}

static void arm_history(RPM_GLINK_PRE_EBS_HISTORY *history, RPM_EBS_U64 tick = 1u)
{
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  make_hashes(npa, glink);
  assert(RpmGlinkPreEbsHistoryArm(history, kBootNonce, kGlinkBase,
                                  RPM_EBS_GLINK_IMAGE_SIZE, glink,
                                  tick) == 1u);
  (void)npa;
}

static void freeze_history(RPM_GLINK_PRE_EBS_HISTORY *history,
                           RPM_EBS_U64 tick = 50u)
{
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  make_hashes(npa, glink);
  (void)RpmGlinkPreEbsHistoryFreeze(history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE, glink,
                                    tick);
  (void)npa;
}

static RPM_EBS_U32 import_history_state(RPM_GLINK_PRE_EBS_HISTORY *history,
                                        RPM_EBS_U8 *record,
                                        RPM_EBS_U32 attempt,
                                        RPM_EBS_U64 tick,
                                        RPM_EBS_U32 *out_state)
{
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  RPM_EBS_U32 state = 0xffffffffu;
  make_hashes(npa, glink);
  const RPM_EBS_U32 rc = RpmGlinkPreEbsHistoryImportEnter(
      history, record, attempt, tick, kBootNonce, kGlinkBase,
      RPM_EBS_GLINK_IMAGE_SIZE, glink, &state);
  (void)npa;
  if (out_state != nullptr) *out_state = state;
  return rc;
}

static RPM_EBS_U32 import_history(RPM_GLINK_PRE_EBS_HISTORY *history,
                                  RPM_EBS_U8 *record,
                                  RPM_EBS_U32 attempt,
                                  RPM_EBS_U64 tick)
{
  RPM_EBS_U32 state = 0xffffffffu;
  const RPM_EBS_U32 rc = import_history_state(history, record, attempt, tick, &state);
  if (rc != 0u) assert(state == history->ImportedState);
  return rc;
}

static void test_early_history_survives_capture_init_and_assesses_complete()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};
  RPM_EBS_U8 saved[sizeof (history)];

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  assert(RpmGlinkPreEbsHistoryRecordClose(&history, 3u) == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, &history.ImageSha256[0],
                                     4u) == 1u);
  std::memcpy(saved, &history, sizeof (history));

  /* The sidecar is separate from the REBS record.  Re-initialising REBS must
     not erase it, even though the record itself is completely cleared. */
  std::memset(record, 0x5a, sizeof (record));
  init_record(record);
  assert(std::memcmp(saved, &history, sizeof (history)) == 0);
  assert(record[0] == 'R' && record[1] == 'E' && record[2] == 'B' && record[3] == 'S');

  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
  assert(import_history(&history, record, 1u, 110u) == 1u);
  assert(history.ImportedState == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);
  complete_successful_cleanup(record, 1u, 120u);

  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(record, kBootNonce, nullptr, kGlinkBase, &out);
  assert(out.FormatValid == 1u);
  assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
  assert(out.LocalPathComplete == 1u);
  assert(out.RemoteResetProven == 0u && out.GlobalExclusionProven == 0u);
}

static void test_none_requires_arm_freeze_and_stays_cleanup_only()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE,
                                     &history.ImageSha256[0], 2u) == 1u);
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE,
                                    &history.ImageSha256[0]) ==
         RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED);

  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
  assert(import_history(&history, record, 1u, 110u) == 1u);
  assert(history.ImportedState == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED);
  complete_successful_cleanup(record, 1u, 120u);

  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(record, kBootNonce, nullptr, kGlinkBase, &out);
  assert(out.FormatValid == 1u);
  assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE);
  assert(out.Outcome != RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
}

static void test_unarmed_or_interrupted_history_cannot_pass()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  init_history(&history);
  (void)RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE,
                                    &history.ImageSha256[0], 1u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
  assert(import_history(&history, record, 1u, 110u) == 1u);
  assert(history.ImportedState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  complete_successful_cleanup(record, 1u, 120u);
  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(record, kBootNonce, nullptr, kGlinkBase, &out);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
  assert(out.LocalPathComplete == 1u);

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  /* No freeze: an interrupted history is unknown, never NONE/ESTABLISHED. */
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE,
                                    &history.ImageSha256[0]) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
}

static void test_pre_arm_drop_overflow_late_access_fail_closed()
{
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  make_hashes(npa, glink);
  (void)npa;

  RPM_GLINK_PRE_EBS_HISTORY history{};
  init_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 1u, 1u) == 0u);
  assert(RpmGlinkPreEbsHistoryArm(&history, kBootNonce, kGlinkBase,
                                  RPM_EBS_GLINK_IMAGE_SIZE, glink, 2u) == 0u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, glink, 3u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE, glink) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  RpmGlinkPreEbsHistoryMarkDrop(&history);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, glink, 4u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE, glink) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  init_history(&history);
  arm_history(&history, 1u);
  for (unsigned i = 0; i < RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS; ++i) {
    assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u + i, 1u) == 1u);
  }
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 99u, 1u) == 0u);
  assert(history.Overflow == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, glink, 100u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE, glink) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, glink, 3u) == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, kBootNonce, kGlinkBase,
                                     RPM_EBS_GLINK_IMAGE_SIZE, glink, 4u) == 0u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 4u, 1u) == 0u);
  assert(history.IntegrityFailures != 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, kBootNonce, kGlinkBase,
                                    RPM_EBS_GLINK_IMAGE_SIZE, glink) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
}

static void test_identity_and_record_binding_reject_wrong_boot_or_attempt()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};
  RPM_EBS_U8 glink[32];
  RPM_EBS_U8 npa[32];
  make_hashes(npa, glink);
  (void)npa;

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  freeze_history(&history, 3u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
  RPM_EBS_U32 state = 0u;
  assert(RpmGlinkPreEbsHistoryImportEnter(
             &history, record, 1u, 110u, kBootNonce ^ 1u, kGlinkBase,
             RPM_EBS_GLINK_IMAGE_SIZE, glink, &state) == 1u);
  assert(state == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(history.ImportedState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  freeze_history(&history, 3u);
  init_record(record);
  record[RPM_EBS_HDR_BOOT_NONCE] ^= 0x01u;
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  const RPM_EBS_U32 before = RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT);
  assert(RpmGlinkPreEbsHistoryImportEnter(
             &history, record, 1u, 110u, kBootNonce, kGlinkBase,
             RPM_EBS_GLINK_IMAGE_SIZE, glink, &state) == 0u);
  assert(history.ReuseRejected == 1u);
  assert(RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT) == before);

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  freeze_history(&history, 3u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmGlinkPreEbsHistoryImportEnter(
             &history, record, 2u, 110u, kBootNonce, kGlinkBase,
             RPM_EBS_GLINK_IMAGE_SIZE, glink, &state) == 0u);
  assert(state == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(history.ReuseRejected == 1u);
}

static void test_single_use_retry_is_unknown_not_old_evidence()
{
  RPM_EBS_U8 record1[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 record2[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  freeze_history(&history, 3u);

  init_record(record1);
  assert(RpmEbsCaptureBeginAttempt(record1, 1u, 100u) == 1u);
  assert(import_history(&history, record1, 1u, 110u) == 1u);
  assert(history.ImportedState == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);

  init_record(record2);
  assert(RpmEbsCaptureBeginAttempt(record2, 1u, 100u) == 1u);
  assert(RpmEbsCaptureFinishAttempt(record2, 1u, 0u, 110u, 1u) == 1u);
  assert(RpmEbsCaptureBeginAttempt(record2, 2u, 120u) == 1u);
  append_boundary(record2, 2u, RPM_EBS_STAGE_GLINK_BEFORE, 125u);
  RPM_EBS_U32 retry_state = 0u;
  assert(import_history_state(&history, record2, 2u, 130u, &retry_state) == 1u);
  assert(retry_state == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(history.ReuseRejected == 1u);
  complete_successful_cleanup(record2, 2u, 140u);

  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(record2, kBootNonce, nullptr, kGlinkBase, &out);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
  assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(out.Outcome != RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
}

static void test_import_appends_only_through_normal_event_writer()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  init_history(&history);
  arm_history(&history, 1u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 1u);
  freeze_history(&history, 3u);

  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);

  RPM_EBS_U8 events_before[2u * RPM_EBS_CAPTURE_EVENT_SIZE];
  std::memcpy(events_before, record + RPM_EBS_CAPTURE_HEADER_SIZE,
              sizeof (events_before));
  RPM_EBS_U8 tracker_before[RPM_EBS_TRACKER_DIAG_REGION_SIZE];
  for (unsigned i = 0; i < sizeof (tracker_before); ++i) {
    record[RPM_EBS_TRACKER_DIAG_OFFSET + i] = static_cast<RPM_EBS_U8>(0xa5u ^ i);
  }
  std::memcpy(tracker_before, record + RPM_EBS_TRACKER_DIAG_OFFSET,
              sizeof (tracker_before));

  assert(import_history(&history, record, 1u, 110u) == 1u);
  assert(std::memcmp(events_before, record + RPM_EBS_CAPTURE_HEADER_SIZE,
                     sizeof (events_before)) == 0);
  assert(std::memcmp(tracker_before, record + RPM_EBS_TRACKER_DIAG_OFFSET,
                     sizeof (tracker_before)) == 0);
  assert(RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT) == 3u);
  assert(RpmEbsLoad32(record + RPM_EBS_HDR_NEXT_SEQUENCE) == 4u);
}

} // namespace

int main()
{
  test_early_history_survives_capture_init_and_assesses_complete();
  test_none_requires_arm_freeze_and_stays_cleanup_only();
  test_unarmed_or_interrupted_history_cannot_pass();
  test_pre_arm_drop_overflow_late_access_fail_closed();
  test_identity_and_record_binding_reject_wrong_boot_or_attempt();
  test_single_use_retry_is_unknown_not_old_evidence();
  test_import_appends_only_through_normal_event_writer();
  std::printf("PASS: R2.71 pre-EBS history model\n");
  return 0;
}
