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
constexpr RPM_EBS_U64 kGlinkHandle = 0x3333ULL;
constexpr RPM_EBS_U64 kGlinkEntry = kGlinkBase + RPM_EBS_GLINK_ENTRY_RVA;
constexpr RPM_EBS_U64 kGlinkBody = kGlinkBase + RPM_EBS_GLINK_BODY_RVA;

static void make_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
  for (unsigned i = 0; i < 32u; ++i) {
    npa[i] = static_cast<RPM_EBS_U8>(0x10u + i);
    glink[i] = static_cast<RPM_EBS_U8>(0x80u + i);
  }
}

static RPM_GLINK_PRE_EBS_IDENTITY make_identity(
    RPM_EBS_U64 nonce = kBootNonce,
    RPM_EBS_U64 handle = kGlinkHandle,
    RPM_EBS_U64 base = kGlinkBase,
    RPM_EBS_U64 size = RPM_EBS_GLINK_IMAGE_SIZE,
    RPM_EBS_U32 serial = 1u)
{
  RPM_GLINK_PRE_EBS_IDENTITY identity{};
  RPM_EBS_U8 npa[32];
  RPM_EBS_U8 glink[32];
  make_hashes(npa, glink);
  identity.BootNonce = nonce;
  identity.ImageHandle = handle;
  identity.ImageBase = base;
  identity.ImageSize = size;
  identity.ImageLoadSerial = serial;
  std::memcpy(identity.ImageSha256, glink, sizeof(glink));
  (void)npa;
  return identity;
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
  RpmGlinkPreEbsHistoryInitBoot(history, kBootNonce);
  assert(history->Magic == RPM_GLINK_PRE_EBS_HISTORY_MAGIC);
}

static void bind_history(RPM_GLINK_PRE_EBS_HISTORY *history,
                         RPM_EBS_U64 tick = 1u)
{
  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  assert(RpmGlinkPreEbsHistoryBindAndArm(history, &identity, tick) == 1u);
}

static void connect_history(RPM_GLINK_PRE_EBS_HISTORY *history,
                            RPM_EBS_U64 tick = 2u)
{
  assert(RpmGlinkPreEbsHistoryMarkProducerConnected(
             history, RPM_GLINK_PRE_EBS_PRODUCER_HOST_TEST, tick) == 1u);
}

static void arm_connected_history(RPM_GLINK_PRE_EBS_HISTORY *history)
{
  init_history(history);
  bind_history(history, 1u);
  connect_history(history, 2u);
}

static void freeze_history(RPM_GLINK_PRE_EBS_HISTORY *history,
                           RPM_EBS_U64 tick = 50u)
{
  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  (void)RpmGlinkPreEbsHistoryFreeze(history, &identity, tick);
}

static RPM_EBS_U32 import_history_state(
    RPM_GLINK_PRE_EBS_HISTORY *history,
    RPM_EBS_U8 *record,
    RPM_EBS_U32 attempt,
    RPM_EBS_U64 tick,
    RPM_EBS_U32 *out_state,
    RPM_EBS_U32 origin = RPM_GLINK_PRE_EBS_ORIGIN_BODY)
{
  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  RPM_EBS_U32 state = 0xffffffffu;
  const RPM_EBS_U32 extra = (origin == RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER)
                                ? RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER : 0u;
  const RPM_EBS_U32 rc = RpmGlinkPreEbsHistoryImportEnterEx(
      history, record, attempt, tick, &identity, origin, extra, &state);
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

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  assert(RpmGlinkPreEbsHistoryRecordClose(&history, 4u) == 1u);
  freeze_history(&history, 5u);
  assert(history.CoverageComplete == 1u && history.Frozen == 1u);
  std::memcpy(saved, &history, sizeof (history));

  /* Re-initialising the separate REBS record must not erase the sidecar. */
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

static void test_none_requires_producer_arm_freeze_and_stays_cleanup_only()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 3u) == 1u);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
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

static void test_arm_without_producer_and_unarmed_cannot_pass()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  init_history(&history);
  bind_history(&history, 1u);
  assert(history.Armed == 1u && history.ProducerConnected == 0u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 2u) == 0u);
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
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
}

static void test_pre_bind_drop_overflow_late_access_fail_closed()
{
  RPM_GLINK_PRE_EBS_HISTORY history{};
  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();

  init_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 2u, 1u) == 0u);
  assert(RpmGlinkPreEbsHistoryBindAndArm(&history, &identity, 3u) == 0u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 4u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  RpmGlinkPreEbsHistoryMarkDrop(&history);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 5u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  arm_connected_history(&history);
  for (unsigned i = 0; i < RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS; ++i) {
    assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u + i, 1u) == 1u);
  }
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 100u, 1u) == 0u);
  assert(history.Overflow == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 101u) == 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 4u) == 1u);
  assert(RpmGlinkPreEbsHistoryFreeze(&history, &identity, 5u) == 0u);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 6u, 1u) == 0u);
  assert(history.IntegrityFailures != 0u);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
}

static void test_identity_record_binding_and_wrong_attempt_reject()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};
  const RPM_GLINK_PRE_EBS_IDENTITY identity = make_identity();
  const RPM_GLINK_PRE_EBS_IDENTITY wrong_boot = make_identity(kBootNonce ^ 1u);
  RPM_EBS_U32 state = 0u;

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);
  const RPM_EBS_U32 before = RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT);
  assert(RpmGlinkPreEbsHistoryImportEnterEx(
             &history, record, 1u, 110u, &wrong_boot,
             RPM_GLINK_PRE_EBS_ORIGIN_BODY, 0u, &state) == 0u);
  assert(state == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT) == before);
  assert(RpmGlinkPreEbsHistoryState(&history, &identity) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);
  init_record(record);
  record[RPM_EBS_HDR_BOOT_NONCE] ^= 0x01u;
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmGlinkPreEbsHistoryImportEnterEx(
             &history, record, 1u, 110u, &identity,
             RPM_GLINK_PRE_EBS_ORIGIN_BODY, 0u, &state) == 0u);
  assert(history.ReuseRejected == 1u);

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmGlinkPreEbsHistoryImportEnterEx(
             &history, record, 2u, 110u, &identity,
             RPM_GLINK_PRE_EBS_ORIGIN_BODY, 0u, &state) == 0u);
  assert(history.ReuseRejected == 1u);
}

static void test_single_use_retry_is_unknown_not_old_evidence()
{
  RPM_EBS_U8 record1[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 record2[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);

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
}

static void test_dxe_wrapper_import_is_order_safe_and_not_body_coverage()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);
  init_record(record);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 105u);

  RPM_EBS_U32 state = 0u;
  assert(import_history_state(
             &history, record, 1u, 110u, &state,
             RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER) == 1u);
  assert(state == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED);
  RPM_EBS_EVENT event{};
  assert(RpmEbsCaptureReadEvent(record, 2u, &event) == 1u);
  assert(event.Stage == RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER);
  assert(event.CallbackAddress == kGlinkBase + RPM_EBS_GLINK_ENTRY_RVA);
  assert((event.Flags & RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER) != 0u);
  assert((event.Flags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) == 0u);
  assert(RpmGlinkHandoffPayloadWord(&event, RPM_GLINK_HANDOFF_ENTER_PROBE_ORIGIN) ==
         RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER);

  /* Re-importing into the same record/attempt is a no-op, not a duplicate
     PROBE_ENTER event.  A different record/attempt takes the separate UNKNOWN
     reuse path covered by the retry test. */
  const RPM_EBS_U32 count = RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT);
  assert(import_history_state(
             &history, record, 1u, 111u, &state,
             RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER) == 0u);
  assert(state == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(RpmEbsLoad32(record + RPM_EBS_HDR_EVENT_COUNT) == count);
  assert(history.ReuseRejected == 1u);
  append_boundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 170u);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 180u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);

  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(record, kBootNonce, nullptr, kGlinkBase, &out);
  assert(out.FormatValid == 1u);
  assert(out.CoverageValid == 0u);
  assert(out.LocalPathComplete == 0u);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
  assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY) != 0u);
}

static void test_import_appends_only_through_normal_event_writer()
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_GLINK_PRE_EBS_HISTORY history{};

  arm_connected_history(&history);
  assert(RpmGlinkPreEbsHistoryRecordOpen(&history, 3u, 1u) == 1u);
  freeze_history(&history, 4u);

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
  test_none_requires_producer_arm_freeze_and_stays_cleanup_only();
  test_arm_without_producer_and_unarmed_cannot_pass();
  test_pre_bind_drop_overflow_late_access_fail_closed();
  test_identity_record_binding_and_wrong_attempt_reject();
  test_single_use_retry_is_unknown_not_old_evidence();
  test_dxe_wrapper_import_is_order_safe_and_not_body_coverage();
  test_import_appends_only_through_normal_event_writer();
  std::printf("PASS: R2.71/R2.72 pre-EBS history model\n");
  return 0;
}
