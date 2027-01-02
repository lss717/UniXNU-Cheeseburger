// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdio>
#include <cstring>

#include "RpmGlinkReturnW0.h"
#include "../../drivers/CheeseburgerUsb/RpmTraceBundleCore.h"

namespace {

constexpr RPM_EBS_U64 kNonce = 0x1122334455667788ULL;
constexpr RPM_EBS_U64 kNpaBase = 0x100000ULL;
constexpr RPM_EBS_U64 kGlinkBase = 0x200000ULL;
constexpr RPM_EBS_U32 kNpaSize = RPM_EBS_NPA_IMAGE_SIZE;
constexpr RPM_EBS_U32 kGlinkSize = RPM_EBS_GLINK_IMAGE_SIZE;

static void fill_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
  for (unsigned i = 0u; i < 32u; ++i) {
    npa[i] = static_cast<RPM_EBS_U8>(0x20u + i);
    glink[i] = static_cast<RPM_EBS_U8>(0x80u + i);
  }
}

static RPM_EBS_U32 make_record(RPM_EBS_U8 *record, RPM_EBS_U32 w0,
                               RPM_EBS_U32 valid, bool include_w0,
                               bool w0_before_after = false,
                               RPM_EBS_U32 append_attempt = 1u)
{
  RPM_EBS_U8 npa_sha[32];
  RPM_EBS_U8 glink_sha[32];
  fill_hashes(npa_sha, glink_sha);
  if (RpmEbsCaptureInit(record, kNonce, kNpaBase, kNpaSize, npa_sha,
                        kGlinkBase, kGlinkSize, glink_sha) == 0u) {
    return 0u;
  }
  if (RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 0u) return 0u;
  if (RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE,
                                  110u, kGlinkBase,
                                  kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                  1u, static_cast<const RPM_EBS_READ_SET *>(0)) == 0u) {
    return 0u;
  }
  if (include_w0 && w0_before_after) {
    if (RpmGlinkReturnW0Append(record, append_attempt, 120u, kGlinkBase,
                               kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                               w0, valid) == 0u) {
      return 0u;
    }
  }
  if (RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER,
                                  130u, kGlinkBase,
                                  kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                  1u, static_cast<const RPM_EBS_READ_SET *>(0)) == 0u) {
    return 0u;
  }
  if (include_w0 && !w0_before_after) {
    if (RpmGlinkReturnW0Append(record, append_attempt, 140u, kGlinkBase,
                               kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                               w0, valid) == 0u) {
      return 0u;
    }
  }
  if (RpmEbsCaptureFinishAttempt(record, 1u, 1u, 150u, 0u) == 0u) return 0u;
  return RpmEbsCaptureSeal(record);
}

static void fill_expected_glink_sha(RPM_EBS_U8 glink[32])
{
  for (unsigned i = 0u; i < 32u; ++i) glink[i] = static_cast<RPM_EBS_U8>(0x80u + i);
}

static RPM_GLINK_RETURN_W0_ASSESSMENT assess_record(
  const RPM_EBS_U8 *record,
  const RPM_EBS_U8 *sha,
  RPM_EBS_U64 nonce = kNonce,
  RPM_EBS_U64 base = kGlinkBase)
{
  RPM_GLINK_RETURN_W0_ASSESSMENT out{};
  RpmGlinkReturnW0Assess(record, nonce, sha, base, &out);
  return out;
}

static void test_zero_and_nonzero_are_distinct(void)
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 glink_sha[32];
  fill_expected_glink_sha(glink_sha);

  assert(make_record(record, 0u, 1u, true) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT zero = assess_record(record, glink_sha);
  assert(zero.Valid == 1u && zero.Present == 1u && zero.W0 == 0u);
  assert(zero.Blockers == 0u);

  assert(make_record(record, 0x36u, 1u, true) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT nonzero = assess_record(record, glink_sha);
  assert(nonzero.Valid == 1u && nonzero.Present == 1u && nonzero.W0 == 0x36u);
  assert(nonzero.Blockers == 0u);
}

static void test_invalid_valid_bit_and_missing_are_not_zero(void)
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 glink_sha[32];
  fill_expected_glink_sha(glink_sha);

  assert(make_record(record, 0u, 0u, true) == 0u);
  assert(make_record(record, 0u, 1u, false) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT missing = assess_record(record, glink_sha);
  assert(missing.Valid == 0u && missing.Present == 0u);
  assert((missing.Blockers & RPM_GLINK_RETURN_W0_BLOCK_MISSING) != 0u);
}

static void test_duplicate_order_and_version_are_unknown(void)
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 glink_sha[32];
  fill_expected_glink_sha(glink_sha);

  RPM_EBS_U8 npa_sha[32];
  fill_hashes(npa_sha, glink_sha);
  assert(RpmEbsCaptureInit(record, kNonce, kNpaBase, kNpaSize, npa_sha,
                           kGlinkBase, kGlinkSize, glink_sha) == 1u);
  assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE,
                                     110u, kGlinkBase,
                                     kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                     1u, static_cast<const RPM_EBS_READ_SET *>(0)) == 1u);
  assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_AFTER,
                                     120u, kGlinkBase,
                                     kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                     1u, static_cast<const RPM_EBS_READ_SET *>(0)) == 1u);
  assert(RpmGlinkReturnW0Append(record, 1u, 130u, kGlinkBase,
                                kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                0u, 1u) == 1u);
  assert(RpmGlinkReturnW0Append(record, 1u, 140u, kGlinkBase,
                                kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA,
                                0u, 1u) == 1u);
  assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 150u, 0u) == 1u);
  assert(RpmEbsCaptureSeal(record) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT dup = assess_record(record, glink_sha);
  assert(dup.Valid == 0u);
  assert((dup.Blockers & RPM_GLINK_RETURN_W0_BLOCK_DUPLICATE) != 0u);

  assert(make_record(record, 0u, 1u, true, true) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT order = assess_record(record, glink_sha);
  assert(order.Valid == 0u);
  assert((order.Blockers & RPM_GLINK_RETURN_W0_BLOCK_ORDER) != 0u);

  assert(make_record(record, 0u, 1u, true) == 1u);
  RPM_EBS_U8 *w0_event = RpmEbsEventAddress(record, 3u);
  RpmEbsStore32(w0_event + RPM_EBS_EVT_MSGID_FIRST,
                RPM_GLINK_RETURN_W0_META ^ 0x100u);
  RpmEbsStore32(w0_event + RPM_EBS_EVT_MSGID_SECOND,
                RPM_GLINK_RETURN_W0_META ^ 0x100u);
  RpmEbsStore32(record + RPM_EBS_CAPTURE_CRC_OFFSET,
                RpmEbsCrc32(record, RPM_EBS_CAPTURE_CRC_OFFSET));
  assert(RpmEbsCaptureSeal(record) == 1u);
  RPM_GLINK_RETURN_W0_ASSESSMENT version = assess_record(record, glink_sha);
  assert(version.Valid == 0u);
  assert((version.Blockers & RPM_GLINK_RETURN_W0_BLOCK_PAYLOAD) != 0u);
}

static void test_cross_boot_and_identity_failures(void)
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 glink_sha[32];
  fill_expected_glink_sha(glink_sha);
  assert(make_record(record, 0u, 1u, true) == 1u);

  RPM_GLINK_RETURN_W0_ASSESSMENT nonce = assess_record(
    record, glink_sha, kNonce ^ 1u, kGlinkBase);
  assert(nonce.Valid == 0u);
  assert((nonce.Blockers & RPM_GLINK_RETURN_W0_BLOCK_CROSS_BOOT) != 0u);

  RPM_EBS_U8 wrong_sha[32];
  std::memcpy(wrong_sha, glink_sha, sizeof(wrong_sha));
  wrong_sha[0] ^= 0x40u;
  RPM_GLINK_RETURN_W0_ASSESSMENT identity = assess_record(
    record, wrong_sha, kNonce, kGlinkBase);
  assert(identity.Valid == 0u);
  assert((identity.Blockers & RPM_GLINK_RETURN_W0_BLOCK_IMAGE_IDENTITY) != 0u);
}

static void test_type5_mapping_preserves_the_w0_encoding(void)
{
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_HEADER header{};
  RPM_EBS_EVENT source{};
  RPM_TRACE_EBS_EVENT mapped{};
  bool found = false;

  assert(make_record(record, 0x36u, 1u, true) == 1u);
  assert(RpmEbsCaptureReadHeader(record, &header) == 1u);
  for (RPM_EBS_U32 index = 0u; index < header.EventCount; ++index) {
    RPM_EBS_EVENT candidate{};
    assert(RpmEbsCaptureReadEvent(record, index, &candidate) == 1u);
    if (candidate.Stage == RPM_GLINK_RETURN_W0_STAGE) {
      source = candidate;
      found = true;
      break;
    }
  }
  assert(found);
  assert(source.Stage == RPM_GLINK_RETURN_W0_STAGE);
  assert(source.WaiterFirst == 0x36u && source.WaiterSecond == 0x36u);
  assert(source.MessageIdFirst == RPM_GLINK_RETURN_W0_META);

  RpmTraceBundleMapEvent(&mapped, &source);
  assert(mapped.Stage == RPM_GLINK_RETURN_W0_STAGE);
  assert(mapped.Flags == (RPM_EBS_EVENT_FLAG_PRESENT |
                          RPM_GLINK_RETURN_W0_FLAG_VALID));
  assert(mapped.WaiterFirst == 0x36u);
  assert(mapped.MessageIdFirst == RPM_GLINK_RETURN_W0_META);
  assert(mapped.Attempt == 1u);
  assert(mapped.CallbackAddress ==
         (kGlinkBase + RPM_GLINK_RETURN_W0_ENTRY_RVA));
}

}  // namespace

int main()
{
  test_zero_and_nonzero_are_distinct();
  test_invalid_valid_bit_and_missing_are_not_zero();
  test_duplicate_order_and_version_are_unknown();
  test_cross_boot_and_identity_failures();
  test_type5_mapping_preserves_the_w0_encoding();
  std::printf("PASS: R2.110 return-W0 assessment\n");
  return 0;
}
