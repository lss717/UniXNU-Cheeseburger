// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstring>

#include "RpmHandoffEvidence.h"

namespace {

constexpr RPM_EBS_U64 kNonce = 0x4df5836c9681e819ULL;
constexpr RPM_EBS_U64 kTick = 0x123456789ULL;
static const RPM_EBS_U8 kExpectedImagePin[32] =
  RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256;

void fill_digest(RPM_EBS_U8 out[32], RPM_EBS_U8 base)
{
  for (unsigned i = 0u; i < 32u; ++i) out[i] = static_cast<RPM_EBS_U8>(base + i);
}

void make_ready_record(RPM_EBS_U8 record[RPM_HANDOFF_EVIDENCE_SIZE],
                       RPM_EBS_U32 attempt = 1u,
                       RPM_EBS_U32 efi_status = 0u)
{
  RPM_EBS_U8 pin[32] = RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256;
  RPM_EBS_U8 instance[32], interface_digest[32];
  fill_digest(instance, 0x20u);
  fill_digest(interface_digest, 0x60u);
  RpmHandoffEvidenceInit(record, kNonce, kTick, 3u, 2u);
  RpmHandoffEvidenceSetEnumeration(
    record, 3u, 1u,
    RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES |
    RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE |
    RPM_HANDOFF_EV_FLAG_MULTI_HANDLE_SAME_IFACE);
  RpmHandoffEvidenceSetGlinkIdentity(
    record, RPM_HANDOFF_EV_GLINK_IMAGE_SIZE, pin, instance, interface_digest);
  RpmHandoffEvidenceFinalizePreEbs(
    record,
    RPM_HANDOFF_EV_FLAG_PRE_EBS_READY |
    RPM_HANDOFF_EV_FLAG_TOC_UNAVAILABLE |
    RPM_HANDOFF_EV_FLAG_LOCAL_QUEUE_UNOBSERVED);
  RpmHandoffEvidenceBeginAttempt(record, attempt);
  RpmHandoffEvidenceFinalizePostEbs(record, attempt, efi_status);
}

void test_ready_record_and_parse(void)
{
  RPM_EBS_U8 record[RPM_HANDOFF_EVIDENCE_SIZE];
  RPM_HANDOFF_EVIDENCE_VIEW view{};
  make_ready_record(record, 2u, 0u);
  assert(RpmHandoffEvidenceParse(record, sizeof(record), &view) == 1);
  assert(view.Magic == RPM_HANDOFF_EVIDENCE_MAGIC);
  assert(view.Version == RPM_HANDOFF_EVIDENCE_VERSION);
  assert(view.TotalSize == RPM_HANDOFF_EVIDENCE_SIZE);
  assert(view.BootNonce == kNonce);
  assert(view.Attempt == 2u);
  assert(view.EbsAttemptsUsed == 2u);
  assert(view.ProtocolHandleCount == 3u);
  assert(view.UniqueInterfaceCount == 1u);
  assert(view.GlinkImageSize == RPM_HANDOFF_EV_GLINK_IMAGE_SIZE);
  assert(view.Stage == RPM_HANDOFF_EVIDENCE_STAGE_POST_EBS_SUCCESS);
  assert(view.EbsReturnStatus == 0u);
  assert(view.PostEbsSampled == 1u);
  assert(view.PreEbsMarker == RPM_HANDOFF_EV_PRE_EBS_MARKER);
  assert(view.PostEbsMarker == RPM_HANDOFF_EV_POST_EBS_MARKER);
  assert(view.Failure == RPM_HANDOFF_EV_FAIL_NONE);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_MULTI_HANDLE_SAME_IFACE) != 0u);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN) != 0u);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS) != 0u);
  assert(view.UnknownMask == RPM_HANDOFF_UNKNOWN_ALL);
  assert(std::memcmp(view.ImagePinSha256,
                     kExpectedImagePin, 32u) == 0);
  assert(view.StoredCrc32 == view.ActualCrc32);
}

void test_retry_clears_previous_post_state(void)
{
  RPM_EBS_U8 record[RPM_HANDOFF_EVIDENCE_SIZE];
  RPM_HANDOFF_EVIDENCE_VIEW view{};
  make_ready_record(record, 1u, 0u);
  RpmHandoffEvidenceBeginAttempt(record, 2u);
  assert(RpmHandoffEvidenceParse(record, sizeof(record), &view) == 0); /* no CRC yet */
  /* Parse still exposes the zeroed post fields for bounded diagnostics. */
  assert(view.PostEbsMarker == 0u);
  assert(view.PostEbsSampled == 0u);
  assert(view.EbsReturnStatus == 0u);
  assert(view.EbsAttemptsUsed == 0u);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN) == 0u);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS) == 0u);
  assert(view.StoredCrc32 == 0u);
  RpmHandoffEvidenceFinalizePostEbs(record, 2u, 0u);
  assert(RpmHandoffEvidenceParse(record, sizeof(record), &view) == 1);
  assert(view.Attempt == 2u && view.EbsAttemptsUsed == 2u);
}

void test_crc_size_magic_and_failure_are_explicit(void)
{
  RPM_EBS_U8 record[RPM_HANDOFF_EVIDENCE_SIZE];
  RPM_HANDOFF_EVIDENCE_VIEW view{};
  make_ready_record(record);
  record[RPM_HANDOFF_EV_OFF_GLINK_IMAGE_SIZE] ^= 0x01u;
  assert(RpmHandoffEvidenceParse(record, sizeof(record), &view) == 0);
  assert(view.StoredCrc32 != view.ActualCrc32);

  make_ready_record(record, 1u, 0x8000000eu);
  assert(RpmHandoffEvidenceParse(record, sizeof(record), &view) == 1);
  assert(view.Failure == RPM_HANDOFF_EV_FAIL_EBS_RETURN_FAILED);
  assert(view.Stage == RPM_HANDOFF_EVIDENCE_STAGE_FAILED);
  assert((view.Flags & RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS) == 0u);
  assert(RpmHandoffEvidenceParse(record, sizeof(record) - 1u, &view) == 0);
}

} // namespace

int main()
{
  test_ready_record_and_parse();
  test_retry_clears_previous_post_state();
  test_crc_size_magic_and_failure_are_explicit();
  return 0;
}
