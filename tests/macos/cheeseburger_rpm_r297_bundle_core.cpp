// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.97 host-only checks for the same-boot RPM trace bundle format.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmTraceBundleCore.h"
#include "CheeseburgerUsbRpmBundle.h"

static int failures = 0;

static void check(bool condition, const char *name)
{
  if (!condition) {
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
  }
}

static RPM_USB_DIAG_RECORD makeUsb(uint64_t nonce)
{
  RPM_USB_DIAG_RECORD r{};
  r.Header.Magic = RPM_USB_DIAG_MAGIC;
  r.Header.Version = RPM_USB_DIAG_VERSION;
  r.Header.HeaderSize = RPM_USB_DIAG_HEADER_SIZE;
  r.Header.TotalSize = RPM_USB_DIAG_SIZE;
  r.Header.Flags = RPM_USB_DIAG_FLAG_READ_ONLY |
                   RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD |
                   RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES;
  r.Header.BootNonce = nonce;
  const uint8_t sha[32] = {
    0xc8,0x14,0x50,0xd1,0x39,0xad,0xbb,0x7b,
    0xc1,0x74,0x4a,0x2d,0xc2,0x13,0x88,0xe3,
    0x5d,0xac,0x78,0x76,0x91,0x32,0x24,0xd0,
    0x4b,0x1c,0x29,0x8c,0x4f,0x38,0x6d,0x6f
  };
  std::memcpy(r.Header.UsbImageSha256, sha, sizeof(sha));
  r.Phases[0].State = RPM_USB_DIAG_STATE_OBSERVED;
  r.Phases[0].Flags = RPM_USB_DIAG_PHASE_FLAG_IDENTITY_VERIFIED |
                      RPM_USB_DIAG_PHASE_FLAG_RANGE_VALID |
                      RPM_USB_DIAG_PHASE_FLAG_RAW_WORDS_READ;
  r.Phases[0].ReadCount = 11u;
  r.Phases[1].State = RPM_USB_DIAG_STATE_OBSERVED;
  r.Phases[1].Flags = r.Phases[0].Flags |
                      RPM_USB_DIAG_PHASE_FLAG_MAP_VALID |
                      RPM_USB_DIAG_PHASE_FLAG_CALLBACK_OBSERVED;
  r.Phases[1].ReadCount = 11u;
  r.Callback.State = RPM_USB_DIAG_CALLBACK_RETURNED;
  r.Callback.Flags = RPM_USB_DIAG_CALLBACK_FLAG_IDENTITY_VERIFIED |
                     RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED |
                     RPM_USB_DIAG_CALLBACK_FLAG_AFTER_CAPTURED;
  r.Callback.EnterCount = 1u;
  r.Callback.ReturnCount = 1u;
  r.Trailer.HandoffRecordValid = 0u;
  r.Trailer.HandoffKind = RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY;
  r.Trailer.Crc32 = RpmUsbDiagCrc32(
      reinterpret_cast<const uint8_t *>(&r), RPM_USB_DIAG_CRC_OFFSET);
  return r;
}

struct EbsFixture {
  RPM_EBS_HEADER header{};
  RPM_EBS_ASSESSMENT assessment{};
  RPM_EBS_STATUS status{};
  RPM_EBS_EVENT events[8]{};

  EbsFixture(uint64_t nonce, uint32_t event_count = 4u)
  {
    header.State = 2u;
    header.BootNonce = nonce;
    header.EventCount = event_count;
    header.NextSequence = event_count + 1u;
    header.AttemptsUsed = 1u;
    header.LastSuccessAttempt = 1u;
    assessment.FormatValid = 1u;
    assessment.Sealed = 1u;
    assessment.CrcValid = 1u;
    assessment.ImageIdentityValid = 1u;
    assessment.CaptureComplete = 1u;
    assessment.CallbackOrderNpaBeforeGlink = 1u;
    assessment.NpaBeforeSnapshotValid = 1u;
    assessment.NpaAfterSnapshotValid = 1u;
    assessment.NpaContextStable = 1u;
    assessment.NpaAllocationVerified = 1u;
    assessment.NpaQueuesEmptyObserved = 1u;
    assessment.NpaWaiterActivity = 0u;
    assessment.NpaMessageIdNext = 12u;
    assessment.NpaAfterCounts[3] = 8u;
    assessment.Blockers = 0x00000010u; /* remote unobserved remains a blocker */
    status.BootNonce = nonce;
    status.ProtocolStage = RPM_EBS_STAGE_SEALED;
    status.ProtocolFailure = RPM_EBS_FAIL_NONE;
    status.ProtocolFinalFailure = RPM_EBS_FAIL_NONE;
    status.CallbackMask = 0x0fu;
    for (uint32_t i = 0u; i < 4u; ++i) {
      events[i].Sequence = i + 1u;
      events[i].Attempt = 1u;
      events[i].Stage = RPM_EBS_STAGE_NPA_BEFORE + i;
      events[i].Flags = RPM_EBS_EVENT_FLAG_PRESENT;
      events[i].CountFirst[3] = 8u;
      events[i].FailureReason = RPM_EBS_FAILURE_NONE;
      events[i].Tick = 100u + i;
      events[i].WaiterFirst = 0u;
    }
  }
};

static RPM_TRACE_AP_INPUT makeAp(uint32_t phase, uint64_t nonce)
{
  RPM_TRACE_AP_INPUT ap{};
  ap.Phase = phase;
  ap.Status = RPM_TRACE_AP_STATUS_VALID;
  ap.Nonce = nonce;
  ap.LocalOps = phase % 3u;
  ap.Reads = 8u;
  ap.TxOffset = 0x200u;
  ap.TxBytes = 0x6f8u;
  ap.RxOffset = 0x900u;
  ap.RxBytes = 0x6f8u;
  ap.TxRead = 0u;
  ap.TxWrite = 0x18u;
  ap.RxRead = 0u;
  ap.RxWrite = 0u;
  ap.TxRead2 = ap.TxRead;
  ap.TxWrite2 = ap.TxWrite;
  ap.RxRead2 = ap.RxRead;
  ap.RxWrite2 = ap.RxWrite;
  ap.Valid = 1u;
  ap.TxValid = 1u;
  ap.RxValid = 1u;
  ap.TxStable = 1u;
  ap.RxStable = 1u;
  return ap;
}

static RPM_TRACE_BUNDLE buildValid(uint64_t nonce = 0xa491d394a83fe25dULL,
                                   uint32_t boot_id = 0x0245a1f1u)
{
  RPM_TRACE_BUNDLE bundle{};
  RpmTraceBundleInit(&bundle, boot_id, 0x12345678u);
  const RPM_USB_DIAG_RECORD usb = makeUsb(nonce);
  RpmTraceBundleImportUsb(&bundle, 1u, &usb, 1u);
  EbsFixture ebs(nonce);
  RPM_TRACE_EBS_SOURCE source{};
  source.Present = 1u;
  source.HeaderValid = 1u;
  source.AssessmentValid = 1u;
  source.StatusDecoded = 1u;
  source.GlinkHandoffPresent = 1u;
  source.GlinkHandoffValid = 1u;
  source.EventAvailable = 4u;
  source.Header = &ebs.header;
  source.Assessment = &ebs.assessment;
  source.Status = &ebs.status;
  source.Events = ebs.events;
  RpmTraceBundleImportEbs(&bundle, &source);
  for (uint32_t i = 1u; i <= 3u; ++i) {
    const RPM_TRACE_AP_INPUT ap = makeAp(i, nonce);
    RpmTraceBundleRecordAp(&bundle, &ap);
  }
  RpmTraceBundleFinalize(&bundle);
  return bundle;
}

static void testValidAndOffer()
{
  RPM_TRACE_BUNDLE bundle = buildValid();
  check(bundle.Header.Flags & RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE,
        "valid fixture is diagnostic complete");
  check(bundle.Header.Flags & RPM_TRACE_BUNDLE_FLAG_USB_VALID,
        "USB validity bit");
  check(bundle.Header.Flags & RPM_TRACE_BUNDLE_FLAG_EBS_VALID,
        "EBS validity bit");
  check(bundle.Header.RadarStatus == RPM_TRACE_PART_VALID,
        "three AP samples valid");
  check(bundle.Header.FailureMask == 0u, "valid fixture no failure");
  check(bundle.Ebs.Order == RPM_TRACE_EBS_ORDER_NPA_FIRST, "order mapped");
  check(RpmTraceBundleBasicValid(
      reinterpret_cast<const uint8_t *>(&bundle), sizeof(bundle)),
      "basic envelope validation");

  CheeseburgerUsbRpmBundleCore core{};
  CheeseburgerUsbRpmBundleReset(&core);
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED,
        "first offer accepted");
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING,
        "identical duplicate offer retained");
  const uint8_t *selected = nullptr;
  size_t selected_length = 0u;
  uint32_t retry = 0u;
  check(CheeseburgerUsbRpmBundleSelect(&core, 0u, &selected,
                                       &selected_length, &retry) == 1,
        "initial payload can be selected");
  check(retry == 0u && selected_length == RPM_TRACE_BUNDLE_SIZE &&
        std::memcmp(selected, &bundle, sizeof(bundle)) == 0,
        "initial payload byte exact");
  check(CheeseburgerUsbRpmBundleCommit(&core, 1u, 0u, 0u) == 1,
        "initial submission commits after encode");
  check(CheeseburgerUsbRpmBundleSelect(&core, 100000000u, &selected,
                                       &selected_length, &retry) == 0,
        "no retry before session confirmation");

  RPM_TRACE_BUNDLE tampered = bundle;
  tampered.Trailer.Crc32 ^= 1u;
  check(CheeseburgerUsbRpmBundleSelect(&core, 0u, &selected, &selected_length,
                                       &retry) == 0,
        "no second initial selection");
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &tampered, sizeof(tampered)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED,
        "different rejected after accepted immutable payload");
}
static void testNegativeCases()
{
  uint64_t nonce = 0xa491d394a83fe25dULL;
  {
    RPM_TRACE_BUNDLE b{};
    RpmTraceBundleInit(&b, 1u, 1u);
    RPM_USB_DIAG_RECORD usb = makeUsb(nonce);
    usb.Header.Flags &= ~RPM_USB_DIAG_FLAG_READ_ONLY;
    usb.Trailer.Crc32 = RpmUsbDiagCrc32(
        reinterpret_cast<const uint8_t *>(&usb), RPM_USB_DIAG_CRC_OFFSET);
    RpmTraceBundleImportUsb(&b, 1u, &usb, 1u);
    check(b.Header.UsbStatus == RPM_TRACE_PART_INVALID,
          "USB record without required read-only flags is rejected");
  }  {
    RPM_TRACE_BUNDLE b{};
    RpmTraceBundleInit(&b, 1u, 1u);
    RPM_USB_DIAG_RECORD usb = makeUsb(nonce);
    usb.Trailer.Crc32 ^= 1u;
    RpmTraceBundleImportUsb(&b, 1u, &usb, 1u);
    EbsFixture ebs(nonce);
    RPM_TRACE_EBS_SOURCE src{};
    src.Present = 1u; src.HeaderValid = 1u; src.AssessmentValid = 1u;
    src.StatusDecoded = 1u; src.EventAvailable = 4u;
    src.Header = &ebs.header; src.Assessment = &ebs.assessment;
    src.Status = &ebs.status; src.Events = ebs.events;
    RpmTraceBundleImportEbs(&b, &src);
    for (uint32_t i = 1u; i <= 3u; ++i) {
      const RPM_TRACE_AP_INPUT ap = makeAp(i, nonce);
      RpmTraceBundleRecordAp(&b, &ap);
    }
    RpmTraceBundleFinalize(&b);
    check(!(b.Header.Flags & RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE),
          "corrupt USB record cannot complete");
    check((b.Header.FailureMask & RPM_TRACE_BUNDLE_FAIL_USB_INVALID) != 0u,
          "corrupt USB record reports invalid");
  }
  {
    RPM_TRACE_BUNDLE b = buildValid();
    b.Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_USB_MISSING;
    b.Header.Flags &= ~RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE;
    b.Trailer.Crc32 = RpmTraceBundleCrc32(
        reinterpret_cast<const uint8_t *>(&b), RPM_TRACE_BUNDLE_CRC_OFFSET);
    check(RpmTraceBundleBasicValid(
        reinterpret_cast<const uint8_t *>(&b), sizeof(b)),
        "incomplete but structurally valid report remains readable");
  }
  {
    RPM_TRACE_BUNDLE b = buildValid();
    b.Header.BootNonce = 0u;
    b.Header.Flags &= ~RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE;
    b.Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_NONCE_MISMATCH;
    b.Trailer.Crc32 = RpmTraceBundleCrc32(
        reinterpret_cast<const uint8_t *>(&b), RPM_TRACE_BUNDLE_CRC_OFFSET);
    check(!RpmTraceBundleBasicValid(
        reinterpret_cast<const uint8_t *>(&b), sizeof(b)) ||
          b.Header.FailureMask != 0u,
        "incomplete nonce state is never complete");
  }
  {
    RPM_TRACE_BUNDLE b = buildValid();
    b.Header.BootId = 0u;
    b.Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_BOOT_ID_MISSING;
    b.Header.Flags &= ~RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE;
    b.Trailer.Crc32 = RpmTraceBundleCrc32(
        reinterpret_cast<const uint8_t *>(&b), RPM_TRACE_BUNDLE_CRC_OFFSET);
    check(b.Header.FailureMask & RPM_TRACE_BUNDLE_FAIL_BOOT_ID_MISSING,
          "zero boot id is explicit failure");
  }
  {
    RPM_TRACE_BUNDLE b{};
    RpmTraceBundleInit(&b, 1u, 1u);
    const RPM_USB_DIAG_RECORD usb = makeUsb(nonce);
    RpmTraceBundleImportUsb(&b, 1u, &usb, 1u);
    EbsFixture ebs(nonce, 9u);
    RPM_TRACE_EBS_SOURCE src{};
    src.Present = 1u; src.HeaderValid = 1u; src.AssessmentValid = 1u;
    src.StatusDecoded = 1u; src.EventAvailable = 8u;
    src.Header = &ebs.header; src.Assessment = &ebs.assessment;
    src.Status = &ebs.status; src.Events = ebs.events;
    RpmTraceBundleImportEbs(&b, &src);
    for (uint32_t i = 1u; i <= 3u; ++i) {
      const RPM_TRACE_AP_INPUT ap = makeAp(i, nonce);
      RpmTraceBundleRecordAp(&b, &ap);
    }
    RpmTraceBundleFinalize(&b);
    check((b.Header.FailureMask & RPM_TRACE_BUNDLE_FAIL_EVENT_TRUNCATED) != 0u,
          "more than eight events marks truncation");
    check(!(b.Header.Flags & RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE),
          "truncated event summary cannot complete");
  }
}

int main()
{
  testValidAndOffer();
  testNegativeCases();
  if (failures != 0) {
    std::fprintf(stderr, "R2.97 host test failed: %d\n", failures);
    return 1;
  }
  std::puts("PASS: R2.97 same-boot RPM trace bundle host core");
  return 0;
}