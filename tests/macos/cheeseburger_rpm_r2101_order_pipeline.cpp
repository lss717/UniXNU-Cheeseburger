// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.101 host integration test: production REBS -> order encode -> FinishEbs
// tracker write -> seal -> XNU decode/assess -> type5 bundle. Host-only.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "RpmTraceBundleCore.h"
#include "RpmEbsStatus.h"

static int failures = 0;

static void check(bool ok, const char *name)
{
  if (!ok) {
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

static RPM_TRACE_AP_INPUT makeAp(uint32_t phase, uint64_t nonce)
{
  RPM_TRACE_AP_INPUT ap{};
  ap.Phase = phase;
  ap.Status = RPM_TRACE_AP_STATUS_VALID;
  ap.Nonce = nonce;
  ap.LocalOps = 0u;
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

static bool recordOrder(RPM_EBS_U8 *record,
                        RPM_EBS_ORDER_DIAGNOSTICS *diagnostics,
                        uint32_t kind, uint32_t depth)
{
  if (RpmEbsOrderDiagRecord(diagnostics, diagnostics->LastAttempt,
                            kind, depth) == 0u) {
    return false;
  }
  RpmEbsOrderDiagEncode(record, diagnostics);
  return true;
}

static void writeBundle(const std::string &path, const RPM_TRACE_BUNDLE &bundle)
{
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char *>(&bundle), sizeof(bundle));
}

int main(int argc, char **argv)
{
  if (argc < 2 || argc > 5) {
    std::fprintf(stderr,
        "usage: %s <bundle-out> [nonce-hex] [boot-id-hex]\n", argv[0]);
    return 2;
  }
  const uint64_t nonce = argc >= 3 ? std::strtoull(argv[2], nullptr, 0)
                                   : 0x1122334455667788ULL;
  const uint32_t bootId = argc >= 4
      ? static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 0))
      : 0x10203040u;
  RPM_USB_DIAG_RECORD usb = makeUsb(nonce);
  if (argc >= 5) {
    std::ifstream usbIn(argv[4], std::ios::binary);
    usbIn.read(reinterpret_cast<char *>(&usb), sizeof(usb));
    check(static_cast<size_t>(usbIn.gcount()) == sizeof(usb) &&
          usbIn.peek() == std::char_traits<char>::eof(),
          "read exact 640-byte USB fixture");
  }

  static_assert(RPM_EBS_TRACKER_DIAG_DATA_SIZE == 88u,
                "tracker summary size");
  static_assert(RPM_EBS_ORDER_DIAG_OFFSET ==
                RPM_EBS_TRACKER_DIAG_OFFSET + RPM_EBS_TRACKER_DIAG_DATA_SIZE,
                "order extension follows tracker fields");
  static_assert(RPM_EBS_ORDER_DIAG_OFFSET + RPM_EBS_ORDER_DIAG_SIZE <=
                RPM_EBS_CAPTURE_CRC_OFFSET,
                "order extension stays inside record");
  const uint32_t kTrackerOffset = RPM_EBS_TRACKER_DIAG_OFFSET;
  const uint32_t kOrderOffset = RPM_EBS_ORDER_DIAG_OFFSET;
  const uint32_t kOrderEnd = kOrderOffset + RPM_EBS_ORDER_DIAG_SIZE;
  const uint32_t kCrcOffset = RPM_EBS_CAPTURE_CRC_OFFSET;

  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 npaSha[32];
  RPM_EBS_U8 glinkSha[32];
  std::memset(npaSha, 0x11, sizeof(npaSha));
  std::memset(glinkSha, 0x22, sizeof(glinkSha));
  const RPM_EBS_U64 npaBase = 0x0000000010000000ULL;
  const RPM_EBS_U64 glinkBase = 0x0000000020000000ULL;
  std::memset(record, 0xA5, sizeof(record));
  check(RpmEbsCaptureInit(record, nonce, npaBase, RPM_EBS_NPA_IMAGE_SIZE,
                          npaSha, glinkBase, RPM_EBS_GLINK_IMAGE_SIZE,
                          glinkSha) != 0u,
        "capture init");
  bool tailZero = true;
  for (uint32_t i = kTrackerOffset; i < kCrcOffset; ++i) {
    if (record[i] != 0u) { tailZero = false; break; }
  }
  check(tailZero, "init clears full reserved tail before producers");

  check(RpmEbsCaptureBeginAttempt(record, 1u, 100u) != 0u,
        "begin attempt");

  RPM_EBS_ORDER_DIAGNOSTICS order{};
  RpmEbsOrderDiagInitState(&order);
  check(RpmEbsOrderDiagBeginAttempt(&order, 1u) != 0u,
        "begin order attempt");

  RPM_EBS_READ_SET reads{};
  reads.ContextValid = 1u;
  reads.Context = 0x33330000ULL;
  reads.ListValidMask = 0x0fu;
  for (uint32_t i = 0u; i < 4u; ++i) {
    reads.CountFirst[i] = (i == RPM_EBS_QUEUE_FREE) ? 50u : 0u;
    reads.CountSecond[i] = reads.CountFirst[i];
  }
  reads.WaiterFirst = 0u;
  reads.WaiterSecond = 0u;
  reads.MessageIdFirst = 42u;
  reads.MessageIdSecond = 42u;
  reads.ScalarValidMask = 0x03u;

  // USB callback occurs before NPA in this deterministic positive sample.
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_USB_ENTER, 1u),
        "record usb enter");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_USB_RETURN, 1u),
        "record usb return");

  check(RpmEbsCaptureRecordBoundaryAllocation(
            record, 1u, RPM_EBS_STAGE_NPA_BEFORE, 110u,
            npaBase, npaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
            &reads, 7u, 99u) != 0u,
        "record npa before");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u),
        "record npa enter");
  check(RpmEbsCaptureRecordBoundaryAllocation(
            record, 1u, RPM_EBS_STAGE_NPA_AFTER, 120u,
            npaBase, npaBase + RPM_EBS_NPA_CALLBACK_RVA, 1u,
            &reads, 7u, 99u) != 0u,
        "record npa after");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u),
        "record npa return");

  check(RpmEbsCaptureRecordBoundary(
            record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 130u,
            glinkBase, glinkBase + RPM_EBS_GLINK_CALLBACK_RVA, 1u,
            nullptr) != 0u,
        "record glink before");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_GLINK_ENTER, 1u),
        "record glink enter");
  check(RpmEbsCaptureRecordBoundary(
            record, 1u, RPM_EBS_STAGE_GLINK_AFTER, 140u,
            glinkBase, glinkBase + RPM_EBS_GLINK_CALLBACK_RVA, 1u,
            nullptr) != 0u,
        "record glink after");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_GLINK_RETURN, 1u),
        "record glink return");

  check(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 150u, 0u) != 0u,
        "finish attempt adds EBS_SUCCESS event");
  check(recordOrder(record, &order, RPM_EBS_ORDER_KIND_EBS_SUCCESS, 0u),
        "record EBS_SUCCESS order event");

  RPM_EBS_U8 orderBefore[144];
  std::memcpy(orderBefore, record + kOrderOffset, sizeof(orderBefore));
  RPM_EBS_U8 tailAfterOrder[20];
  std::memcpy(tailAfterOrder, record + kOrderEnd, sizeof(tailAfterOrder));
  RPM_EBS_TRACKER_DIAGNOSTICS tracker{};
  tracker.Magic = RPM_EBS_TRACKER_DIAG_MAGIC;
  tracker.Version = RPM_EBS_TRACKER_DIAG_VERSION;
  tracker.TrackerVersion = 1u;
  tracker.TrackerCapacity = 512u;
  tracker.TrackerStructSize = 0x44u;
  tracker.TrackerReady = 1u;
  tracker.AllocSuccess = 5u;
  tracker.LiveCount = 5u;
  tracker.PeakLive = 5u;
  tracker.NextGeneration = 6u;
  tracker.NextSequence = 6u;
  RpmEbsCaptureWriteTrackerDiagnostics(record, &tracker);
  check(RpmEbsCaptureTrackerDiagnosticsValid(&tracker) != 0,
        "tracker fixture valid");
  check(std::memcmp(orderBefore, record + kOrderOffset,
                    sizeof(orderBefore)) == 0,
        "tracker write preserves all order bytes");
  check(std::memcmp(tailAfterOrder, record + kOrderEnd,
                    sizeof(tailAfterOrder)) == 0,
        "tracker write preserves trailing reserved bytes");

  tracker.AllocSuccess = 6u;
  tracker.LiveCount = 6u;
  tracker.PeakLive = 6u;
  RpmEbsCaptureWriteTrackerDiagnostics(record, &tracker);
  check(std::memcmp(orderBefore, record + kOrderOffset,
                    sizeof(orderBefore)) == 0,
        "second tracker write preserves order bytes");
  RPM_EBS_TRACKER_DIAGNOSTICS trackerRead{};
  RpmEbsCaptureReadTrackerDiagnostics(record, &trackerRead);
  check(RpmEbsCaptureTrackerDiagnosticsValid(&trackerRead) != 0 &&
        trackerRead.AllocSuccess == 6u && trackerRead.LiveCount == 6u,
        "second tracker write updates only tracker fields");

  check(RpmEbsCaptureSeal(record) != 0u, "seal record");
  RPM_EBS_ORDER_DIAGNOSTICS decodedOrder{};
  check(RpmEbsOrderDiagDecode(record, &decodedOrder) != 0u,
        "XNU decodes DOR1 after tracker write and seal");
  check(RpmEbsOrderDiagValidate(&decodedOrder) != 0u,
        "decoded order validates");
  RPM_EBS_ASSESSMENT assessment{};
  check(RpmEbsCaptureAssess(record, nonce, npaSha, glinkSha, &assessment) != 0u,
        "capture assess after seal");
  check(assessment.FormatValid && assessment.Sealed && assessment.CrcValid &&
        assessment.ImageIdentityValid && assessment.CaptureComplete,
        "record format/seal/CRC/image/capture complete");
  check(assessment.CallbackOrderNpaBeforeGlink == 1u,
        "legacy NPA before GLINK");
  check(assessment.NpaBeforeSnapshotValid && assessment.NpaAfterSnapshotValid &&
        assessment.NpaContextStable && assessment.NpaAllocationVerified,
        "NPA snapshots and allocation verified");

  RPM_EBS_HEADER header{};
  check(RpmEbsCaptureReadHeader(record, &header) != 0u, "read header");
  RPM_EBS_STATUS status{};
  RpmEbsStatusInit(&status);
  status.BootNonce = nonce;
  status.ProtocolStage = RPM_EBS_STAGE_SEALED;
  status.ProtocolFailure = RPM_EBS_FAIL_NONE;
  status.ProtocolFinalFailure = RPM_EBS_FAIL_NONE;
  status.CallbackMask = 0x0fu;
  status.RecordState = header.State;
  status.Events = header.EventCount;
  RPM_EBS_U8 statusRaw[RPM_EBS_STATUS_SIZE];
  RpmEbsStatusEncode(&status, statusRaw);
  RPM_EBS_STATUS decodedStatus{};
  check(RpmEbsStatusDecode(statusRaw, sizeof(statusRaw), &decodedStatus) != 0,
        "status encode/decode");

  RPM_EBS_EVENT events[RPM_EBS_CAPTURE_MAX_EVENTS];
  for (uint32_t i = 0u; i < header.EventCount; ++i) {
    check(RpmEbsCaptureReadEvent(record, i, &events[i]) != 0u,
          "read REBS event");
  }

  RPM_TRACE_BUNDLE bundle{};
  RpmTraceBundleInit(&bundle, bootId, 0x12345678u);
  RpmTraceBundleImportUsb(&bundle, 1u, &usb, 1u);
  RPM_TRACE_EBS_SOURCE source{};
  source.Present = 1u;
  source.HeaderValid = 1u;
  source.AssessmentValid = 1u;
  source.StatusDecoded = 1u;
  source.EventAvailable = header.EventCount;
  source.OrderDiagnosticsPresent = 1u;
  source.Header = &header;
  source.Assessment = &assessment;
  source.Status = &decodedStatus;
  source.Events = events;
  source.OrderDiagnostics = &decodedOrder;
  RpmTraceBundleImportEbs(&bundle, &source);
  for (uint32_t phase = 1u; phase <= 3u; ++phase) {
    const RPM_TRACE_AP_INPUT ap = makeAp(phase, nonce);
    RpmTraceBundleRecordAp(&bundle, &ap);
  }
  RpmTraceBundleFinalize(&bundle);
  check(RpmTraceBundleBasicValid(
            reinterpret_cast<const uint8_t *>(&bundle), sizeof(bundle)) != 0u,
        "type5 envelope CRC valid");
  check(RpmTraceBundleOrderExtensionPresent(&bundle) != 0u &&
        RpmTraceBundleOrderDiagnosticsValid(&bundle) != 0u,
        "type5 DOT1 extension present and valid");
  check((bundle.Header.Flags & RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE) != 0u &&
        bundle.Header.FailureMask == 0u,
        "type5 diagnostic_complete with no failure mask");
  check(bundle.Trailer.Order.Attempt == 1u &&
        bundle.Trailer.Order.ObservedMask == 0x7fu,
        "type5 carries selected attempt and observed mask");

  if (failures != 0) {
    std::fprintf(stderr, "R2.101 order pipeline host test failed: %d\n", failures);
    return 1;
  }
  writeBundle(argv[1], bundle);
  std::printf("PASS: R2.101 order pipeline nonce=0x%016llx boot_id=0x%08x bytes=%zu\n",
              static_cast<unsigned long long>(nonce),
              static_cast<unsigned>(bootId), sizeof(bundle));
  return 0;
}