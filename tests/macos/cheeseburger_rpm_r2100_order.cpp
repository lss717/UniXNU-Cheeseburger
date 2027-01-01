// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.100 host-only tests for the unified EBS callback ordering extension.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmTraceBundleCore.h"

static int failures = 0;

static void check(bool ok, const char *name)
{
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
  }
}

static bool record(RPM_EBS_ORDER_DIAGNOSTICS *d, uint32_t kind, uint32_t depth)
{
  return RpmEbsOrderDiagRecord(d, d->LastAttempt, kind, depth) != 0u;
}

static RPM_EBS_ORDER_DIAGNOSTICS standardOrder(bool nested = false,
                                                uint32_t attempt = 1u)
{
  RPM_EBS_ORDER_DIAGNOSTICS d{};
  RpmEbsOrderDiagInitState(&d);
  check(RpmEbsOrderDiagBeginAttempt(&d, 1u) != 0u, "begin attempt 1");
  if (attempt == 2u) {
    check(record(&d, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "retry prior usb enter");
    check(record(&d, RPM_EBS_ORDER_KIND_USB_RETURN, 1u), "retry prior usb return");
    check(RpmEbsOrderDiagBeginAttempt(&d, 2u) != 0u, "begin attempt 2");
  }
  if (nested) {
    check(record(&d, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u), "nested npa enter");
    check(record(&d, RPM_EBS_ORDER_KIND_USB_ENTER, 2u), "nested usb enter");
    check(record(&d, RPM_EBS_ORDER_KIND_USB_RETURN, 2u), "nested usb return");
    check(record(&d, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u), "nested npa return");
  } else {
    check(record(&d, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "usb enter");
    check(record(&d, RPM_EBS_ORDER_KIND_USB_RETURN, 1u), "usb return");
    check(record(&d, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u), "npa enter");
    check(record(&d, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u), "npa return");
  }
  check(record(&d, RPM_EBS_ORDER_KIND_GLINK_ENTER, 1u), "glink enter");
  check(record(&d, RPM_EBS_ORDER_KIND_GLINK_RETURN, 1u), "glink return");
  check(record(&d, RPM_EBS_ORDER_KIND_EBS_SUCCESS, 0u), "ebs success");
  return d;
}

static void testFullOrderStateAndNesting()
{
  RPM_EBS_ORDER_DIAGNOSTICS d = standardOrder(false);
  check(RpmEbsOrderDiagValidate(&d) != 0u, "standard order valid");
  check(d.AttemptMask == 1u && d.CompleteMask == 1u, "standard masks");
  check(d.NextSequence == 8u, "standard next sequence");
  check((d.Sequence[0][RPM_EBS_ORDER_KIND_USB_ENTER] & ~RPM_EBS_ORDER_DIAG_NESTED_BIT) == 1u,
        "usb enter sequence 1");

  RPM_EBS_ORDER_DIAGNOSTICS n = standardOrder(true);
  check(RpmEbsOrderDiagValidate(&n) != 0u, "nested order valid");
  check((n.Flags & RPM_EBS_ORDER_DIAG_FLAG_NESTED) != 0u, "nested flag set");
  check((n.Sequence[0][RPM_EBS_ORDER_KIND_USB_ENTER] &
         RPM_EBS_ORDER_DIAG_NESTED_BIT) != 0u, "nested usb enter bit");
  check((n.Sequence[0][RPM_EBS_ORDER_KIND_USB_RETURN] &
         RPM_EBS_ORDER_DIAG_NESTED_BIT) != 0u, "nested usb return bit");
  check((n.Sequence[0][RPM_EBS_ORDER_KIND_NPA_ENTER] &
         RPM_EBS_ORDER_DIAG_NESTED_BIT) == 0u, "outer npa not nested");

  n.Sequence[0][RPM_EBS_ORDER_KIND_USB_ENTER] &=
      ~RPM_EBS_ORDER_DIAG_NESTED_BIT;
  check(RpmEbsOrderDiagValidate(&n) == 0u,
        "containment without nested bit is rejected");
}

static void testRetryAndErrors()
{
  RPM_EBS_ORDER_DIAGNOSTICS d{};
  RpmEbsOrderDiagInitState(&d);
  check(RpmEbsOrderDiagBeginAttempt(&d, 1u) != 0u, "attempt 1");
  check(record(&d, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "attempt1 event1");
  check(record(&d, RPM_EBS_ORDER_KIND_USB_RETURN, 1u), "attempt1 event2");
  check(RpmEbsOrderDiagValidate(&d) != 0u, "partial attempt is structurally valid");
  check(RpmEbsOrderDiagObservedMask(&d, 1u) != 0x7fu, "partial attempt incomplete");
  check(RpmEbsOrderDiagBeginAttempt(&d, 2u) != 0u, "attempt 2");
  check(record(&d, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u), "attempt2 npa enter");
  check(record(&d, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u), "attempt2 npa return");
  check(record(&d, RPM_EBS_ORDER_KIND_GLINK_ENTER, 1u), "attempt2 glink enter");
  check(record(&d, RPM_EBS_ORDER_KIND_GLINK_RETURN, 1u), "attempt2 glink return");
  check(record(&d, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "attempt2 usb enter");
  check(record(&d, RPM_EBS_ORDER_KIND_USB_RETURN, 1u), "attempt2 usb return");
  check(record(&d, RPM_EBS_ORDER_KIND_EBS_SUCCESS, 0u), "attempt2 ebs success");
  check(RpmEbsOrderDiagValidate(&d) != 0u, "two attempts valid");
  check(d.AttemptMask == 0x3u && d.CompleteMask == 0x2u, "two attempt masks");
  check((d.Sequence[1][RPM_EBS_ORDER_KIND_EBS_SUCCESS] &
         RPM_EBS_ORDER_DIAG_SEQUENCE_MASK) == 9u, "global sequence across retry");

  {
    RPM_EBS_ORDER_DIAGNOSTICS x = standardOrder(false);
    check(!record(&x, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "duplicate rejected");
    check((x.Flags & RPM_EBS_ORDER_DIAG_FLAG_DUPLICATE) != 0u, "duplicate flag");
    check(RpmEbsOrderDiagValidate(&x) == 0u, "duplicate invalidates");
  }
  {
    RPM_EBS_ORDER_DIAGNOSTICS x{};
    RpmEbsOrderDiagInitState(&x);
    x.NextSequence = RPM_EBS_ORDER_DIAG_MAX_SEQUENCE + 1u;
    check(RpmEbsOrderDiagBeginAttempt(&x, 1u) != 0u, "overflow begin");
    check(!record(&x, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "overflow rejected");
    check((x.Flags & RPM_EBS_ORDER_DIAG_FLAG_OVERFLOW) != 0u, "overflow flag");
    check(RpmEbsOrderDiagValidate(&x) == 0u, "overflow invalid");
  }
  {
    RPM_EBS_ORDER_DIAGNOSTICS x{};
    RpmEbsOrderDiagInitState(&x);
    check(RpmEbsOrderDiagBeginAttempt(&x, 1u) != 0u, "wrong order begin1");
    check(RpmEbsOrderDiagBeginAttempt(&x, 3u) == 0u, "out-of-order attempt rejected");
    check((x.Flags & RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER) != 0u,
          "attempt order flag");
  }
  {
    RPM_EBS_ORDER_DIAGNOSTICS x{};
    RpmEbsOrderDiagInitState(&x);
    check(RpmEbsOrderDiagBeginAttempt(&x, 1u) != 0u, "depth begin");
    check(!record(&x, RPM_EBS_ORDER_KIND_USB_ENTER,
                  RPM_EBS_ORDER_DIAG_MAX_DEPTH + 1u), "excess depth rejected");
    check((x.Flags & RPM_EBS_ORDER_DIAG_FLAG_NESTING_OVERFLOW) != 0u,
          "depth overflow flag");
  }
}

struct EbsFixture {
  RPM_EBS_HEADER header{};
  RPM_EBS_ASSESSMENT assessment{};
  RPM_EBS_STATUS status{};
  RPM_EBS_EVENT events[8]{};

  EbsFixture(uint64_t nonce, uint32_t attempts = 1u, uint32_t success = 1u)
  {
    header.State = 2u;
    header.BootNonce = nonce;
    header.EventCount = 4u;
    header.NextSequence = 5u;
    header.AttemptsUsed = attempts;
    header.LastSuccessAttempt = success;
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
    assessment.NpaMessageIdNext = 3u;
    assessment.NpaAfterCounts[3] = 50u;
    assessment.Blockers = 0x00700000u;
    status.BootNonce = nonce;
    status.ProtocolStage = RPM_EBS_STAGE_SEALED;
    status.ProtocolFailure = RPM_EBS_FAIL_NONE;
    status.ProtocolFinalFailure = RPM_EBS_FAIL_NONE;
    status.CallbackMask = 0x0fu;
    for (uint32_t i = 0u; i < 4u; ++i) {
      events[i].Sequence = i + 1u;
      events[i].Attempt = success;
      events[i].Stage = RPM_EBS_STAGE_NPA_BEFORE + i;
      events[i].Flags = RPM_EBS_EVENT_FLAG_PRESENT |
                        RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK;
      events[i].CountFirst[3] = 50u;
      events[i].FailureReason = RPM_EBS_FAILURE_NONE;
      events[i].Tick = 100u + i;
      events[i].WaiterFirst = 0u;
      events[i].MessageIdFirst = 3u;
    }
  }
};

static RPM_TRACE_BUNDLE makeBundle(const EbsFixture &ebs,
                                   const RPM_EBS_ORDER_DIAGNOSTICS *order)
{
  RPM_TRACE_BUNDLE b{};
  RpmTraceBundleInit(&b, 0x0245a1f1u, 0x12345678u);
  RPM_TRACE_EBS_SOURCE src{};
  src.Present = 1u;
  src.HeaderValid = 1u;
  src.AssessmentValid = 1u;
  src.StatusDecoded = 1u;
  src.EventAvailable = 4u;
  src.OrderDiagnosticsPresent = order != nullptr ? 1u : 0u;
  src.Header = &ebs.header;
  src.Assessment = &ebs.assessment;
  src.Status = &ebs.status;
  src.Events = ebs.events;
  src.OrderDiagnostics = order;
  RpmTraceBundleImportEbs(&b, &src);
  RpmTraceBundleFinalize(&b);
  return b;
}

static void testBundleExtensionIndependence()
{
  static_assert(sizeof(RPM_EBS_ORDER_DIAGNOSTICS) == 144u,
                "R2.100 full order diagnostic size");
  static_assert(sizeof(RPM_TRACE_ORDER_DIAGNOSTICS) == 60u,
                "R2.100 trace order diagnostic size");
  static_assert(sizeof(RPM_TRACE_BUNDLE) == 1560u,
                "R2.100 bundle remains 1560 bytes");
  static_assert(offsetof(RPM_TRACE_BUNDLE, Trailer) == 1496u,
                "R2.100 bundle trailer offset unchanged");
  EbsFixture ebs(0xa491d394a83fe25dULL);
  RPM_EBS_ORDER_DIAGNOSTICS order = standardOrder(false);
  RPM_TRACE_BUNDLE b = makeBundle(ebs, &order);
  check(RpmTraceBundleBasicValid(
      reinterpret_cast<const uint8_t *>(&b), sizeof(b)) != 0,
      "bundle with order extension remains structurally valid");
  check(RpmTraceBundleOrderExtensionPresent(&b) != 0u,
        "order extension present");
  check(RpmTraceBundleOrderDiagnosticsValid(&b) != 0u,
        "order extension valid");
  check(b.Trailer.Order.ObservedMask == 0x7fu, "compact observed mask");
  check(b.Trailer.Order.Sequence[RPM_EBS_ORDER_KIND_USB_ENTER] == 1u,
        "compact sequence preserved");

  RPM_TRACE_BUNDLE legacy = makeBundle(ebs, nullptr);
  check(RpmTraceBundleOrderExtensionPresent(&legacy) == 0u,
        "legacy bundle has no order extension");
  check(RpmTraceBundleOrderDiagnosticsValid(&legacy) == 0u,
        "legacy bundle order is unusable");

  RPM_TRACE_BUNDLE corrupt = b;
  corrupt.Trailer.Order.Sequence[RPM_EBS_ORDER_KIND_USB_ENTER] = 0u;
  corrupt.Trailer.Order.ObservedMask = 0x7fu;
  corrupt.Trailer.Crc32 = RpmTraceBundleCrc32(
      reinterpret_cast<const uint8_t *>(&corrupt), RPM_TRACE_BUNDLE_CRC_OFFSET);
  check(RpmTraceBundleBasicValid(
      reinterpret_cast<const uint8_t *>(&corrupt), sizeof(corrupt)) != 0,
      "malformed optional order extension keeps base encoding valid");
  check(RpmTraceBundleOrderDiagnosticsValid(&corrupt) == 0u,
        "malformed optional order extension is not usable");

  EbsFixture retry(0xa491d394a83fe25dULL, 2u, 2u);
  RPM_EBS_ORDER_DIAGNOSTICS retryOrder = standardOrder(false, 2u);
  RPM_TRACE_BUNDLE rb = makeBundle(retry, &retryOrder);
  check(RpmTraceBundleOrderDiagnosticsValid(&rb) != 0u,
        "retry order selects successful attempt");
  check(rb.Trailer.Order.Attempt == 2u, "retry attempt preserved");
  check(rb.Trailer.Order.NextSequence == 10u, "retry next sequence preserved");

  RPM_EBS_ORDER_DIAGNOSTICS nestedPrior{};
  RpmEbsOrderDiagInitState(&nestedPrior);
  check(RpmEbsOrderDiagBeginAttempt(&nestedPrior, 1u) != 0u, "nested prior begin");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u), "nested prior npa enter");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_USB_ENTER, 2u), "nested prior usb enter");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_USB_RETURN, 2u), "nested prior usb return");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u), "nested prior npa return");
  check(RpmEbsOrderDiagBeginAttempt(&nestedPrior, 2u) != 0u, "nested retry begin");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_USB_ENTER, 1u), "nested retry usb enter");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_USB_RETURN, 1u), "nested retry usb return");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_NPA_ENTER, 1u), "nested retry npa enter");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_NPA_RETURN, 1u), "nested retry npa return");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_GLINK_ENTER, 1u), "nested retry glink enter");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_GLINK_RETURN, 1u), "nested retry glink return");
  check(record(&nestedPrior, RPM_EBS_ORDER_KIND_EBS_SUCCESS, 0u), "nested retry ebs success");
  check(RpmEbsOrderDiagValidate(&nestedPrior) != 0u, "nested prior attempt + clean retry valid");
  RPM_TRACE_BUNDLE nrb = makeBundle(retry, &nestedPrior);
  check(RpmTraceBundleOrderDiagnosticsValid(&nrb) != 0u,
        "compact flags may retain historical nested event while selected attempt is clean");
}

int main()
{
  testFullOrderStateAndNesting();
  testRetryAndErrors();
  testBundleExtensionIndependence();
  if (failures != 0) {
    std::fprintf(stderr, "R2.100 order diagnostic host test failed: %d\n", failures);
    return 1;
  }
  std::puts("PASS: R2.100 unified EBS callback order diagnostic host core");
  return 0;
}
