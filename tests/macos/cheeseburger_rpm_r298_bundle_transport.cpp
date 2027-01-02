// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.98 host-only tests for cached, bounded UXNL1 type-5 retransmission.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "CheeseburgerUsbRpmBundle.h"

static int failures = 0;
static void check(bool ok, const char *name) {
  if (!ok) { std::fprintf(stderr, "FAIL: %s\n", name); ++failures; }
}

static RPM_TRACE_BUNDLE makeValidTransportFixture(uint32_t salt = 0u) {
  RPM_TRACE_BUNDLE b{};
  b.Header.Magic = RPM_TRACE_BUNDLE_MAGIC;
  b.Header.Version = RPM_TRACE_BUNDLE_VERSION;
  b.Header.HeaderSize = RPM_TRACE_BUNDLE_HEADER_SIZE;
  b.Header.TotalSize = RPM_TRACE_BUNDLE_SIZE;
  b.Header.Flags = RPM_TRACE_BUNDLE_FLAG_NO_FW_ACTIONS;
  b.Header.BootId = 0x12345678u;
  b.Header.SampleTimer = salt;
  b.Ebs.EventCount = 0u;
  b.Ebs.EventStored = 0u;
  b.Trailer.Crc32 = RpmTraceBundleCrc32(
      reinterpret_cast<const uint8_t *>(&b), RPM_TRACE_BUNDLE_CRC_OFFSET);
  return b;
}

static void testOfferStatesAndImmutability() {
  CheeseburgerUsbRpmBundleCore core{};
  CheeseburgerUsbRpmBundleReset(&core);
  RPM_TRACE_BUNDLE bundle = makeValidTransportFixture();
  check(CheeseburgerUsbRpmBundleOffer(&core, 0u, &bundle, sizeof(bundle)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED, "absent offer rejected");
  CheeseburgerUsbRpmBundleDiag d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.Failure == CHEESEBURGER_RPM_BUNDLE_FAIL_NOT_PRESENT &&
        d.Offers == 1u && d.Accepts == 0u && d.Rejects == 1u,
        "rejected offer has explicit code");
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED, "valid offer accepted");
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING, "identical offer is idempotent");
  RPM_TRACE_BUNDLE other = makeValidTransportFixture(1u);
  check(CheeseburgerUsbRpmBundleOffer(&core, 1u, &other, sizeof(other)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED,
        "different payload cannot replace immutable cache");
  d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.Accepted == 1u && d.Failure == CHEESEBURGER_RPM_BUNDLE_FAIL_CONFLICT,
        "conflicting offer reported without mutation");
  check(std::memcmp(core.payload, &bundle, sizeof(bundle)) == 0,
        "original accepted bytes remain unchanged");
}

static void testEncodeFailureDoesNotConsumeInitial() {
  CheeseburgerUsbRpmBundleCore core{};
  CheeseburgerUsbRpmBundleReset(&core);
  RPM_TRACE_BUNDLE bundle = makeValidTransportFixture();
  (void)CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle));
  const uint8_t *payload = nullptr;
  size_t length = 0u;
  uint32_t retry = 0u;
  check(CheeseburgerUsbRpmBundleSelect(&core, 10u, &payload, &length,
                                       &retry) == 1 && retry == 0u,
        "first selection is initial send");
  CheeseburgerUsbRpmBundleRecordFailure(
      &core, CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE);
  CheeseburgerUsbRpmBundleDiag d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.Submitted == 0u && d.EncodeFail == 1u &&
        d.Failure == CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE,
        "encode failure recorded before commit");
  check(CheeseburgerUsbRpmBundleSelect(&core, 11u, &payload, &length,
                                       &retry) == 1 && retry == 0u,
        "failed encode leaves initial send pending");
  check(CheeseburgerUsbRpmBundleCommit(&core, 1u, 11u, 0u) == 1,
        "commit succeeds only after caller encoding");
  d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.Submitted == 1u && d.LastSequence == 1u && d.Retries == 0u,
        "submission counters and sequence recorded");
}

static void testBoundedRetriesAndSessionGate() {
  CheeseburgerUsbRpmBundleCore core{};
  CheeseburgerUsbRpmBundleReset(&core);
  RPM_TRACE_BUNDLE bundle = makeValidTransportFixture();
  (void)CheeseburgerUsbRpmBundleOffer(&core, 1u, &bundle, sizeof(bundle));
  const uint8_t *payload = nullptr;
  size_t length = 0u;
  uint32_t retry = 0u;
  uint64_t t = 10000000ULL;
  check(CheeseburgerUsbRpmBundleSelect(&core, t, &payload, &length, &retry) == 1 &&
        retry == 0u && CheeseburgerUsbRpmBundleCommit(&core, 1u, t, 0u) == 1,
        "initial send submitted before session");
  check(CheeseburgerUsbRpmBundleSelect(&core, 900000000ULL, &payload, &length,
                                       &retry) == 0,
        "DTR/session confirmation absent means no retry");
  CheeseburgerUsbRpmBundleOnSessionLost(&core);
  check(CheeseburgerUsbRpmBundleSelect(&core, 900000000ULL, &payload, &length,
                                       &retry) == 0,
        "session loss alone never schedules retry");
  CheeseburgerUsbRpmBundleOnTransferComplete(&core, t, 0u, 0u, 7u);
  CheeseburgerUsbRpmBundleDiag d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.TxFail == 1u && d.SessionReady == 0u,
        "failed/short transfer is not completion or session proof");
  CheeseburgerUsbRpmBundleOnTransferComplete(&core, 15000000ULL, 1u, 0u, 7u);
  d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.TxComplete == 1u && d.SessionReady == 0u,
        "TX completion is recorded but is not treated as host receipt");
  CheeseburgerUsbRpmBundleOnNormalStatusComplete(&core, 20000000ULL, 7u);
  d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.SessionReady == 1u, "normal same-session HB confirms session");
  check(CheeseburgerUsbRpmBundleSelect(&core, 20999999ULL, &payload, &length,
                                       &retry) == 0,
        "first retry waits for delay");
  check(CheeseburgerUsbRpmBundleSelect(&core, 21000000ULL, &payload, &length,
                                       &retry) == 1 && retry == 1u,
        "first retry becomes due after 1 s");
  check(CheeseburgerUsbRpmBundleCommit(&core, 2u, 21000000ULL, 1u) == 1,
        "first retry commits new sequence");
  CheeseburgerUsbRpmBundleOnTransferComplete(&core, 21100000ULL, 0u, 0u, 7u);
  check(CheeseburgerUsbRpmBundleSelect(&core, 30000000ULL, &payload, &length,
                                       &retry) == 0,
        "short transfer leaves no parallel retry while in-flight");
  CheeseburgerUsbRpmBundleOnTransferComplete(&core, 21100000ULL, 1u, 1u, 7u);
  check(CheeseburgerUsbRpmBundleSelect(&core, 25099999ULL, &payload, &length,
                                       &retry) == 0,
        "next retry waits full inter-retry interval");
  check(CheeseburgerUsbRpmBundleSelect(&core, 25100000ULL, &payload, &length,
                                       &retry) == 1 && retry == 1u,
        "second retry due after 4 s");

  const uint64_t due[] = {25100000ULL, 35100000ULL, 50100000ULL};
  uint32_t seq = 3u;
  for (unsigned i = 0u; i < 3u; ++i) {
    check(CheeseburgerUsbRpmBundleSelect(&core, due[i], &payload, &length,
                                         &retry) == 1 && retry == 1u,
          "bounded retry selected at scheduled time");
    check(CheeseburgerUsbRpmBundleCommit(&core, seq++, due[i], 1u) == 1,
          "bounded retry commits");
    CheeseburgerUsbRpmBundleOnTransferComplete(&core, due[i],
                                               1u, 1u, 7u);
  }
  d = CheeseburgerUsbRpmBundleSnapshot(&core);
  check(d.Submitted == CHEESEBURGER_RPM_BUNDLE_MAX_SENDS,
        "hard submission cap reached");
  check(d.Retries == CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES,
        "hard retry cap reached");
  check(CheeseburgerUsbRpmBundleSelect(&core, 900000000ULL, &payload, &length,
                                       &retry) == 0,
        "no retry is possible after hard cap");

  /* Normal frames remain unlimited; at most five bundle frames were taken. */
  uint32_t normal_frames = 0u;
  for (uint64_t tick = 0u; tick < 1000u; ++tick) {
    if (CheeseburgerUsbRpmBundleSelect(&core, tick * 1000u, &payload, &length,
                                       &retry) == 1) {
      std::fprintf(stderr, "unexpected bundle after cap\n");
      ++failures;
    } else {
      ++normal_frames;
    }
  }
  check(normal_frames == 1000u, "normal frame path is not starved after cap");
}

int main() {
  testOfferStatesAndImmutability();
  testEncodeFailureDoesNotConsumeInitial();
  testBoundedRetriesAndSessionGate();
  if (failures != 0) {
    std::fprintf(stderr, "R2.98 transport test failed: %d\n", failures);
    return 1;
  }
  std::puts("PASS: R2.98 cached bounded RPM bundle transport");
  return 0;
}