// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.121 host-side CLQ1 codec and two-read C-window planner test.
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>

#include "CheeseburgerRpmLocalQuiescenceCore.h"
#include "RpmHandoffEvidence.h"

using namespace cheeseburger_rpm_local_quiescence;

namespace {

constexpr uint64_t kNonce = 0x4df5836c9681e819ULL;
constexpr uint64_t kBootId = 0x0123456789abcdefULL;
constexpr uint64_t kPreTick = 0x123456789ULL;
constexpr uint64_t kCTick = 0x222222222ULL;

struct FakeDesc {
  uint32_t tx_read = 0u;
  uint32_t tx_write = 0u;
  uint32_t rx_read = 0u;
  uint32_t rx_write = 0u;
  uint32_t reads = 0u;
  uint32_t descCalls = 0u;
  bool change_rx_write_on_second = false;
  bool change_tx_write_on_second = false;
};

struct FakeC {
  uint32_t toc1[64] = {};
  uint32_t toc2[64] = {};
  uint32_t toc_calls = 0u;
  uint32_t desc_calls = 0u;
  uint32_t local_calls = 0u;
  uint32_t local_value = 0u;
  bool differ_toc2 = false;
  FakeDesc desc;
};

static uint32_t readFake32(void *context, uint32_t offset)
{
  FakeDesc *f = static_cast<FakeDesc *>(context);
  ++f->reads;
  if (offset == 0x200u) return f->tx_read;
  if (offset == 0x204u) return f->tx_write;
  if (offset == 0x900u) return f->rx_read;
  if (offset == 0x904u) return f->rx_write;
  assert(false);
  return 0xffffffffu;
}

static void makeToc(uint32_t words[64])
{
  std::memset(words, 0, 64u * sizeof(uint32_t));
  words[0] = 0x67727430u;
  words[1] = 2u;
  words[2] = 0x61703272u;
  words[3] = 0x200u;
  words[4] = 0x6f8u;
  words[5] = 0x72326170u;
  words[6] = 0x900u;
  words[7] = 0x6f8u;
}

static void fillDigest(RPM_EBS_U8 out[32], RPM_EBS_U8 base)
{
  for (uint32_t i = 0u; i < 32u; ++i) out[i] = (RPM_EBS_U8)(base + i);
}

static RPM_HANDOFF_EVIDENCE_VIEW makeHandoff(RPM_EBS_U8 raw[RPM_HANDOFF_EVIDENCE_SIZE])
{
  RPM_EBS_U8 pin[32] = RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256;
  RPM_EBS_U8 instance[32];
  RPM_EBS_U8 interfaceDigest[32];
  fillDigest(instance, 0x20u);
  fillDigest(interfaceDigest, 0x60u);
  RpmHandoffEvidenceInit(raw, kNonce, kPreTick, 3u, 2u);
  RpmHandoffEvidenceSetEnumeration(
      raw, 3u, 1u, RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES |
      RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE |
      RPM_HANDOFF_EV_FLAG_MULTI_HANDLE_SAME_IFACE);
  RpmHandoffEvidenceSetGlinkIdentity(
      raw, RPM_HANDOFF_EV_GLINK_IMAGE_SIZE, pin, instance, interfaceDigest);
  RpmHandoffEvidenceFinalizePreEbs(
      raw, RPM_HANDOFF_EV_FLAG_PRE_EBS_READY |
      RPM_HANDOFF_EV_FLAG_TOC_UNAVAILABLE |
      RPM_HANDOFF_EV_FLAG_LOCAL_QUEUE_UNOBSERVED);
  RpmHandoffEvidenceBeginAttempt(raw, 1u);
  RpmHandoffEvidenceFinalizePostEbs(raw, 1u, 0u);
  RPM_HANDOFF_EVIDENCE_VIEW view = {};
  assert(RpmHandoffEvidenceParse(raw, RPM_HANDOFF_EVIDENCE_SIZE, &view) == 1);
  return view;
}

static TocObservation readToc(FakeC &f)
{
  ++f.toc_calls;
  TocObservation out = {};
  out.Rc = 0u;
  out.Layout = {0x200u, 0x6f8u, 0x900u, 0x6f8u};
  if (f.toc_calls == 1u) {
    std::memcpy(out.Words, f.toc1, sizeof(out.Words));
  } else {
    std::memcpy(out.Words, (f.differ_toc2 ? f.toc2 : f.toc1),
                sizeof(out.Words));
  }
  return out;
}

static DescObservation readDesc(FakeC &f, const cb_smem::RpmLayout &layout,
                                uint32_t localOps)
{
  ++f.desc_calls;
  ++f.desc.descCalls;
  FakeDesc value = f.desc;
  if (f.desc.descCalls >= 2u && f.desc.change_rx_write_on_second) {
    value.rx_write = 8u;
  }
  if (f.desc.descCalls >= 2u && f.desc.change_tx_write_on_second) {
    value.tx_write = 8u;
  }
  cheeseburger_rpm_ap_desc_diag::ReadOps ops = {&value, &readFake32};
  DescObservation out = {};
  out.Sample = cheeseburger_rpm_ap_desc_diag::readSample(
      ops, layout, localOps);
  out.MapOk = out.Sample.reads == 8u;
  f.desc.reads = value.reads;
  if (f.desc.descCalls >= 2u && f.desc.change_rx_write_on_second) {
    f.desc.rx_write = value.rx_write;
  }
  if (f.desc.descCalls >= 2u && f.desc.change_tx_write_on_second) {
    f.desc.tx_write = value.tx_write;
  }
  return out;
}

static bool runCapture(Record &record, FakeC &f, bool prefixObserved,
                       bool prefixTruncated, const RPM_EBS_U8 *prefix,
                       uint32_t prefixBytes)
{
  CWindowInput input = {};
  input.BootNonce = kNonce;
  input.Attempt = 1u;
  input.Tick = kCTick;
  input.PrefixObserved = prefixObserved;
  input.PrefixTruncated = prefixTruncated;
  input.Prefix = prefix;
  input.PrefixBytes = prefixBytes;
  auto readOps = [&]() -> uint32_t {
    ++f.local_calls;
    return f.local_value;
  };
  auto toc = [&]() -> TocObservation { return readToc(f); };
  auto desc = [&](const cb_smem::RpmLayout &layout,
                  uint32_t localOps) -> DescObservation {
    return readDesc(f, layout, localOps);
  };
  return CaptureC(record, input, readOps, toc, desc);
}

static Record makeRecord()
{
  RPM_EBS_U8 raw[RPM_HANDOFF_EVIDENCE_SIZE] = {};
  const RPM_HANDOFF_EVIDENCE_VIEW view = makeHandoff(raw);
  Record record = {};
  Init(record, kBootId, kNonce, 1u);
  assert(ApplyHandoffEvidence(record, view));
  Seal(record);
  return record;
}

static void testHandoffAndCodec(void)
{
  Record record = makeRecord();
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Magic == kMagic && view.TotalSize == kRecordSize);
  assert(view.BootNonce == kNonce && view.Attempt == 1u);
  assert((view.AFlags & kAFlagRhe1Valid) != 0u);
  assert((view.AFlags & kAFlagFixedPin) != 0u);
  assert((view.AFlags & kAFlagGlinkInstance) != 0u);
  assert((view.AFlags & kAFlagGlinkInterface) != 0u);
  assert((view.BFlags & kBFlagEbsSuccess) != 0u);
  assert((view.AFlags & kAFlagNpaInstance) == 0u);
  assert((view.AFlags & kAFlagUsbImage) == 0u);
  assert((view.Flags & kFlagA) != 0u);
  assert((view.Flags & kFlagBCopyOnly) != 0u);
  assert((view.Flags & kFlagCComplete) == 0u);

  Record bad = record;
  bad.Bytes[kOffTocSha] ^= 1u;
  View badView = {};
  assert(!Parse(bad.Bytes, kRecordSize, badView));
  assert(badView.StoredCrc32 != badView.ActualCrc32);
  assert(!Parse(record.Bytes, kRecordSize - 1u, badView));
}

static void testTwoIndependentTocReadsAndCompleteC(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.toc2[0] = 0x67727430u;
  f.toc2[1] = 2u;
  f.toc2[2] = 0x61703272u;
  f.toc2[3] = 0x200u;
  f.toc2[4] = 0x6f8u;
  f.toc2[5] = 0x72326170u;
  f.toc2[6] = 0x900u;
  f.toc2[7] = 0x6f8u;
  const RPM_EBS_U8 empty = 0u;
  assert(runCapture(record, f, true, false, &empty, 0u));
  assert(f.toc_calls == 2u);
  assert(f.desc_calls == 2u);
  assert(f.desc.descCalls == 2u);
  assert(f.desc.reads == 16u);
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.Flags & kFlagCComplete) != 0u);
  assert((view.CFlags & kCFlagToc1Ok) != 0u);
  assert((view.CFlags & kCFlagToc2Ok) != 0u);
  assert((view.CFlags & kCFlagTocStable) != 0u);
  assert((view.CFlags & kCFlagLocalOpsZero) != 0u);
  assert((view.CFlags & kCFlagPrefixComplete) != 0u);
  assert(view.TocSha[0] == view.TocSecondSha[0]);
}

static void testTwoReadInstabilityAndPeerApRules(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.differ_toc2 = true;
  f.toc2[2] ^= 1u; /* same valid shape, different AP entry */
  const RPM_EBS_U8 empty = 0u;
  assert(!runCapture(record, f, true, false, &empty, 0u));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailTocChanged);
  assert((view.CFlags & kCFlagTocStable) == 0u);
  assert((view.Flags & kFlagCComplete) == 0u);
}

static void testWrapLocalOpsAndPrefixRules(void)
{
  /* Empty TX with wrap and one queued normal remote VERSION request. */
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.desc.tx_read = 0x6f0u;
  f.desc.tx_write = 0x6f0u;
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 0u; /* (0 - 0x6f0) mod 0x6f8 = 8 bytes */
  const RPM_EBS_U8 request[8] = {0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  assert(runCapture(record, f, true, false, request, sizeof(request)));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.Flags & kFlagCComplete) != 0u);
  assert((view.CFlags & kCFlagTxEmpty) != 0u);
  assert((view.CFlags & kCFlagPeerVersionRequest) != 0u);
  assert((view.CFlags & kCFlagPrefixNoAck) != 0u);
  assert((view.CFlags & kCFlagRxEmpty) == 0u);

  /* A pre-queued ACK is stale even when frame syntax is valid. */
  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  const RPM_EBS_U8 ack[8] = {0x01u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  assert(!runCapture(record, f, true, false, ack, sizeof(ack)));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrequeuedAck);
  assert((view.CFlags & kCFlagPrequeuedAck) != 0u);
  assert((view.Flags & kFlagCComplete) == 0u);

  /* Missing prefix is unknown, not an observed empty prefix. */
  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  assert(!runCapture(record, f, false, false, nullptr, 0u));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixUnavailable);
  assert((view.CFlags & kCFlagPrefixObserved) == 0u);
  assert((view.Flags & kFlagCComplete) == 0u);
}

static void testPeerAndApChangeAreDistinct(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.desc.change_rx_write_on_second = true;
  const RPM_EBS_U8 empty = 0u;
  assert(!runCapture(record, f, true, false, &empty, 0u));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.CFlags & kCFlagPeerMoved) != 0u);
  assert(view.Failure == kFailPeerMoved);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.desc.change_tx_write_on_second = true;
  assert(!runCapture(record, f, true, false, &empty, 0u));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailApChanged);
  assert((view.CFlags & kCFlagApStable) == 0u);
}

static void testLocalOpsAndBadPrefixAreFailClosed(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.local_value = 1u;
  const RPM_EBS_U8 empty = 0u;
  assert(!runCapture(record, f, true, false, &empty, 0u));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailLocalOps);
  assert((view.CFlags & kCFlagLocalOpsZero) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  const RPM_EBS_U8 malformed[8] = {0x00u, 0x02u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  assert(!runCapture(record, f, true, false, malformed, sizeof(malformed)));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixMalformed);
  assert((view.CFlags & kCFlagPrefixMalformed) != 0u);
}

} // namespace

int main()
{
  testHandoffAndCodec();
  testTwoIndependentTocReadsAndCompleteC();
  testTwoReadInstabilityAndPeerApRules();
  testWrapLocalOpsAndPrefixRules();
  testPeerAndApChangeAreDistinct();
  testLocalOpsAndBadPrefixAreFailClosed();
  std::puts("R2.121 CLQ1 host core passed");
  return 0;
}
