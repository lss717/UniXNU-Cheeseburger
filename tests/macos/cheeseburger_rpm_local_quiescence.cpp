// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.122 host-side CLQ1 codec and bracketed read-only C-window tests.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "CheeseburgerRpmLocalQuiescenceCore.h"
#include "RpmHandoffEvidence.h"

using namespace cheeseburger_rpm_local_quiescence;

namespace {

constexpr uint64_t kNonce = 0x4df5836c9681e819ULL;
constexpr uint64_t kBootId = 0x0123456789abcdefULL;
constexpr uint64_t kPreTick = 0x123456789ULL;
constexpr uint64_t kCTick = 0x222222222ULL;

enum class PrefixMode {
  NoProvider,
  Observed,
  Truncated,
  ReadFailed,
};

struct FakeDesc {
  uint32_t tx_read = 0u;
  uint32_t tx_write = 0u;
  uint32_t rx_read = 0u;
  uint32_t rx_write = 0u;
  uint32_t reads = 0u;
  uint32_t descCalls = 0u;
  bool change_rx_write_on_second = false;
  bool change_tx_write_on_second = false;
  uint32_t second_rx_write = 8u;
  uint32_t second_tx_write = 8u;
};

struct FakeC {
  uint32_t toc1[64] = {};
  uint32_t toc2[64] = {};
  uint32_t toc_calls = 0u;
  uint32_t desc_calls = 0u;
  uint32_t local_calls = 0u;
  uint32_t local_value = 0u;
  bool differ_toc2 = false;
  uint32_t events[64] = {};
  uint32_t event_count = 0u;
  FakeDesc desc;
};

struct FakePrefix {
  PrefixMode mode = PrefixMode::NoProvider;
  const RPM_EBS_U8 *bytes = nullptr;
  uint32_t bytes_count = 0u;
  uint32_t calls = 0u;
  PrefixReadRequest request = {};
};

static void addEvent(FakeC &f, uint32_t code)
{
  assert(f.event_count < (sizeof(f.events) / sizeof(f.events[0])));
  f.events[f.event_count++] = code;
}

static int32_t eventPosition(const FakeC &f, uint32_t code)
{
  for (uint32_t i = 0u; i < f.event_count; ++i) {
    if (f.events[i] == code) return static_cast<int32_t>(i);
  }
  return -1;
}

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

static RPM_HANDOFF_EVIDENCE_VIEW makeHandoff(
    RPM_EBS_U8 raw[RPM_HANDOFF_EVIDENCE_SIZE])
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
  addEvent(f, 10u + f.toc_calls);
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
  addEvent(f, 30u + f.desc.descCalls);
  FakeDesc value = f.desc;
  if (f.desc.descCalls >= 2u && f.desc.change_rx_write_on_second) {
    value.rx_write = f.desc.second_rx_write;
  }
  if (f.desc.descCalls >= 2u && f.desc.change_tx_write_on_second) {
    value.tx_write = f.desc.second_tx_write;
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

static PrefixObservation readPrefix(FakeC &f, FakePrefix &p,
                                    const PrefixReadRequest &request)
{
  ++p.calls;
  p.request = request;
  addEvent(f, 50u);
  PrefixObservation out = {};
  switch (p.mode) {
  case PrefixMode::NoProvider:
    return out;
  case PrefixMode::Observed:
    out.Attempted = true;
    out.Observed = true;
    out.Bytes = p.bytes;
    out.BytesCount = p.bytes_count;
    return out;
  case PrefixMode::Truncated:
    out.Attempted = true;
    out.Truncated = true;
    out.Bytes = p.bytes;
    out.BytesCount = p.bytes_count;
    return out;
  case PrefixMode::ReadFailed:
    out.Attempted = true;
    out.ReadFailed = true;
    return out;
  }
  return out;
}

static bool runCapture(Record &record, FakeC &f, FakePrefix &p)
{
  CWindowInput input = {};
  input.BootNonce = kNonce;
  input.Attempt = 1u;
  input.Tick = kCTick;
  auto readOps = [&]() -> uint32_t {
    ++f.local_calls;
    addEvent(f, 40u);
    return f.local_value;
  };
  auto toc = [&]() -> TocObservation { return readToc(f); };
  auto desc = [&](const cb_smem::RpmLayout &layout,
                  uint32_t localOps) -> DescObservation {
    return readDesc(f, layout, localOps);
  };
  auto prefix = [&](const PrefixReadRequest &request) -> PrefixObservation {
    return readPrefix(f, p, request);
  };
  return CaptureC(record, input, readOps, toc, desc, prefix);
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

static Record emitDerivedZeroRecord()
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  FakePrefix p = {};
  p.mode = PrefixMode::Observed; /* callback must not be called for zero queue */
  const RPM_EBS_U8 unused[1] = {0u};
  p.bytes = unused;
  p.bytes_count = 0u;
  assert(runCapture(record, f, p));
  assert(p.calls == 0u);
  return record;
}

static Record emitNormalRequestRecord()
{
  static const RPM_EBS_U8 request[16] = {
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u,
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = request;
  p.bytes_count = sizeof(request);
  assert(runCapture(record, f, p));
  return record;
}

static Record emitAckRecord()
{
  static const RPM_EBS_U8 ack[16] = {
      0x01u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u,
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = ack;
  p.bytes_count = sizeof(ack);
  assert(!runCapture(record, f, p));
  return record;
}

static void emitHex(const Record &record)
{
  static const char digits[] = "0123456789abcdef";
  char text[kRecordSize * 2u + 1u];
  for (uint32_t i = 0u; i < kRecordSize; ++i) {
    text[i * 2u] = digits[(record.Bytes[i] >> 4u) & 0x0fu];
    text[i * 2u + 1u] = digits[record.Bytes[i] & 0x0fu];
  }
  text[kRecordSize * 2u] = 0;
  std::puts(text);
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

static void testDerivedZeroIsNotPrefixObserved(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  const RPM_EBS_U8 sentinel = 0x5au;
  p.bytes = &sentinel;
  p.bytes_count = 0u;
  assert(runCapture(record, f, p));
  assert(f.toc_calls == 2u);
  assert(f.desc_calls == 2u);
  assert(f.desc.descCalls == 2u);
  assert(f.desc.reads == 16u);
  assert(f.local_calls == 6u);
  assert(p.calls == 0u);
  assert(eventPosition(f, 31u) >= 0);
  assert(eventPosition(f, 31u) < eventPosition(f, 32u));
  assert(eventPosition(f, 50u) == -1);

  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.Flags & kFlagCComplete) != 0u);
  assert((view.CFlags & kCFlagRxDerivedZero) != 0u);
  assert((view.CFlags & kCFlagPrefixObserved) == 0u);
  assert((view.CFlags & kCFlagPrefixComplete) == 0u);
  assert((view.CFlags & kCFlagPrefixNoAck) == 0u);
  assert(view.PrefixLength == 0u);
  assert((view.SourceMask & kSourceRxPrefix) == 0u);
}

static void testWrappedNormalRequestAndCallbackOrder(void)
{
  static const RPM_EBS_U8 request[16] = {
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u,
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = request;
  p.bytes_count = sizeof(request);
  assert(runCapture(record, f, p));
  assert(p.calls == 1u);
  assert(p.request.RingOffset == 0x6f0u);
  assert(p.request.RingLength == 0x6f8u);
  assert(p.request.QueueBytes == 16u);
  assert(p.request.FirstSegmentBytes == 8u);
  assert(p.request.FirstSegmentWords == 2u);
  assert(p.request.SecondSegmentBytes == 8u);
  assert(p.request.SecondSegmentWords == 2u);
  assert(p.request.Wraps);
  assert(eventPosition(f, 31u) < eventPosition(f, 50u));
  assert(eventPosition(f, 50u) < eventPosition(f, 32u));

  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.Flags & kFlagCComplete) != 0u);
  assert((view.CFlags & kCFlagRxDerivedZero) == 0u);
  assert((view.CFlags & kCFlagPrefixObserved) != 0u);
  assert((view.CFlags & kCFlagPrefixComplete) != 0u);
  assert((view.CFlags & kCFlagPrefixNoAck) != 0u);
  assert((view.CFlags & kCFlagPeerVersionRequest) != 0u);
  assert(view.PrefixLength == 16u);
  assert(std::memcmp(view.Prefix, request, 16u) == 0);
  assert((view.SourceMask & kSourceRxPrefix) != 0u);
}

static void testStaleAckMissingProviderAndFailureModes(void)
{
  static const RPM_EBS_U8 ack[16] = {
      0x01u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u,
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = ack;
  p.bytes_count = sizeof(ack);
  assert(!runCapture(record, f, p));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.CFlags & kCFlagPrequeuedAck) != 0u);
  assert(view.Failure == kFailPrequeuedAck);
  assert((view.Flags & kFlagCComplete) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  p = {};
  p.mode = PrefixMode::NoProvider;
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixUnavailable);
  assert((view.CFlags & kCFlagPrefixObserved) == 0u);
  assert((view.CFlags & kCFlagRxDerivedZero) == 0u);
  assert(view.PrefixLength == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  p = {};
  p.mode = PrefixMode::Truncated;
  p.bytes = ack;
  p.bytes_count = 8u;
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixTruncated);
  assert((view.Flags & kFlagCComplete) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 8u;
  p = {};
  p.mode = PrefixMode::ReadFailed;
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixReadFailed);
  assert((view.Flags & kFlagCComplete) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0u;
  f.desc.rx_write = 0x108u; /* 264 bytes > 256-byte prefix capacity */
  p = {};
  p.mode = PrefixMode::NoProvider;
  assert(!runCapture(record, f, p));
  assert(p.calls == 0u);
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixCapacity);
  assert((view.CFlags & kCFlagRxOverflow) != 0u);
  assert((view.Flags & kFlagCComplete) == 0u);
}

static void testMidWindowChangeAndMalformedPrefix(void)
{
  static const RPM_EBS_U8 oneRequest[8] = {
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 0u; /* first sample: 8 bytes */
  f.desc.change_rx_write_on_second = true;
  f.desc.second_rx_write = 8u; /* second sample: 16 bytes */
  FakePrefix p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = oneRequest;
  p.bytes_count = sizeof(oneRequest);
  assert(!runCapture(record, f, p));
  assert(p.calls == 1u);
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.CFlags & kCFlagPeerMoved) != 0u);
  assert(view.Failure == kFailPeerMoved);
  assert((view.Flags & kFlagCComplete) == 0u);
  assert((view.CFlags & kCFlagPrefixComplete) == 0u);

  static const RPM_EBS_U8 malformed[8] = {
      0x00u, 0x02u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 0u;
  p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = malformed;
  p.bytes_count = sizeof(malformed);
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.CFlags & kCFlagPrefixMalformed) != 0u);
  assert(view.Failure == kFailPrefixMalformed);
}

static void testTwoReadInstabilityAndPeerApRules(void)
{
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  std::memcpy(f.toc2, f.toc1, sizeof(f.toc1));
  f.differ_toc2 = true;
  f.toc2[2] ^= 1u;
  FakePrefix p = {};
  assert(!runCapture(record, f, p));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailTocChanged);
  assert((view.CFlags & kCFlagTocStable) == 0u);
  assert((view.Flags & kFlagCComplete) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.change_rx_write_on_second = true;
  f.desc.second_rx_write = 8u;
  p = {};
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert((view.CFlags & kCFlagPeerMoved) != 0u);
  assert(view.Failure == kFailPeerMoved);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.change_tx_write_on_second = true;
  f.desc.second_tx_write = 8u;
  p = {};
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailApChanged);
  assert((view.CFlags & kCFlagApStable) == 0u);
}

static void testLocalOpsAndNullObservedPrefixFailClosed(void)
{
  static const RPM_EBS_U8 request[8] = {
      0x00u, 0x00u, 0x01u, 0x00u, 0u, 0u, 0u, 0u};
  Record record = makeRecord();
  FakeC f = {};
  makeToc(f.toc1);
  f.local_value = 1u;
  FakePrefix p = {};
  assert(!runCapture(record, f, p));
  View view = {};
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailLocalOps);
  assert((view.CFlags & kCFlagLocalOpsZero) == 0u);

  record = makeRecord();
  f = {};
  makeToc(f.toc1);
  f.desc.rx_read = 0x6f0u;
  f.desc.rx_write = 0u;
  p = {};
  p.mode = PrefixMode::Observed;
  p.bytes = nullptr;
  p.bytes_count = sizeof(request);
  assert(!runCapture(record, f, p));
  assert(Parse(record.Bytes, kRecordSize, view));
  assert(view.Failure == kFailPrefixLength);
  assert((view.Flags & kFlagCComplete) == 0u);
}

} // namespace

int main(int argc, char **argv)
{
  if (argc == 2) {
    if (std::strcmp(argv[1], "--emit-derived-zero") == 0) {
      const Record record = emitDerivedZeroRecord();
      emitHex(record);
      return 0;
    }
    if (std::strcmp(argv[1], "--emit-normal-request") == 0) {
      const Record record = emitNormalRequestRecord();
      emitHex(record);
      return 0;
    }
    if (std::strcmp(argv[1], "--emit-ack") == 0) {
      const Record record = emitAckRecord();
      emitHex(record);
      return 0;
    }
    return 2;
  }

  testHandoffAndCodec();
  testDerivedZeroIsNotPrefixObserved();
  testWrappedNormalRequestAndCallbackOrder();
  testStaleAckMissingProviderAndFailureModes();
  testMidWindowChangeAndMalformedPrefix();
  testTwoReadInstabilityAndPeerApRules();
  testLocalOpsAndNullObservedPrefixFailClosed();
  std::puts("R2.122 CLQ1 host core passed");
  return 0;
}
