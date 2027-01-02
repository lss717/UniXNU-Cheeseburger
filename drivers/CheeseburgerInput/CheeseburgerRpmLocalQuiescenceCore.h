// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.121 independent local-quiescence evidence core (CLQ1).
//
// This is not the sagit 64-byte USB FirmwareStop or 40-byte RPMTransportCold
// ABI, and it is not a REBS event slot.  The pure codec and sampling planner
// below perform no platform I/O: callers supply read callbacks whose exact
// invocation order is controlled by CaptureC().  It never writes an RPM FIFO,
// claims producer-stop proof, or authorizes VERSION/OPEN/R3.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "CheeseburgerRpmApDescDiag.h"
#include "CheeseburgerRpmTocDiag.h"
#include "RpmHandoffEvidence.h"
#include "RpmSha256.h"

namespace cheeseburger_rpm_local_quiescence {

constexpr uint32_t kMagic = 0x31514C43u;       /* "CLQ1" little-endian */
constexpr uint16_t kVersion = 1u;
constexpr uint16_t kHeaderSize = 0x60u;
constexpr uint32_t kRecordSize = 640u;
constexpr uint32_t kCrcOffset = 0x278u;
constexpr uint32_t kPrefixOffset = 0x178u;
constexpr uint32_t kPrefixCapacity = 256u;
constexpr uint32_t kGlinkImageSize = 0x0000C000u;

constexpr uint32_t kTxOffset = 0x200u;
constexpr uint32_t kTxLength = 0x6F8u;
constexpr uint32_t kRxOffset = 0x900u;
constexpr uint32_t kRxLength = 0x6F8u;

/* Top-level observation flags.  No bit claims excluding all other writers. */
constexpr uint32_t kFlagA = 1u << 0;
constexpr uint32_t kFlagBCopyOnly = 1u << 1;
constexpr uint32_t kFlagCRecorded = 1u << 2;
constexpr uint32_t kFlagCComplete = 1u << 3;
constexpr uint32_t kFlagSealed = 1u << 4;

/* A flags: only facts actually derived from the saved RHE1 record. */
constexpr uint32_t kAFlagRhe1Valid = 1u << 0;
constexpr uint32_t kAFlagNonce = 1u << 1;
constexpr uint32_t kAFlagAttempt = 1u << 2;
constexpr uint32_t kAFlagFixedPin = 1u << 3;
constexpr uint32_t kAFlagProtocolHandles = 1u << 4;
constexpr uint32_t kAFlagUniqueInterface = 1u << 5;
constexpr uint32_t kAFlagGlinkInstance = 1u << 6;
constexpr uint32_t kAFlagGlinkInterface = 1u << 7;
constexpr uint32_t kAFlagNpaInstance = 1u << 8;
constexpr uint32_t kAFlagUsbImage = 1u << 9;
constexpr uint32_t kAFlagPreEbsTick = 1u << 10;

/* B flags: post-EBS success is separate from producer-stop or peer proof. */
constexpr uint32_t kBFlagRhe1PostEbs = 1u << 0;
constexpr uint32_t kBFlagEbsSuccess = 1u << 1;
constexpr uint32_t kBFlagCopyOnly = 1u << 2;
constexpr uint32_t kBFlagAttemptMatch = 1u << 3;
constexpr uint32_t kBFlagPostTick = 1u << 4;

/* C flags: the two TOC reads and two AP descriptor samples are independent. */
constexpr uint32_t kCFlagToc1Ok = 1u << 0;
constexpr uint32_t kCFlagToc2Ok = 1u << 1;
constexpr uint32_t kCFlagTocStructural = 1u << 2;
constexpr uint32_t kCFlagTocStable = 1u << 3;
constexpr uint32_t kCFlagDesc1Ok = 1u << 4;
constexpr uint32_t kCFlagDesc2Ok = 1u << 5;
constexpr uint32_t kCFlagApStable = 1u << 6;
constexpr uint32_t kCFlagLocalOpsZero = 1u << 7;
constexpr uint32_t kCFlagTxEmpty = 1u << 8;
constexpr uint32_t kCFlagPeerMoved = 1u << 9;
constexpr uint32_t kCFlagRxEmpty = 1u << 10;
constexpr uint32_t kCFlagPrefixObserved = 1u << 11;
constexpr uint32_t kCFlagPrefixComplete = 1u << 12;
constexpr uint32_t kCFlagPrefixNoAck = 1u << 13;
constexpr uint32_t kCFlagPeerVersionRequest = 1u << 14;
constexpr uint32_t kCFlagPrequeuedAck = 1u << 15;
constexpr uint32_t kCFlagPrefixMalformed = 1u << 16;
constexpr uint32_t kCFlagRxOverflow = 1u << 17;

/* Source mask describes where a field came from, never caller permission. */
constexpr uint32_t kSourceRhe1A = 1u << 0;
constexpr uint32_t kSourceRhe1B = 1u << 1;
constexpr uint32_t kSourceTocFirst = 1u << 2;
constexpr uint32_t kSourceTocSecond = 1u << 3;
constexpr uint32_t kSourceDescFirst = 1u << 4;
constexpr uint32_t kSourceDescSecond = 1u << 5;
constexpr uint32_t kSourceRxPrefix = 1u << 6;
constexpr uint32_t kSourceBootId = 1u << 7;

enum Failure : uint32_t {
  kFailNone = 0u,
  kFailRhe1Invalid = 1u,
  kFailRhe1EbsNotSuccess = 2u,
  kFailFixedPinMismatch = 3u,
  kFailBindingMismatch = 4u,
  kFailTocRead1 = 5u,
  kFailTocRead2 = 6u,
  kFailTocInvalid = 7u,
  kFailTocLayout = 8u,
  kFailTocChanged = 9u,
  kFailDescInvalid = 10u,
  kFailLocalOps = 11u,
  kFailApChanged = 12u,
  kFailTxPending = 13u,
  kFailPrefixUnavailable = 14u,
  kFailPrefixTruncated = 15u,
  kFailPrefixLength = 16u,
  kFailPrefixCapacity = 17u,
  kFailPrefixMalformed = 18u,
  kFailPrequeuedAck = 19u,
  kFailPeerMoved = 20u,
};

/* Wire offsets, shared verbatim with the R2.120 host schema. */
constexpr uint32_t kOffMagic = 0x000u;
constexpr uint32_t kOffVersion = 0x004u;
constexpr uint32_t kOffHeaderSize = 0x006u;
constexpr uint32_t kOffTotalSize = 0x008u;
constexpr uint32_t kOffFlags = 0x00Cu;
constexpr uint32_t kOffFailure = 0x010u;
constexpr uint32_t kOffSourceMask = 0x014u;
constexpr uint32_t kOffBootNonce = 0x018u;
constexpr uint32_t kOffBootId = 0x020u;
constexpr uint32_t kOffAttempt = 0x028u;
constexpr uint32_t kOffEbsStatus = 0x02Cu;
constexpr uint32_t kOffATick = 0x030u;
constexpr uint32_t kOffBTick = 0x038u;
constexpr uint32_t kOffCTick = 0x040u;
constexpr uint32_t kOffProtocolHandles = 0x048u;
constexpr uint32_t kOffUniqueInterfaces = 0x04Au;
constexpr uint32_t kOffGlinkImageSize = 0x04Cu;
constexpr uint32_t kOffAFlags = 0x050u;
constexpr uint32_t kOffBFlags = 0x054u;
constexpr uint32_t kOffCFlags = 0x058u;
constexpr uint32_t kOffReserved0 = 0x05Cu;
constexpr uint32_t kOffGlinkInstanceSha = 0x060u;
constexpr uint32_t kOffGlinkInterfaceSha = 0x080u;
constexpr uint32_t kOffNpaInstanceSha = 0x0A0u;
constexpr uint32_t kOffUsbImageSha = 0x0C0u;
constexpr uint32_t kOffTocSha = 0x0E0u;
constexpr uint32_t kOffTocSecondSha = 0x100u;
constexpr uint32_t kOffTxOffset = 0x120u;
constexpr uint32_t kOffTxLength = 0x124u;
constexpr uint32_t kOffRxOffset = 0x128u;
constexpr uint32_t kOffRxLength = 0x12Cu;
constexpr uint32_t kOffTxReadFirst = 0x130u;
constexpr uint32_t kOffTxWriteFirst = 0x134u;
constexpr uint32_t kOffRxReadFirst = 0x138u;
constexpr uint32_t kOffRxWriteFirst = 0x13Cu;
constexpr uint32_t kOffTxReadSecond = 0x140u;
constexpr uint32_t kOffTxWriteSecond = 0x144u;
constexpr uint32_t kOffRxReadSecond = 0x148u;
constexpr uint32_t kOffRxWriteSecond = 0x14Cu;
constexpr uint32_t kOffLocalWriteOps = 0x150u;
constexpr uint32_t kOffPrefixLength = 0x154u;
constexpr uint32_t kOffPrefixSha = 0x158u;
constexpr uint32_t kOffPrefix = 0x178u;
constexpr uint32_t kOffReservedTail = 0x27Cu;

struct Record {
  RPM_EBS_U8 Bytes[kRecordSize];
};

struct View {
  uint32_t Magic;
  uint16_t Version;
  uint16_t HeaderSize;
  uint32_t TotalSize;
  uint32_t Flags;
  uint32_t Failure;
  uint32_t SourceMask;
  uint64_t BootNonce;
  uint64_t BootId;
  uint32_t Attempt;
  uint32_t EbsStatus;
  uint64_t ATick;
  uint64_t BTick;
  uint64_t CTick;
  uint16_t ProtocolHandles;
  uint16_t UniqueInterfaces;
  uint32_t GlinkImageSize;
  uint32_t AFlags;
  uint32_t BFlags;
  uint32_t CFlags;
  uint32_t Reserved0;
  RPM_EBS_U8 GlinkInstanceSha[32];
  RPM_EBS_U8 GlinkInterfaceSha[32];
  RPM_EBS_U8 NpaInstanceSha[32];
  RPM_EBS_U8 UsbImageSha[32];
  RPM_EBS_U8 TocSha[32];
  RPM_EBS_U8 TocSecondSha[32];
  uint32_t TxOffset;
  uint32_t TxLength;
  uint32_t RxOffset;
  uint32_t RxLength;
  uint32_t TxReadFirst;
  uint32_t TxWriteFirst;
  uint32_t RxReadFirst;
  uint32_t RxWriteFirst;
  uint32_t TxReadSecond;
  uint32_t TxWriteSecond;
  uint32_t RxReadSecond;
  uint32_t RxWriteSecond;
  uint32_t LocalWriteOps;
  uint32_t PrefixLength;
  RPM_EBS_U8 PrefixSha[32];
  RPM_EBS_U8 Prefix[kPrefixCapacity];
  uint32_t StoredCrc32;
  uint32_t ActualCrc32;
  uint32_t ReservedTail;
};

static inline uint32_t Load32(const RPM_EBS_U8 *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint16_t Load16(const RPM_EBS_U8 *p)
{
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint64_t Load64(const RPM_EBS_U8 *p)
{
  return (uint64_t)Load32(p) | ((uint64_t)Load32(p + 4u) << 32);
}

static inline void Store32(RPM_EBS_U8 *p, uint32_t v)
{
  p[0] = (RPM_EBS_U8)v; p[1] = (RPM_EBS_U8)(v >> 8);
  p[2] = (RPM_EBS_U8)(v >> 16); p[3] = (RPM_EBS_U8)(v >> 24);
}

static inline void Store64(RPM_EBS_U8 *p, uint64_t v)
{
  Store32(p, (uint32_t)v); Store32(p + 4u, (uint32_t)(v >> 32));
}

static inline void Zero(void *data, uint32_t bytes)
{
  RPM_EBS_U8 *p = static_cast<RPM_EBS_U8 *>(data);
  while (bytes-- != 0u) *p++ = 0u;
}

static inline bool AllZero(const RPM_EBS_U8 *data, uint32_t bytes)
{
  for (uint32_t i = 0u; i < bytes; ++i) if (data[i] != 0u) return false;
  return true;
}

static inline void SetFailureOnce(Record &R, Failure failure)
{
  if ((failure != kFailNone) && (Load32(R.Bytes + kOffFailure) == kFailNone)) {
    Store32(R.Bytes + kOffFailure, (uint32_t)failure);
  }
}

static inline uint32_t Crc32(const RPM_EBS_U8 *data, uint32_t bytes)
{
  return RpmEbsCrc32(data, bytes);
}

static inline void Seal(Record &R)
{
  Store32(R.Bytes + kOffFlags,
          Load32(R.Bytes + kOffFlags) | kFlagSealed);
  Store32(R.Bytes + kOffReservedTail, 0u);
  Store32(R.Bytes + kOffReserved0, 0u);
  Store32(R.Bytes + kCrcOffset, Crc32(R.Bytes, kCrcOffset));
}

static inline void Init(Record &R, uint64_t bootId, uint64_t bootNonce,
                        uint32_t attempt)
{
  Zero(R.Bytes, kRecordSize);
  Store32(R.Bytes + kOffMagic, kMagic);
  Store32(R.Bytes + kOffVersion,
          (uint32_t)kVersion | ((uint32_t)kHeaderSize << 16));
  Store32(R.Bytes + kOffTotalSize, kRecordSize);
  Store64(R.Bytes + kOffBootId, bootId);
  Store64(R.Bytes + kOffBootNonce, bootNonce);
  Store32(R.Bytes + kOffAttempt, attempt);
  if (bootId != 0u) Store32(R.Bytes + kOffSourceMask, kSourceBootId);
}

static inline void StoreDigest(RPM_EBS_U8 *dst, const RPM_EBS_U8 src[32])
{
  memcpy(dst, src, 32u);
}

static inline bool DigestValid(const RPM_EBS_U8 digest[32])
{
  return !AllZero(digest, 32u);
}

struct TocObservation {
  uint32_t Words[64];
  cb_smem::RpmLayout Layout;
  uint32_t Rc;
};

struct DescObservation {
  cheeseburger_rpm_ap_desc_diag::Sample Sample;
  bool MapOk;
};

static inline void TocDigest(const TocObservation &obs,
                             RPM_EBS_U8 digest[32])
{
  uint32_t count = obs.Words[1];
  uint32_t words = 2u + 3u * count;
  RPM_SHA256_CONTEXT context;
  RpmSha256Init(&context);
  for (uint32_t i = 0u; i < words; ++i) {
    RPM_EBS_U8 le[4];
    Store32(le, obs.Words[i]);
    RpmSha256Update(&context, le, 4u);
  }
  RpmSha256Final(&context, digest);
}

struct CWindowInput {
  uint64_t BootNonce;
  uint32_t Attempt;
  uint64_t Tick;
  bool PrefixObserved;
  bool PrefixTruncated;
  const RPM_EBS_U8 *Prefix;
  uint32_t PrefixBytes;
};

static inline uint32_t RingPending(uint32_t write, uint32_t read, uint32_t size)
{
  return (write >= read) ? (write - read) : (size - read + write);
}

/* Apply the already-reviewed 256-byte RHE1 A/B record.  RHE1 proves a pre-EBS
   identity observation and the DarwinBoot post-EBS preallocated copy; it does
   not fill NPA/USB identity, a local queue fence, RX prefix, producer stop,
   remote cleanup, or global exclusivity. */
static inline bool ApplyHandoffEvidence(
    Record &R, const RPM_HANDOFF_EVIDENCE_VIEW &V)
{
  const RPM_EBS_U8 expectedPin[32] = RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256;
  if ((V.Magic != RPM_HANDOFF_EVIDENCE_MAGIC) ||
      (V.Version != RPM_HANDOFF_EVIDENCE_VERSION) ||
      (V.HeaderSize != RPM_HANDOFF_EVIDENCE_HEADER_SIZE) ||
      (V.TotalSize != RPM_HANDOFF_EVIDENCE_SIZE) ||
      (V.StoredCrc32 != V.ActualCrc32)) {
    SetFailureOnce(R, kFailRhe1Invalid);
    return false;
  }
  if ((V.BootNonce == 0u) || (V.Attempt == 0u) ||
      (V.BootNonce != Load64(R.Bytes + kOffBootNonce)) ||
      (V.Attempt != Load32(R.Bytes + kOffAttempt))) {
    SetFailureOnce(R, kFailBindingMismatch);
    return false;
  }

  uint32_t aFlags = kAFlagRhe1Valid | kAFlagNonce | kAFlagAttempt;
  if ((V.Flags & RPM_HANDOFF_EV_FLAG_IMAGE_PIN_VALID) != 0u &&
      (memcmp(V.ImagePinSha256, expectedPin, 32u) == 0)) {
    aFlags |= kAFlagFixedPin;
  } else {
    SetFailureOnce(R, kFailFixedPinMismatch);
  }
  if (((V.Flags & RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES) != 0u) &&
      (V.ProtocolHandleCount > 0u) && (V.ProtocolHandleCount <= 0xffffu)) {
    aFlags |= kAFlagProtocolHandles;
  }
  if (((V.Flags & RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE) != 0u) &&
      (V.UniqueInterfaceCount == 1u)) {
    aFlags |= kAFlagUniqueInterface;
  }
  if (((V.Flags & RPM_HANDOFF_EV_FLAG_INSTANCE_DIGEST_VALID) != 0u) &&
      DigestValid(V.InstanceSha256)) {
    aFlags |= kAFlagGlinkInstance;
    StoreDigest(R.Bytes + kOffGlinkInstanceSha, V.InstanceSha256);
  }
  if (((V.Flags & RPM_HANDOFF_EV_FLAG_INTERFACE_DIGEST_VALID) != 0u) &&
      DigestValid(V.InterfaceSha256)) {
    aFlags |= kAFlagGlinkInterface;
    StoreDigest(R.Bytes + kOffGlinkInterfaceSha, V.InterfaceSha256);
  }
  if (V.PreEbsTick != 0u) {
    Store64(R.Bytes + kOffATick, V.PreEbsTick);
    aFlags |= kAFlagPreEbsTick;
  }
  if (V.ProtocolHandleCount <= 0xffffu) {
    Store32(R.Bytes + kOffProtocolHandles,
            (V.ProtocolHandleCount & 0xffffu) |
            ((V.UniqueInterfaceCount & 0xffffu) << 16));
  }
  Store32(R.Bytes + kOffGlinkImageSize, V.GlinkImageSize);
  Store32(R.Bytes + kOffAFlags, aFlags);

  const bool postEbs = (V.EbsReturnStatus == 0u) &&
      (V.Attempt == V.EbsAttemptsUsed) &&
      (V.PostEbsSampled == 1u) &&
      (V.PostEbsMarker == RPM_HANDOFF_EV_POST_EBS_MARKER) &&
      (V.Stage == RPM_HANDOFF_EVIDENCE_STAGE_POST_EBS_SUCCESS) &&
      ((V.Flags & RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN) != 0u) &&
      ((V.Flags & RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS) != 0u) &&
      ((V.SourceMask & RPM_HANDOFF_EV_SOURCE_POST_EBS_LOCAL) != 0u);
  if (!postEbs) {
    SetFailureOnce(R, kFailRhe1EbsNotSuccess);
  } else {
    Store32(R.Bytes + kOffEbsStatus, V.EbsReturnStatus);
    Store32(R.Bytes + kOffBFlags,
            kBFlagRhe1PostEbs | kBFlagEbsSuccess |
            kBFlagCopyOnly | kBFlagAttemptMatch);
    Store32(R.Bytes + kOffFlags,
            Load32(R.Bytes + kOffFlags) | kFlagA | kFlagBCopyOnly);
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) |
            kSourceRhe1A | kSourceRhe1B);
  }
  return Load32(R.Bytes + kOffFailure) == kFailNone;
}

/* Run one controlled C window.  The core itself calls readToc twice and
   readDesc twice in this fixed order:
       local_ops -> toc[0] -> local_ops -> desc(toc0)
       -> local_ops -> toc[1] -> local_ops -> desc(toc1) -> local_ops
   A caller cannot supply a cached layout as a substitute for the second TOC
   observation.  No callback may write an RPM FIFO. */
template <typename ReadLocalOps, typename ReadToc, typename ReadDesc>
static inline bool CaptureC(
    Record &R,
    const CWindowInput &In,
    ReadLocalOps readLocalOps,
    ReadToc readToc,
    ReadDesc readDesc)
{
  uint32_t topFlags = Load32(R.Bytes + kOffFlags);
  topFlags &= ~kFlagCComplete;
  topFlags |= kFlagCRecorded;
  Store32(R.Bytes + kOffFlags, topFlags);
  Store32(R.Bytes + kOffSourceMask,
          Load32(R.Bytes + kOffSourceMask) &
          ~(kSourceTocFirst | kSourceTocSecond |
            kSourceDescFirst | kSourceDescSecond | kSourceRxPrefix));
  Zero(R.Bytes + kOffCTick, 8u);
  Zero(R.Bytes + kOffCFlags, 4u);
  Zero(R.Bytes + kOffReserved0, 4u);
  Zero(R.Bytes + kOffTocSha, kOffReservedTail - kOffTocSha);
  if ((In.BootNonce == 0u) || (In.Attempt == 0u) ||
      (In.BootNonce != Load64(R.Bytes + kOffBootNonce)) ||
      (In.Attempt != Load32(R.Bytes + kOffAttempt))) {
    SetFailureOnce(R, kFailBindingMismatch);
    Seal(R);
    return false;
  }

  uint32_t cFlags = 0u;
  uint32_t localBefore = readLocalOps();
  TocObservation toc1 = readToc();
  uint32_t localAfterToc1 = readLocalOps();
  DescObservation desc1 = readDesc(toc1.Layout, localAfterToc1);
  uint32_t localBeforeToc2 = readLocalOps();
  TocObservation toc2 = readToc();
  uint32_t localAfterToc2 = readLocalOps();
  DescObservation desc2 = readDesc(toc2.Layout, localAfterToc2);
  uint32_t localAfter = readLocalOps();

  const bool localOpsZero = (localBefore == 0u) && (localAfterToc1 == 0u) &&
      (localBeforeToc2 == 0u) && (localAfterToc2 == 0u) && (localAfter == 0u);
  Store32(R.Bytes + kOffLocalWriteOps, localAfter);
  if (localOpsZero) cFlags |= kCFlagLocalOpsZero;
  else SetFailureOnce(R, kFailLocalOps);

  const auto toc1Analysis = cheeseburger_rpm_toc_diag::analyze(toc1.Words);
  const auto toc2Analysis = cheeseburger_rpm_toc_diag::analyze(toc2.Words);
  const bool toc1Ok = (toc1.Rc == 0u) && cb_smem::rpmPvt1(toc1.Layout) &&
                      toc1Analysis.structural_ok;
  const bool toc2Ok = (toc2.Rc == 0u) && cb_smem::rpmPvt1(toc2.Layout) &&
                      toc2Analysis.structural_ok;
  if (toc1Ok) {
    cFlags |= kCFlagToc1Ok;
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) | kSourceTocFirst);
  } else {
    SetFailureOnce(R, kFailTocRead1);
  }
  if (toc2Ok) {
    cFlags |= kCFlagToc2Ok;
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) | kSourceTocSecond);
  } else {
    SetFailureOnce(R, kFailTocRead2);
  }
  if (toc1Ok || toc2Ok) cFlags |= kCFlagTocStructural;
  if (toc1Ok) {
    RPM_EBS_U8 digest[32];
    TocDigest(toc1, digest);
    StoreDigest(R.Bytes + kOffTocSha, digest);
  }
  if (toc2Ok) {
    RPM_EBS_U8 digest[32];
    TocDigest(toc2, digest);
    StoreDigest(R.Bytes + kOffTocSecondSha, digest);
  }
  const bool tocStable = toc1Ok && toc2Ok &&
      (memcmp(toc1.Words, toc2.Words, sizeof(toc1.Words)) == 0) &&
      (memcmp(&toc1.Layout, &toc2.Layout, sizeof(toc1.Layout)) == 0);
  if (tocStable) {
    cFlags |= kCFlagTocStable;
  } else if (toc1Ok && toc2Ok) {
    SetFailureOnce(R, kFailTocChanged);
  }
  if (toc1Ok) {
    Store32(R.Bytes + kOffTxOffset, toc1.Layout.tx);
    Store32(R.Bytes + kOffTxLength, toc1.Layout.txBytes);
    Store32(R.Bytes + kOffRxOffset, toc1.Layout.rx);
    Store32(R.Bytes + kOffRxLength, toc1.Layout.rxBytes);
  } else if (toc2Ok) {
    Store32(R.Bytes + kOffTxOffset, toc2.Layout.tx);
    Store32(R.Bytes + kOffTxLength, toc2.Layout.txBytes);
    Store32(R.Bytes + kOffRxOffset, toc2.Layout.rx);
    Store32(R.Bytes + kOffRxLength, toc2.Layout.rxBytes);
  }

  const bool desc1Ok = desc1.MapOk && desc1.Sample.valid &&
      (desc1.Sample.reads == 8u) && (desc1.Sample.local_ops == localAfterToc1);
  const bool desc2Ok = desc2.MapOk && desc2.Sample.valid &&
      (desc2.Sample.reads == 8u) && (desc2.Sample.local_ops == localAfterToc2);
  if (desc1Ok) {
    cFlags |= kCFlagDesc1Ok;
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) | kSourceDescFirst);
  }
  if (desc2Ok) {
    cFlags |= kCFlagDesc2Ok;
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) | kSourceDescSecond);
  }
  if (!desc1Ok || !desc2Ok) SetFailureOnce(R, kFailDescInvalid);

  bool apOwnedChanged = false;
  bool peerChanged = false;
  uint32_t rxQueuedFirst = 0u;
  uint32_t rxQueuedSecond = 0u;
  if (desc1Ok) {
    Store32(R.Bytes + kOffTxReadFirst, desc1.Sample.tx_read);
    Store32(R.Bytes + kOffTxWriteFirst, desc1.Sample.tx_write);
    Store32(R.Bytes + kOffRxReadFirst, desc1.Sample.rx_read);
    Store32(R.Bytes + kOffRxWriteFirst, desc1.Sample.rx_write);
  }
  if (desc2Ok) {
    Store32(R.Bytes + kOffTxReadSecond, desc2.Sample.tx_read);
    Store32(R.Bytes + kOffTxWriteSecond, desc2.Sample.tx_write);
    Store32(R.Bytes + kOffRxReadSecond, desc2.Sample.rx_read);
    Store32(R.Bytes + kOffRxWriteSecond, desc2.Sample.rx_write);
  }
  if (desc1Ok && desc2Ok) {
    const auto delta = cheeseburger_rpm_ap_desc_diag::compareSamples(
        desc1.Sample, desc2.Sample);
    apOwnedChanged = delta.ap_owned_changed;
    peerChanged = delta.peer_owned_changed;
    if (apOwnedChanged) SetFailureOnce(R, kFailApChanged);
    if (peerChanged) {
      cFlags |= kCFlagPeerMoved;
      SetFailureOnce(R, kFailPeerMoved);
    }
    if (!apOwnedChanged && !peerChanged && localOpsZero) {
      cFlags |= kCFlagApStable;
    }
    rxQueuedFirst = RingPending(desc1.Sample.rx_write,
                                desc1.Sample.rx_read,
                                toc1Ok ? toc1.Layout.rxBytes : toc2.Layout.rxBytes);
    rxQueuedSecond = RingPending(desc2.Sample.rx_write,
                                 desc2.Sample.rx_read,
                                 toc1Ok ? toc1.Layout.rxBytes : toc2.Layout.rxBytes);
    const uint32_t txPending = RingPending(desc1.Sample.tx_write,
                                           desc1.Sample.tx_read,
                                           toc1Ok ? toc1.Layout.txBytes : toc2.Layout.txBytes);
    if (txPending == 0u) cFlags |= kCFlagTxEmpty;
    else SetFailureOnce(R, kFailTxPending);
    if (rxQueuedFirst == 0u && rxQueuedSecond == 0u) cFlags |= kCFlagRxEmpty;
    if (rxQueuedFirst > kPrefixCapacity || rxQueuedSecond > kPrefixCapacity) {
      cFlags |= kCFlagRxOverflow;
      SetFailureOnce(R, kFailPrefixCapacity);
    }
    if (rxQueuedFirst != rxQueuedSecond) {
      cFlags |= kCFlagPeerMoved;
      peerChanged = true;
      SetFailureOnce(R, kFailPeerMoved);
    }
  }

  bool prefixComplete = false;
  if (!In.PrefixObserved) {
    SetFailureOnce(R, kFailPrefixUnavailable);
  } else {
    cFlags |= kCFlagPrefixObserved;
    Store32(R.Bytes + kOffSourceMask,
            Load32(R.Bytes + kOffSourceMask) | kSourceRxPrefix);
    if (In.PrefixTruncated) {
      SetFailureOnce(R, kFailPrefixTruncated);
    } else if ((In.PrefixBytes > kPrefixCapacity) ||
               ((In.PrefixBytes & 7u) != 0u) ||
               ((In.PrefixBytes != 0u) && (In.Prefix == nullptr))) {
      SetFailureOnce(R, kFailPrefixLength);
    } else {
      Store32(R.Bytes + kOffPrefixLength, In.PrefixBytes);
      if (In.PrefixBytes != 0u) memcpy(R.Bytes + kOffPrefix, In.Prefix,
                                       In.PrefixBytes);
      RPM_EBS_U8 digest[32];
      RpmSha256(In.Prefix, In.PrefixBytes, digest);
      StoreDigest(R.Bytes + kOffPrefixSha, digest);
      bool malformed = false;
      bool prequeuedAck = false;
      bool versionRequest = false;
      for (uint32_t i = 0u; i < In.PrefixBytes; i += 8u) {
        const uint32_t word0 = Load32(In.Prefix + i);
        const uint32_t word1 = Load32(In.Prefix + i + 4u);
        const uint32_t command = word0 & 0xffffu;
        const uint32_t version = word0 >> 16u;
        if ((version != 1u) || (command == 1u && word1 != 0u) ||
            (command > 1u)) {
          malformed = true;
        } else if (command == 0u) {
          versionRequest = true;
        } else if (command == 1u) {
          prequeuedAck = true;
        }
      }
      if (malformed) {
        cFlags |= kCFlagPrefixMalformed;
        SetFailureOnce(R, kFailPrefixMalformed);
      }
      if (prequeuedAck) {
        cFlags |= kCFlagPrequeuedAck;
        SetFailureOnce(R, kFailPrequeuedAck);
      }
      if (versionRequest) cFlags |= kCFlagPeerVersionRequest;
      const bool peerAtomic = desc1Ok && desc2Ok && !peerChanged &&
          (rxQueuedFirst == rxQueuedSecond);
      const bool prefixMatch = peerAtomic &&
          (In.PrefixBytes == rxQueuedFirst);
      if (!prefixMatch) {
        SetFailureOnce(R, kFailPrefixLength);
      } else if (!malformed && !prequeuedAck) {
        cFlags |= kCFlagPrefixComplete | kCFlagPrefixNoAck;
        prefixComplete = true;
      }
    }
  }

  const bool cComplete = toc1Ok && toc2Ok && tocStable && desc1Ok &&
      desc2Ok && !apOwnedChanged && !peerChanged && localOpsZero &&
      (cFlags & kCFlagTxEmpty) != 0u && prefixComplete;
  if (cComplete) topFlags |= kFlagCComplete;
  Store64(R.Bytes + kOffCTick, In.Tick);
  Store32(R.Bytes + kOffCFlags, cFlags);
  Store32(R.Bytes + kOffFlags, topFlags);
  Seal(R);
  return cComplete;
}

static inline bool Parse(const RPM_EBS_U8 *Raw, uint32_t Size, View &V)
{
  Zero(&V, sizeof(V));
  if ((Raw == nullptr) || (Size != kRecordSize)) return false;
  V.Magic = Load32(Raw + kOffMagic);
  V.Version = Load16(Raw + kOffVersion);
  V.HeaderSize = Load16(Raw + kOffHeaderSize);
  V.TotalSize = Load32(Raw + kOffTotalSize);
  V.Flags = Load32(Raw + kOffFlags);
  V.Failure = Load32(Raw + kOffFailure);
  V.SourceMask = Load32(Raw + kOffSourceMask);
  V.BootNonce = Load64(Raw + kOffBootNonce);
  V.BootId = Load64(Raw + kOffBootId);
  V.Attempt = Load32(Raw + kOffAttempt);
  V.EbsStatus = Load32(Raw + kOffEbsStatus);
  V.ATick = Load64(Raw + kOffATick);
  V.BTick = Load64(Raw + kOffBTick);
  V.CTick = Load64(Raw + kOffCTick);
  V.ProtocolHandles = Load16(Raw + kOffProtocolHandles);
  V.UniqueInterfaces = Load16(Raw + kOffUniqueInterfaces);
  V.GlinkImageSize = Load32(Raw + kOffGlinkImageSize);
  V.AFlags = Load32(Raw + kOffAFlags);
  V.BFlags = Load32(Raw + kOffBFlags);
  V.CFlags = Load32(Raw + kOffCFlags);
  V.Reserved0 = Load32(Raw + kOffReserved0);
  memcpy(V.GlinkInstanceSha, Raw + kOffGlinkInstanceSha, 32u);
  memcpy(V.GlinkInterfaceSha, Raw + kOffGlinkInterfaceSha, 32u);
  memcpy(V.NpaInstanceSha, Raw + kOffNpaInstanceSha, 32u);
  memcpy(V.UsbImageSha, Raw + kOffUsbImageSha, 32u);
  memcpy(V.TocSha, Raw + kOffTocSha, 32u);
  memcpy(V.TocSecondSha, Raw + kOffTocSecondSha, 32u);
  V.TxOffset = Load32(Raw + kOffTxOffset);
  V.TxLength = Load32(Raw + kOffTxLength);
  V.RxOffset = Load32(Raw + kOffRxOffset);
  V.RxLength = Load32(Raw + kOffRxLength);
  V.TxReadFirst = Load32(Raw + kOffTxReadFirst);
  V.TxWriteFirst = Load32(Raw + kOffTxWriteFirst);
  V.RxReadFirst = Load32(Raw + kOffRxReadFirst);
  V.RxWriteFirst = Load32(Raw + kOffRxWriteFirst);
  V.TxReadSecond = Load32(Raw + kOffTxReadSecond);
  V.TxWriteSecond = Load32(Raw + kOffTxWriteSecond);
  V.RxReadSecond = Load32(Raw + kOffRxReadSecond);
  V.RxWriteSecond = Load32(Raw + kOffRxWriteSecond);
  V.LocalWriteOps = Load32(Raw + kOffLocalWriteOps);
  V.PrefixLength = Load32(Raw + kOffPrefixLength);
  memcpy(V.PrefixSha, Raw + kOffPrefixSha, 32u);
  memcpy(V.Prefix, Raw + kOffPrefix, kPrefixCapacity);
  V.ReservedTail = Load32(Raw + kOffReservedTail);
  V.StoredCrc32 = Load32(Raw + kCrcOffset);
  V.ActualCrc32 = Crc32(Raw, kCrcOffset);
  return (V.Magic == kMagic) && (V.Version == kVersion) &&
      (V.HeaderSize == kHeaderSize) && (V.TotalSize == kRecordSize) &&
      (V.Reserved0 == 0u) && (V.ReservedTail == 0u) &&
      (V.StoredCrc32 == V.ActualCrc32);
}

}  // namespace cheeseburger_rpm_local_quiescence

