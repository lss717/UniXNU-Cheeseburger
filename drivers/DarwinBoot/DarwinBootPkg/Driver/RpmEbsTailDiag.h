// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.105/R2.106 post-GLINK event-dispatch tail evidence format and state model.
// The DxeCore glue uses only the raw 20-byte ETR1 tail; the 96-byte R2T6 satellite is produced by XNU and correlated with a unique type-5 bundle.
#pragma once

#include "RpmEbsCapture.h"

static inline void RpmEbsTailDiagZero(void *Data, RPM_EBS_U32 Length)
{
  RPM_EBS_U8 *Bytes = (RPM_EBS_U8 *)Data;
  while (Length-- != 0u) { *Bytes++ = 0u; }
}

#define RPM_EBS_TAIL_DIAG_RECORD_MAGIC    0x36543252u /* "R2T6" little-endian */
#define RPM_EBS_TAIL_DIAG_RECORD_VERSION  1u
#define RPM_EBS_TAIL_DIAG_HEADER_SIZE     48u
#define RPM_EBS_TAIL_DIAG_RECORD_SIZE     96u
#define RPM_EBS_TAIL_DIAG_CRC_OFFSET      92u

#define RPM_EBS_TAIL_RECORD_FLAG_BUNDLE_REF  (1u << 0)
#define RPM_EBS_TAIL_RECORD_FLAG_NO_POINTERS (1u << 1)
#define RPM_EBS_TAIL_RECORD_FLAG_SEALED      (1u << 2)
#define RPM_EBS_TAIL_RECORD_FLAG_SYNTHETIC   (1u << 3)

typedef struct {
  RPM_EBS_U32 Magic;
  RPM_EBS_U16 Version;
  RPM_EBS_U16 HeaderSize;
  RPM_EBS_U32 TotalSize;
  RPM_EBS_U32 Flags;
  RPM_EBS_U32 BootId;
  RPM_EBS_U32 Attempt;
  RPM_EBS_U32 BundleCrc32;
  RPM_EBS_U32 BundleSize;
  RPM_EBS_U64 BootNonce;
  RPM_EBS_U32 BundleHeaderFlags;
  RPM_EBS_U32 BundleFailureMask;
  RPM_EBS_TAIL_DIAG_RAW Tail;
  RPM_EBS_U32 EbsState;
  RPM_EBS_U32 EbsAttemptsUsed;
  RPM_EBS_U32 EbsEventCount;
  RPM_EBS_U32 EbsCallbackMask;
  RPM_EBS_U32 Reserved0;
  RPM_EBS_U32 Reserved1;
  RPM_EBS_U32 Crc32;
} RPM_EBS_TAIL_DIAG_RECORD;

static inline RPM_EBS_U32 RpmEbsTailDiagCrc32(const RPM_EBS_U8 *data, RPM_EBS_U32 length)
{
  RPM_EBS_U32 crc = 0xffffffffu;
  RPM_EBS_U32 i, bit;
  for (i = 0u; i < length; ++i) {
    crc ^= data[i];
    for (bit = 0u; bit < 8u; ++bit) {
      crc = (crc >> 1u) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
  }
  return crc ^ 0xffffffffu;
}

static inline RPM_EBS_U32 RpmEbsTailDiagRawComplete(const RPM_EBS_TAIL_DIAG_RAW *Raw)
{
  if (Raw == 0 || Raw->Magic != RPM_EBS_TAIL_DIAG_RAW_MAGIC ||
      Raw->Version != RPM_EBS_TAIL_DIAG_RAW_VERSION ||
      Raw->Attempt == 0u || Raw->Attempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS) {
    return 0u;
  }
  if ((Raw->Flags & RPM_EBS_TAIL_REQUIRED_COMPLETE_MASK) !=
      RPM_EBS_TAIL_REQUIRED_COMPLETE_MASK) {
    return 0u;
  }
  if ((Raw->Flags & RPM_EBS_TAIL_INVALID_MASK) != 0u) {
    return 0u;
  }
  return 1u;
}

static inline RPM_EBS_U32 RpmEbsTailDiagRawZeroValid(const RPM_EBS_TAIL_DIAG_RAW *Raw)
{
  if (!RpmEbsTailDiagRawComplete(Raw)) return 0u;
  if (Raw->AfterGlinkEntries != 0u || Raw->OuterResumesAfterGlink != 0u ||
      Raw->DepthAtGlinkEnter != 1u || Raw->DepthAtGlinkReturn != 1u ||
      Raw->DepthAtEbsSuccess != 0u || Raw->MaxDepthAfterGlink != 0u ||
      Raw->FirstAfterKind != RPM_EBS_TAIL_CB_NONE ||
      Raw->FirstAfterTpl != RPM_EBS_TAIL_TPL_NONE ||
      Raw->Attempt == 0u || Raw->Attempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS) {
    return 0u;
  }
  return 1u;
}

static inline void RpmEbsTailDiagRecordSeal(RPM_EBS_TAIL_DIAG_RECORD *Record)
{
  if (Record == 0) return;
  Record->Crc32 = RpmEbsTailDiagCrc32((const RPM_EBS_U8 *)Record,
                                      RPM_EBS_TAIL_DIAG_CRC_OFFSET);
}

static inline RPM_EBS_U32 RpmEbsTailDiagRecordBasicValid(
  const RPM_EBS_TAIL_DIAG_RECORD *Record)
{
  if (Record == 0 || Record->Magic != RPM_EBS_TAIL_DIAG_RECORD_MAGIC ||
      Record->Version != RPM_EBS_TAIL_DIAG_RECORD_VERSION ||
      Record->HeaderSize != RPM_EBS_TAIL_DIAG_HEADER_SIZE ||
      Record->TotalSize != RPM_EBS_TAIL_DIAG_RECORD_SIZE) {
    return 0u;
  }
  if ((Record->Flags & (RPM_EBS_TAIL_RECORD_FLAG_BUNDLE_REF |
                        RPM_EBS_TAIL_RECORD_FLAG_NO_POINTERS |
                        RPM_EBS_TAIL_RECORD_FLAG_SEALED)) !=
      (RPM_EBS_TAIL_RECORD_FLAG_BUNDLE_REF |
       RPM_EBS_TAIL_RECORD_FLAG_NO_POINTERS |
       RPM_EBS_TAIL_RECORD_FLAG_SEALED)) {
    return 0u;
  }
  if (Record->BootId == 0u || Record->BootNonce == 0u ||
      Record->Attempt == 0u || Record->Attempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS ||
      Record->BundleCrc32 == 0u || Record->BundleSize != 1560u) {
    return 0u;
  }
  if (Record->Crc32 != RpmEbsTailDiagCrc32(
        (const RPM_EBS_U8 *)Record, RPM_EBS_TAIL_DIAG_CRC_OFFSET)) {
    return 0u;
  }
  return 1u;
}

/* Bounded state model shared by the DxeCore glue and host tests.  It owns
   no allocation, events, MMIO or FIFO access; FinishEbs serializes it into
   the REBS 4584..4603 tail before sealing. */
#define RPM_EBS_TAIL_STACK_MAX 64u
typedef struct {
  RPM_EBS_TAIL_DIAG_RAW Raw;
  RPM_EBS_U32 AfterEntries;
  RPM_EBS_U32 OuterResumes;
  RPM_EBS_U32 Depth;
  RPM_EBS_U8  StackKind[RPM_EBS_TAIL_STACK_MAX];
  RPM_EBS_U8  StackOuterAtGlink[RPM_EBS_TAIL_STACK_MAX];
  RPM_EBS_U8  GlinkReturned;
  RPM_EBS_U8  Sealed;
} RPM_EBS_TAIL_DIAG_STATE;

static inline void RpmEbsTailDiagStateInit(RPM_EBS_TAIL_DIAG_STATE *State)
{
  if (State == 0) return;
  RpmEbsTailDiagZero(State, (RPM_EBS_U32)sizeof(*State));
  State->Raw.Magic = RPM_EBS_TAIL_DIAG_RAW_MAGIC;
  State->Raw.Version = RPM_EBS_TAIL_DIAG_RAW_VERSION;
  State->Raw.Flags = RPM_EBS_TAIL_FLAG_VALID;
  State->Raw.Attempt = 1u;
}

static inline void RpmEbsTailDiagStateSetAttempt(RPM_EBS_TAIL_DIAG_STATE *State,
                                                  RPM_EBS_U32 Attempt)
{
  if (State == 0) return;
  if (Attempt == 0u || Attempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  State->Raw.Attempt = (RPM_EBS_U16)Attempt;
}

static inline void RpmEbsTailDiagStateSerialize(const RPM_EBS_TAIL_DIAG_STATE *State,
                                                 RPM_EBS_TAIL_DIAG_RAW *Out)
{
  if (Out == 0) return;
  RpmEbsTailDiagZero(Out, (RPM_EBS_U32)sizeof(*Out));
  if (State == 0) return;
  *Out = State->Raw;
  Out->Flags |= RPM_EBS_TAIL_FLAG_VALID;
  Out->AfterGlinkEntries = State->AfterEntries > 0xffffu ? 0xffffu : (RPM_EBS_U16)State->AfterEntries;
  Out->OuterResumesAfterGlink = State->OuterResumes > 0xffffu ? 0xffffu : (RPM_EBS_U16)State->OuterResumes;
  if (State->AfterEntries > 0xffffu || State->OuterResumes > 0xffffu)
    Out->Flags |= RPM_EBS_TAIL_FLAG_COUNTER_OVERFLOW;
  if (State->Sealed && State->GlinkReturned &&
      (Out->Flags & RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN) != 0u &&
      State->Depth == 0u) {
    Out->Flags |= RPM_EBS_TAIL_FLAG_SEALED;
  }
}

static inline void RpmEbsTailDiagNotifyEnter(RPM_EBS_TAIL_DIAG_STATE *State,
                                              RPM_EBS_U8 Kind, RPM_EBS_U8 TplClass)
{
  RPM_EBS_U32 i;
  if (State == 0) return;
  if (State->Sealed != 0u) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_REENTER_AFTER_SEAL;
    return;
  }
  State->Raw.Flags |= RPM_EBS_TAIL_FLAG_HOOK_RAN;
  if (Kind == RPM_EBS_TAIL_CB_OTHER) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_NON_TARGET_SEEN;
  if (State->Depth >= RPM_EBS_TAIL_STACK_MAX || State->Depth >= 255u) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_DEPTH_OVERFLOW;
    return;
  }
  State->StackKind[State->Depth] = Kind;
  State->StackOuterAtGlink[State->Depth] = 0u;
  State->Depth++;
  if (State->Depth > 1u) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_NESTED_SEEN;
  if (State->GlinkReturned != 0u) {
    State->AfterEntries++;
    if (State->Raw.FirstAfterKind == RPM_EBS_TAIL_CB_NONE) {
      State->Raw.FirstAfterKind = Kind;
      State->Raw.FirstAfterTpl = TplClass;
    }
    if (State->Depth > State->Raw.MaxDepthAfterGlink)
      State->Raw.MaxDepthAfterGlink = (RPM_EBS_U8)State->Depth;
  }
  if (Kind == RPM_EBS_TAIL_CB_GLINK) {
    if ((State->Raw.Flags & RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN) != 0u)
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_DUPLICATE_GLINK;
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN;
    State->Raw.DepthAtGlinkEnter = (RPM_EBS_U8)State->Depth;
    if (State->Depth > 1u) {
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK;
      for (i = 0u; i + 1u < State->Depth; ++i)
        State->StackOuterAtGlink[i] = 1u;
    }
  }
}

static inline void RpmEbsTailDiagNotifyExit(RPM_EBS_TAIL_DIAG_STATE *State,
                                             RPM_EBS_U8 Kind)
{
  RPM_EBS_U8 saved;
  RPM_EBS_U8 outer;
  if (State == 0 || State->Depth == 0u) {
    if (State != 0) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  saved = State->StackKind[State->Depth - 1u];
  outer = State->StackOuterAtGlink[State->Depth - 1u];
  if (saved != Kind) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
  if (Kind == RPM_EBS_TAIL_CB_GLINK && State->GlinkReturned == 0u) {
    if ((State->Raw.Flags & RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN) == 0u)
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_GLINK_RETURN_SEEN;
    State->Raw.DepthAtGlinkReturn = (RPM_EBS_U8)State->Depth;
    State->GlinkReturned = 1u;
    State->Depth--;
    if (State->Depth > State->Raw.MaxDepthAfterGlink)
      State->Raw.MaxDepthAfterGlink = (RPM_EBS_U8)State->Depth;
    return;
  }
  if (State->GlinkReturned != 0u && outer != 0u)
    State->OuterResumes++;
  State->Depth--;
  if (State->GlinkReturned != 0u && State->Depth > State->Raw.MaxDepthAfterGlink)
    State->Raw.MaxDepthAfterGlink = (RPM_EBS_U8)State->Depth;
}

static inline void RpmEbsTailDiagEbsSuccess(RPM_EBS_TAIL_DIAG_STATE *State)
{
  if (State == 0) return;
  if (State->Sealed != 0u ||
      (State->Raw.Flags & RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN) != 0u) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  State->Raw.Flags |= RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN;
  State->Raw.DepthAtEbsSuccess = (RPM_EBS_U8)State->Depth;
  if (State->Depth != 0u) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
  State->Sealed = 1u;
}

#if defined(__cplusplus)
static_assert(sizeof(RPM_EBS_TAIL_DIAG_RAW) == RPM_EBS_TAIL_DIAG_RAW_SIZE,
              "R2.105 raw tail size");
static_assert(sizeof(RPM_EBS_TAIL_DIAG_RECORD) == RPM_EBS_TAIL_DIAG_RECORD_SIZE,
              "R2.105 tail diagnostic record size");
#endif