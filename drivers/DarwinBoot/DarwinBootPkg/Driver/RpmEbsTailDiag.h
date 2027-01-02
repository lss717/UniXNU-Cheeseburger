// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.105/R2.106 post-GLINK event-dispatch tail evidence format and state model.
// The DxeCore glue uses only the raw 20-byte ETR1 tail; the 96-byte R2T6 satellite is produced by XNU and correlated with a unique type-5 bundle.
#pragma once

#include <stdint.h>
#include <string.h>
#include "RpmEbsCapture.h"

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
  uint32_t Magic;
  uint16_t Version;
  uint16_t HeaderSize;
  uint32_t TotalSize;
  uint32_t Flags;
  uint32_t BootId;
  uint32_t Attempt;
  uint32_t BundleCrc32;
  uint32_t BundleSize;
  uint64_t BootNonce;
  uint32_t BundleHeaderFlags;
  uint32_t BundleFailureMask;
  RPM_EBS_TAIL_DIAG_RAW Tail;
  uint32_t EbsState;
  uint32_t EbsAttemptsUsed;
  uint32_t EbsEventCount;
  uint32_t EbsCallbackMask;
  uint32_t Reserved0;
  uint32_t Reserved1;
  uint32_t Crc32;
} RPM_EBS_TAIL_DIAG_RECORD;

static inline uint32_t RpmEbsTailDiagCrc32(const uint8_t *data, uint32_t length)
{
  uint32_t crc = 0xffffffffu;
  uint32_t i, bit;
  for (i = 0u; i < length; ++i) {
    crc ^= data[i];
    for (bit = 0u; bit < 8u; ++bit) {
      crc = (crc >> 1u) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
  }
  return crc ^ 0xffffffffu;
}

static inline uint32_t RpmEbsTailDiagRawComplete(const RPM_EBS_TAIL_DIAG_RAW *Raw)
{
  if (Raw == NULL || Raw->Magic != RPM_EBS_TAIL_DIAG_RAW_MAGIC ||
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

static inline uint32_t RpmEbsTailDiagRawZeroValid(const RPM_EBS_TAIL_DIAG_RAW *Raw)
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
  if (Record == NULL) return;
  Record->Crc32 = RpmEbsTailDiagCrc32((const uint8_t *)Record,
                                      RPM_EBS_TAIL_DIAG_CRC_OFFSET);
}

static inline uint32_t RpmEbsTailDiagRecordBasicValid(
  const RPM_EBS_TAIL_DIAG_RECORD *Record)
{
  if (Record == NULL || Record->Magic != RPM_EBS_TAIL_DIAG_RECORD_MAGIC ||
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
        (const uint8_t *)Record, RPM_EBS_TAIL_DIAG_CRC_OFFSET)) {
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
  uint32_t AfterEntries;
  uint32_t OuterResumes;
  uint32_t Depth;
  uint8_t  StackKind[RPM_EBS_TAIL_STACK_MAX];
  uint8_t  StackOuterAtGlink[RPM_EBS_TAIL_STACK_MAX];
  uint8_t  GlinkReturned;
  uint8_t  Sealed;
} RPM_EBS_TAIL_DIAG_STATE;

static inline void RpmEbsTailDiagStateInit(RPM_EBS_TAIL_DIAG_STATE *State)
{
  if (State == NULL) return;
  memset(State, 0, sizeof(*State));
  State->Raw.Magic = RPM_EBS_TAIL_DIAG_RAW_MAGIC;
  State->Raw.Version = RPM_EBS_TAIL_DIAG_RAW_VERSION;
  State->Raw.Flags = RPM_EBS_TAIL_FLAG_VALID;
  State->Raw.Attempt = 1u;
}

static inline void RpmEbsTailDiagStateSetAttempt(RPM_EBS_TAIL_DIAG_STATE *State,
                                                  uint32_t Attempt)
{
  if (State == NULL) return;
  if (Attempt == 0u || Attempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  State->Raw.Attempt = (uint16_t)Attempt;
}

static inline void RpmEbsTailDiagStateSerialize(const RPM_EBS_TAIL_DIAG_STATE *State,
                                                 RPM_EBS_TAIL_DIAG_RAW *Out)
{
  if (Out == NULL) return;
  memset(Out, 0, sizeof(*Out));
  if (State == NULL) return;
  *Out = State->Raw;
  Out->Flags |= RPM_EBS_TAIL_FLAG_VALID;
  Out->AfterGlinkEntries = State->AfterEntries > 0xffffu ? 0xffffu : (uint16_t)State->AfterEntries;
  Out->OuterResumesAfterGlink = State->OuterResumes > 0xffffu ? 0xffffu : (uint16_t)State->OuterResumes;
  if (State->AfterEntries > 0xffffu || State->OuterResumes > 0xffffu)
    Out->Flags |= RPM_EBS_TAIL_FLAG_COUNTER_OVERFLOW;
  if (State->Sealed && State->GlinkReturned &&
      (Out->Flags & RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN) != 0u &&
      State->Depth == 0u) {
    Out->Flags |= RPM_EBS_TAIL_FLAG_SEALED;
  }
}

static inline void RpmEbsTailDiagNotifyEnter(RPM_EBS_TAIL_DIAG_STATE *State,
                                              uint8_t Kind, uint8_t TplClass)
{
  uint32_t i;
  if (State == NULL) return;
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
      State->Raw.MaxDepthAfterGlink = (uint8_t)State->Depth;
  }
  if (Kind == RPM_EBS_TAIL_CB_GLINK) {
    if ((State->Raw.Flags & RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN) != 0u)
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_DUPLICATE_GLINK;
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN;
    State->Raw.DepthAtGlinkEnter = (uint8_t)State->Depth;
    if (State->Depth > 1u) {
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK;
      for (i = 0u; i + 1u < State->Depth; ++i)
        State->StackOuterAtGlink[i] = 1u;
    }
  }
}

static inline void RpmEbsTailDiagNotifyExit(RPM_EBS_TAIL_DIAG_STATE *State,
                                             uint8_t Kind)
{
  uint8_t saved;
  uint8_t outer;
  if (State == NULL || State->Depth == 0u) {
    if (State != NULL) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  saved = State->StackKind[State->Depth - 1u];
  outer = State->StackOuterAtGlink[State->Depth - 1u];
  if (saved != Kind) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
  if (Kind == RPM_EBS_TAIL_CB_GLINK && State->GlinkReturned == 0u) {
    if ((State->Raw.Flags & RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN) == 0u)
      State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_GLINK_RETURN_SEEN;
    State->Raw.DepthAtGlinkReturn = (uint8_t)State->Depth;
    State->GlinkReturned = 1u;
    State->Depth--;
    if (State->Depth > State->Raw.MaxDepthAfterGlink)
      State->Raw.MaxDepthAfterGlink = (uint8_t)State->Depth;
    return;
  }
  if (State->GlinkReturned != 0u && outer != 0u)
    State->OuterResumes++;
  State->Depth--;
  if (State->GlinkReturned != 0u && State->Depth > State->Raw.MaxDepthAfterGlink)
    State->Raw.MaxDepthAfterGlink = (uint8_t)State->Depth;
}

static inline void RpmEbsTailDiagEbsSuccess(RPM_EBS_TAIL_DIAG_STATE *State)
{
  if (State == NULL) return;
  if (State->Sealed != 0u ||
      (State->Raw.Flags & RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN) != 0u) {
    State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
    return;
  }
  State->Raw.Flags |= RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN;
  State->Raw.DepthAtEbsSuccess = (uint8_t)State->Depth;
  if (State->Depth != 0u) State->Raw.Flags |= RPM_EBS_TAIL_FLAG_INCONSISTENT;
  State->Sealed = 1u;
}

#if defined(__cplusplus)
static_assert(sizeof(RPM_EBS_TAIL_DIAG_RAW) == RPM_EBS_TAIL_DIAG_RAW_SIZE,
              "R2.105 raw tail size");
static_assert(sizeof(RPM_EBS_TAIL_DIAG_RECORD) == RPM_EBS_TAIL_DIAG_RECORD_SIZE,
              "R2.105 tail diagnostic record size");
#endif