/** @file
  NPA-specific, passive allocation-validated sampling for the R2.38 DxeCore
  callback-boundary prototype.

  This layer only turns tracker-verified live allocations into the existing
  RPM_EBS_READ_SET consumed by RpmEbsCapture.h. It never writes hardware,
  never allocates, and never reads a pointer that the tracker has not just
  validated as live, correctly sized/typed, owned by the expected NpaDxe
  caller chain and unchanged since the token was captured.

  Static ownership chain for the NpaDxe rpm_mq objects (A image):
    NpaDxe 0xdeb0 -> bl 0x1201c -> bl 0x130c8 -> br DALSys 0x36c8 -> gBS AllocatePool
      return addresses seen at CoreAllocatePool:
        RA0 = DALSys + 0x36f0  (gBS->AllocatePool return)
        RA1 = NpaDxe + 0x12040 (0x1201c after bl 0x130c8)
        RA2 = NpaDxe + 0xdec8  (0xdeb0 after bl 0x1201c, MQ context)
             or NpaDxe + 0xff54 (0xff3c after bl 0x1201c, list header)
  The 0x1201c wrapper allocates 4 extra bytes, stores the requested size at
  [base] and returns base+4. Therefore the tracked AllocatePool address is
  user_pointer-4 and the tracked size is user_size+4. Callers must read the
  4-byte size header at user_pointer-4 and confirm it equals user_size.

  The only NPA stages that can be sampled are BEFORE and AFTER the EBS
  callback. There is no externally observable "inside NpaDxe close" stage;
  any stage other than NPA_BEFORE/NPA_AFTER is rejected without a read.
**/
#ifndef DARWINBOOT_RPM_EBS_ALLOC_SAMPLE_H_
#define DARWINBOOT_RPM_EBS_ALLOC_SAMPLE_H_

#include "RpmAllocTracker.h"
#include "RpmEbsCapture.h"

#define RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA           0x00018c00u
#define RPM_EBS_ALLOC_NPA_WAITER_RVA               0x00018c60u
#define RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA       0x00012040u
#define RPM_EBS_ALLOC_NPA_MQ_CALLSITE_RVA          0x0000dec8u
#define RPM_EBS_ALLOC_NPA_LIST_CALLSITE_RVA        0x0000ff54u
#define RPM_EBS_ALLOC_USER_HEADER_SIZE             4u
#define RPM_EBS_ALLOC_MQ_USER_SIZE                 0x00000028u
#define RPM_EBS_ALLOC_MQ_TRACKED_SIZE              0x0000002cu
#define RPM_EBS_ALLOC_LIST_USER_SIZE               0x00000018u
#define RPM_EBS_ALLOC_LIST_TRACKED_SIZE            0x0000001cu
#define RPM_EBS_ALLOC_CONTEXT_LIST_COUNT           4u

#define RPM_EBS_ALLOC_FAIL_NONE                    0u
#define RPM_EBS_ALLOC_FAIL_TRACKER_NOT_USABLE      1u
#define RPM_EBS_ALLOC_FAIL_TRACKER_NOT_INITIALIZED 2u
#define RPM_EBS_ALLOC_FAIL_NPA_IDENTITY            3u
#define RPM_EBS_ALLOC_FAIL_INVALID_ARGUMENT        4u
#define RPM_EBS_ALLOC_FAIL_STAGE_NOT_BOUNDARY      5u
#define RPM_EBS_ALLOC_FAIL_CONTEXT_READ            6u
#define RPM_EBS_ALLOC_FAIL_CONTEXT_ALLOCATION      7u
#define RPM_EBS_ALLOC_FAIL_CONTEXT_OWNER           8u
#define RPM_EBS_ALLOC_FAIL_CONTEXT_SIZE            9u
#define RPM_EBS_ALLOC_FAIL_CONTEXT_HEADER          10u
#define RPM_EBS_ALLOC_FAIL_LIST_READ               11u
#define RPM_EBS_ALLOC_FAIL_LIST_ALLOCATION         12u
#define RPM_EBS_ALLOC_FAIL_LIST_OWNER              13u
#define RPM_EBS_ALLOC_FAIL_LIST_SIZE               14u
#define RPM_EBS_ALLOC_FAIL_LIST_HEADER             15u
#define RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID         16u
#define RPM_EBS_ALLOC_FAIL_TOKEN_STALE             17u
#define RPM_EBS_ALLOC_FAIL_BOOT_MISMATCH           18u
#define RPM_EBS_ALLOC_FAIL_COUNT_READ              19u
#define RPM_EBS_ALLOC_FAIL_SCALAR_READ             20u
#define RPM_EBS_ALLOC_FAIL_GATE_CALLER0            21u
#define RPM_EBS_ALLOC_FAIL_GATE_CALLER1            22u
#define RPM_EBS_ALLOC_FAIL_GATE_CALLER2            23u
#define RPM_EBS_ALLOC_FAIL_GATE_READ               24u

/* Exact instruction words of the verified NpaDxe/DALSys allocation path. */
#define RPM_EBS_ALLOC_DALSYS_ALLOC_RETURN_RVA      0x000036f0u
#define RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA       0x00012040u
#define RPM_EBS_ALLOC_NPA_WRAPPER_ENTRY_DELTA      0x00000024u
#define RPM_EBS_ALLOC_GATE_DALSYS_M4              0xd63f0120u /* blr x9 at DALSys+0x36ec */
#define RPM_EBS_ALLOC_GATE_DALSYS_M8              0xf9402149u /* ldr x9,[x10,#0x40] */
#define RPM_EBS_ALLOC_GATE_DALSYS_M12             0xaa0803e2u /* mov x2,x8 */
#define RPM_EBS_ALLOC_GATE_DALSYS_M16             0x321e03e0u /* mov w0,#4 */
#define RPM_EBS_ALLOC_GATE_NPA_M4                 0x94000423u /* bl 0x130c8 at NpaDxe+0x1203c */
#define RPM_EBS_ALLOC_GATE_NPA_M8                 0x910023e1u /* add x1,sp,#8 */
#define RPM_EBS_ALLOC_GATE_NPA_M12                0x11001260u /* add w0,w19,#4 */

typedef int (*RPM_EBS_ALLOC_READ32) (void *Context, RPM_ALLOC_U64 Address, RPM_ALLOC_U32 *Value);
typedef int (*RPM_EBS_ALLOC_READ64) (void *Context, RPM_ALLOC_U64 Address, RPM_ALLOC_U64 *Value);

/**
  Verify that (Ra0, Ra1, Ra2) are the return addresses produced by the known
  NpaDxe 0x1201c allocation wrapper calling DALSys 0x36c8 -> gBS->AllocatePool.

  Only caller code words are read through Read32 (never data/stack here).
  The DxeCore glue calls this before any frame read; the exact word checks make
  it independent of image base while still proving the call chain point.
**/
static inline int
RpmEbsAllocGateCode (
  RPM_EBS_U64         Ra0,
  RPM_EBS_U64         Ra1,
  RPM_EBS_U64         Ra2,
  RPM_EBS_ALLOC_READ32 Read32,
  void               *Context,
  RPM_EBS_U32        *FailureReason
  )
{
  RPM_ALLOC_U32  Word;
  RPM_EBS_U32    Raw;
  RPM_EBS_U32    Imm;

  if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_NONE; }
  if ((Read32 == (RPM_EBS_ALLOC_READ32)0) || (Ra0 < 16u) || (Ra1 < 12u) ||
      (Ra2 < 4u) || ((Ra0 & 3u) != 0u) || ((Ra1 & 3u) != 0u) || ((Ra2 & 3u) != 0u)) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_READ; }
    return 0;
  }
  if ((Read32 (Context, Ra0 - 4u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_DALSYS_M4) ||
      (Read32 (Context, Ra0 - 8u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_DALSYS_M8) ||
      (Read32 (Context, Ra0 - 12u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_DALSYS_M12) ||
      (Read32 (Context, Ra0 - 16u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_DALSYS_M16)) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_CALLER0; }
    return 0;
  }
  if ((Read32 (Context, Ra1 - 4u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_NPA_M4) ||
      (Read32 (Context, Ra1 - 8u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_NPA_M8) ||
      (Read32 (Context, Ra1 - 12u, &Word) == 0) || (Word != RPM_EBS_ALLOC_GATE_NPA_M12)) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_CALLER1; }
    return 0;
  }
  if (Read32 (Context, Ra2 - 4u, &Word) == 0) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_READ; }
    return 0;
  }
  Raw = Word;
  if ((Raw & 0xfc000000u) != 0x94000000u) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_CALLER2; }
    return 0;
  }
  Imm = Raw & 0x03ffffffu;
  if ((Imm & 0x02000000u) != 0u) { Imm |= 0xfc000000u; }
  if ((Ra2 - 4u) + ((RPM_EBS_U64)Imm << 2) != (Ra1 - RPM_EBS_ALLOC_NPA_WRAPPER_ENTRY_DELTA)) {
    if (FailureReason != (RPM_EBS_U32 *)0) { *FailureReason = RPM_EBS_ALLOC_FAIL_GATE_CALLER2; }
    return 0;
  }
  return 1;
}

typedef struct {
  RPM_ALLOC_U32  Valid;
  RPM_ALLOC_U32  FailureReason;
  RPM_ALLOC_U64  BootNonce;
  RPM_ALLOC_U64  Context;
  RPM_ALLOC_U32  ContextGeneration;
  RPM_ALLOC_U32  ContextSequence;
  RPM_ALLOC_U32  ListPresentMask;
  RPM_ALLOC_U64  Lists[RPM_EBS_ALLOC_CONTEXT_LIST_COUNT];
  RPM_ALLOC_U32  ListGeneration[RPM_EBS_ALLOC_CONTEXT_LIST_COUNT];
  RPM_ALLOC_U32  ListSequence[RPM_EBS_ALLOC_CONTEXT_LIST_COUNT];
} RPM_EBS_ALLOC_TOKEN;

typedef struct {
  RPM_ALLOC_U32  Valid;
  RPM_ALLOC_U32  FailureReason;
  RPM_EBS_READ_SET Reads;
} RPM_EBS_ALLOC_SAMPLE;

static inline int
RpmEbsAllocStageIsBoundary (
  RPM_ALLOC_U32 Stage
  )
{
  return ((Stage == RPM_EBS_STAGE_NPA_BEFORE) ||
          (Stage == RPM_EBS_STAGE_NPA_AFTER)) ? 1 : 0;
}

static inline void
RpmEbsAllocInvalidReads (
  RPM_EBS_READ_SET *Reads
  )
{
  RPM_ALLOC_U32 Index;
  if (Reads == (RPM_EBS_READ_SET *)0) { return; }
  RpmAllocZeroMemory (Reads, sizeof (*Reads));
  Reads->ContextValid = 0u;
  Reads->Context = 0u;
  Reads->ListValidMask = 0u;
  for (Index = 0; Index < 4u; Index++) {
    Reads->CountFirst[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Reads->CountSecond[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  }
  Reads->WaiterFirst = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Reads->WaiterSecond = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Reads->MessageIdFirst = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Reads->MessageIdSecond = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Reads->ScalarValidMask = 0u;
}

static inline RPM_ALLOC_U32
RpmEbsAllocContextListOffset (
  RPM_ALLOC_U32 QueueIndex
  )
{
  /* RPM_EBS_QUEUE_* indices: 0=holding(+0x18), 1=in_flight(+0x10),
     2=completed_unretired(+0x08), 3=free(+0x20). */
  if (QueueIndex == 0u) { return 0x18u; }
  if (QueueIndex == 1u) { return 0x10u; }
  if (QueueIndex == 2u) { return 0x08u; }
  return 0x20u;
}

static inline void
RpmEbsAllocClearToken (
  RPM_EBS_ALLOC_TOKEN *Token
  )
{
  if (Token != (RPM_EBS_ALLOC_TOKEN *)0) {
    RpmAllocZeroMemory (Token, sizeof (*Token));
  }
}

/**
  Capture an allocation-generation token for the NpaDxe rpm_mq context and
  its four list headers. Only the NpaDxe image-relative global at
  NpaBase+0x18c00 is read first; user bytes of the context and each list are
  read only after the tracker validates the live allocation and owner chain.

  @retval 1  token valid; every pointer was verified before its header was read.
  @retval 0  failure; Token->FailureReason explains the first failed check.
**/
static inline int
RpmEbsAllocCaptureToken (
  const RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U32             NpaImageIdentityOk,
  RPM_ALLOC_U64             NpaBase,
  RPM_EBS_ALLOC_READ64      Read64,
  RPM_EBS_ALLOC_READ32      Read32,
  void                     *ReadContext,
  RPM_EBS_ALLOC_TOKEN      *Token
  )
{
  RPM_ALLOC_VALIDATION      V;
  RPM_ALLOC_U64             Context;
  RPM_ALLOC_U32             Header;
  RPM_ALLOC_U32             Index;
  RPM_ALLOC_U64             List;
  RPM_ALLOC_U32             ListHeader;
  RPM_ALLOC_U32             Status;

  if (Token == (RPM_EBS_ALLOC_TOKEN *)0) { return 0; }
  RpmEbsAllocClearToken (Token);
  Token->FailureReason = RPM_EBS_ALLOC_FAIL_INVALID_ARGUMENT;
  if ((Tracker == (const RPM_ALLOC_TRACKER *)0) ||
      (Read64 == (RPM_EBS_ALLOC_READ64)0) ||
      (Read32 == (RPM_EBS_ALLOC_READ32)0)) {
    return 0;
  }
  if (Tracker->Ready == 0u) {
    Token->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_INITIALIZED;
    return 0;
  }
  if (RpmAllocTrackUsable (Tracker) == 0) {
    Token->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_USABLE;
    return 0;
  }
  if ((NpaImageIdentityOk == 0u) || (NpaBase == 0u) || ((NpaBase & 0xfffu) != 0u)) {
    Token->FailureReason = RPM_EBS_ALLOC_FAIL_NPA_IDENTITY;
    return 0;
  }
  Token->BootNonce = Tracker->BootNonce;
  Token->FailureReason = RPM_EBS_ALLOC_FAIL_NONE;

  if (Read64 (ReadContext, NpaBase + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, &Context) == 0 ||
      Context == 0u || (Context & 3u) != 0u || Context < RPM_EBS_ALLOC_USER_HEADER_SIZE) {
    Token->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_READ;
    return 0;
  }

  if (RpmAllocTrackValidate (Tracker, Context - RPM_EBS_ALLOC_USER_HEADER_SIZE,
                             RPM_EBS_ALLOC_MQ_TRACKED_SIZE,
                             RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                             NpaBase + RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA,
                             NpaBase + RPM_EBS_ALLOC_NPA_MQ_CALLSITE_RVA,
                             RPM_ALLOC_TRACKER_ANY_GENERATION, &V) == 0) {
    Status = V.Status;
    if (Status == RPM_ALLOC_VALIDATE_FAIL_CLOSED) {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_USABLE;
    } else if (Status == RPM_ALLOC_VALIDATE_OWNER_MISMATCH) {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_OWNER;
    } else if ((Status == RPM_ALLOC_VALIDATE_SIZE_MISMATCH) ||
               (Status == RPM_ALLOC_VALIDATE_TYPE_MISMATCH)) {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_SIZE;
    } else {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_ALLOCATION;
    }
    return 0;
  }

  if (Read32 (ReadContext, Context - RPM_EBS_ALLOC_USER_HEADER_SIZE, &Header) == 0 ||
      Header != RPM_EBS_ALLOC_MQ_USER_SIZE) {
    Token->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_HEADER;
    return 0;
  }

  Token->Context = Context;
  Token->ContextGeneration = V.Generation;
  Token->ContextSequence = V.Sequence;

  for (Index = 0; Index < RPM_EBS_ALLOC_CONTEXT_LIST_COUNT; Index++) {
    if (Read64 (ReadContext,
                Context + RpmEbsAllocContextListOffset (Index), &List) == 0 ||
        List == 0u || (List & 3u) != 0u || List < RPM_EBS_ALLOC_USER_HEADER_SIZE) {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_READ;
      return 0;
    }
    if (RpmAllocTrackValidate (Tracker, List - RPM_EBS_ALLOC_USER_HEADER_SIZE,
                               RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                               RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                               NpaBase + RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA,
                               NpaBase + RPM_EBS_ALLOC_NPA_LIST_CALLSITE_RVA,
                               RPM_ALLOC_TRACKER_ANY_GENERATION, &V) == 0) {
      Status = V.Status;
      if (Status == RPM_ALLOC_VALIDATE_FAIL_CLOSED) {
        Token->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_USABLE;
      } else if (Status == RPM_ALLOC_VALIDATE_OWNER_MISMATCH) {
        Token->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_OWNER;
      } else if ((Status == RPM_ALLOC_VALIDATE_SIZE_MISMATCH) ||
                 (Status == RPM_ALLOC_VALIDATE_TYPE_MISMATCH)) {
        Token->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_SIZE;
      } else {
        Token->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_ALLOCATION;
      }
      return 0;
    }
    if (Read32 (ReadContext, List - RPM_EBS_ALLOC_USER_HEADER_SIZE, &ListHeader) == 0 ||
        ListHeader != RPM_EBS_ALLOC_LIST_USER_SIZE) {
      Token->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_HEADER;
      return 0;
    }
    Token->Lists[Index] = List;
    Token->ListGeneration[Index] = V.Generation;
    Token->ListSequence[Index] = V.Sequence;
    Token->ListPresentMask |= (1u << Index);
  }

  Token->Valid = 1u;
  Token->FailureReason = RPM_EBS_ALLOC_FAIL_NONE;
  return 1;
}

/**
  Revalidate the token against the live tracker state and read the four
  queue counts, waiter activity and next message id twice each.

  The stage must be NPA_BEFORE or NPA_AFTER; a stage that would claim to
  observe the inside of NpaDxe close is rejected without any user read.
**/
static inline int
RpmEbsAllocSample (
  const RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U32             NpaImageIdentityOk,
  RPM_ALLOC_U64             NpaBase,
  const RPM_EBS_ALLOC_TOKEN *Token,
  RPM_ALLOC_U32             Stage,
  RPM_EBS_ALLOC_READ32      Read32,
  void                     *ReadContext,
  RPM_EBS_ALLOC_SAMPLE     *Sample
  )
{
  RPM_ALLOC_VALIDATION  V;
  RPM_ALLOC_U32         Index;
  RPM_ALLOC_U32         First;
  RPM_ALLOC_U32         Second;
  RPM_ALLOC_U32         Header;

  if (Sample == (RPM_EBS_ALLOC_SAMPLE *)0) { return 0; }
  RpmAllocZeroMemory (Sample, sizeof (*Sample));
  RpmEbsAllocInvalidReads (&Sample->Reads);
  Sample->FailureReason = RPM_EBS_ALLOC_FAIL_INVALID_ARGUMENT;

  if ((Tracker == (const RPM_ALLOC_TRACKER *)0) ||
      (Token == (const RPM_EBS_ALLOC_TOKEN *)0) ||
      (Read32 == (RPM_EBS_ALLOC_READ32)0)) {
    return 0;
  }
  if (RpmEbsAllocStageIsBoundary (Stage) == 0) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_STAGE_NOT_BOUNDARY;
    return 0;
  }
  if (Tracker->Ready == 0u) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_INITIALIZED;
    return 0;
  }
  if (RpmAllocTrackUsable (Tracker) == 0) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TRACKER_NOT_USABLE;
    return 0;
  }
  if ((NpaImageIdentityOk == 0u) || (NpaBase == 0u)) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_NPA_IDENTITY;
    return 0;
  }
  if (Token->Valid == 0u) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID;
    return 0;
  }
  if (Token->BootNonce != Tracker->BootNonce) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_BOOT_MISMATCH;
    return 0;
  }
  if ((Token->ListPresentMask != 0x0fu) ||
      (Token->Context == 0u) ||
      (Token->Context < RPM_EBS_ALLOC_USER_HEADER_SIZE)) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID;
    return 0;
  }
  Sample->FailureReason = RPM_EBS_ALLOC_FAIL_NONE;

  if (RpmAllocTrackValidate (Tracker,
                             Token->Context - RPM_EBS_ALLOC_USER_HEADER_SIZE,
                             RPM_EBS_ALLOC_MQ_TRACKED_SIZE,
                             RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                             NpaBase + RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA,
                             NpaBase + RPM_EBS_ALLOC_NPA_MQ_CALLSITE_RVA,
                             Token->ContextGeneration, &V) == 0) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TOKEN_STALE;
    return 0;
  }
  for (Index = 0; Index < RPM_EBS_ALLOC_CONTEXT_LIST_COUNT; Index++) {
    if ((Token->Lists[Index] == 0u) ||
        ((Token->Lists[Index] & 3u) != 0u) ||
        (Token->Lists[Index] < RPM_EBS_ALLOC_USER_HEADER_SIZE)) {
      Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID;
      return 0;
    }
    if (RpmAllocTrackValidate (Tracker,
                               Token->Lists[Index] - RPM_EBS_ALLOC_USER_HEADER_SIZE,
                               RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                               RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA,
                               NpaBase + RPM_EBS_ALLOC_NPA_WRAPPER_RETURN_RVA,
                               NpaBase + RPM_EBS_ALLOC_NPA_LIST_CALLSITE_RVA,
                               Token->ListGeneration[Index], &V) == 0) {
      Sample->FailureReason = RPM_EBS_ALLOC_FAIL_TOKEN_STALE;
      return 0;
    }
  }

  if (Read32 (ReadContext, Token->Context - RPM_EBS_ALLOC_USER_HEADER_SIZE, &Header) == 0 ||
      Header != RPM_EBS_ALLOC_MQ_USER_SIZE) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_CONTEXT_HEADER;
    return 0;
  }
  for (Index = 0; Index < RPM_EBS_ALLOC_CONTEXT_LIST_COUNT; Index++) {
    if (Read32 (ReadContext,
                Token->Lists[Index] - RPM_EBS_ALLOC_USER_HEADER_SIZE, &Header) == 0 ||
        Header != RPM_EBS_ALLOC_LIST_USER_SIZE) {
      Sample->FailureReason = RPM_EBS_ALLOC_FAIL_LIST_HEADER;
      return 0;
    }
  }

  Sample->Reads.ContextValid = 1u;
  Sample->Reads.Context = Token->Context;
  for (Index = 0; Index < RPM_EBS_ALLOC_CONTEXT_LIST_COUNT; Index++) {
    First = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Second = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    if ((Read32 (ReadContext, Token->Lists[Index] + 4u, &First) == 0) ||
        (Read32 (ReadContext, Token->Lists[Index] + 4u, &Second) == 0)) {
      Sample->FailureReason = RPM_EBS_ALLOC_FAIL_COUNT_READ;
      Sample->Reads.ListValidMask &= ~(1u << Index);
      continue;
    }
    Sample->Reads.CountFirst[Index] = First;
    Sample->Reads.CountSecond[Index] = Second;
    Sample->Reads.ListValidMask |= (1u << Index);
  }

  First = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Second = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  if ((Read32 (ReadContext, NpaBase + RPM_EBS_ALLOC_NPA_WAITER_RVA, &First) != 0) &&
      (Read32 (ReadContext, NpaBase + RPM_EBS_ALLOC_NPA_WAITER_RVA, &Second) != 0)) {
    Sample->Reads.WaiterFirst = First;
    Sample->Reads.WaiterSecond = Second;
    Sample->Reads.ScalarValidMask |= 1u;
  } else if (Sample->FailureReason == RPM_EBS_ALLOC_FAIL_NONE) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_SCALAR_READ;
  }

  First = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Second = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  if ((Read32 (ReadContext, Token->Context, &First) != 0) &&
      (Read32 (ReadContext, Token->Context, &Second) != 0)) {
    Sample->Reads.MessageIdFirst = First;
    Sample->Reads.MessageIdSecond = Second;
    Sample->Reads.ScalarValidMask |= 2u;
  } else if (Sample->FailureReason == RPM_EBS_ALLOC_FAIL_NONE) {
    Sample->FailureReason = RPM_EBS_ALLOC_FAIL_SCALAR_READ;
  }

  Sample->Valid = 1u;
  if (Sample->Reads.ListValidMask != 0x0fu ||
      Sample->Reads.ScalarValidMask != 0x03u) {
    Sample->Valid = 0u;
  }
  return Sample->Valid == 1u ? 1 : 0;
}

#endif
