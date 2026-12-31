/** @file
  R2.68 host-side prototype for a same-boot GlinkDxe cleanup-path record.

  This file reuses the existing 4608-byte RpmEbsCapture REBS container,
  REBS magic/version, boot nonce, attempt, event sequence, monotonic tick, and
  trailing CRC32.  It does not add hardware access, allocation, firmware
  hooks, or a production gate.  The producer (not present in this round)
  must preallocate the record and emit the small event set below before its
  EBS callback returns.

  The prototype deliberately separates two questions:
    * local cleanup path state (probe coverage, open result, TX publish,
      four-index wait predicate, post-cleanup access); and
    * whole-boot session history (none observed / established / unknown).

  A cleanup open failure, an absent cleanup open, or a zero four-index scan
  cannot by itself prove that no earlier RPM session existed.  The validator
  therefore only reports NeverEstablished when the caller supplies explicit
  whole-boot coverage and history evidence.
**/
#ifndef DARWINBOOT_RPM_GLINK_HANDOFF_RECORD_H_
#define DARWINBOOT_RPM_GLINK_HANDOFF_RECORD_H_

#include "RpmEbsCapture.h"

#define RPM_GLINK_HANDOFF_VERSION                         1u
#define RPM_GLINK_HANDOFF_MAX_EVENTS                      RPM_EBS_CAPTURE_MAX_EVENTS

/* Custom REBS event stages, kept outside the existing R2.37 stage set. */
#define RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER               0x00000100u
#define RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT               0x00000101u
#define RPM_GLINK_HANDOFF_STAGE_TX_PUBLISH                0x00000102u
#define RPM_GLINK_HANDOFF_STAGE_WAIT_RESULT               0x00000103u
#define RPM_GLINK_HANDOFF_STAGE_POST_ACCESS               0x00000104u
#define RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT                0x00000105u

/* High flag bits are local to this prototype; PRESENT remains bit 0. */
#define RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID             0x00010000u
#define RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP                0x00020000u
#define RPM_GLINK_HANDOFF_FLAG_OPEN_CALLED                0x00040000u
#define RPM_GLINK_HANDOFF_FLAG_OPEN_SUCCEEDED             0x00080000u
#define RPM_GLINK_HANDOFF_FLAG_TX_PUBLISHED               0x00100000u
#define RPM_GLINK_HANDOFF_FLAG_WAIT_ENTERED               0x00200000u
#define RPM_GLINK_HANDOFF_FLAG_WAIT_ALL_ZERO              0x00400000u
#define RPM_GLINK_HANDOFF_FLAG_WAIT_TIMEOUT               0x00800000u
#define RPM_GLINK_HANDOFF_FLAG_POST_ACCESS                0x01000000u
#define RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID       0x02000000u
#define RPM_GLINK_HANDOFF_FLAG_PROBE_COMPLETE             0x04000000u
#define RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER          0x08000000u

#define RPM_GLINK_HANDOFF_HISTORY_UNKNOWN                 0u
#define RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED           1u
#define RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED             2u

#define RPM_GLINK_HANDOFF_OUTCOME_INVALID                 0u
#define RPM_GLINK_HANDOFF_OUTCOME_NEVER_ESTABLISHED       1u
#define RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE 2u
#define RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_OPEN_FAILED      3u
#define RPM_GLINK_HANDOFF_OUTCOME_PUBLISHED_INCOMPLETE    4u
#define RPM_GLINK_HANDOFF_OUTCOME_POST_CLEANUP_ACCESS      5u
#define RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE   6u
#define RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE 7u

#define RPM_GLINK_HANDOFF_BLOCK_FORMAT                    0x00000001u
#define RPM_GLINK_HANDOFF_BLOCK_CRC                       0x00000002u
#define RPM_GLINK_HANDOFF_BLOCK_CROSS_BOOT                0x00000004u
#define RPM_GLINK_HANDOFF_BLOCK_ATTEMPT                   0x00000008u
#define RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY            0x00000010u
#define RPM_GLINK_HANDOFF_BLOCK_SEQUENCE                  0x00000020u
#define RPM_GLINK_HANDOFF_BLOCK_CONFLICT                  0x00000040u
#define RPM_GLINK_HANDOFF_BLOCK_COVERAGE                  0x00000080u
#define RPM_GLINK_HANDOFF_BLOCK_HISTORY_UNKNOWN           0x00000100u
#define RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT             0x00000200u
#define RPM_GLINK_HANDOFF_BLOCK_PROBE_FAILURE             0x00000400u
#define RPM_GLINK_HANDOFF_BLOCK_POST_ACCESS               0x00000800u
#define RPM_GLINK_HANDOFF_BLOCK_REMOTE_UNOBSERVED         0x00001000u
#define RPM_GLINK_HANDOFF_BLOCK_GLOBAL_UNOBSERVED         0x00002000u
#define RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY        0x00004000u

/* Eight 32-bit payload words are stored in CountFirst[0..3] and
   CountSecond[0..3] of the existing RPM_EBS_EVENT. */
#define RPM_GLINK_HANDOFF_PAYLOAD_WORDS                   8u

/* PROBE_ENTER payload. */
#define RPM_GLINK_HANDOFF_ENTER_HISTORY_STATE             0u
#define RPM_GLINK_HANDOFF_ENTER_PRIOR_OPEN_OK             1u
#define RPM_GLINK_HANDOFF_ENTER_PRIOR_OPEN_FAIL           2u
#define RPM_GLINK_HANDOFF_ENTER_PROBE_GENERATION          3u
#define RPM_GLINK_HANDOFF_ENTER_PROBE_ORIGIN              4u
#define RPM_GLINK_HANDOFF_ENTER_PRODUCER_CONNECTED        5u
#define RPM_GLINK_HANDOFF_ENTER_HISTORY_COVERAGE          6u
#define RPM_GLINK_HANDOFF_ENTER_IMAGE_LOAD_SERIAL         7u
#define RPM_GLINK_HANDOFF_PROBE_ORIGIN_BODY               0u
#define RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER        1u

/* OPEN_RESULT payload. */
#define RPM_GLINK_HANDOFF_OPEN_CALLS                      0u
#define RPM_GLINK_HANDOFF_OPEN_RETURNS                    1u
#define RPM_GLINK_HANDOFF_OPEN_LAST_RESULT                2u
#define RPM_GLINK_HANDOFF_OPEN_FAILURES                   3u

/* TX_PUBLISH payload: [0..3] counters, [4..7] last four AP indices. */
#define RPM_GLINK_HANDOFF_TX_ATTEMPTS                     0u
#define RPM_GLINK_HANDOFF_TX_PUBLISHED                    1u
#define RPM_GLINK_HANDOFF_TX_LAST_RESULT                  2u
#define RPM_GLINK_HANDOFF_TX_FAILURES                     3u
#define RPM_GLINK_HANDOFF_INDEX_TX_READ                   4u
#define RPM_GLINK_HANDOFF_INDEX_TX_WRITE                  5u
#define RPM_GLINK_HANDOFF_INDEX_RX_READ                   6u
#define RPM_GLINK_HANDOFF_INDEX_RX_WRITE                  7u

/* WAIT_RESULT payload. */
#define RPM_GLINK_HANDOFF_WAIT_SCANS                      0u
#define RPM_GLINK_HANDOFF_WAIT_ZERO_SEEN                  1u
#define RPM_GLINK_HANDOFF_WAIT_TIMEOUT_FLAG               2u
#define RPM_GLINK_HANDOFF_WAIT_LAST_NONZERO_MASK          3u

/* POST_ACCESS payload. */
#define RPM_GLINK_HANDOFF_POST_COUNT                      0u
#define RPM_GLINK_HANDOFF_POST_KIND_MASK                  1u

/* PROBE_EXIT payload. */
#define RPM_GLINK_HANDOFF_EXIT_COVERAGE_OK                0u
#define RPM_GLINK_HANDOFF_EXIT_OPEN_CALLS                 1u
#define RPM_GLINK_HANDOFF_EXIT_OPEN_FAILURES              2u
#define RPM_GLINK_HANDOFF_EXIT_TX_PUBLISHED               3u
#define RPM_GLINK_HANDOFF_EXIT_WAIT_SCANS                 4u
#define RPM_GLINK_HANDOFF_EXIT_ZERO_SEEN                  5u
#define RPM_GLINK_HANDOFF_EXIT_POST_ACCESS                6u
#define RPM_GLINK_HANDOFF_EXIT_FIRST_FAILURE               7u

#define RPM_GLINK_HANDOFF_INDEX_MASK                      0x0000000fu

typedef struct {
  RPM_EBS_U32  FormatValid;
  RPM_EBS_U32  Attempt;
  RPM_EBS_U32  Outcome;
  RPM_EBS_U32  Blockers;
  RPM_EBS_U32  CoverageValid;
  RPM_EBS_U32  HistoryState;
  RPM_EBS_U32  OpenCalls;
  RPM_EBS_U32  OpenFailures;
  RPM_EBS_U32  TxAttempts;
  RPM_EBS_U32  TxPublished;
  RPM_EBS_U32  TxFailures;
  RPM_EBS_U32  WaitScans;
  RPM_EBS_U32  ZeroSeen;
  RPM_EBS_U32  PostAccess;
  RPM_EBS_U32  LocalPathComplete;
  RPM_EBS_U32  RemoteResetProven;
  RPM_EBS_U32  GlobalExclusionProven;
} RPM_GLINK_HANDOFF_ASSESSMENT;

static inline RPM_EBS_U32
RpmGlinkHandoffAppendEvent (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U32   Flags,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  const RPM_EBS_U32 Payload[RPM_GLINK_HANDOFF_PAYLOAD_WORDS],
  RPM_EBS_U32   FailureReason
  )
{
  RPM_EBS_SNAPSHOT Snapshot;
  RPM_EBS_U32      Index;

  if ((Record == (RPM_EBS_U8 *)0) ||
      (Payload == (const RPM_EBS_U32 *)0)) {
    return 0u;
  }
  RpmEbsZero ((RPM_EBS_U8 *)&Snapshot, (RPM_EBS_U32)sizeof (Snapshot));
  Snapshot.ContextValid = 1u;
  Snapshot.Context = ImageBase;
  Snapshot.QueueValidMask = RPM_GLINK_HANDOFF_INDEX_MASK;
  Snapshot.QueueStableMask = RPM_GLINK_HANDOFF_INDEX_MASK;
  Snapshot.ScalarValidMask = 3u;
  Snapshot.ScalarStableMask = 3u;
  for (Index = 0u; Index < 4u; Index++) {
    Snapshot.CountFirst[Index] = Payload[Index];
    Snapshot.CountSecond[Index] = Payload[Index + 4u];
  }
  return RpmEbsCaptureAppendEvent (
           Record, Attempt, Stage, Flags, Tick, ImageBase,
           CallbackAddress, 0u, &Snapshot, FailureReason
           );
}

static inline RPM_EBS_U32
RpmGlinkHandoffMemEqual (
  const RPM_EBS_U8  *A,
  const RPM_EBS_U8  *B,
  RPM_EBS_U32        Length
  )
{
  RPM_EBS_U32 Index;
  if ((A == (const RPM_EBS_U8 *)0) || (B == (const RPM_EBS_U8 *)0)) return 0u;
  for (Index = 0u; Index < Length; Index++) {
    if (A[Index] != B[Index]) return 0u;
  }
  return 1u;
}

static inline RPM_EBS_U32
RpmGlinkHandoffIsCustomStage (
  RPM_EBS_U32  Stage
  )
{
  return (Stage >= RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER &&
          Stage <= RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT) ? 1u : 0u;
}

static inline RPM_EBS_U32
RpmGlinkHandoffPayloadWord (
  const RPM_EBS_EVENT  *Event,
  RPM_EBS_U32            Index
  )
{
  if (Event == (const RPM_EBS_EVENT *)0 || Index >= RPM_GLINK_HANDOFF_PAYLOAD_WORDS) return 0u;
  return (Index < 4u) ? Event->CountFirst[Index] : Event->CountSecond[Index - 4u];
}

static inline RPM_EBS_U32
RpmGlinkHandoffIsZeroMaskValid (
  RPM_EBS_U32  Mask
  )
{
  return ((Mask & ~RPM_GLINK_HANDOFF_INDEX_MASK) == 0u) ? 1u : 0u;
}

static inline void
RpmGlinkHandoffAssess (
  const RPM_EBS_U8            *Record,
  RPM_EBS_U64                  ExpectedBootNonce,
  const RPM_EBS_U8            *ExpectedGlinkSha256,
  RPM_EBS_U64                  ExpectedGlinkBase,
  RPM_GLINK_HANDOFF_ASSESSMENT *Out
  )
{
  RPM_EBS_HEADER Header;
  RPM_EBS_EVENT  Event;
  RPM_EBS_U32    Index;
  RPM_EBS_U32    SelectedAttempt;
  RPM_EBS_U32    LastTickValid;
  RPM_EBS_U64    LastTick;
  RPM_EBS_U32    NonZero;
  RPM_EBS_U32    EnterCount;
  RPM_EBS_U32    ExitCount;
  RPM_EBS_U32    OpenCount;
  RPM_EBS_U32    TxCount;
  RPM_EBS_U32    WaitCount;
  RPM_EBS_U32    PostCount;
  RPM_EBS_U32    SuccessCount;
  RPM_EBS_U32    FailedSuccessCount;
  RPM_EBS_U32    EnterPos;
  RPM_EBS_U32    ExitPos;
  RPM_EBS_U32    SuccessPos;
  RPM_EBS_U32    OpenPos;
  RPM_EBS_U32    TxPos;
  RPM_EBS_U32    WaitPos;
  RPM_EBS_U32    PostPos;
  RPM_EBS_U32    EnterFlags;
  RPM_EBS_U32    ExitFlags;
  RPM_EBS_U32    BeforeCount;
  RPM_EBS_U32    AfterCount;
  RPM_EBS_U32    BeforePos;
  RPM_EBS_U32    AfterPos;
  RPM_EBS_U32    BeforeFlags;
  RPM_EBS_U32    AfterFlags;
  RPM_EBS_U32    BeforeFailure;
  RPM_EBS_U32    AfterFailure;
  RPM_EBS_U64    BeforeImageBase;
  RPM_EBS_U64    AfterImageBase;
  RPM_EBS_U64    BeforeCallback;
  RPM_EBS_U64    AfterCallback;
  RPM_EBS_U32    BoundaryValid;
  RPM_EBS_U32    EnterHistory;
  RPM_EBS_U32    EnterWrapperOnly;
  RPM_EBS_U32    EnterProbeOrigin;
  RPM_EBS_U32    WrapperOnly;
  RPM_EBS_U32    PriorOpenOk;
  RPM_EBS_U32    OpenCalls;
  RPM_EBS_U32    OpenReturns;
  RPM_EBS_U32    OpenLastResult;
  RPM_EBS_U32    OpenFailures;
  RPM_EBS_U32    TxAttempts;
  RPM_EBS_U32    TxPublished;
  RPM_EBS_U32    TxFailures;
  RPM_EBS_U32    WaitScans;
  RPM_EBS_U32    ZeroSeen;
  RPM_EBS_U32    TimeoutSeen;
  RPM_EBS_U32    PostAccess;
  RPM_EBS_U32    ExitCoverage;
  RPM_EBS_U32    ExitCountsConsistent;
  RPM_EBS_U32    IndexValid;
  RPM_EBS_U64    ExpectedCallback;
  RPM_EBS_U64    ExpectedEntryCallback;
  RPM_EBS_U64    ExpectedEventCallback;
  RPM_EBS_U32    ExpectedCrc;
  RPM_EBS_U32    ActualCrc;

  if (Out == (RPM_GLINK_HANDOFF_ASSESSMENT *)0) {
    return;
  }
  RpmEbsZero ((RPM_EBS_U8 *)Out, (RPM_EBS_U32)sizeof (*Out));
  Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_INVALID;
  Out->Blockers = RPM_GLINK_HANDOFF_BLOCK_FORMAT;

  if ((Record == (const RPM_EBS_U8 *)0) ||
      !RpmEbsCaptureReadHeader (Record, &Header) ||
      (Header.State != 2u) ||
      (Header.Version != RPM_EBS_CAPTURE_VERSION) ||
      (Header.TotalSize != RPM_EBS_CAPTURE_SIZE) ||
      (Header.EventCount == 0u) ||
      (Header.EventCount > RPM_EBS_CAPTURE_MAX_EVENTS) ||
      (Header.AttemptsUsed == 0u) ||
      (Header.AttemptsUsed > RPM_EBS_CAPTURE_MAX_ATTEMPTS) ||
      (Header.LastSuccessAttempt == 0u) ||
      (Header.LastSuccessAttempt > Header.AttemptsUsed)) {
    return;
  }

  ExpectedCrc = RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET);
  ActualCrc = RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET);
  if (ExpectedCrc != ActualCrc) {
    Out->Blockers = RPM_GLINK_HANDOFF_BLOCK_CRC;
    return;
  }
  if ((Header.NextSequence != Header.EventCount + 1u) ||
      (Header.GlinkImageSize != RPM_EBS_GLINK_IMAGE_SIZE) ||
      (Header.GlinkImageBase == 0u) ||
      ((ExpectedGlinkBase != 0u) &&
       (ExpectedGlinkBase != Header.GlinkImageBase))) {
    Out->Blockers = RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY;
    return;
  }
  NonZero = 0u;
  for (Index = 0u; Index < 32u; Index++) { NonZero |= Header.GlinkSha256[Index]; }
  if ((NonZero == 0u) ||
      ((ExpectedGlinkSha256 != (const RPM_EBS_U8 *)0) &&
       !RpmGlinkHandoffMemEqual (Header.GlinkSha256, ExpectedGlinkSha256, 32u))) {
    Out->Blockers = RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY;
    return;
  }
  Out->Blockers = 0u;
  Out->FormatValid = 1u;
  Out->Attempt = Header.LastSuccessAttempt;
  SelectedAttempt = Header.LastSuccessAttempt;
  if ((ExpectedBootNonce != 0u) && (ExpectedBootNonce != Header.BootNonce)) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CROSS_BOOT;
    Out->FormatValid = 0u;
  }
  if (Header.BootNonce == 0u) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CROSS_BOOT;
    Out->FormatValid = 0u;
  }
  if (Header.CaptureFailures != 0u) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
    Out->FormatValid = 0u;
  }

  LastTickValid = 0u;
  LastTick = 0u;
  EnterCount = 0u;
  ExitCount = 0u;
  OpenCount = 0u;
  TxCount = 0u;
  WaitCount = 0u;
  PostCount = 0u;
  SuccessCount = 0u;
  FailedSuccessCount = 0u;
  EnterPos = 0u;
  ExitPos = 0u;
  SuccessPos = 0u;
  OpenPos = 0u;
  TxPos = 0u;
  WaitPos = 0u;
  PostPos = 0u;
  EnterFlags = 0u;
  ExitFlags = 0u;
  BeforeCount = 0u;
  AfterCount = 0u;
  BeforePos = 0u;
  AfterPos = 0u;
  BeforeFlags = 0u;
  AfterFlags = 0u;
  BeforeFailure = 0u;
  AfterFailure = 0u;
  BeforeImageBase = 0u;
  AfterImageBase = 0u;
  BeforeCallback = 0u;
  AfterCallback = 0u;
  BoundaryValid = 1u;
  EnterHistory = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  EnterWrapperOnly = 0u;
  EnterProbeOrigin = RPM_GLINK_HANDOFF_PROBE_ORIGIN_BODY;
  WrapperOnly = 0u;
  PriorOpenOk = 0u;
  OpenCalls = 0u;
  OpenReturns = 0u;
  OpenLastResult = 0u;
  OpenFailures = 0u;
  TxAttempts = 0u;
  TxPublished = 0u;
  TxFailures = 0u;
  WaitScans = 0u;
  ZeroSeen = 0u;
  TimeoutSeen = 0u;
  PostAccess = 0u;
  ExitCoverage = 0u;
  ExitCountsConsistent = 1u;
  IndexValid = 1u;
  ExpectedCallback = Header.GlinkImageBase + RPM_EBS_GLINK_BODY_RVA;
  ExpectedEntryCallback = Header.GlinkImageBase + RPM_EBS_GLINK_ENTRY_RVA;

  for (Index = 0u; Index < Header.EventCount; Index++) {
    if (!RpmEbsCaptureReadEvent (Record, Index, &Event)) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_SEQUENCE;
      break;
    }
    if ((Event.Sequence != Index + 1u) ||
        ((Event.Flags & RPM_EBS_EVENT_FLAG_PRESENT) == 0u) ||
        (Event.Attempt == 0u) || (Event.Attempt > Header.AttemptsUsed)) {
      Out->Blockers |= (Event.Sequence != Index + 1u) ?
                         RPM_GLINK_HANDOFF_BLOCK_SEQUENCE :
                         RPM_GLINK_HANDOFF_BLOCK_ATTEMPT;
      Out->FormatValid = 0u;
    }
    if ((LastTickValid != 0u) && (Event.Tick < LastTick)) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_SEQUENCE;
      Out->FormatValid = 0u;
    }
    LastTick = Event.Tick;
    LastTickValid = 1u;
    if (Event.Attempt != SelectedAttempt) {
      continue;
    }
    if (Event.Stage == RPM_EBS_STAGE_GLINK_BEFORE) {
      BeforeCount++;
      if (BeforeCount == 1u) {
        BeforePos = Event.Sequence;
        BeforeFlags = Event.Flags;
        BeforeFailure = Event.FailureReason;
        BeforeImageBase = Event.ImageBase;
        BeforeCallback = Event.CallbackAddress;
      }
    } else if (Event.Stage == RPM_EBS_STAGE_GLINK_AFTER) {
      AfterCount++;
      if (AfterCount == 1u) {
        AfterPos = Event.Sequence;
        AfterFlags = Event.Flags;
        AfterFailure = Event.FailureReason;
        AfterImageBase = Event.ImageBase;
        AfterCallback = Event.CallbackAddress;
      }
    }
    if (Event.Stage == RPM_EBS_STAGE_EBS_SUCCESS) {
      SuccessCount++;
      if (SuccessPos == 0u) SuccessPos = Event.Sequence;
    }
    if (Event.Stage == RPM_EBS_STAGE_EBS_FAILED) {
      FailedSuccessCount++;
    }
    if (!RpmGlinkHandoffIsCustomStage (Event.Stage)) {
      continue;
    }
    ExpectedEventCallback = ExpectedCallback;
    if ((Event.Stage == RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER) &&
        ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER) != 0u)) {
      ExpectedEventCallback = ExpectedEntryCallback;
    }
    if ((Event.ImageBase != Header.GlinkImageBase) ||
        (Event.CallbackAddress != ExpectedEventCallback)) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY;
      Out->FormatValid = 0u;
    }
    if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER) {
      EnterCount++;
      if (EnterCount == 1u) {
        EnterPos = Event.Sequence;
        EnterFlags = Event.Flags;
        EnterWrapperOnly = ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER) != 0u) ? 1u : 0u;
        EnterProbeOrigin = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_ENTER_PROBE_ORIGIN);
        EnterHistory = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_ENTER_HISTORY_STATE);
        PriorOpenOk = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_ENTER_PRIOR_OPEN_OK);
        if (EnterWrapperOnly != 0u) {
          if (EnterProbeOrigin != RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER) {
            Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
          }
          Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY;
        } else if ((EnterProbeOrigin != RPM_GLINK_HANDOFF_PROBE_ORIGIN_BODY) &&
                   (EnterProbeOrigin != 0u)) {
          Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
        }
      }
    } else if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_OPEN_RESULT) {
      OpenCount++;
      if (OpenPos == 0u) OpenPos = Event.Sequence;
      OpenCalls = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_OPEN_CALLS);
      OpenReturns = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_OPEN_RETURNS);
      OpenLastResult = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_OPEN_LAST_RESULT);
      OpenFailures = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_OPEN_FAILURES);
      if ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_OPEN_CALLED) == 0u) {
        Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      }
      if (((OpenLastResult == 0u) ?
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_OPEN_SUCCEEDED) == 0u) :
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_OPEN_SUCCEEDED) != 0u))) {
        Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      }
    } else if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_TX_PUBLISH) {
      TxCount++;
      if (TxPos == 0u) TxPos = Event.Sequence;
      TxAttempts = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_TX_ATTEMPTS);
      TxPublished = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_TX_PUBLISHED);
      TxFailures = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_TX_FAILURES);
      if ((TxPublished != 0u) &&
          ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_TX_PUBLISHED) == 0u)) {
        Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      }
      if ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID) == 0u) {
        IndexValid = 0u;
      }
    } else if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_WAIT_RESULT) {
      WaitCount++;
      if (WaitPos == 0u) WaitPos = Event.Sequence;
      WaitScans = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_WAIT_SCANS);
      ZeroSeen = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_WAIT_ZERO_SEEN);
      TimeoutSeen = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_WAIT_TIMEOUT_FLAG);
      if (((Event.Flags & RPM_GLINK_HANDOFF_FLAG_WAIT_ENTERED) == 0u) ||
          ((ZeroSeen != 0u) &&
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_WAIT_ALL_ZERO) == 0u)) ||
          ((ZeroSeen == 0u) &&
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_WAIT_ALL_ZERO) != 0u)) ||
          ((TimeoutSeen != 0u) &&
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_WAIT_TIMEOUT) == 0u)) ||
          ((TimeoutSeen == 0u) &&
           ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_WAIT_TIMEOUT) != 0u)) ||
          ((ZeroSeen != 0u) && (TimeoutSeen != 0u)) ||
          ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID) == 0u) ||
          !RpmGlinkHandoffIsZeroMaskValid (
             RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_WAIT_LAST_NONZERO_MASK))) {
        Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      }
    } else if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_POST_ACCESS) {
      PostCount++;
      if (PostPos == 0u) PostPos = Event.Sequence;
      PostAccess = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_POST_COUNT);
      if (((Event.Flags & RPM_GLINK_HANDOFF_FLAG_POST_ACCESS) == 0u) ||
          ((Event.Flags & RPM_GLINK_HANDOFF_FLAG_INDEX_SNAPSHOT_VALID) == 0u)) {
        Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      }
    } else if (Event.Stage == RPM_GLINK_HANDOFF_STAGE_PROBE_EXIT) {
      ExitCount++;
      if (ExitCount == 1u) {
        ExitPos = Event.Sequence;
        ExitFlags = Event.Flags;
        ExitCoverage = RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_COVERAGE_OK);
        if ((RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_OPEN_CALLS) != OpenCalls) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_OPEN_FAILURES) != OpenFailures) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_TX_PUBLISHED) != TxPublished) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_WAIT_SCANS) != WaitScans) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_ZERO_SEEN) != ZeroSeen) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_POST_ACCESS) != PostAccess) ||
            (RpmGlinkHandoffPayloadWord (&Event, RPM_GLINK_HANDOFF_EXIT_FIRST_FAILURE) != 0u)) {
          ExitCountsConsistent = 0u;
        }
      }
    }
  }

  WrapperOnly = ((EnterWrapperOnly != 0u) && (ExitCount == 0u) &&
                 (OpenCount == 0u) && (TxCount == 0u) &&
                 (WaitCount == 0u) && (PostCount == 0u)) ? 1u : 0u;
  if ((BeforeCount != 1u) || (AfterCount != 1u)) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT;
    Out->FormatValid = 0u;
    BoundaryValid = 0u;
  }
  if ((BeforeCount > 1u) || (AfterCount > 1u)) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
    Out->FormatValid = 0u;
    BoundaryValid = 0u;
  }
  if ((BeforeCount == 1u) && (AfterCount == 1u)) {
    if ((BeforeImageBase != Header.GlinkImageBase) ||
        (AfterImageBase != Header.GlinkImageBase) ||
        (BeforeCallback != ExpectedEntryCallback) ||
        (AfterCallback != ExpectedEntryCallback)) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY;
      Out->FormatValid = 0u;
      BoundaryValid = 0u;
    }
    if ((BeforeFailure != 0u) || (AfterFailure != 0u) ||
        ((BeforeFlags & (RPM_EBS_EVENT_FLAG_PRESENT |
                         RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK)) !=
         (RPM_EBS_EVENT_FLAG_PRESENT | RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK)) ||
        ((AfterFlags & (RPM_EBS_EVENT_FLAG_PRESENT |
                        RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED |
                        RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK)) !=
         (RPM_EBS_EVENT_FLAG_PRESENT | RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED |
          RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK))) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      Out->FormatValid = 0u;
      BoundaryValid = 0u;
    }
    if ((EnterCount != 1u) ||
        ((ExitCount != 1u) && (WrapperOnly == 0u)) ||
        (SuccessPos == 0u) || (BeforePos == 0u) || (AfterPos == 0u) ||
        (BeforePos >= EnterPos) ||
        ((ExitCount == 1u) && (ExitPos >= AfterPos)) ||
        (AfterPos >= SuccessPos)) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
      Out->FormatValid = 0u;
      BoundaryValid = 0u;
    }
  }
  if ((LastTickValid != 0u) && (Header.LastTick != LastTick)) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
    Out->FormatValid = 0u;
  }
  if (Header.AttemptsUsed != Header.LastSuccessAttempt) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_ATTEMPT;
    Out->FormatValid = 0u;
  }
  if ((EnterCount != 1u) ||
      ((ExitCount != 1u) && (WrapperOnly == 0u)) ||
      (OpenCount > 1u) || (TxCount > 1u) || (WaitCount > 1u) ||
      (PostCount > 1u) || ((ExitCount == 1u) && (EnterPos >= ExitPos))) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT;
  }
  if ((SuccessCount != 1u) ||
      ((ExitCount == 1u) && (ExitPos == 0u)) || (SuccessPos == 0u) ||
      ((ExitCount == 1u) && (ExitPos >= SuccessPos)) ||
      ((OpenCount != 0u) && ((OpenPos <= EnterPos) || (OpenPos >= ExitPos))) ||
      ((TxCount != 0u) && ((TxPos <= EnterPos) || (TxPos >= ExitPos))) ||
      ((WaitCount != 0u) && ((WaitPos <= EnterPos) || (WaitPos >= ExitPos))) ||
      ((PostCount != 0u) && ((PostPos <= WaitPos) || (PostPos >= ExitPos)))) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
  }
  if ((EnterCount > 1u) || (ExitCount > 1u) ||
      (OpenCount > 1u) || (TxCount > 1u) || (WaitCount > 1u) ||
      (PostCount > 1u) ||
      ((TxCount != 0u) && ((OpenCount == 0u) || (TxPos <= OpenPos))) ||
      ((WaitCount != 0u) && ((TxCount == 0u) || (WaitPos <= TxPos))) ||
      ((PostCount != 0u) && ((WaitCount == 0u) || (PostPos <= WaitPos)))) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
  }
  if ((EnterFlags & RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP) == 0u) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
  }
  if (((EnterFlags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) == 0u) ||
      ((ExitFlags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) == 0u) ||
      (ExitCoverage == 0u) ||
      ((ExitFlags & RPM_GLINK_HANDOFF_FLAG_PROBE_COMPLETE) == 0u)) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_COVERAGE;
  }
  if (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED) {
    if (PriorOpenOk != 0u) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
    }
  } else if (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED) {
    if (PriorOpenOk == 0u) {
      Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
    }
  } else if (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_HISTORY_UNKNOWN;
  } else {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
  }
  if (((OpenCount != 0u) && (OpenCalls == 0u)) ||
      ((TxCount != 0u) && (TxAttempts == 0u)) ||
      ((WaitCount != 0u) && (WaitScans == 0u)) ||
      ((ExitCountsConsistent == 0u) || (IndexValid == 0u) ||
       (SuccessCount != 1u) || (FailedSuccessCount != 0u))) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_CONFLICT;
  }
  if ((EnterWrapperOnly == 0u) &&
      (EnterFlags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) != 0u &&
      (ExitFlags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) != 0u &&
      (ExitCoverage != 0u)) {
    Out->CoverageValid = 1u;
  }
  if (EnterWrapperOnly != 0u) {
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY;
    Out->CoverageValid = 0u;
  }
  Out->HistoryState = EnterHistory;
  Out->OpenCalls = OpenCalls;
  Out->OpenFailures = OpenFailures;
  Out->TxAttempts = TxAttempts;
  Out->TxPublished = TxPublished;
  Out->TxFailures = TxFailures;
  Out->WaitScans = WaitScans;
  Out->ZeroSeen = ZeroSeen;
  Out->PostAccess = PostAccess;
  Out->LocalPathComplete =
      (BoundaryValid != 0u) &&
      (Out->CoverageValid != 0u) &&
      (SuccessCount == 1u) &&
      (OpenCalls != 0u) &&
      (OpenReturns == OpenCalls) &&
      (OpenFailures == 0u) &&
      (OpenLastResult == 0u) &&
      (TxPublished != 0u) &&
      (TxAttempts == TxPublished) &&
      (TxFailures == 0u) &&
      (ZeroSeen != 0u) &&
      (TimeoutSeen == 0u) &&
      (PostAccess == 0u) &&
      (ExitCountsConsistent != 0u) ? 1u : 0u;

  if ((Out->Blockers & (RPM_GLINK_HANDOFF_BLOCK_FORMAT |
                         RPM_GLINK_HANDOFF_BLOCK_CRC |
                         RPM_GLINK_HANDOFF_BLOCK_CROSS_BOOT |
                         RPM_GLINK_HANDOFF_BLOCK_ATTEMPT |
                         RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY |
                         RPM_GLINK_HANDOFF_BLOCK_SEQUENCE |
                         RPM_GLINK_HANDOFF_BLOCK_CONFLICT |
                         RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT)) != 0u) {
    Out->FormatValid = 0u;
    Out->LocalPathComplete = 0u;
  }
  if ((Out->FormatValid == 0u) ||
      ((Out->Blockers & (RPM_GLINK_HANDOFF_BLOCK_SEQUENCE |
                         RPM_GLINK_HANDOFF_BLOCK_ATTEMPT |
                         RPM_GLINK_HANDOFF_BLOCK_IMAGE_IDENTITY |
                         RPM_GLINK_HANDOFF_BLOCK_CONFLICT |
                         RPM_GLINK_HANDOFF_BLOCK_MISSING_EVENT)) != 0u)) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE;
    return;
  }

  if (PostAccess != 0u) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_POST_CLEANUP_ACCESS;
    Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_POST_ACCESS;
  } else if (Out->CoverageValid == 0u) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE;
  } else if (OpenCalls == 0u) {
    if (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED) {
      Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_NEVER_ESTABLISHED;
    } else {
      Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE;
    }
  } else if ((OpenFailures != 0u) || (OpenLastResult != 0u)) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_OPEN_FAILED;
  } else if ((TxPublished != 0u) &&
             ((ZeroSeen == 0u) || (TxFailures != 0u))) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_PUBLISHED_INCOMPLETE;
  } else if ((Out->LocalPathComplete != 0u) &&
             (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED)) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE;
  } else if ((Out->LocalPathComplete != 0u) &&
             (EnterHistory == RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED)) {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE;
  } else {
    Out->Outcome = RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE;
  }

  /* These are deliberately never promoted by this prototype. */
  Out->RemoteResetProven = 0u;
  Out->GlobalExclusionProven = 0u;
  Out->Blockers |= RPM_GLINK_HANDOFF_BLOCK_REMOTE_UNOBSERVED |
                   RPM_GLINK_HANDOFF_BLOCK_GLOBAL_UNOBSERVED;
}

#endif
