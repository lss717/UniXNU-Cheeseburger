// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.97 same-boot, read-only trace-bundle assembly helpers.
//
// This is a bounded summary of already-captured R2.40/R2.61/R2.95 data.  It
// performs no firmware service call, MMIO read, RPM transaction or USB action.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "../DarwinBoot/DarwinBootPkg/Driver/RpmTraceBundle.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsTailDiag.h"

#define RPM_TRACE_EBS_NPA_FLAG_PRE_VALID          (1u << 0)
#define RPM_TRACE_EBS_NPA_FLAG_POST_VALID         (1u << 1)
#define RPM_TRACE_EBS_NPA_FLAG_CONTEXT_STABLE     (1u << 2)
#define RPM_TRACE_EBS_NPA_FLAG_ALLOC_VERIFIED     (1u << 3)
#define RPM_TRACE_EBS_NPA_FLAG_QUEUES_EMPTY       (1u << 4)
#define RPM_TRACE_EBS_NPA_FLAG_UNFINISHED         (1u << 5)
#define RPM_TRACE_EBS_NPA_FLAG_COMPLETED_UNRETIRED (1u << 6)
#define RPM_TRACE_EBS_NPA_FLAG_WAITER_ACTIVE      (1u << 7)
#define RPM_TRACE_EBS_NPA_FLAG_COUNTS_COMPARABLE  (1u << 8)

typedef struct {
  uint32_t Present;
  uint32_t HeaderValid;
  uint32_t AssessmentValid;
  uint32_t StatusDecoded;
  uint32_t GlinkHandoffPresent;
  uint32_t GlinkHandoffValid;
  uint32_t EventAvailable;
  uint32_t OrderDiagnosticsPresent;
  const RPM_EBS_HEADER *Header;
  const RPM_EBS_ASSESSMENT *Assessment;
  const RPM_EBS_STATUS *Status;
  const RPM_EBS_EVENT *Events;
  const RPM_EBS_ORDER_DIAGNOSTICS *OrderDiagnostics;
} RPM_TRACE_EBS_SOURCE;

typedef struct {
  uint32_t Phase;
  uint32_t Status;
  uint32_t Gate;
  uint32_t ChangeClass;
  uint32_t DeltaMask;
  uint32_t LocalOps;
  uint32_t LocalOpsDelta;
  uint32_t Reads;
  uint32_t TxOffset;
  uint32_t TxBytes;
  uint32_t RxOffset;
  uint32_t RxBytes;
  uint32_t TxRead;
  uint32_t TxWrite;
  uint32_t RxRead;
  uint32_t RxWrite;
  uint32_t TxRead2;
  uint32_t TxWrite2;
  uint32_t RxRead2;
  uint32_t RxWrite2;
  uint32_t Valid;
  uint32_t TxValid;
  uint32_t RxValid;
  uint32_t TxStable;
  uint32_t RxStable;
  uint32_t TocRc;
  uint64_t Nonce;
} RPM_TRACE_AP_INPUT;

static inline uint32_t
RpmTraceBundleUsbFormatValid(const RPM_USB_DIAG_RECORD *Record)
{
  uint32_t Index;
  if (Record == NULL) { return 0u; }
  const uint32_t RequiredFlags = RPM_USB_DIAG_FLAG_READ_ONLY |
                                 RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD |
                                 RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES;
  if ((Record->Header.Magic != RPM_USB_DIAG_MAGIC) ||
      (Record->Header.Version != RPM_USB_DIAG_VERSION) ||
      (Record->Header.HeaderSize != RPM_USB_DIAG_HEADER_SIZE) ||
      (Record->Header.TotalSize != RPM_USB_DIAG_SIZE) ||
      ((Record->Header.Flags & RequiredFlags) != RequiredFlags) ||
      (Record->Header.BootNonce == 0u) ||
      (Record->Trailer.HandoffRecordValid != 0u) ||
      (Record->Trailer.HandoffKind != RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY) ||
      (Record->Trailer.Crc32 != RpmUsbDiagCrc32(
           (const uint8_t *)Record, RPM_USB_DIAG_CRC_OFFSET))) {
    return 0u;
  }
  for (Index = 0u; Index < RPM_USB_DIAG_PHASE_COUNT; ++Index) {
    if (Record->Phases[Index].State > RPM_USB_DIAG_STATE_UNOBSERVABLE) {
      return 0u;
    }
  }
  return Record->Callback.State <= RPM_USB_DIAG_CALLBACK_INVALID ? 1u : 0u;
}

static inline uint32_t
RpmTraceBundleUsbCallbackComplete(const RPM_USB_DIAG_RECORD *Record)
{
  const uint32_t Need = RPM_USB_DIAG_CALLBACK_FLAG_IDENTITY_VERIFIED |
                        RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED |
                        RPM_USB_DIAG_CALLBACK_FLAG_AFTER_CAPTURED;
  return ((Record != NULL) &&
          (Record->Callback.State == RPM_USB_DIAG_CALLBACK_RETURNED) &&
          (Record->Callback.Failure == RPM_USB_DIAG_FAIL_NONE) &&
          (Record->Callback.EnterCount == 1u) &&
          (Record->Callback.ReturnCount == 1u) &&
          ((Record->Callback.Flags & Need) == Need)) ? 1u : 0u;
}

static inline void
RpmTraceBundleInit(
  RPM_TRACE_BUNDLE *Bundle,
  uint32_t BootId,
  uint64_t SampleTimer
  )
{
  if (Bundle == NULL) { return; }
  memset(Bundle, 0, sizeof(*Bundle));
  Bundle->Header.Magic = RPM_TRACE_BUNDLE_MAGIC;
  Bundle->Header.Version = RPM_TRACE_BUNDLE_VERSION;
  Bundle->Header.HeaderSize = RPM_TRACE_BUNDLE_HEADER_SIZE;
  Bundle->Header.TotalSize = RPM_TRACE_BUNDLE_SIZE;
  Bundle->Header.Flags = RPM_TRACE_BUNDLE_FLAG_NO_FW_ACTIONS;
  Bundle->Header.BootId = BootId;
  Bundle->Header.SampleTimer = SampleTimer;
  Bundle->Header.UsbStatus = RPM_TRACE_PART_NOT_SELECTED;
  Bundle->Header.EbsStatus = RPM_TRACE_PART_NOT_SELECTED;
  Bundle->Header.RadarStatus = RPM_TRACE_PART_NOT_SELECTED;
  if (BootId == 0u) {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_BOOT_ID_MISSING;
  }
}

static inline void
RpmTraceBundleImportUsb(
  RPM_TRACE_BUNDLE *Bundle,
  uint32_t Present,
  const RPM_USB_DIAG_RECORD *Record,
  uint32_t IdentityValid
  )
{
  uint32_t FormatValid;
  if (Bundle == NULL) { return; }
  if (Present != 0u && Record != NULL) {
    memcpy(&Bundle->Usb, Record, sizeof(Bundle->Usb));
  }
  FormatValid = (Present != 0u && Record != NULL)
      ? RpmTraceBundleUsbFormatValid(Record) : 0u;
  if (Present == 0u || Record == NULL) {
    Bundle->Header.UsbStatus = RPM_TRACE_PART_MISSING;
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_USB_MISSING;
    return;
  }
  Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_USB_PRESENT;
  if ((FormatValid == 0u) || (IdentityValid == 0u)) {
    Bundle->Header.UsbStatus = RPM_TRACE_PART_INVALID;
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_USB_INVALID;
    return;
  }
  Bundle->Header.UsbStatus = RPM_TRACE_PART_VALID;
  Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_USB_VALID;
  if (RpmTraceBundleUsbCallbackComplete(Record) != 0u) {
    Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_USB_CALLBACK;
  } else {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_USB_CALLBACK;
  }
}

static inline void
RpmTraceBundleMapEvent(
  RPM_TRACE_EBS_EVENT *Out,
  const RPM_EBS_EVENT *In
  )
{
  memset(Out, 0, sizeof(*Out));
  Out->Sequence = In->Sequence;
  Out->Attempt = In->Attempt;
  Out->Stage = In->Stage;
  Out->Flags = In->Flags;
  Out->FailureReason = In->FailureReason;
  Out->WaiterFirst = In->WaiterFirst;
  Out->MessageIdFirst = In->MessageIdFirst;
  Out->AllocationGeneration = In->AllocationGeneration;
  Out->Tick = In->Tick;
  Out->CallbackAddress = In->CallbackAddress;
}

static inline void
RpmTraceBundleImportOrder(
  RPM_TRACE_BUNDLE *Bundle,
  const RPM_EBS_HEADER *Header,
  const RPM_TRACE_EBS_SOURCE *Source
  )
{
  RPM_TRACE_ORDER_DIAGNOSTICS *Out;
  const RPM_EBS_ORDER_DIAGNOSTICS *In;
  uint32_t Attempt;
  uint32_t Kind;

  if ((Bundle == NULL) || (Source == NULL)) { return; }
  Out = &Bundle->Trailer.Order;
  memset(Out, 0, sizeof(*Out));
  if ((Source->OrderDiagnosticsPresent == 0u) ||
      (Source->OrderDiagnostics == NULL)) {
    return;
  }
  In = Source->OrderDiagnostics;
  Out->Magic = RPM_TRACE_ORDER_MAGIC;
  Out->Version = RPM_TRACE_ORDER_VERSION;
  Out->Flags = In->Flags;
  Out->NextSequence = In->NextSequence;
  Out->AttemptMask = In->AttemptMask;
  Out->CompleteMask = In->CompleteMask;
  Attempt = 0u;
  if ((Header != NULL) &&
      (Header->LastSuccessAttempt >= 1u) &&
      (Header->LastSuccessAttempt <= RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    Attempt = Header->LastSuccessAttempt;
  } else if ((In->LastAttempt >= 1u) &&
             (In->LastAttempt <= RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    Attempt = In->LastAttempt;
  }
  Out->Attempt = Attempt;
  if (Attempt == 0u) { return; }
  Out->ObservedMask = RpmEbsOrderDiagObservedMask(In, Attempt);
  for (Kind = 0u; Kind < RPM_TRACE_ORDER_KIND_COUNT; Kind++) {
    Out->Sequence[Kind] = In->Sequence[Attempt - 1u][Kind];
  }
}

static inline uint32_t
RpmTraceBundleOrderExtensionPresent(const RPM_TRACE_BUNDLE *Bundle)
{
  if (Bundle == NULL) { return 0u; }
  return ((Bundle->Trailer.Order.Magic == RPM_TRACE_ORDER_MAGIC) &&
          (Bundle->Trailer.Order.Version == RPM_TRACE_ORDER_VERSION)) ? 1u : 0u;
}

static inline uint32_t
RpmTraceBundleOrderDiagnosticsValid(const RPM_TRACE_BUNDLE *Bundle)
{
  const RPM_TRACE_ORDER_DIAGNOSTICS *Order;
  uint32_t Attempt;
  uint32_t Bit;
  uint32_t Kind;
  uint32_t Seqs[RPM_TRACE_ORDER_KIND_COUNT];
  uint32_t Nested[RPM_TRACE_ORDER_KIND_COUNT];
  uint32_t Seen[RPM_TRACE_ORDER_KIND_COUNT];
  uint32_t SeenCount = 0u;
  uint32_t MaxSequence = 0u;
  uint32_t Observed = 0u;
  uint32_t NestedSeen = 0u;

  if (Bundle == NULL) { return 0u; }
  Order = &Bundle->Trailer.Order;
  if ((Order->Magic != RPM_TRACE_ORDER_MAGIC) ||
      (Order->Version != RPM_TRACE_ORDER_VERSION) ||
      ((Order->Flags & RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED) == 0u) ||
      ((Order->Flags & RPM_EBS_ORDER_DIAG_ERROR_MASK) != 0u) ||
      (Order->Attempt == 0u) ||
      (Order->Attempt > RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    return 0u;
  }
  Attempt = Order->Attempt;
  Bit = 1u << (Attempt - 1u);
  if ((Bundle->Ebs.Status != RPM_TRACE_PART_VALID) ||
      (Bundle->Ebs.SuccessAttempt != Attempt) ||
      ((Order->AttemptMask & Bit) == 0u) ||
      ((Order->CompleteMask & Bit) == 0u)) {
    return 0u;
  }
  for (Kind = 0u; Kind < RPM_TRACE_ORDER_KIND_COUNT; Kind++) {
    uint32_t Word = Order->Sequence[Kind];
    uint32_t Value;
    uint32_t Index;
    if (Word == 0u) { return 0u; }
    if ((Word & ~(RPM_EBS_ORDER_DIAG_SEQUENCE_MASK |
                  RPM_EBS_ORDER_DIAG_NESTED_BIT)) != 0u) {
      return 0u;
    }
    Value = Word & RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
    if (Value == 0u) { return 0u; }
    Nested[Kind] = ((Word & RPM_EBS_ORDER_DIAG_NESTED_BIT) != 0u) ? 1u : 0u;
    if (Nested[Kind] != 0u) {
      NestedSeen = 1u;
      if (Kind == RPM_EBS_ORDER_KIND_EBS_SUCCESS) { return 0u; }
    }
    for (Index = 0u; Index < SeenCount; Index++) {
      if (Seen[Index] == Value) { return 0u; }
    }
    Seen[SeenCount++] = Value;
    Seqs[Kind] = Value;
    Observed |= (1u << Kind);
    if (Value > MaxSequence) { MaxSequence = Value; }
  }
  if ((Observed != ((1u << RPM_TRACE_ORDER_KIND_COUNT) - 1u)) ||
      (Order->ObservedMask != Observed)) {
    return 0u;
  }
  if ((NestedSeen != 0u) &&
      ((Order->Flags & RPM_EBS_ORDER_DIAG_FLAG_NESTED) == 0u)) {
    return 0u;
  }
  if ((Order->NextSequence == 0u) ||
      (Order->NextSequence <= MaxSequence) ||
      (Order->NextSequence > RPM_EBS_ORDER_DIAG_MAX_SEQUENCE + 1u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_USB_ENTER] >=
       Seqs[RPM_EBS_ORDER_KIND_USB_RETURN]) ||
      (Seqs[RPM_EBS_ORDER_KIND_NPA_ENTER] >=
       Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN]) ||
      (Seqs[RPM_EBS_ORDER_KIND_GLINK_ENTER] >=
       Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN]) ||
      (Seqs[RPM_EBS_ORDER_KIND_EBS_SUCCESS] <=
       Seqs[RPM_EBS_ORDER_KIND_USB_RETURN]) ||
      (Seqs[RPM_EBS_ORDER_KIND_EBS_SUCCESS] <=
       Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN]) ||
      (Seqs[RPM_EBS_ORDER_KIND_EBS_SUCCESS] <=
       Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN])) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_NPA_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_USB_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_USB_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_USB_ENTER] & Nested[RPM_EBS_ORDER_KIND_USB_RETURN]) == 0u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_USB_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_NPA_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_USB_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_NPA_ENTER] & Nested[RPM_EBS_ORDER_KIND_NPA_RETURN]) == 0u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_GLINK_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_USB_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_USB_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_USB_ENTER] & Nested[RPM_EBS_ORDER_KIND_USB_RETURN]) == 0u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_USB_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_GLINK_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_USB_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_GLINK_ENTER] & Nested[RPM_EBS_ORDER_KIND_GLINK_RETURN]) == 0u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_GLINK_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_NPA_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_NPA_ENTER] & Nested[RPM_EBS_ORDER_KIND_NPA_RETURN]) == 0u)) {
    return 0u;
  }
  if ((Seqs[RPM_EBS_ORDER_KIND_NPA_ENTER] <
       Seqs[RPM_EBS_ORDER_KIND_GLINK_ENTER]) &&
      (Seqs[RPM_EBS_ORDER_KIND_GLINK_RETURN] <
       Seqs[RPM_EBS_ORDER_KIND_NPA_RETURN]) &&
      ((Nested[RPM_EBS_ORDER_KIND_GLINK_ENTER] & Nested[RPM_EBS_ORDER_KIND_GLINK_RETURN]) == 0u)) {
    return 0u;
  }
  return 1u;
}

static inline void
RpmTraceBundleImportEbs(
  RPM_TRACE_BUNDLE *Bundle,
  const RPM_TRACE_EBS_SOURCE *Source
  )
{
  RPM_TRACE_EBS_SUMMARY *Ebs;
  const RPM_EBS_HEADER *Header;
  const RPM_EBS_ASSESSMENT *Assess;
  const RPM_EBS_STATUS *Status;
  uint32_t Index;
  uint32_t BasicValid;
  uint32_t CoverageMask;
  uint32_t Stored;
  uint32_t OrderKnown;

  if ((Bundle == NULL) || (Source == NULL)) { return; }
  Ebs = &Bundle->Ebs;
  Ebs->Status = RPM_TRACE_PART_MISSING;
  Bundle->Header.EbsStatus = RPM_TRACE_PART_MISSING;

  if ((Source->Present == 0u) || (Source->Header == NULL)) {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_MISSING;
    return;
  }
  Header = Source->Header;
  Assess = Source->Assessment;
  Status = Source->Status;
  RpmTraceBundleImportOrder(Bundle, Header, Source);

  Ebs->State = Header->State;
  Ebs->EventCount = Header->EventCount;
  Ebs->AttemptsUsed = Header->AttemptsUsed;
  Ebs->SuccessAttempt = Header->LastSuccessAttempt;
  Ebs->BootNonce = Header->BootNonce;
  Ebs->EventStored = Header->EventCount > RPM_TRACE_BUNDLE_MAX_EVENTS
      ? RPM_TRACE_BUNDLE_MAX_EVENTS : Header->EventCount;

  if (Source->HeaderValid == 0u) {
    Ebs->Status = RPM_TRACE_PART_INVALID;
    Bundle->Header.EbsStatus = RPM_TRACE_PART_INVALID;
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_INVALID;
    return;
  }
  Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_EBS_PRESENT;

  BasicValid = (Source->AssessmentValid != 0u && Assess != NULL &&
                Source->StatusDecoded != 0u && Status != NULL &&
                Assess->FormatValid != 0u && Assess->Sealed != 0u &&
                Assess->CrcValid != 0u && Assess->CaptureComplete != 0u &&
                Assess->ImageIdentityValid != 0u &&
                Header->BootNonce != 0u &&
                Header->BootNonce == Status->BootNonce) ? 1u : 0u;
  if (BasicValid == 0u) {
    Ebs->Status = RPM_TRACE_PART_INVALID;
    Bundle->Header.EbsStatus = RPM_TRACE_PART_INVALID;
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_INVALID;
    return;
  }

  Ebs->Status = RPM_TRACE_PART_VALID;
  Bundle->Header.EbsStatus = RPM_TRACE_PART_VALID;
  Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_EBS_VALID;

  Ebs->Stage = Status->ProtocolStage;
  Ebs->Failure = Status->ProtocolFailure;
  Ebs->FinalFailure = Status->ProtocolFinalFailure;
  Ebs->CallbackMask = Status->CallbackMask;
  Ebs->ContextStable = Assess->NpaContextStable;
  Ebs->Blockers = Assess->Blockers;
  for (Index = 0u; Index < 4u; ++Index) {
    Ebs->CountBefore[Index] = Assess->NpaBeforeCounts[Index];
    Ebs->CountAfter[Index] = Assess->NpaAfterCounts[Index];
  }
  Ebs->WaiterAfter = Assess->NpaWaiterActivity;
  Ebs->MessageIdAfter = Assess->NpaMessageIdNext;

  if (Assess->NpaBeforeSnapshotValid != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_PRE_VALID;
  if (Assess->NpaAfterSnapshotValid != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_POST_VALID;
  if (Assess->NpaContextStable != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_CONTEXT_STABLE;
  if (Assess->NpaAllocationVerified != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_ALLOC_VERIFIED;
  if (Assess->NpaQueuesEmptyObserved != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_QUEUES_EMPTY;
  if (Assess->NpaUnfinishedObserved != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_UNFINISHED;
  if (Assess->NpaCompletedUnretiredObserved != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_COMPLETED_UNRETIRED;
  if (Assess->NpaWaiterActiveObserved != 0u)
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_WAITER_ACTIVE;
  if ((Assess->NpaBeforeSnapshotValid != 0u) &&
      (Assess->NpaAfterSnapshotValid != 0u))
    Ebs->NpaFlags |= RPM_TRACE_EBS_NPA_FLAG_COUNTS_COMPARABLE;

  if (Assess->CallbackOrderNpaBeforeGlink == 1u) {
    Ebs->Order = RPM_TRACE_EBS_ORDER_NPA_FIRST;
    OrderKnown = 1u;
  } else if (Assess->CallbackOrderNpaBeforeGlink == 0u) {
    Ebs->Order = RPM_TRACE_EBS_ORDER_GLINK_FIRST;
    OrderKnown = 1u;
  } else {
    Ebs->Order = RPM_TRACE_EBS_ORDER_UNKNOWN;
    OrderKnown = 0u;
  }
  if (OrderKnown != 0u) {
    Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_EBS_ORDER;
  } else {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_ORDER;
  }

  if (Source->GlinkHandoffPresent != 0u) {
    Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_GLINK_HANDOFF;
    if (Source->GlinkHandoffValid != 0u)
      Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_GLINK_HANDOFF_VALID;
  }

  if (Header->EventCount > RPM_TRACE_BUNDLE_MAX_EVENTS) {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EVENT_TRUNCATED;
  }
  Stored = Ebs->EventStored;
  if ((Source->Events == NULL) || (Source->EventAvailable < Stored)) {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_INVALID;
    return;
  }
  CoverageMask = 0u;
  for (Index = 0u; Index < Stored; ++Index) {
    RpmTraceBundleMapEvent(&Bundle->Events[Index], &Source->Events[Index]);
    if (Source->Events[Index].Sequence != Index + 1u)
      Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_INVALID;
    if (Source->Events[Index].Stage >= RPM_EBS_STAGE_NPA_BEFORE &&
        Source->Events[Index].Stage <= RPM_EBS_STAGE_GLINK_AFTER) {
      CoverageMask |= 1u << (Source->Events[Index].Stage - RPM_EBS_STAGE_NPA_BEFORE);
    }
    if (Source->Events[Index].Stage == RPM_EBS_STAGE_NPA_BEFORE) {
      Ebs->WaiterBefore = Source->Events[Index].WaiterFirst;
      Ebs->MessageIdBefore = Source->Events[Index].MessageIdFirst;
    }
  }
  if (CoverageMask != 0x0fu) {
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_EBS_COVERAGE;
  }
}

static inline void
RpmTraceBundleRecordAp(
  RPM_TRACE_BUNDLE *Bundle,
  const RPM_TRACE_AP_INPUT *Input
  )
{
  RPM_TRACE_AP_SAMPLE *Ap;
  if ((Bundle == NULL) || (Input == NULL) ||
      (Input->Phase < RPM_TRACE_AP_POSTEBS) ||
      (Input->Phase > RPM_TRACE_AP_PRELOCAL)) {
    return;
  }
  Ap = &Bundle->Ap[Input->Phase - 1u];
  memset(Ap, 0, sizeof(*Ap));
  Ap->Phase = Input->Phase;
  Ap->Status = Input->Status;
  Ap->Gate = Input->Gate;
  Ap->ChangeClass = Input->ChangeClass;
  Ap->DeltaMask = Input->DeltaMask;
  Ap->LocalOps = Input->LocalOps;
  Ap->LocalOpsDelta = Input->LocalOpsDelta;
  Ap->Reads = Input->Reads;
  Ap->TxOffset = Input->TxOffset;
  Ap->TxBytes = Input->TxBytes;
  Ap->RxOffset = Input->RxOffset;
  Ap->RxBytes = Input->RxBytes;
  Ap->TxRead = Input->TxRead;
  Ap->TxWrite = Input->TxWrite;
  Ap->RxRead = Input->RxRead;
  Ap->RxWrite = Input->RxWrite;
  Ap->TxRead2 = Input->TxRead2;
  Ap->TxWrite2 = Input->TxWrite2;
  Ap->RxRead2 = Input->RxRead2;
  Ap->RxWrite2 = Input->RxWrite2;
  Ap->TocRc = Input->TocRc;
  Ap->Nonce = Input->Nonce;
  if (Input->Valid != 0u) Ap->ValidityFlags |= RPM_TRACE_AP_FLAG_VALID;
  if (Input->TxValid != 0u) Ap->ValidityFlags |= RPM_TRACE_AP_FLAG_TX_VALID;
  if (Input->RxValid != 0u) Ap->ValidityFlags |= RPM_TRACE_AP_FLAG_RX_VALID;
  if (Input->TxStable != 0u) Ap->ValidityFlags |= RPM_TRACE_AP_FLAG_TX_STABLE;
  if (Input->RxStable != 0u) Ap->ValidityFlags |= RPM_TRACE_AP_FLAG_RX_STABLE;
}

/* Build the independent 96-byte R2T6 tail-diagnostic payload from the
   already-finalized type-5 bundle and the REBS ETR1 tail. This does not modify
   the bundle, DOT1 trailer or their CRC. It carries no pointer values. */
static inline uint32_t
RpmTraceBundleBuildTailDiag(
  const RPM_TRACE_BUNDLE *Bundle,
  const RPM_EBS_TAIL_DIAG_RAW *Tail,
  RPM_EBS_TAIL_DIAG_RECORD *Record
  )
{
  if ((Bundle == NULL) || (Tail == NULL) || (Record == NULL)) { return 0u; }
  memset(Record, 0, sizeof(*Record));
  if ((Tail->Magic != RPM_EBS_TAIL_DIAG_RAW_MAGIC) ||
      (Tail->Version != RPM_EBS_TAIL_DIAG_RAW_VERSION) ||
      (Bundle->Header.Magic != RPM_TRACE_BUNDLE_MAGIC) ||
      (Bundle->Header.Version != RPM_TRACE_BUNDLE_VERSION) ||
      (Bundle->Header.HeaderSize != RPM_TRACE_BUNDLE_HEADER_SIZE) ||
      (Bundle->Header.TotalSize != RPM_TRACE_BUNDLE_SIZE) ||
      (Bundle->Header.BootId == 0u) || (Bundle->Header.BootNonce == 0u) ||
      (Bundle->Ebs.SuccessAttempt == 0u) ||
      (Bundle->Ebs.SuccessAttempt > RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS) ||
      (Bundle->Ebs.BootNonce != Bundle->Header.BootNonce) ||
      (Bundle->Trailer.Crc32 == 0u)) {
    return 0u;
  }
  Record->Magic = RPM_EBS_TAIL_DIAG_RECORD_MAGIC;
  Record->Version = RPM_EBS_TAIL_DIAG_RECORD_VERSION;
  Record->HeaderSize = RPM_EBS_TAIL_DIAG_HEADER_SIZE;
  Record->TotalSize = RPM_EBS_TAIL_DIAG_RECORD_SIZE;
  Record->Flags = RPM_EBS_TAIL_RECORD_FLAG_BUNDLE_REF |
                  RPM_EBS_TAIL_RECORD_FLAG_NO_POINTERS |
                  RPM_EBS_TAIL_RECORD_FLAG_SEALED;
  Record->BootId = Bundle->Header.BootId;
  Record->Attempt = Bundle->Ebs.SuccessAttempt;
  Record->BundleCrc32 = Bundle->Trailer.Crc32;
  Record->BundleSize = RPM_TRACE_BUNDLE_SIZE;
  Record->BootNonce = Bundle->Header.BootNonce;
  Record->BundleHeaderFlags = Bundle->Header.Flags;
  Record->BundleFailureMask = Bundle->Header.FailureMask;
  Record->Tail = *Tail;
  Record->EbsState = Bundle->Ebs.State;
  Record->EbsAttemptsUsed = Bundle->Ebs.AttemptsUsed;
  Record->EbsEventCount = Bundle->Ebs.EventCount;
  Record->EbsCallbackMask = Bundle->Ebs.CallbackMask;
  RpmEbsTailDiagRecordSeal(Record);
  return RpmEbsTailDiagRecordBasicValid(Record);
}
static inline void
RpmTraceBundleFinalize(RPM_TRACE_BUNDLE *Bundle)
{
  uint32_t Index;
  uint32_t Need;
  uint64_t UsbNonce = 0u;
  uint64_t EbsNonce = 0u;
  if (Bundle == NULL) { return; }

  if (Bundle->Header.UsbStatus == RPM_TRACE_PART_VALID)
    UsbNonce = Bundle->Usb.Header.BootNonce;
  if (Bundle->Header.EbsStatus == RPM_TRACE_PART_VALID)
    EbsNonce = Bundle->Ebs.BootNonce;
  if ((UsbNonce != 0u) && (UsbNonce == EbsNonce)) {
    Bundle->Header.BootNonce = UsbNonce;
    Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_NONCE_MATCH;
  } else {
    Bundle->Header.BootNonce = 0u;
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_NONCE_MISMATCH;
  }
  if (Bundle->Header.BootId == 0u)
    Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_BOOT_ID_MISSING;

  for (Index = 0u; Index < RPM_TRACE_BUNDLE_AP_COUNT; ++Index) {
    const uint32_t Phase = Index + 1u;
    const uint32_t PhaseBit = 1u << (6u + Index); /* RAD_POSTEBS..PRELOCAL */
    RPM_TRACE_AP_SAMPLE *Ap = &Bundle->Ap[Index];
    if ((Ap->Phase == 0u) && (Ap->Status == RPM_TRACE_AP_STATUS_NOT_OBSERVED)) {
      Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_RAD_MISSING;
      continue;
    }
    if ((Ap->Phase != Phase) ||
        (Ap->Status != RPM_TRACE_AP_STATUS_VALID) ||
        ((Ap->ValidityFlags & (RPM_TRACE_AP_FLAG_VALID |
                               RPM_TRACE_AP_FLAG_TX_VALID |
                               RPM_TRACE_AP_FLAG_RX_VALID |
                               RPM_TRACE_AP_FLAG_TX_STABLE |
                               RPM_TRACE_AP_FLAG_RX_STABLE)) !=
         (RPM_TRACE_AP_FLAG_VALID | RPM_TRACE_AP_FLAG_TX_VALID |
          RPM_TRACE_AP_FLAG_RX_VALID | RPM_TRACE_AP_FLAG_TX_STABLE |
          RPM_TRACE_AP_FLAG_RX_STABLE))) {
      Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_RAD_INVALID;
      continue;
    }
    Bundle->Header.Flags |= PhaseBit;
    if ((Bundle->Header.BootNonce == 0u) ||
        (Ap->Nonce != Bundle->Header.BootNonce)) {
      Bundle->Header.FailureMask |= RPM_TRACE_BUNDLE_FAIL_NONCE_MISMATCH;
      continue;
    }
  }

  {
    const uint32_t S0 = Bundle->Ap[0].Status;
    const uint32_t S1 = Bundle->Ap[1].Status;
    const uint32_t S2 = Bundle->Ap[2].Status;
    if ((S0 == RPM_TRACE_AP_STATUS_VALID) &&
        (S1 == RPM_TRACE_AP_STATUS_VALID) &&
        (S2 == RPM_TRACE_AP_STATUS_VALID)) {
      Bundle->Header.RadarStatus = RPM_TRACE_PART_VALID;
    } else if ((S0 == RPM_TRACE_AP_STATUS_INVALID) ||
               (S1 == RPM_TRACE_AP_STATUS_INVALID) ||
               (S2 == RPM_TRACE_AP_STATUS_INVALID) ||
               (S0 == RPM_TRACE_AP_STATUS_GATE_SKIPPED) ||
               (S1 == RPM_TRACE_AP_STATUS_GATE_SKIPPED) ||
               (S2 == RPM_TRACE_AP_STATUS_GATE_SKIPPED) ||
               (S0 == RPM_TRACE_AP_STATUS_ACCESS_BUSY) ||
               (S1 == RPM_TRACE_AP_STATUS_ACCESS_BUSY) ||
               (S2 == RPM_TRACE_AP_STATUS_ACCESS_BUSY)) {
      Bundle->Header.RadarStatus = RPM_TRACE_PART_INVALID;
    } else {
      Bundle->Header.RadarStatus = RPM_TRACE_PART_MISSING;
    }
  }
  Need = RPM_TRACE_BUNDLE_FLAG_USB_VALID |
         RPM_TRACE_BUNDLE_FLAG_USB_CALLBACK |
         RPM_TRACE_BUNDLE_FLAG_EBS_VALID |
         RPM_TRACE_BUNDLE_FLAG_EBS_ORDER |
         RPM_TRACE_BUNDLE_FLAG_RAD_POSTEBS |
         RPM_TRACE_BUNDLE_FLAG_RAD_FIRST |
         RPM_TRACE_BUNDLE_FLAG_RAD_PRELOCAL |
         RPM_TRACE_BUNDLE_FLAG_NONCE_MATCH;
  if ((Bundle->Header.FailureMask == 0u) &&
      ((Bundle->Header.Flags & Need) == Need) &&
      (Bundle->Header.BootId != 0u) &&
      (Bundle->Header.BootNonce != 0u)) {
    Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE;
  } else {
    Bundle->Header.Flags &= ~RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE;
  }
  Bundle->Header.Flags |= RPM_TRACE_BUNDLE_FLAG_NO_FW_ACTIONS;
  Bundle->Trailer.Crc32 = RpmTraceBundleCrc32(
      (const uint8_t *)Bundle, RPM_TRACE_BUNDLE_CRC_OFFSET);
}