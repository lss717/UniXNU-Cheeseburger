/** @file
  R2.75 host-testable core for an isolated, one-shot AArch64 debug
  execution/watchpoint calibration.

  This header performs no architectural access by itself.  All operations are
  supplied through RPM_DEBUG_CALIBRATION_OPS so the same state machine can be
  exercised by a deterministic host backend.  The isolated UEFI adapter is in
  rpm_debug_calibration.h.

  Safety boundary:
    - EL1 only;
    - no FIFO, RPM, SCM, PMIC, UART or vendor PE access;
    - no pre-existing active debug state is permitted;
    - asynchronous exceptions are masked for the bounded window and restored;
    - breakpoint/watchpoint operations are one-shot and restored before return;
    - no-hit is UNKNOWN, never success.
**/
#ifndef RPM_DEBUG_CALIBRATION_CORE_H_
#define RPM_DEBUG_CALIBRATION_CORE_H_

#define RPM_DEBUG_CALIBRATION_MAGIC          0x35373252u
#define RPM_DEBUG_CALIBRATION_VERSION        1u
#define RPM_DEBUG_CALIBRATION_MAX_SLOTS      16u

#define RPM_DEBUG_REG_CURRENT_EL             1u
#define RPM_DEBUG_REG_ID_AA64DFR0_EL1        2u
#define RPM_DEBUG_REG_MDSCR_EL1              3u
#define RPM_DEBUG_REG_OSLSR_EL1              4u
#define RPM_DEBUG_REG_DBGAUTHSTATUS_EL1      5u
#define RPM_DEBUG_REG_DAIF                    6u
#define RPM_DEBUG_REG_DBGBCR                  7u
#define RPM_DEBUG_REG_DBGBVR                  8u
#define RPM_DEBUG_REG_DBGWCR                  9u
#define RPM_DEBUG_REG_DBGWVR                 10u

#define RPM_DEBUG_PHASE_NONE                 0u
#define RPM_DEBUG_PHASE_EXEC                 1u
#define RPM_DEBUG_PHASE_WRITE                2u

#define RPM_DEBUG_RESULT_NOT_RUN             0u
#define RPM_DEBUG_RESULT_PASS                1u
#define RPM_DEBUG_RESULT_UNKNOWN_NO_HIT      2u
#define RPM_DEBUG_RESULT_FAILED              3u

#define RPM_DEBUG_OVERALL_NOT_RUN            0u
#define RPM_DEBUG_OVERALL_PASS               1u
#define RPM_DEBUG_OVERALL_PARTIAL            2u
#define RPM_DEBUG_OVERALL_UNKNOWN            3u
#define RPM_DEBUG_OVERALL_FAILED             4u
#define RPM_DEBUG_OVERALL_RESTORE_FAILED     5u

#define RPM_DEBUG_FAIL_NONE                   0u
#define RPM_DEBUG_FAIL_INVALID_ARGUMENT      1u
#define RPM_DEBUG_FAIL_WRONG_EL              2u
#define RPM_DEBUG_FAIL_NO_DEBUG_ARCH         3u
#define RPM_DEBUG_FAIL_NO_SLOTS              4u
#define RPM_DEBUG_FAIL_HANDLER_INSTALL       5u
#define RPM_DEBUG_FAIL_OS_LOCKED             6u
#define RPM_DEBUG_FAIL_EXISTING_DEBUG        7u
#define RPM_DEBUG_FAIL_MDSCR_WRITE           8u
#define RPM_DEBUG_FAIL_CONTROL_WRITE         9u
#define RPM_DEBUG_FAIL_BASELINE_PROBE       10u
#define RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION 11u
#define RPM_DEBUG_FAIL_RESTORE_MISMATCH     12u
#define RPM_DEBUG_FAIL_HANDLER_REMOVE       13u
#define RPM_DEBUG_FAIL_ALIGNMENT            14u
#define RPM_DEBUG_FAIL_AUTH_DISABLED         15u

#define RPM_DEBUG_MDSCR_KDE                  (1ULL << 13)
#define RPM_DEBUG_MDSCR_MDE                  (1ULL << 15)
#define RPM_DEBUG_MDSCR_SS                   (1ULL << 0)
#define RPM_DEBUG_MDSCR_ACTIVE               (RPM_DEBUG_MDSCR_KDE | RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_SS)

#define RPM_DEBUG_DAIF_ASYNC_MASK            0x3C0ULL
#define RPM_DEBUG_ESR_EC_SHIFT               26u
#define RPM_DEBUG_ESR_EC_MASK                0x3Fu
#define RPM_DEBUG_ESR_EC_BREAKPOINT_CURRENT  0x31u
#define RPM_DEBUG_ESR_EC_WATCHPOINT_CURRENT  0x35u
#define RPM_DEBUG_ESR_WNR                    (1ULL << 6)

/* DBGBCR0: 4-byte EL1 execute breakpoint, enabled. */
#define RPM_DEBUG_BCR_CONFIG                 0x1E3ULL
/* DBGWCR0: 8-byte EL1 store watchpoint, enabled. */
#define RPM_DEBUG_WCR_CONFIG                 0x1FF3ULL
#define RPM_DEBUG_WRITE_VALUE               0x1122334455667788ULL

typedef struct {
  UINT32 Magic;
  UINT32 Version;
  UINT32 Completed;
  UINT32 Overall;
  UINT32 Stage;
  UINT32 Failure;
  UINT32 CurrentEl;
  UINT32 DebugVer;
  UINT32 BrpCount;
  UINT32 WrpCount;
  UINT32 HandlerInstalled;
  UINT32 HandlerRemoved;
  UINT32 ExistingBreakpointMask;
  UINT32 ExistingWatchpointMask;
  UINT32 ExecResult;
  UINT32 WriteResult;
  UINT32 RestoreResult;
  UINT32 BreakpointRestoreMismatchMask;
  UINT32 WatchpointRestoreMismatchMask;
  UINT32 MdscrRestoreMismatch;
  UINT32 DaifRestoreMismatch;
  UINT32 OslsrAfterLocked;
  UINT32 UnexpectedCount;

  UINT64 DaifBefore;
  UINT64 DaifAfter;
  UINT64 IdAa64Dfr0;
  UINT64 MdscrBefore;
  UINT64 MdscrAfter;
  UINT64 OslsrBefore;
  UINT64 OslsrAfter;
  UINT64 DbgAuthStatus;

  UINT64 ExecAddress;
  UINT64 ExecBaselineCount;
  UINT64 ExecArmedCount;
  UINT64 ExecHitCount;
  UINT64 ExecControlAfterProbe;
  UINT64 ExecHitElr;
  UINT64 ExecHitSpsr;
  UINT64 ExecHitEsr;
  UINT64 ExecHitFar;

  UINT64 WriteAddress;
  UINT64 WriteBaselineCount;
  UINT64 WriteArmedCount;
  UINT64 WriteHitCount;
  UINT64 WriteValueBefore;
  UINT64 WriteValueAfter;
  UINT64 WriteControlAfterProbe;
  UINT64 WriteHitElr;
  UINT64 WriteHitSpsr;
  UINT64 WriteHitEsr;
  UINT64 WriteHitFar;

  UINT64 UnexpectedElr;
  UINT64 UnexpectedSpsr;
  UINT64 UnexpectedEsr;
  UINT64 UnexpectedFar;

  UINT64 Bcr0Before;
  UINT64 Bvr0Before;
  UINT64 Wcr0Before;
  UINT64 Wvr0Before;
  UINT64 Bcr0AfterRestore;
  UINT64 Bvr0AfterRestore;
  UINT64 Wcr0AfterRestore;
  UINT64 Wvr0AfterRestore;
} RPM_DEBUG_CALIBRATION_RECORD;

typedef struct {
  VOID   *Context;
  UINT64  ExecProbeAddress;

  UINT64 (*ReadReg)(VOID *Context, UINT32 Reg, UINT32 Index);
  VOID   (*WriteReg)(VOID *Context, UINT32 Reg, UINT32 Index, UINT64 Value);
  VOID   (*Barrier)(VOID *Context);
  UINT32 (*SetHandler)(VOID *Context, UINT32 Install);

  VOID   (*RunExecProbe)(volatile UINT32 *Count);
  VOID   (*RunWriteProbe)(volatile UINT64 *Slot, volatile UINT32 *Count, UINT64 Value);
} RPM_DEBUG_CALIBRATION_OPS;

typedef struct {
  const RPM_DEBUG_CALIBRATION_OPS  *Ops;
  RPM_DEBUG_CALIBRATION_RECORD     *Record;
  volatile UINT32                   Phase;
  volatile UINT32                   SlotArmed;
  volatile UINT32                   Unexpected;
  volatile UINT32                   ExecCount;
  volatile UINT32                   WriteCount;
  volatile UINT64                   WriteSlot;
} RPM_DEBUG_CALIBRATION_RUNTIME;

STATIC
VOID
RpmDebugCalibrationZero (
  VOID   *Buffer,
  UINT64  Size
  )
{
  UINT8 *Bytes;
  UINT64 Index;

  Bytes = (UINT8 *)Buffer;
  for (Index = 0u; Index < Size; Index++) {
    Bytes[Index] = 0u;
  }
}

STATIC
VOID
RpmDebugCalibrationSetFailure (
  RPM_DEBUG_CALIBRATION_RECORD  *Record,
  UINT32                         Stage,
  UINT32                         Failure
  )
{
  if (Record->Failure == RPM_DEBUG_FAIL_NONE) {
    Record->Stage = Stage;
    Record->Failure = Failure;
  }
}

STATIC
VOID
RpmDebugCalibrationUnexpected (
  RPM_DEBUG_CALIBRATION_RUNTIME  *Runtime,
  UINT64                        *Elr,
  UINT64                         Spsr,
  UINT64                         Esr,
  UINT64                         Far
  )
{
  RPM_DEBUG_CALIBRATION_RECORD  *Record;

  Record = Runtime->Record;
  if (Record->UnexpectedCount == 0u) {
    Record->UnexpectedElr = (Elr != (UINT64 *)0) ? *Elr : 0u;
    Record->UnexpectedSpsr = Spsr;
    Record->UnexpectedEsr = Esr;
    Record->UnexpectedFar = Far;
    RpmDebugCalibrationSetFailure (Record, Record->Stage,
      RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
  }
  Record->UnexpectedCount++;
  Runtime->Unexpected = 1u;

  if ((Runtime->Ops != (const RPM_DEBUG_CALIBRATION_OPS *)0) &&
      (Runtime->SlotArmed != 0u)) {
    if (Runtime->Phase == RPM_DEBUG_PHASE_EXEC) {
      Runtime->Ops->WriteReg (Runtime->Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u, 0u);
    } else if (Runtime->Phase == RPM_DEBUG_PHASE_WRITE) {
      Runtime->Ops->WriteReg (Runtime->Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u, 0u);
    }
    Runtime->SlotArmed = 0u;
    Runtime->Ops->Barrier (Runtime->Ops->Context);
  }

  if (Elr != (UINT64 *)0) {
    *Elr += 4u;
  }
}

STATIC
VOID
RpmDebugCalibrationHandleException (
  RPM_DEBUG_CALIBRATION_RUNTIME  *Runtime,
  UINT32                          ExceptionType,
  UINT64                         *Elr,
  UINT64                         *Spsr,
  UINT64                         *Esr,
  UINT64                         *Far
  )
{
  RPM_DEBUG_CALIBRATION_RECORD  *Record;
  UINT32                         Ec;

  if ((Runtime == (RPM_DEBUG_CALIBRATION_RUNTIME *)0) ||
      (Runtime->Ops == (const RPM_DEBUG_CALIBRATION_OPS *)0) ||
      (Runtime->Record == (RPM_DEBUG_CALIBRATION_RECORD *)0) ||
      (Elr == (UINT64 *)0) || (Spsr == (UINT64 *)0) ||
      (Esr == (UINT64 *)0) || (Far == (UINT64 *)0)) {
    return;
  }

  Record = Runtime->Record;
  Ec = (UINT32)((*Esr >> RPM_DEBUG_ESR_EC_SHIFT) & RPM_DEBUG_ESR_EC_MASK);

  if ((ExceptionType == 0u) &&
      (Runtime->Phase == RPM_DEBUG_PHASE_EXEC) &&
      (Runtime->SlotArmed != 0u) &&
      (Ec == RPM_DEBUG_ESR_EC_BREAKPOINT_CURRENT) &&
      (Record->ExecHitCount == 0u) &&
      (*Elr == Record->ExecAddress)) {
    Record->ExecHitCount = 1u;
    Record->ExecHitElr = *Elr;
    Record->ExecHitSpsr = *Spsr;
    Record->ExecHitEsr = *Esr;
    Record->ExecHitFar = *Far;
    Runtime->Ops->WriteReg (Runtime->Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u, 0u);
    Runtime->SlotArmed = 0u;
    Runtime->Ops->Barrier (Runtime->Ops->Context);
    return;
  }

  if ((ExceptionType == 0u) &&
      (Runtime->Phase == RPM_DEBUG_PHASE_WRITE) &&
      (Runtime->SlotArmed != 0u) &&
      (Ec == RPM_DEBUG_ESR_EC_WATCHPOINT_CURRENT) &&
      ((*Esr & RPM_DEBUG_ESR_WNR) != 0u) &&
      (Record->WriteHitCount == 0u) &&
      (*Far >= Record->WriteAddress) &&
      (*Far < (Record->WriteAddress + 8u))) {
    Record->WriteHitCount = 1u;
    Record->WriteHitElr = *Elr;
    Record->WriteHitSpsr = *Spsr;
    Record->WriteHitEsr = *Esr;
    Record->WriteHitFar = *Far;
    Runtime->Ops->WriteReg (Runtime->Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u, 0u);
    Runtime->SlotArmed = 0u;
    Runtime->Ops->Barrier (Runtime->Ops->Context);
    return;
  }

  RpmDebugCalibrationUnexpected (Runtime, Elr, *Spsr, *Esr, *Far);
}

STATIC
VOID
RpmDebugCalibrationExecute (
  const RPM_DEBUG_CALIBRATION_OPS  *Ops,
  RPM_DEBUG_CALIBRATION_RUNTIME    *Runtime,
  RPM_DEBUG_CALIBRATION_RECORD     *Record
  )
{
  UINT64  DaifBefore;
  UINT64  DaifAfter;
  UINT64  Dfr0;
  UINT64  MdscrBefore;
  UINT64  MdscrAfter;
  UINT64  OslsrBefore;
  UINT64  BcrSave[RPM_DEBUG_CALIBRATION_MAX_SLOTS];
  UINT64  BvrSave[RPM_DEBUG_CALIBRATION_MAX_SLOTS];
  UINT64  WcrSave[RPM_DEBUG_CALIBRATION_MAX_SLOTS];
  UINT64  WvrSave[RPM_DEBUG_CALIBRATION_MAX_SLOTS];
  UINT32  Index;
  UINT32  DebugModified;
  UINT32  SnapshotTaken;
  UINT32  DaifMasked;
  UINT32  HandlerInstalled;
  UINT32  RestoreMask;

  if ((Ops == (const RPM_DEBUG_CALIBRATION_OPS *)0) ||
      (Runtime == (RPM_DEBUG_CALIBRATION_RUNTIME *)0) ||
      (Record == (RPM_DEBUG_CALIBRATION_RECORD *)0)) {
    return;
  }

  RpmDebugCalibrationZero (Record, sizeof (*Record));
  RpmDebugCalibrationZero (Runtime, sizeof (*Runtime));
  Runtime->Ops = Ops;
  Runtime->Record = Record;

  Record->Magic = RPM_DEBUG_CALIBRATION_MAGIC;
  Record->Version = RPM_DEBUG_CALIBRATION_VERSION;
  Record->Stage = 0x100u;
  Record->ExecResult = RPM_DEBUG_RESULT_NOT_RUN;
  Record->WriteResult = RPM_DEBUG_RESULT_NOT_RUN;
  Record->RestoreResult = RPM_DEBUG_RESULT_NOT_RUN;

  if ((Ops->ReadReg == (VOID *)0) || (Ops->WriteReg == (VOID *)0) ||
      (Ops->Barrier == (VOID *)0) || (Ops->SetHandler == (VOID *)0) ||
      (Ops->RunExecProbe == (VOID *)0) || (Ops->RunWriteProbe == (VOID *)0)) {
    RpmDebugCalibrationSetFailure (Record, 0x101u, RPM_DEBUG_FAIL_INVALID_ARGUMENT);
    Record->Completed = 1u;
    Record->Overall = RPM_DEBUG_OVERALL_FAILED;
    return;
  }

  DebugModified = 0u;
  SnapshotTaken = 0u;
  DaifMasked = 0u;
  HandlerInstalled = 0u;

  Record->Stage = 0x110u;
  Record->CurrentEl = (UINT32)Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_CURRENT_EL, 0u);
  if ((Record->CurrentEl & 0xCu) != 0x4u) {
    RpmDebugCalibrationSetFailure (Record, 0x110u, RPM_DEBUG_FAIL_WRONG_EL);
    goto Finish;
  }

  Record->Stage = 0x120u;
  Dfr0 = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_ID_AA64DFR0_EL1, 0u);
  Record->IdAa64Dfr0 = Dfr0;
  Record->DebugVer = (UINT32)(Dfr0 & 0xFu);
  Record->BrpCount = (UINT32)(((Dfr0 >> 12) & 0xFu) + 1u);
  Record->WrpCount = (UINT32)(((Dfr0 >> 20) & 0xFu) + 1u);
  if (Record->DebugVer < 6u) {
    RpmDebugCalibrationSetFailure (Record, 0x120u, RPM_DEBUG_FAIL_NO_DEBUG_ARCH);
    goto Finish;
  }
  if ((Record->BrpCount == 0u) || (Record->BrpCount > RPM_DEBUG_CALIBRATION_MAX_SLOTS) ||
      (Record->WrpCount == 0u) || (Record->WrpCount > RPM_DEBUG_CALIBRATION_MAX_SLOTS)) {
    RpmDebugCalibrationSetFailure (Record, 0x120u, RPM_DEBUG_FAIL_NO_SLOTS);
    goto Finish;
  }

  Record->ExecAddress = Ops->ExecProbeAddress;
  if ((Record->ExecAddress & 0x3u) != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x120u, RPM_DEBUG_FAIL_ALIGNMENT);
    goto Finish;
  }

  Record->Stage = 0x130u;
  DaifBefore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DAIF, 0u);
  Record->DaifBefore = DaifBefore;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DAIF, 0u,
                 DaifBefore | RPM_DEBUG_DAIF_ASYNC_MASK);
  DaifMasked = 1u;
  Ops->Barrier (Ops->Context);

  Record->Stage = 0x140u;
  if (Ops->SetHandler (Ops->Context, 1u) == 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x140u, RPM_DEBUG_FAIL_HANDLER_INSTALL);
    goto Finish;
  }
  HandlerInstalled = 1u;
  Record->HandlerInstalled = 1u;

  Record->Stage = 0x150u;
  Record->DbgAuthStatus =
    Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGAUTHSTATUS_EL1, 0u);
  if (Runtime->Unexpected != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    goto Finish;
  }
  if ((Record->DbgAuthStatus & 0x3u) != 0x3u) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_AUTH_DISABLED);
    goto Finish;
  }

  MdscrBefore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u);
  OslsrBefore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_OSLSR_EL1, 0u);
  Record->MdscrBefore = MdscrBefore;
  Record->OslsrBefore = OslsrBefore;

  for (Index = 0u; Index < Record->BrpCount; Index++) {
    BcrSave[Index] = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, Index);
    BvrSave[Index] = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBVR, Index);
    if ((BcrSave[Index] & 1u) != 0u) {
      Record->ExistingBreakpointMask |= (1u << Index);
    }
  }
  for (Index = 0u; Index < Record->WrpCount; Index++) {
    WcrSave[Index] = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, Index);
    WvrSave[Index] = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWVR, Index);
    if ((WcrSave[Index] & 1u) != 0u) {
      Record->ExistingWatchpointMask |= (1u << Index);
    }
  }

  Record->WriteAddress = (UINT64)(UINTN)&Runtime->WriteSlot;
  if ((Record->WriteAddress & 0x7u) != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_ALIGNMENT);
    goto Finish;
  }

  Record->Bcr0Before = BcrSave[0];
  Record->Bvr0Before = BvrSave[0];
  Record->Wcr0Before = WcrSave[0];
  Record->Wvr0Before = WvrSave[0];

  if (Runtime->Unexpected != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    goto Finish;
  }
  if ((OslsrBefore & 1u) != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_OS_LOCKED);
    goto Finish;
  }
  if ((Record->ExistingBreakpointMask != 0u) ||
      (Record->ExistingWatchpointMask != 0u) ||
      ((MdscrBefore & RPM_DEBUG_MDSCR_ACTIVE) != 0u)) {
    RpmDebugCalibrationSetFailure (Record, 0x150u, RPM_DEBUG_FAIL_EXISTING_DEBUG);
    goto Finish;
  }
  SnapshotTaken = 1u;

  /* Unarmed control: this proves the two small probes execute once without
     any debug event before any debug monitor bit is enabled. */
  Record->Stage = 0x160u;
  Runtime->ExecCount = 0u;
  Runtime->WriteCount = 0u;
  Runtime->WriteSlot = 0u;
  Ops->RunExecProbe (&Runtime->ExecCount);
  Ops->RunWriteProbe (&Runtime->WriteSlot, &Runtime->WriteCount, RPM_DEBUG_WRITE_VALUE);
  Record->ExecBaselineCount = Runtime->ExecCount;
  Record->WriteBaselineCount = Runtime->WriteCount;
  Record->WriteValueBefore = Runtime->WriteSlot;
  if ((Runtime->Unexpected != 0u) ||
      (Record->ExecBaselineCount != 1u) ||
      (Record->WriteBaselineCount != 1u) ||
      (Record->WriteValueBefore != RPM_DEBUG_WRITE_VALUE)) {
    RpmDebugCalibrationSetFailure (Record, 0x160u, RPM_DEBUG_FAIL_BASELINE_PROBE);
    goto Finish;
  }

  /* Execution breakpoint: single 4-byte EL1 breakpoint on the self-authored
     probe, enabled for exactly one call. */
  Record->Stage = 0x170u;
  Runtime->ExecCount = 0u;
  Runtime->Phase = RPM_DEBUG_PHASE_EXEC;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGBVR, 0u, Record->ExecAddress);
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u, RPM_DEBUG_BCR_CONFIG);
  DebugModified = 1u;
  Ops->Barrier (Ops->Context);
  if (Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u) != RPM_DEBUG_BCR_CONFIG) {
    RpmDebugCalibrationSetFailure (Record, 0x170u, RPM_DEBUG_FAIL_CONTROL_WRITE);
    goto Finish;
  }

  MdscrAfter = MdscrBefore | RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_KDE;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u, MdscrAfter);
  Ops->Barrier (Ops->Context);
  if ((Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u) &
       (RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_KDE)) !=
      (RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_KDE)) {
    RpmDebugCalibrationSetFailure (Record, 0x170u, RPM_DEBUG_FAIL_MDSCR_WRITE);
    goto Finish;
  }

  Runtime->SlotArmed = 1u;
  Record->Stage = 0x180u;
  Ops->RunExecProbe (&Runtime->ExecCount);
  Record->ExecControlAfterProbe =
    Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u);
  Record->ExecArmedCount = Runtime->ExecCount;

  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u, 0u);
  Runtime->SlotArmed = 0u;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u, MdscrBefore);
  Ops->Barrier (Ops->Context);

  if (Runtime->Unexpected != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x180u, RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    Record->ExecResult = RPM_DEBUG_RESULT_FAILED;
    goto Finish;
  }
  if ((Record->ExecHitCount != 0u) &&
      (Record->ExecArmedCount == 1u)) {
    Record->ExecResult = RPM_DEBUG_RESULT_PASS;
  } else if ((Record->ExecHitCount == 0u) &&
             (Record->ExecArmedCount == 1u)) {
    Record->ExecResult = RPM_DEBUG_RESULT_UNKNOWN_NO_HIT;
  } else {
    RpmDebugCalibrationSetFailure (Record, 0x180u,
      RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    Record->ExecResult = RPM_DEBUG_RESULT_FAILED;
    goto Finish;
  }

  /* Watchpoint: single 8-byte EL1 store watchpoint on the core's own aligned
     ordinary-RAM slot.  No MMIO, FIFO or vendor code is involved. */
  Record->Stage = 0x190u;
  Runtime->Phase = RPM_DEBUG_PHASE_WRITE;
  Runtime->WriteCount = 0u;
  Runtime->WriteSlot = 0u;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGWVR, 0u, Record->WriteAddress);
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u, RPM_DEBUG_WCR_CONFIG);
  DebugModified = 1u;
  Ops->Barrier (Ops->Context);
  if (Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u) != RPM_DEBUG_WCR_CONFIG) {
    RpmDebugCalibrationSetFailure (Record, 0x190u, RPM_DEBUG_FAIL_CONTROL_WRITE);
    goto Finish;
  }

  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u, MdscrAfter);
  Ops->Barrier (Ops->Context);
  if ((Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u) &
       (RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_KDE)) !=
      (RPM_DEBUG_MDSCR_MDE | RPM_DEBUG_MDSCR_KDE)) {
    RpmDebugCalibrationSetFailure (Record, 0x190u, RPM_DEBUG_FAIL_MDSCR_WRITE);
    goto Finish;
  }

  Runtime->SlotArmed = 1u;
  Record->Stage = 0x1A0u;
  Ops->RunWriteProbe (&Runtime->WriteSlot, &Runtime->WriteCount, RPM_DEBUG_WRITE_VALUE);
  Record->WriteControlAfterProbe =
    Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u);
  Record->WriteArmedCount = Runtime->WriteCount;
  Record->WriteValueAfter = Runtime->WriteSlot;

  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u, 0u);
  Runtime->SlotArmed = 0u;
  Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u, MdscrBefore);
  Ops->Barrier (Ops->Context);

  if (Runtime->Unexpected != 0u) {
    RpmDebugCalibrationSetFailure (Record, 0x1A0u, RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    Record->WriteResult = RPM_DEBUG_RESULT_FAILED;
    goto Finish;
  }
  if ((Record->WriteHitCount != 0u) &&
      (Record->WriteArmedCount == 1u) &&
      (Record->WriteValueAfter == RPM_DEBUG_WRITE_VALUE)) {
    Record->WriteResult = RPM_DEBUG_RESULT_PASS;
  } else if ((Record->WriteHitCount == 0u) &&
             (Record->WriteArmedCount == 1u) &&
             (Record->WriteValueAfter == RPM_DEBUG_WRITE_VALUE)) {
    Record->WriteResult = RPM_DEBUG_RESULT_UNKNOWN_NO_HIT;
  } else {
    RpmDebugCalibrationSetFailure (Record, 0x1A0u,
      RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
    Record->WriteResult = RPM_DEBUG_RESULT_FAILED;
  }

Finish:
  Runtime->Phase = RPM_DEBUG_PHASE_NONE;
  Runtime->SlotArmed = 0u;

  if (DebugModified != 0u) {
    if (Record->Failure == RPM_DEBUG_FAIL_NONE) {
      Record->Stage = 0x1B0u;
    }
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u, BcrSave[0]);
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGBVR, 0u, BvrSave[0]);
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u, WcrSave[0]);
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DBGWVR, 0u, WvrSave[0]);
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u, MdscrBefore);
    Ops->Barrier (Ops->Context);
  }

  if (SnapshotTaken != 0u) {
    RestoreMask = 0u;
    for (Index = 0u; Index < Record->BrpCount; Index++) {
      if ((Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, Index) != BcrSave[Index]) ||
          (Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBVR, Index) != BvrSave[Index])) {
        RestoreMask |= (1u << Index);
      }
    }
    Record->BreakpointRestoreMismatchMask = RestoreMask;

    RestoreMask = 0u;
    for (Index = 0u; Index < Record->WrpCount; Index++) {
      if ((Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, Index) != WcrSave[Index]) ||
          (Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWVR, Index) != WvrSave[Index])) {
        RestoreMask |= (1u << Index);
      }
    }
    Record->WatchpointRestoreMismatchMask = RestoreMask;
    Record->MdscrAfter = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_MDSCR_EL1, 0u);
    Record->MdscrRestoreMismatch = (Record->MdscrAfter != MdscrBefore) ? 1u : 0u;
    Record->Bcr0AfterRestore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBCR, 0u);
    Record->Bvr0AfterRestore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGBVR, 0u);
    Record->Wcr0AfterRestore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWCR, 0u);
    Record->Wvr0AfterRestore = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DBGWVR, 0u);
    Record->OslsrAfter = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_OSLSR_EL1, 0u);
    Record->OslsrAfterLocked = ((Record->OslsrAfter & 1u) != 0u) ? 1u : 0u;

    if ((Record->BreakpointRestoreMismatchMask != 0u) ||
        (Record->WatchpointRestoreMismatchMask != 0u) ||
        (Record->MdscrRestoreMismatch != 0u) ||
        (Record->OslsrAfterLocked != 0u)) {
      Record->RestoreResult = RPM_DEBUG_RESULT_FAILED;
      RpmDebugCalibrationSetFailure (Record, 0x1B0u,
        RPM_DEBUG_FAIL_RESTORE_MISMATCH);
    } else {
      Record->RestoreResult = RPM_DEBUG_RESULT_PASS;
    }
  }

  if (DaifMasked != 0u) {
    if (Record->Failure == RPM_DEBUG_FAIL_NONE) {
      Record->Stage = 0x1C0u;
    }
    Ops->WriteReg (Ops->Context, RPM_DEBUG_REG_DAIF, 0u, DaifBefore);
    Ops->Barrier (Ops->Context);
    DaifAfter = Ops->ReadReg (Ops->Context, RPM_DEBUG_REG_DAIF, 0u);
    Record->DaifAfter = DaifAfter;
    Record->DaifRestoreMismatch = (DaifAfter != DaifBefore) ? 1u : 0u;
    if (Record->DaifRestoreMismatch != 0u) {
      Record->RestoreResult = RPM_DEBUG_RESULT_FAILED;
      RpmDebugCalibrationSetFailure (Record, 0x1C0u,
        RPM_DEBUG_FAIL_RESTORE_MISMATCH);
    }
  }

  if (HandlerInstalled != 0u) {
    if (Record->Failure == RPM_DEBUG_FAIL_NONE) {
      Record->Stage = 0x1D0u;
    }
    Record->HandlerRemoved = Ops->SetHandler (Ops->Context, 0u);
    if (Record->HandlerRemoved == 0u) {
      RpmDebugCalibrationSetFailure (Record, 0x1D0u,
        RPM_DEBUG_FAIL_HANDLER_REMOVE);
    }
  }

  if (Record->Failure == RPM_DEBUG_FAIL_RESTORE_MISMATCH) {
    Record->Overall = RPM_DEBUG_OVERALL_RESTORE_FAILED;
  } else if (Record->Failure != RPM_DEBUG_FAIL_NONE) {
    Record->Overall = RPM_DEBUG_OVERALL_FAILED;
  } else if ((Record->ExecResult == RPM_DEBUG_RESULT_PASS) &&
             (Record->WriteResult == RPM_DEBUG_RESULT_PASS)) {
    Record->Overall = RPM_DEBUG_OVERALL_PASS;
  } else if ((Record->ExecResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT) &&
             (Record->WriteResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT)) {
    Record->Overall = RPM_DEBUG_OVERALL_UNKNOWN;
  } else if (((Record->ExecResult == RPM_DEBUG_RESULT_PASS) &&
              (Record->WriteResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT)) ||
             ((Record->ExecResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT) &&
              (Record->WriteResult == RPM_DEBUG_RESULT_PASS))) {
    Record->Overall = RPM_DEBUG_OVERALL_PARTIAL;
  } else {
    Record->Overall = RPM_DEBUG_OVERALL_FAILED;
  }

  if (Record->Failure == RPM_DEBUG_FAIL_NONE) {
    Record->Stage = 0x1F0u;
  }
  Record->Completed = 1u;
}
#endif
