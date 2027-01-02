/** @file
  R2.75 isolated AArch64 adapter for the debug calibration core.

  Compile-time default: disabled (0).  The isolated tree patcher may enable it
  only in a disposable R2.75 build tree.  No default build and no device code
  is changed by this file.
**/
#ifndef RPM_DEBUG_CALIBRATION_H_
#define RPM_DEBUG_CALIBRATION_H_

#ifndef RPM_DEBUG_CALIBRATION_ENABLE
#define RPM_DEBUG_CALIBRATION_ENABLE 0
#endif

#if RPM_DEBUG_CALIBRATION_ENABLE

#include <Library/DebugLib.h>
#include <Library/BaseLib.h>
#include <Library/CpuExceptionHandlerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Uefi.h>
#include "rpm_debug_calibration_core.h"

STATIC RPM_DEBUG_CALIBRATION_RUNTIME   mRpmDebugCalibrationRuntime __attribute__((aligned(64)));
STATIC RPM_DEBUG_CALIBRATION_RECORD    mRpmDebugCalibrationRecord;
STATIC RPM_DEBUG_CALIBRATION_ENVELOPE  mRpmDebugCalibrationEnvelope __attribute__((aligned(64)));
STATIC RPM_DEBUG_CALIBRATION_PROTOCOL  mRpmDebugCalibrationProtocol;
STATIC EFI_HANDLE                      mRpmDebugCalibrationHandle;
STATIC UINT32                          mRpmDebugCalibrationRan;
STATIC CONST EFI_GUID                  mRpmDebugCalibrationProtocolGuid = {
  0xca1b2763, 0x4d2a, 0x4f3b,
  { 0x9e, 0x77, 0x3a, 0x22, 0xc1, 0x5b, 0x61, 0x07 }
};

/* Supplied by the isolated R2.72 glue in Event.c.  Calibration runs after
   RpmEbsR239EarlyInit so this is the already-bound same-boot nonce. */
UINT64
RpmEbsR239BootNonce (
  VOID
  );

VOID
DefaultExceptionHandler (
  IN EFI_EXCEPTION_TYPE    ExceptionType,
  IN OUT EFI_SYSTEM_CONTEXT SystemContext
  );

STATIC
__attribute__((noinline))
VOID
RpmDebugCalibrationExecProbe (
  volatile UINT32  *Count
  )
{
  (*Count)++;
}

STATIC
__attribute__((noinline))
VOID
RpmDebugCalibrationWriteProbe (
  volatile UINT64  *Slot,
  volatile UINT32  *Count,
  UINT64            Value
  )
{
  UINT64 Address;

  Address = (UINT64)(UINTN)Slot;
  __asm__ volatile ("str %1, [%0]" :: "r" (Address), "r" (Value) : "memory");
  (*Count)++;
}

STATIC
UINT64
RpmDebugCalibrationReadBcr (
  UINT32  Index
  )
{
  UINT64 Value;

  Value = 0u;
  switch (Index) {
#define RPM_DEBUG_READ_BCR_CASE(N) \
    case N: __asm__ volatile ("mrs %0, dbgbcr" #N "_el1" : "=r" (Value) :: "memory"); break
    RPM_DEBUG_READ_BCR_CASE (0);  RPM_DEBUG_READ_BCR_CASE (1);
    RPM_DEBUG_READ_BCR_CASE (2);  RPM_DEBUG_READ_BCR_CASE (3);
    RPM_DEBUG_READ_BCR_CASE (4);  RPM_DEBUG_READ_BCR_CASE (5);
    RPM_DEBUG_READ_BCR_CASE (6);  RPM_DEBUG_READ_BCR_CASE (7);
    RPM_DEBUG_READ_BCR_CASE (8);  RPM_DEBUG_READ_BCR_CASE (9);
    RPM_DEBUG_READ_BCR_CASE (10); RPM_DEBUG_READ_BCR_CASE (11);
    RPM_DEBUG_READ_BCR_CASE (12); RPM_DEBUG_READ_BCR_CASE (13);
    RPM_DEBUG_READ_BCR_CASE (14); RPM_DEBUG_READ_BCR_CASE (15);
#undef RPM_DEBUG_READ_BCR_CASE
    default: break;
  }
  return Value;
}

STATIC
UINT64
RpmDebugCalibrationReadBvr (
  UINT32  Index
  )
{
  UINT64 Value;

  Value = 0u;
  switch (Index) {
#define RPM_DEBUG_READ_BVR_CASE(N) \
    case N: __asm__ volatile ("mrs %0, dbgbvr" #N "_el1" : "=r" (Value) :: "memory"); break
    RPM_DEBUG_READ_BVR_CASE (0);  RPM_DEBUG_READ_BVR_CASE (1);
    RPM_DEBUG_READ_BVR_CASE (2);  RPM_DEBUG_READ_BVR_CASE (3);
    RPM_DEBUG_READ_BVR_CASE (4);  RPM_DEBUG_READ_BVR_CASE (5);
    RPM_DEBUG_READ_BVR_CASE (6);  RPM_DEBUG_READ_BVR_CASE (7);
    RPM_DEBUG_READ_BVR_CASE (8);  RPM_DEBUG_READ_BVR_CASE (9);
    RPM_DEBUG_READ_BVR_CASE (10); RPM_DEBUG_READ_BVR_CASE (11);
    RPM_DEBUG_READ_BVR_CASE (12); RPM_DEBUG_READ_BVR_CASE (13);
    RPM_DEBUG_READ_BVR_CASE (14); RPM_DEBUG_READ_BVR_CASE (15);
#undef RPM_DEBUG_READ_BVR_CASE
    default: break;
  }
  return Value;
}

STATIC
UINT64
RpmDebugCalibrationReadWcr (
  UINT32  Index
  )
{
  UINT64 Value;

  Value = 0u;
  switch (Index) {
#define RPM_DEBUG_READ_WCR_CASE(N) \
    case N: __asm__ volatile ("mrs %0, dbgwcr" #N "_el1" : "=r" (Value) :: "memory"); break
    RPM_DEBUG_READ_WCR_CASE (0);  RPM_DEBUG_READ_WCR_CASE (1);
    RPM_DEBUG_READ_WCR_CASE (2);  RPM_DEBUG_READ_WCR_CASE (3);
    RPM_DEBUG_READ_WCR_CASE (4);  RPM_DEBUG_READ_WCR_CASE (5);
    RPM_DEBUG_READ_WCR_CASE (6);  RPM_DEBUG_READ_WCR_CASE (7);
    RPM_DEBUG_READ_WCR_CASE (8);  RPM_DEBUG_READ_WCR_CASE (9);
    RPM_DEBUG_READ_WCR_CASE (10); RPM_DEBUG_READ_WCR_CASE (11);
    RPM_DEBUG_READ_WCR_CASE (12); RPM_DEBUG_READ_WCR_CASE (13);
    RPM_DEBUG_READ_WCR_CASE (14); RPM_DEBUG_READ_WCR_CASE (15);
#undef RPM_DEBUG_READ_WCR_CASE
    default: break;
  }
  return Value;
}

STATIC
UINT64
RpmDebugCalibrationReadWvr (
  UINT32  Index
  )
{
  UINT64 Value;

  Value = 0u;
  switch (Index) {
#define RPM_DEBUG_READ_WVR_CASE(N) \
    case N: __asm__ volatile ("mrs %0, dbgwvr" #N "_el1" : "=r" (Value) :: "memory"); break
    RPM_DEBUG_READ_WVR_CASE (0);  RPM_DEBUG_READ_WVR_CASE (1);
    RPM_DEBUG_READ_WVR_CASE (2);  RPM_DEBUG_READ_WVR_CASE (3);
    RPM_DEBUG_READ_WVR_CASE (4);  RPM_DEBUG_READ_WVR_CASE (5);
    RPM_DEBUG_READ_WVR_CASE (6);  RPM_DEBUG_READ_WVR_CASE (7);
    RPM_DEBUG_READ_WVR_CASE (8);  RPM_DEBUG_READ_WVR_CASE (9);
    RPM_DEBUG_READ_WVR_CASE (10); RPM_DEBUG_READ_WVR_CASE (11);
    RPM_DEBUG_READ_WVR_CASE (12); RPM_DEBUG_READ_WVR_CASE (13);
    RPM_DEBUG_READ_WVR_CASE (14); RPM_DEBUG_READ_WVR_CASE (15);
#undef RPM_DEBUG_READ_WVR_CASE
    default: break;
  }
  return Value;
}

STATIC
VOID
RpmDebugCalibrationWriteBcr (
  UINT32  Index,
  UINT64  Value
  )
{
  switch (Index) {
#define RPM_DEBUG_WRITE_BCR_CASE(N) \
    case N: __asm__ volatile ("msr dbgbcr" #N "_el1, %0" :: "r" (Value) : "memory"); break
    RPM_DEBUG_WRITE_BCR_CASE (0);  RPM_DEBUG_WRITE_BCR_CASE (1);
    RPM_DEBUG_WRITE_BCR_CASE (2);  RPM_DEBUG_WRITE_BCR_CASE (3);
    RPM_DEBUG_WRITE_BCR_CASE (4);  RPM_DEBUG_WRITE_BCR_CASE (5);
    RPM_DEBUG_WRITE_BCR_CASE (6);  RPM_DEBUG_WRITE_BCR_CASE (7);
    RPM_DEBUG_WRITE_BCR_CASE (8);  RPM_DEBUG_WRITE_BCR_CASE (9);
    RPM_DEBUG_WRITE_BCR_CASE (10); RPM_DEBUG_WRITE_BCR_CASE (11);
    RPM_DEBUG_WRITE_BCR_CASE (12); RPM_DEBUG_WRITE_BCR_CASE (13);
    RPM_DEBUG_WRITE_BCR_CASE (14); RPM_DEBUG_WRITE_BCR_CASE (15);
#undef RPM_DEBUG_WRITE_BCR_CASE
    default: break;
  }
}

STATIC
VOID
RpmDebugCalibrationWriteBvr (
  UINT32  Index,
  UINT64  Value
  )
{
  switch (Index) {
#define RPM_DEBUG_WRITE_BVR_CASE(N) \
    case N: __asm__ volatile ("msr dbgbvr" #N "_el1, %0" :: "r" (Value) : "memory"); break
    RPM_DEBUG_WRITE_BVR_CASE (0);  RPM_DEBUG_WRITE_BVR_CASE (1);
    RPM_DEBUG_WRITE_BVR_CASE (2);  RPM_DEBUG_WRITE_BVR_CASE (3);
    RPM_DEBUG_WRITE_BVR_CASE (4);  RPM_DEBUG_WRITE_BVR_CASE (5);
    RPM_DEBUG_WRITE_BVR_CASE (6);  RPM_DEBUG_WRITE_BVR_CASE (7);
    RPM_DEBUG_WRITE_BVR_CASE (8);  RPM_DEBUG_WRITE_BVR_CASE (9);
    RPM_DEBUG_WRITE_BVR_CASE (10); RPM_DEBUG_WRITE_BVR_CASE (11);
    RPM_DEBUG_WRITE_BVR_CASE (12); RPM_DEBUG_WRITE_BVR_CASE (13);
    RPM_DEBUG_WRITE_BVR_CASE (14); RPM_DEBUG_WRITE_BVR_CASE (15);
#undef RPM_DEBUG_WRITE_BVR_CASE
    default: break;
  }
}

STATIC
VOID
RpmDebugCalibrationWriteWcr (
  UINT32  Index,
  UINT64  Value
  )
{
  switch (Index) {
#define RPM_DEBUG_WRITE_WCR_CASE(N) \
    case N: __asm__ volatile ("msr dbgwcr" #N "_el1, %0" :: "r" (Value) : "memory"); break
    RPM_DEBUG_WRITE_WCR_CASE (0);  RPM_DEBUG_WRITE_WCR_CASE (1);
    RPM_DEBUG_WRITE_WCR_CASE (2);  RPM_DEBUG_WRITE_WCR_CASE (3);
    RPM_DEBUG_WRITE_WCR_CASE (4);  RPM_DEBUG_WRITE_WCR_CASE (5);
    RPM_DEBUG_WRITE_WCR_CASE (6);  RPM_DEBUG_WRITE_WCR_CASE (7);
    RPM_DEBUG_WRITE_WCR_CASE (8);  RPM_DEBUG_WRITE_WCR_CASE (9);
    RPM_DEBUG_WRITE_WCR_CASE (10); RPM_DEBUG_WRITE_WCR_CASE (11);
    RPM_DEBUG_WRITE_WCR_CASE (12); RPM_DEBUG_WRITE_WCR_CASE (13);
    RPM_DEBUG_WRITE_WCR_CASE (14); RPM_DEBUG_WRITE_WCR_CASE (15);
#undef RPM_DEBUG_WRITE_WCR_CASE
    default: break;
  }
}

STATIC
VOID
RpmDebugCalibrationWriteWvr (
  UINT32  Index,
  UINT64  Value
  )
{
  switch (Index) {
#define RPM_DEBUG_WRITE_WVR_CASE(N) \
    case N: __asm__ volatile ("msr dbgwvr" #N "_el1, %0" :: "r" (Value) : "memory"); break
    RPM_DEBUG_WRITE_WVR_CASE (0);  RPM_DEBUG_WRITE_WVR_CASE (1);
    RPM_DEBUG_WRITE_WVR_CASE (2);  RPM_DEBUG_WRITE_WVR_CASE (3);
    RPM_DEBUG_WRITE_WVR_CASE (4);  RPM_DEBUG_WRITE_WVR_CASE (5);
    RPM_DEBUG_WRITE_WVR_CASE (6);  RPM_DEBUG_WRITE_WVR_CASE (7);
    RPM_DEBUG_WRITE_WVR_CASE (8);  RPM_DEBUG_WRITE_WVR_CASE (9);
    RPM_DEBUG_WRITE_WVR_CASE (10); RPM_DEBUG_WRITE_WVR_CASE (11);
    RPM_DEBUG_WRITE_WVR_CASE (12); RPM_DEBUG_WRITE_WVR_CASE (13);
    RPM_DEBUG_WRITE_WVR_CASE (14); RPM_DEBUG_WRITE_WVR_CASE (15);
#undef RPM_DEBUG_WRITE_WVR_CASE
    default: break;
  }
}

STATIC
UINT64
RpmDebugCalibrationReadReg (
  VOID    *Context,
  UINT32   Reg,
  UINT32   Index
  )
{
  UINT64 Value;

  (void)Context;
  Value = 0u;
  switch (Reg) {
    case RPM_DEBUG_REG_CURRENT_EL:
      __asm__ volatile ("mrs %0, CurrentEL" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_ID_AA64DFR0_EL1:
      __asm__ volatile ("mrs %0, ID_AA64DFR0_EL1" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_MDSCR_EL1:
      __asm__ volatile ("mrs %0, MDSCR_EL1" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_OSLSR_EL1:
      __asm__ volatile ("mrs %0, OSLSR_EL1" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_DBGAUTHSTATUS_EL1:
      __asm__ volatile ("mrs %0, DBGAUTHSTATUS_EL1" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_DAIF:
      __asm__ volatile ("mrs %0, DAIF" : "=r" (Value) :: "memory");
      break;
    case RPM_DEBUG_REG_DBGBCR:
      Value = RpmDebugCalibrationReadBcr (Index);
      break;
    case RPM_DEBUG_REG_DBGBVR:
      Value = RpmDebugCalibrationReadBvr (Index);
      break;
    case RPM_DEBUG_REG_DBGWCR:
      Value = RpmDebugCalibrationReadWcr (Index);
      break;
    case RPM_DEBUG_REG_DBGWVR:
      Value = RpmDebugCalibrationReadWvr (Index);
      break;
    default:
      break;
  }
  return Value;
}

STATIC
VOID
RpmDebugCalibrationWriteReg (
  VOID    *Context,
  UINT32   Reg,
  UINT32   Index,
  UINT64   Value
  )
{
  (void)Context;
  switch (Reg) {
    case RPM_DEBUG_REG_MDSCR_EL1:
      __asm__ volatile ("msr MDSCR_EL1, %0" :: "r" (Value) : "memory");
      break;
    case RPM_DEBUG_REG_DAIF:
      __asm__ volatile ("msr DAIF, %0" :: "r" (Value) : "memory");
      break;
    case RPM_DEBUG_REG_DBGBCR:
      RpmDebugCalibrationWriteBcr (Index, Value);
      break;
    case RPM_DEBUG_REG_DBGBVR:
      RpmDebugCalibrationWriteBvr (Index, Value);
      break;
    case RPM_DEBUG_REG_DBGWCR:
      RpmDebugCalibrationWriteWcr (Index, Value);
      break;
    case RPM_DEBUG_REG_DBGWVR:
      RpmDebugCalibrationWriteWvr (Index, Value);
      break;
    default:
      break;
  }
}

STATIC
VOID
RpmDebugCalibrationBarrier (
  VOID  *Context
  )
{
  (void)Context;
  __asm__ volatile ("dsb sy; isb" ::: "memory");
}

STATIC
VOID
EFIAPI
RpmDebugCalibrationHandler (
  IN     EFI_EXCEPTION_TYPE  ExceptionType,
  IN OUT EFI_SYSTEM_CONTEXT  SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64  *Context;
  UINT32                       Handled;

  Handled = RPM_DEBUG_HANDLE_UNHANDLED;
  Context = SystemContext.SystemContextAArch64;
  if (Context != (EFI_SYSTEM_CONTEXT_AARCH64 *)0) {
    Handled = RpmDebugCalibrationHandleException (
                &mRpmDebugCalibrationRuntime,
                (UINT32)ExceptionType,
                &Context->ELR,
                &Context->SPSR,
                &Context->ESR,
                &Context->FAR
                );
  }
  if (Handled != RPM_DEBUG_HANDLE_HANDLED) {
    /* Preserve the platform's original synchronous-exception semantics.
       This call does not return; never skip an unrelated fault or continue
       with an unobserved register value. */
    DefaultExceptionHandler (ExceptionType, SystemContext);
    CpuDeadLoop ();
  }
}

STATIC
UINT32
RpmDebugCalibrationSetHandler (
  VOID    *Context,
  UINT32   Install
  )
{
  RETURN_STATUS Status;

  (void)Context;
  if (Install != 0u) {
    Status = RegisterCpuInterruptHandler (
               (EFI_EXCEPTION_TYPE)EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS,
               RpmDebugCalibrationHandler
               );
  } else {
    Status = RegisterCpuInterruptHandler (
               (EFI_EXCEPTION_TYPE)EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS,
               NULL
               );
  }
  return (Status == RETURN_SUCCESS) ? 1u : 0u;
}

STATIC CONST RPM_DEBUG_CALIBRATION_OPS mRpmDebugCalibrationOps = {
  (VOID *)0,
  (UINT64)(UINTN)RpmDebugCalibrationExecProbe,
  RpmDebugCalibrationReadReg,
  RpmDebugCalibrationWriteReg,
  RpmDebugCalibrationBarrier,
  RpmDebugCalibrationSetHandler,
  RpmDebugCalibrationExecProbe,
  RpmDebugCalibrationWriteProbe
};

VOID
RpmDebugCalibrationRun (
  VOID
  )
{
  EFI_STATUS  Status;
  UINT64      Nonce;

  if (mRpmDebugCalibrationRan != 0u) {
    return;
  }
  mRpmDebugCalibrationRan = 1u;

  RpmDebugCalibrationExecute (
    &mRpmDebugCalibrationOps,
    &mRpmDebugCalibrationRuntime,
    &mRpmDebugCalibrationRecord
    );

  RpmDebugCalibrationZeroBytes (
    (UINT8 *)&mRpmDebugCalibrationEnvelope,
    (UINT32)sizeof (mRpmDebugCalibrationEnvelope)
    );
  Nonce = RpmEbsR239BootNonce ();
  mRpmDebugCalibrationEnvelope.BootNonce = Nonce;
  mRpmDebugCalibrationEnvelope.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
  mRpmDebugCalibrationEnvelope.ProducerFailure = mRpmDebugCalibrationRecord.Failure;
  mRpmDebugCalibrationEnvelope.DarwinResult =
    RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN;
  mRpmDebugCalibrationEnvelope.Record = mRpmDebugCalibrationRecord;
  (VOID)RpmDebugCalibrationEnvelopeSeal (&mRpmDebugCalibrationEnvelope);

  RpmDebugCalibrationZeroBytes (
    (UINT8 *)&mRpmDebugCalibrationProtocol,
    (UINT32)sizeof (mRpmDebugCalibrationProtocol)
    );
  mRpmDebugCalibrationProtocol.Signature =
    RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE;
  mRpmDebugCalibrationProtocol.Version =
    RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION;
  mRpmDebugCalibrationProtocol.Size = (UINT32)sizeof (mRpmDebugCalibrationEnvelope);
  mRpmDebugCalibrationProtocol.BootNonce = Nonce;
  mRpmDebugCalibrationProtocol.RecordAddress =
    (UINT64)(UINTN)&mRpmDebugCalibrationEnvelope;
  mRpmDebugCalibrationProtocol.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
  mRpmDebugCalibrationProtocol.Failure = 0u;

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &mRpmDebugCalibrationHandle,
                  &mRpmDebugCalibrationProtocolGuid,
                  &mRpmDebugCalibrationProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    mRpmDebugCalibrationProtocol.State = RPM_DEBUG_CALIBRATION_STATE_FAILED;
    mRpmDebugCalibrationProtocol.Failure =
      RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_NOT_READY;
  }

  DEBUG ((
    DEBUG_ERROR,
    "CB-DBG v=%u ov=%u st=%x fail=%u nonce=%lx proto=%r\r\n",
    mRpmDebugCalibrationRecord.Version,
    mRpmDebugCalibrationRecord.Overall,
    mRpmDebugCalibrationRecord.Stage,
    mRpmDebugCalibrationRecord.Failure,
    Nonce,
    Status
    ));
}
#endif
#endif
