// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.79 host regression: PSTATE.D masks self-hosted breakpoint/watchpoint
// delivery; the safe core must refuse an inherited D=1 and leave D clear
// while temporarily masking only A/I/F.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#ifndef TEST_LEGACY_DAIF
#define TEST_LEGACY_DAIF 0
#endif

#include "rpm_debug_calibration_core.h"

#ifndef RPM_DEBUG_DAIF_DEBUG_MASK
#define RPM_DEBUG_DAIF_DEBUG_MASK 0x200ULL
#endif

namespace {

struct Fixture {
  RPM_DEBUG_CALIBRATION_OPS ops{};
  RPM_DEBUG_CALIBRATION_RUNTIME runtime{};
  RPM_DEBUG_CALIBRATION_RECORD record{};
  UINT64 current_el = 0x4u;
  UINT64 dfr0 = 6u | (3ULL << 12) | (3ULL << 20);
  UINT64 mdscr = 0x10000000u;
  UINT64 oslsr = 0u;
  UINT64 auth = 0x3u;
  UINT64 daif = 0x100u;
  UINT64 bcr[16]{}, bvr[16]{}, wcr[16]{}, wvr[16]{};
  UINT32 debug_writes = 0u;
  UINT32 daif_writes = 0u;
  UINT32 handler_calls = 0u;
  UINT32 barrier_calls = 0u;
  BOOLEAN handler_installed = FALSE;
  BOOLEAN probe_daif_seen = FALSE;
  UINT64 probe_daif = 0u;
  BOOLEAN corrupt_bcr_restore = FALSE;
  BOOLEAN ignore_daif_restore = FALSE;
};

static Fixture *This(VOID *ctx) { return reinterpret_cast<Fixture *>(ctx); }
static Fixture *gFakeContext = nullptr;

static UINT64 FakeRead(VOID *ctx, UINT32 reg, UINT32 index)
{
  Fixture *f = This(ctx);
  switch (reg) {
    case RPM_DEBUG_REG_CURRENT_EL: return f->current_el;
    case RPM_DEBUG_REG_ID_AA64DFR0_EL1: return f->dfr0;
    case RPM_DEBUG_REG_MDSCR_EL1: return f->mdscr;
    case RPM_DEBUG_REG_OSLSR_EL1: return f->oslsr;
    case RPM_DEBUG_REG_DBGAUTHSTATUS_EL1: return f->auth;
    case RPM_DEBUG_REG_DAIF: return f->daif;
    case RPM_DEBUG_REG_DBGBCR: return index < 16u ? f->bcr[index] : 0u;
    case RPM_DEBUG_REG_DBGBVR: return index < 16u ? f->bvr[index] : 0u;
    case RPM_DEBUG_REG_DBGWCR: return index < 16u ? f->wcr[index] : 0u;
    case RPM_DEBUG_REG_DBGWVR: return index < 16u ? f->wvr[index] : 0u;
    default: return 0u;
  }
}

static VOID FakeWrite(VOID *ctx, UINT32 reg, UINT32 index, UINT64 value)
{
  Fixture *f = This(ctx);
  if (reg == RPM_DEBUG_REG_DAIF) {
    f->daif_writes++;
    if (!(f->ignore_daif_restore && f->daif_writes >= 2u)) {
      f->daif = value;
    }
    return;
  }
  if ((reg >= RPM_DEBUG_REG_DBGBCR && reg <= RPM_DEBUG_REG_DBGWCR) ||
      reg == RPM_DEBUG_REG_MDSCR_EL1) {
    f->debug_writes++;
  }
  switch (reg) {
    case RPM_DEBUG_REG_MDSCR_EL1: f->mdscr = value; break;
    case RPM_DEBUG_REG_DBGBCR:
      if (index < 16u) {
        f->bcr[index] = value;
        if (f->corrupt_bcr_restore && index == 0u && value == 0x50e060u) {
          f->bcr[index] = value + 1u;
        }
      }
      break;
    case RPM_DEBUG_REG_DBGBVR: if (index < 16u) f->bvr[index] = value; break;
    case RPM_DEBUG_REG_DBGWCR: if (index < 16u) f->wcr[index] = value; break;
    case RPM_DEBUG_REG_DBGWVR: if (index < 16u) f->wvr[index] = value; break;
    default: break;
  }
}

static VOID FakeBarrier(VOID *ctx) { This(ctx)->barrier_calls++; }

static UINT32 FakeSetHandler(VOID *ctx, UINT32 install)
{
  Fixture *f = This(ctx);
  f->handler_calls++;
  f->handler_installed = install ? TRUE : FALSE;
  return 1u;
}

static UINT32 InjectDebug(Fixture *f, UINT32 ec, UINT64 elr,
                          UINT64 esr_extra, UINT64 far)
{
  UINT64 spsr = 0x3c5u;
  UINT64 esr = (static_cast<UINT64>(ec) << RPM_DEBUG_ESR_EC_SHIFT) | esr_extra;
  UINT64 local_elr = elr;
  const UINT64 before = local_elr;
  const UINT32 handled = RpmDebugCalibrationHandleException(
      &f->runtime, 0u, &local_elr, &spsr, &esr, &far);
  assert(local_elr == before);
  return handled;
}

/* Deliver a self-hosted debug event only when the architectural debug mask
   PSTATE.D is clear.  This is the bit omitted by the R2.76 host fixture. */
static BOOLEAN DebugDeliveryEnabled(Fixture *f)
{
  const BOOLEAN active = (f->handler_installed &&
                          (f->mdscr & RPM_DEBUG_MDSCR_ACTIVE) != 0u) ? TRUE : FALSE;
  if (active) {
    f->probe_daif_seen = TRUE;
    f->probe_daif = f->daif;
    if ((f->daif & RPM_DEBUG_DAIF_DEBUG_MASK) != 0u) return FALSE;
  }
  return active;
}

static VOID FakeRunExec(volatile UINT32 *count)
{
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  if (DebugDeliveryEnabled(f)) {
    assert(InjectDebug(f, 0x31u, f->ops.ExecProbeAddress, 0u, 0u) ==
           RPM_DEBUG_HANDLE_HANDLED);
  }
  (*count)++;
}

static VOID FakeRunWrite(volatile UINT64 *slot, volatile UINT32 *count, UINT64 value)
{
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  const UINT64 address = static_cast<UINT64>(reinterpret_cast<UINTN>(slot));
  *slot = value;
  if (DebugDeliveryEnabled(f)) {
    assert(InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address) ==
           RPM_DEBUG_HANDLE_HANDLED);
  }
  (*count)++;
}

static void InitFixture(Fixture *f)
{
  std::memset(f, 0, sizeof(*f));
  f->current_el = 0x4u;
  f->dfr0 = 6u | (3ULL << 12) | (3ULL << 20);
  f->mdscr = 0x10000000u;
  f->daif = 0x100u;
  f->auth = 0x3u;
  f->ops.Context = f;
  f->ops.ExecProbeAddress = 0x4000u;
  f->ops.ReadReg = FakeRead;
  f->ops.WriteReg = FakeWrite;
  f->ops.Barrier = FakeBarrier;
  f->ops.SetHandler = FakeSetHandler;
  f->ops.RunExecProbe = FakeRunExec;
  f->ops.RunWriteProbe = FakeRunWrite;
  gFakeContext = f;
}

static void Run(Fixture *f)
{
  gFakeContext = f;
  RpmDebugCalibrationExecute(&f->ops, &f->runtime, &f->record);
}

#if TEST_LEGACY_DAIF
static void TestLegacyMaskSuppressesProbes()
{
  Fixture f;
  InitFixture(&f);
  Run(&f);
  assert(f.probe_daif_seen);
  assert(f.probe_daif == 0x3c0u);  /* D/A/I/F all masked by R2.76 code */
  assert(f.record.ExecHitCount == 0u && f.record.WriteHitCount == 0u);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_UNKNOWN);
  assert(f.record.ExecResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT);
  assert(f.record.WriteResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT);
  assert(f.record.DaifBefore == 0x100u && f.record.DaifAfter == 0x100u);
  assert(f.record.UnexpectedCount == 0u);
  std::printf("PASS: legacy PSTATE.D mask suppresses both self-hosted probes\n");
}
#else
static void TestSafeFixPreservesDAndMasksAsync()
{
  Fixture f;
  InitFixture(&f);
  f.bcr[0] = 0x50e060u;  /* non-zero disabled baseline, as observed in R2.78 */
  f.wcr[0] = 0x159b98u;  /* E=0; must be preserved across restore */
  Run(&f);
  assert(f.probe_daif_seen && f.probe_daif == 0x1c0u);
  assert((f.probe_daif & RPM_DEBUG_DAIF_DEBUG_MASK) == 0u);
  assert((f.probe_daif & RPM_DEBUG_DAIF_ASYNC_MASK) == RPM_DEBUG_DAIF_ASYNC_MASK);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_PASS);
  assert(f.record.ExecHitCount == 1u && f.record.WriteHitCount == 1u);
  assert(f.record.ExistingBreakpointMask == 0u && f.record.ExistingWatchpointMask == 0u);
  assert(f.record.Bcr0Before == 0x50e060u && f.record.Bcr0AfterRestore == 0x50e060u);
  assert(f.record.Wcr0Before == 0x159b98u && f.record.Wcr0AfterRestore == 0x159b98u);
  assert(f.record.DaifBefore == 0x100u && f.record.DaifAfter == 0x100u);
  assert(f.record.RestoreResult == RPM_DEBUG_RESULT_PASS);
  assert(f.record.BreakpointRestoreMismatchMask == 0u);
  assert(f.record.WatchpointRestoreMismatchMask == 0u);
  assert(f.daif == 0x100u);
  std::printf("PASS: safe fix keeps D clear, masks only A/I/F, restores non-zero disabled slots\n");
}

static void TestRefusesInheritedDebugMask()
{
  Fixture f;
  InitFixture(&f);
  f.daif = 0x300u;  /* caller already set PSTATE.D */
  Run(&f);
  assert(f.record.Failure == RPM_DEBUG_FAIL_DAIF_DEBUG_MASKED);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
  assert(f.record.Completed == 1u);
  assert(f.record.DaifBefore == 0x300u && f.record.DaifAfter == 0x300u);
  assert(f.daif == 0x300u && f.daif_writes == 0u);
  assert(f.handler_calls == 0u && f.debug_writes == 0u);
  std::printf("PASS: inherited PSTATE.D refuses probe before any debug write\n");
}

static void TestUnexpectedExceptionDelegatesWithoutWrite()
{
  Fixture f;
  InitFixture(&f);
  f.runtime.Ops = &f.ops;
  f.runtime.Record = &f.record;
  f.runtime.Phase = RPM_DEBUG_PHASE_EXEC;
  f.runtime.SlotArmed = 1u;
  f.record.ExecAddress = f.ops.ExecProbeAddress;
  UINT64 elr = 0x1234u;
  UINT64 spsr = 0x3c5u;
  UINT64 esr = static_cast<UINT64>(RPM_DEBUG_ESR_EC_BREAKPOINT_CURRENT)
               << RPM_DEBUG_ESR_EC_SHIFT;
  UINT64 far = 0u;
  const UINT32 handled = RpmDebugCalibrationHandleException(
      &f.runtime, 0u, &elr, &spsr, &esr, &far);
  assert(handled == RPM_DEBUG_HANDLE_UNHANDLED);
  assert(elr == 0x1234u);
  assert(f.runtime.Unexpected == 1u);
  assert(f.record.UnexpectedCount == 1u);
  assert(f.record.Failure == RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
  assert(f.record.UnexpectedElr == 0x1234u);
  assert(f.record.UnexpectedSpsr == spsr);
  assert(f.record.UnexpectedEsr == esr);
  assert(f.record.UnexpectedFar == far);
  assert(f.record.ExecHitCount == 0u && f.record.WriteHitCount == 0u);
  assert(f.debug_writes == 0u && f.daif_writes == 0u);
  std::printf("PASS: unexpected exception preserves ELR and delegates with zero debug writes\n");
}

static void TestRestoreMismatchDetected()
{
  Fixture f;
  InitFixture(&f);
  f.bcr[0] = 0x50e060u;
  f.wcr[0] = 0x159b98u;
  f.corrupt_bcr_restore = TRUE;
  Run(&f);
  assert(f.record.BreakpointRestoreMismatchMask == 1u);
  assert(f.record.RestoreResult == RPM_DEBUG_RESULT_FAILED);
  assert(f.record.Failure == RPM_DEBUG_FAIL_RESTORE_MISMATCH);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);

  Fixture g;
  InitFixture(&g);
  g.ignore_daif_restore = TRUE;
  Run(&g);
  assert(g.record.DaifRestoreMismatch == 1u);
  assert(g.record.RestoreResult == RPM_DEBUG_RESULT_FAILED);
  assert(g.record.Failure == RPM_DEBUG_FAIL_RESTORE_MISMATCH);
  assert(g.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);
  assert(g.daif == 0x1c0u);
  std::printf("PASS: restore mismatch detected for debug slot and DAIF\n");
}
#endif

}  // namespace

int main()
{
#if TEST_LEGACY_DAIF
  TestLegacyMaskSuppressesProbes();
#else
  TestSafeFixPreservesDAndMasksAsync();
  TestRefusesInheritedDebugMask();
  TestUnexpectedExceptionDelegatesWithoutWrite();
  TestRestoreMismatchDetected();
#endif
  return 0;
}
