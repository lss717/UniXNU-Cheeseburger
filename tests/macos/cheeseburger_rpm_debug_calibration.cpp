// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.75 host-only tests for the isolated debug calibration state machine.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "rpm_debug_calibration_core.h"

namespace {

static VOID *gFakeContext = nullptr;

enum Mode : UINT32 {
  MODE_NONE = 0,
  MODE_EXPECTED = 1,
  MODE_WRONG_ELR = 2,
  MODE_WRONG_FAR = 3,
  MODE_LOAD_WATCH = 4,
  MODE_DUPLICATE = 5,
};

struct Fixture {
  RPM_DEBUG_CALIBRATION_OPS ops{};
  RPM_DEBUG_CALIBRATION_RUNTIME runtime{};
  RPM_DEBUG_CALIBRATION_RECORD record{};

  UINT64 current_el = 0x4u;
  UINT64 dfr0 = 6u | (3ULL << 12) | (3ULL << 20);
  UINT64 mdscr = 0u;
  UINT64 oslsr = 0u;
  UINT64 auth = 0x3u;
  UINT64 daif = 0x40u;
  UINT64 bcr[16]{};
  UINT64 bvr[16]{};
  UINT64 wcr[16]{};
  UINT64 wvr[16]{};

  UINT32 exec_mode = MODE_NONE;
  UINT32 write_mode = MODE_NONE;
  BOOLEAN handler_busy = FALSE;
  BOOLEAN handler_remove_fail = FALSE;
  BOOLEAN ignore_mdscr_writes = FALSE;
  BOOLEAN ignore_daif_restore = FALSE;
  UINT32 corrupt_zero_bcr_at = 0u;

  UINT32 debug_writes = 0u;
  UINT32 bcr_zero_writes = 0u;
  UINT32 daif_writes = 0u;
  UINT32 handler_calls = 0u;
  UINT32 barrier_calls = 0u;
  BOOLEAN handler_installed = FALSE;
  UINT32 unexpected_injection = 0u;
};

static Fixture *This(void *ctx) { return reinterpret_cast<Fixture *>(ctx); }

static UINT64 FakeRead(VOID *ctx, UINT32 reg, UINT32 index) {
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

static VOID FakeWrite(VOID *ctx, UINT32 reg, UINT32 index, UINT64 value) {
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
    case RPM_DEBUG_REG_MDSCR_EL1:
      if (!f->ignore_mdscr_writes) f->mdscr = value;
      break;
    case RPM_DEBUG_REG_DBGBCR:
      if (index < 16u) {
        if (value == 0u) {
          f->bcr_zero_writes++;
          if (f->corrupt_zero_bcr_at != 0u &&
              f->bcr_zero_writes == f->corrupt_zero_bcr_at) {
            f->bcr[index] = 1u;
            break;
          }
        }
        f->bcr[index] = value;
      }
      break;
    case RPM_DEBUG_REG_DBGBVR:
      if (index < 16u) f->bvr[index] = value;
      break;
    case RPM_DEBUG_REG_DBGWCR:
      if (index < 16u) f->wcr[index] = value;
      break;
    case RPM_DEBUG_REG_DBGWVR:
      if (index < 16u) f->wvr[index] = value;
      break;
    default:
      break;
  }
}

static VOID FakeBarrier(VOID *ctx) { This(ctx)->barrier_calls++; }

static UINT32 FakeSetHandler(VOID *ctx, UINT32 install) {
  Fixture *f = This(ctx);
  f->handler_calls++;
  if (install != 0u) {
    if (f->handler_busy) return 0u;
    f->handler_installed = TRUE;
    return 1u;
  }
  if (f->handler_remove_fail) return 0u;
  f->handler_installed = FALSE;
  return 1u;
}

static VOID InjectDebug(Fixture *f, UINT32 ec, UINT64 elr, UINT64 esr_extra,
                        UINT64 far) {
  RPM_DEBUG_CALIBRATION_RUNTIME *runtime = &f->runtime;
  UINT64 spsr = 0x3c5u;
  UINT64 esr = (static_cast<UINT64>(ec) << RPM_DEBUG_ESR_EC_SHIFT) | esr_extra;
  UINT64 local_elr = elr;
  RpmDebugCalibrationHandleException(runtime, 0u, &local_elr, &spsr, &esr, &far);
  if (local_elr != elr) f->unexpected_injection++;
}

static VOID FakeRunExec(volatile UINT32 *count) {
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  const BOOLEAN enabled = (f->handler_installed && (f->mdscr & RPM_DEBUG_MDSCR_ACTIVE) != 0u);
  if (enabled && f->exec_mode != MODE_NONE) {
    UINT64 target = f->ops.ExecProbeAddress;
    if (f->exec_mode == MODE_EXPECTED) {
      InjectDebug(f, 0x31u, target, 0u, 0u);
    } else if (f->exec_mode == MODE_WRONG_ELR) {
      InjectDebug(f, 0x31u, target + 4u, 0u, 0u);
    } else if (f->exec_mode == MODE_DUPLICATE) {
      InjectDebug(f, 0x31u, target, 0u, 0u);
      InjectDebug(f, 0x31u, target, 0u, 0u);
    } else {
      InjectDebug(f, 0x31u, target, 0u, 0u);
    }
  }
  (*count)++;
}

static VOID FakeRunWrite(volatile UINT64 *slot, volatile UINT32 *count, UINT64 value) {
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  UINT64 address = static_cast<UINT64>(reinterpret_cast<UINTN>(slot));
  *slot = value;
  const BOOLEAN enabled = (f->handler_installed && (f->mdscr & RPM_DEBUG_MDSCR_ACTIVE) != 0u);
  if (enabled && f->write_mode != MODE_NONE) {
    if (f->write_mode == MODE_EXPECTED) {
      InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address);
    } else if (f->write_mode == MODE_LOAD_WATCH) {
      InjectDebug(f, 0x35u, 0x5000u, 0u, address);
    } else if (f->write_mode == MODE_WRONG_FAR) {
      InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address + 8u);
    } else if (f->write_mode == MODE_DUPLICATE) {
      InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address);
      InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address);
    } else {
      InjectDebug(f, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address);
    }
  }
  (*count)++;
}

static void InitFixture(Fixture *f) {
  std::memset(f, 0, sizeof(*f));
  f->current_el = 0x4u;
  f->dfr0 = 6u | (3ULL << 12) | (3ULL << 20);
  f->mdscr = 0x10000000u;
  f->oslsr = 0u;
  f->auth = 0x3u;
  f->daif = 0x40u;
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

static void Run(Fixture *f) {
  gFakeContext = f;
  RpmDebugCalibrationExecute(&f->ops, &f->runtime, &f->record);
}

static void TestPass(void) {
  Fixture f;
  InitFixture(&f);
  f.exec_mode = MODE_EXPECTED;
  f.write_mode = MODE_EXPECTED;
  Run(&f);
  assert(f.record.Completed == 1u);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_PASS);
  assert(f.record.Failure == RPM_DEBUG_FAIL_NONE);
  assert(f.record.ExecResult == RPM_DEBUG_RESULT_PASS);
  assert(f.record.WriteResult == RPM_DEBUG_RESULT_PASS);
  assert(f.record.RestoreResult == RPM_DEBUG_RESULT_PASS);
  assert(f.record.ExecBaselineCount == 1u);
  assert(f.record.ExecArmedCount == 1u && f.record.ExecHitCount == 1u);
  assert(f.record.ExecControlAfterProbe == 0u);
  assert(f.record.WriteBaselineCount == 1u);
  assert(f.record.WriteArmedCount == 1u && f.record.WriteHitCount == 1u);
  assert(f.record.WriteValueBefore == RPM_DEBUG_WRITE_VALUE);
  assert(f.record.WriteValueAfter == RPM_DEBUG_WRITE_VALUE);
  assert(f.record.WriteControlAfterProbe == 0u);
  assert(f.record.MdscrBefore == 0x10000000u);
  assert(f.record.MdscrAfter == f.record.MdscrBefore);
  assert(f.record.MdscrRestoreMismatch == 0u);
  assert(f.record.DaifBefore == 0x40u);
  assert(f.record.DaifAfter == f.record.DaifBefore);
  assert(f.record.BreakpointRestoreMismatchMask == 0u);
  assert(f.record.WatchpointRestoreMismatchMask == 0u);
  assert(f.mdscr == 0x10000000u);
  assert(f.daif == 0x40u);
  assert(f.handler_calls == 2u && !f.handler_installed);
  std::printf("PASS: R2.75 host pass case\n");
}

static void TestNoHitUnknown(void) {
  Fixture f;
  InitFixture(&f);
  Run(&f);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_UNKNOWN);
  assert(f.record.ExecResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT);
  assert(f.record.WriteResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT);
  assert(f.record.ExecArmedCount == 1u && f.record.WriteArmedCount == 1u);
  assert(f.record.Failure == RPM_DEBUG_FAIL_NONE);
  assert(f.record.RestoreResult == RPM_DEBUG_RESULT_PASS);
  std::printf("PASS: R2.75 no-hit is UNKNOWN\n");
}

static void TestPartial(void) {
  Fixture f;
  InitFixture(&f);
  f.exec_mode = MODE_EXPECTED;
  Run(&f);
  assert(f.record.Overall == RPM_DEBUG_OVERALL_PARTIAL);
  assert(f.record.ExecResult == RPM_DEBUG_RESULT_PASS);
  assert(f.record.WriteResult == RPM_DEBUG_RESULT_UNKNOWN_NO_HIT);
  assert(f.record.Failure == RPM_DEBUG_FAIL_NONE);
  std::printf("PASS: R2.75 partial calibration is explicit\n");
}

static void TestPreconditions(void) {
  {
    Fixture f; InitFixture(&f); f.current_el = 0x8u; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_WRONG_EL);
    assert(f.debug_writes == 0u && f.handler_calls == 0u);
  }
  {
    Fixture f; InitFixture(&f); f.dfr0 = 0u; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_NO_DEBUG_ARCH);
    assert(f.debug_writes == 0u && f.handler_calls == 0u);
  }
  {
    Fixture f; InitFixture(&f); f.handler_busy = TRUE; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_HANDLER_INSTALL);
    assert(f.debug_writes == 0u && f.daif == 0x40u);
  }
  {
    Fixture f; InitFixture(&f); f.auth = 0x2u; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_AUTH_DISABLED);
    assert(f.debug_writes == 0u && f.daif == 0x40u);
  }
  {
    Fixture f; InitFixture(&f); f.oslsr = 1u; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_OS_LOCKED);
    assert(f.debug_writes == 0u && f.daif == 0x40u);
  }
  {
    Fixture f; InitFixture(&f); f.bcr[3] = 1u; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_EXISTING_DEBUG);
    assert(f.record.ExistingBreakpointMask == (1u << 3));
    assert(f.debug_writes == 0u);
  }
  {
    Fixture f; InitFixture(&f); f.mdscr |= RPM_DEBUG_MDSCR_MDE; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_EXISTING_DEBUG);
    assert(f.debug_writes == 0u);
  }
  {
    Fixture f; InitFixture(&f); f.ignore_mdscr_writes = TRUE; f.exec_mode = MODE_EXPECTED; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_MDSCR_WRITE);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
  }
  std::printf("PASS: R2.75 precondition gates\n");
}

static void TestUnexpectedEvents(void) {
  for (UINT32 mode : {MODE_WRONG_ELR, MODE_WRONG_FAR, MODE_LOAD_WATCH, MODE_DUPLICATE}) {
    Fixture f;
    InitFixture(&f);
    if (mode == MODE_WRONG_ELR || mode == MODE_DUPLICATE) {
      f.exec_mode = (mode == MODE_WRONG_ELR) ? MODE_WRONG_ELR : MODE_DUPLICATE;
    } else {
      f.exec_mode = MODE_EXPECTED;
      f.write_mode = mode;
    }
    Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
    assert(f.record.UnexpectedCount > 0u);
    assert(f.record.Failure == RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
  }
  std::printf("PASS: R2.75 unexpected/duplicate/wrong-access events\n");
}

static void TestRestoreFailures(void) {
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED; f.write_mode = MODE_EXPECTED;
    f.corrupt_zero_bcr_at = 3u;
    Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);
    assert(f.record.Failure == RPM_DEBUG_FAIL_RESTORE_MISMATCH);
    assert((f.record.BreakpointRestoreMismatchMask & 1u) != 0u);
  }
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED; f.write_mode = MODE_EXPECTED;
    f.ignore_daif_restore = TRUE;
    Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);
    assert(f.record.DaifRestoreMismatch == 1u);
  }
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED; f.write_mode = MODE_EXPECTED;
    f.handler_remove_fail = TRUE;
    Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
    assert(f.record.Failure == RPM_DEBUG_FAIL_HANDLER_REMOVE);
  }
  std::printf("PASS: R2.75 restore and handler cleanup gates\n");
}

}  // namespace

int main() {
  TestPass();
  TestNoHitUnknown();
  TestPartial();
  TestPreconditions();
  TestUnexpectedEvents();
  TestRestoreFailures();
  std::printf("PASS: R2.75 all host tests\n");
  return 0;
}
