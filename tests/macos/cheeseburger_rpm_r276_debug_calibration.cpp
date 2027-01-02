// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.76 host-only tests for the isolated debug calibration core and the
// independent DxeCore -> DarwinBoot record envelope.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "rpm_debug_calibration_core.h"

static_assert(sizeof(RPM_DEBUG_CALIBRATION_RECORD) == 416u,
              "R2.76 record wire size changed");
static_assert(sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE) == 472u,
              "R2.76 envelope wire size changed");

namespace {

static VOID *gFakeContext = nullptr;
static UINT32 gDelegated = 0u;

enum Mode : UINT32 {
  MODE_NONE = 0,
  MODE_EXPECTED = 1,
  MODE_WRONG_ELR = 2,
  MODE_WRONG_FAR = 3,
  MODE_LOAD_WATCH = 4,
  MODE_DUPLICATE = 5,
  MODE_BAD_TYPE = 6,
  MODE_BAD_EC = 7,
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
  BOOLEAN delegated = FALSE;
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

static UINT32 InjectDebug(Fixture *f, UINT32 exception_type, UINT32 ec,
                          UINT64 elr, UINT64 esr_extra, UINT64 far) {
  RPM_DEBUG_CALIBRATION_RUNTIME *runtime = &f->runtime;
  UINT64 spsr = 0x3c5u;
  UINT64 esr = (static_cast<UINT64>(ec) << RPM_DEBUG_ESR_EC_SHIFT) | esr_extra;
  UINT64 local_elr = elr;
  const UINT64 before = local_elr;
  const UINT32 handled = RpmDebugCalibrationHandleException(
      runtime, exception_type, &local_elr, &spsr, &esr, &far);
  assert(local_elr == before);
  if (handled == RPM_DEBUG_HANDLE_UNHANDLED) {
    f->delegated = TRUE;
    gDelegated++;
  }
  return handled;
}

static VOID FakeRunExec(volatile UINT32 *count) {
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  const BOOLEAN enabled = (f->handler_installed &&
                           (f->mdscr & RPM_DEBUG_MDSCR_ACTIVE) != 0u);
  if (enabled && f->exec_mode != MODE_NONE) {
    UINT64 target = f->ops.ExecProbeAddress;
    if (f->exec_mode == MODE_EXPECTED) {
      assert(InjectDebug(f, 0u, 0x31u, target, 0u, 0u) ==
             RPM_DEBUG_HANDLE_HANDLED);
    } else if (f->exec_mode == MODE_WRONG_ELR) {
      InjectDebug(f, 0u, 0x31u, target + 4u, 0u, 0u);
    } else if (f->exec_mode == MODE_DUPLICATE) {
      assert(InjectDebug(f, 0u, 0x31u, target, 0u, 0u) ==
             RPM_DEBUG_HANDLE_HANDLED);
      assert(InjectDebug(f, 0u, 0x31u, target, 0u, 0u) ==
             RPM_DEBUG_HANDLE_UNHANDLED);
    } else if (f->exec_mode == MODE_BAD_TYPE) {
      InjectDebug(f, 1u, 0x31u, target, 0u, 0u);
    } else if (f->exec_mode == MODE_BAD_EC) {
      InjectDebug(f, 0u, 0x20u, target, 0u, 0u);
    } else {
      InjectDebug(f, 0u, 0x31u, target, 0u, 0u);
    }
  }
  (*count)++;
}

static VOID FakeRunWrite(volatile UINT64 *slot, volatile UINT32 *count,
                         UINT64 value) {
  Fixture *f = reinterpret_cast<Fixture *>(gFakeContext);
  UINT64 address = static_cast<UINT64>(reinterpret_cast<UINTN>(slot));
  *slot = value;
  const BOOLEAN enabled = (f->handler_installed &&
                           (f->mdscr & RPM_DEBUG_MDSCR_ACTIVE) != 0u);
  if (enabled && f->write_mode != MODE_NONE) {
    if (f->write_mode == MODE_EXPECTED) {
      assert(InjectDebug(f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address) ==
             RPM_DEBUG_HANDLE_HANDLED);
    } else if (f->write_mode == MODE_LOAD_WATCH) {
      InjectDebug(f, 0u, 0x35u, 0x5000u, 0u, address);
    } else if (f->write_mode == MODE_WRONG_FAR) {
      InjectDebug(f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address + 8u);
    } else if (f->write_mode == MODE_DUPLICATE) {
      assert(InjectDebug(f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address) ==
             RPM_DEBUG_HANDLE_HANDLED);
      assert(InjectDebug(f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address) ==
             RPM_DEBUG_HANDLE_UNHANDLED);
    } else {
      InjectDebug(f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address);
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
  gDelegated = 0u;
  RpmDebugCalibrationExecute(&f->ops, &f->runtime, &f->record);
}

static void TestHandlerDirect(void) {
  {
    Fixture f;
    InitFixture(&f);
    f.runtime.Ops = &f.ops;
    f.runtime.Record = &f.record;
    f.runtime.Phase = RPM_DEBUG_PHASE_EXEC;
    f.runtime.SlotArmed = 1u;
    f.record.ExecAddress = 0x4000u;
    const UINT32 writes = f.debug_writes;
    assert(InjectDebug(&f, 0u, 0x31u, 0x4000u, 0u, 0u) ==
           RPM_DEBUG_HANDLE_HANDLED);
    assert(!f.delegated);
    assert(f.runtime.SlotArmed == 0u);
    assert(f.record.ExecHitCount == 1u);
    assert(f.debug_writes == writes + 1u);
    assert(f.bcr[0] == 0u);
  }

  struct Bad {
    UINT32 exception_type;
    UINT32 phase;
    UINT32 ec;
    UINT64 elr;
    UINT64 esr_extra;
    UINT64 far;
  };
  const Bad cases[] = {
      {1u, RPM_DEBUG_PHASE_EXEC, 0x31u, 0x4000u, 0u, 0u},
      {0u, RPM_DEBUG_PHASE_WRITE, 0x31u, 0x4000u, 0u, 0u},
      {0u, RPM_DEBUG_PHASE_EXEC, 0x20u, 0x4000u, 0u, 0u},
      {0u, RPM_DEBUG_PHASE_EXEC, 0x31u, 0x4004u, 0u, 0u},
  };
  for (const Bad &c : cases) {
    Fixture f;
    InitFixture(&f);
    f.runtime.Ops = &f.ops;
    f.runtime.Record = &f.record;
    f.runtime.Phase = c.phase;
    f.runtime.SlotArmed = 1u;
    f.record.ExecAddress = 0x4000u;
    const UINT32 writes = f.debug_writes;
    assert(InjectDebug(&f, c.exception_type, c.ec, c.elr, c.esr_extra, c.far) ==
           RPM_DEBUG_HANDLE_UNHANDLED);
    assert(f.delegated);
    assert(f.runtime.SlotArmed == 1u);
    assert(f.debug_writes == writes);
    assert(f.record.UnexpectedCount == 1u);
  }

  {
    Fixture f;
    InitFixture(&f);
    f.runtime.Ops = &f.ops;
    f.runtime.Record = &f.record;
    f.runtime.Phase = RPM_DEBUG_PHASE_WRITE;
    f.runtime.SlotArmed = 1u;
    const UINT64 address = static_cast<UINT64>(
        reinterpret_cast<UINTN>(&f.runtime.WriteSlot));
    f.record.WriteAddress = address;
    f.record.WriteHitCount = 1u;
    const UINT32 writes = f.debug_writes;
    assert(InjectDebug(&f, 0u, 0x35u, 0x5000u, RPM_DEBUG_ESR_WNR, address) ==
           RPM_DEBUG_HANDLE_UNHANDLED);
    assert(f.delegated && f.debug_writes == writes && f.runtime.SlotArmed == 1u);
  }
  std::printf("PASS: R2.76 only exact expected events are handled; others delegate\n");
}

static void TestPass(Fixture *fOut = nullptr) {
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
  assert(!f.delegated);
  if (fOut != nullptr) *fOut = f;
  std::printf("PASS: R2.76 successful execution/write calibration\n");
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
  std::printf("PASS: R2.76 no-hit is UNKNOWN\n");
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
  std::printf("PASS: R2.76 partial calibration is explicit\n");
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
    Fixture f; InitFixture(&f); f.ignore_mdscr_writes = TRUE;
    f.exec_mode = MODE_EXPECTED; Run(&f);
    assert(f.record.Failure == RPM_DEBUG_FAIL_MDSCR_WRITE);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
  }
  std::printf("PASS: R2.76 precondition gates\n");
}

static void TestUnexpectedEvents(void) {
  for (UINT32 mode : {MODE_WRONG_ELR, MODE_WRONG_FAR, MODE_LOAD_WATCH,
                      MODE_DUPLICATE, MODE_BAD_TYPE, MODE_BAD_EC}) {
    Fixture f;
    InitFixture(&f);
    if (mode == MODE_WRONG_ELR || mode == MODE_DUPLICATE ||
        mode == MODE_BAD_TYPE || mode == MODE_BAD_EC) {
      f.exec_mode = mode;
    } else {
      f.exec_mode = MODE_EXPECTED;
      f.write_mode = mode;
    }
    Run(&f);
    assert(f.delegated);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
    assert(f.record.UnexpectedCount > 0u);
    assert(f.record.Failure == RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION);
  }
  std::printf("PASS: R2.76 unexpected events delegate with ELR preserved\n");
}

static void TestRestoreFailures(void) {
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED;
    f.write_mode = MODE_EXPECTED; f.corrupt_zero_bcr_at = 3u; Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);
    assert(f.record.Failure == RPM_DEBUG_FAIL_RESTORE_MISMATCH);
    assert((f.record.BreakpointRestoreMismatchMask & 1u) != 0u);
  }
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED;
    f.write_mode = MODE_EXPECTED; f.ignore_daif_restore = TRUE; Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_RESTORE_FAILED);
    assert(f.record.DaifRestoreMismatch == 1u);
  }
  {
    Fixture f; InitFixture(&f); f.exec_mode = MODE_EXPECTED;
    f.write_mode = MODE_EXPECTED; f.handler_remove_fail = TRUE; Run(&f);
    assert(f.record.Overall == RPM_DEBUG_OVERALL_FAILED);
    assert(f.record.Failure == RPM_DEBUG_FAIL_HANDLER_REMOVE);
  }
  std::printf("PASS: R2.76 restore and handler cleanup gates\n");
}

static void TestEnvelope(void) {
  Fixture f;
  TestPass(&f);
  RPM_DEBUG_CALIBRATION_ENVELOPE source{};
  source.BootNonce = 0x123456789abcdef0ULL;
  source.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
  source.DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN;
  source.ProducerFailure = f.record.Failure;
  source.Record = f.record;
  assert(RpmDebugCalibrationEnvelopeSeal(&source) == 0u);
  assert(RpmDebugCalibrationEnvelopeValidate(&source, source.BootNonce) == 0u);

  RPM_DEBUG_CALIBRATION_PROTOCOL proto{};
  proto.Signature = RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE;
  proto.Version = RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION;
  proto.Size = (UINT32)sizeof(source);
  proto.BootNonce = source.BootNonce;
  proto.RecordAddress = (UINT64)(UINTN)&source;
  proto.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;

  RPM_DEBUG_CALIBRATION_ENVELOPE copy{};
  assert(RpmDebugCalibrationHandoffCopy(&copy, &proto, &source) == 0u);
  assert(copy.State == RPM_DEBUG_CALIBRATION_STATE_COPIED);
  assert(copy.DarwinResult == RPM_DEBUG_CALIBRATION_DARWIN_COPIED);
  assert(RpmDebugCalibrationEnvelopeValidate(&copy, source.BootNonce) == 0u);

  assert(RpmDebugCalibrationEnvelopeValidate(&source, source.BootNonce + 1u) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONCE);
  RPM_DEBUG_CALIBRATION_ENVELOPE corrupt = source;
  corrupt.EnvelopeCrc32 ^= 1u;
  assert(RpmDebugCalibrationEnvelopeValidate(&corrupt, source.BootNonce) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_ENVELOPE_CRC);
  corrupt = source;
  corrupt.Record.ExecHitCount = 0u;
  assert(RpmDebugCalibrationEnvelopeSeal(&corrupt) == 0u);
  assert(RpmDebugCalibrationEnvelopeValidate(&corrupt, source.BootNonce) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE);
  corrupt.RecordCrc32 ^= 1u;
  corrupt.EnvelopeCrc32 = 0u;
  corrupt.EnvelopeCrc32 = RpmDebugCalibrationCrc32(
      reinterpret_cast<const UINT8 *>(&corrupt),
      static_cast<UINT32>(offsetof(RPM_DEBUG_CALIBRATION_ENVELOPE,
                                   EnvelopeCrc32)));
  assert(RpmDebugCalibrationEnvelopeValidate(&corrupt, source.BootNonce) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_CRC);

  RPM_DEBUG_CALIBRATION_ENVELOPE missing{};
  assert(RpmDebugCalibrationHandoffCopy(&missing, NULL, NULL) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_MISSING);
  assert(missing.State == RPM_DEBUG_CALIBRATION_STATE_FAILED);
  assert(missing.DarwinResult == RPM_DEBUG_CALIBRATION_DARWIN_FAILED);
  assert(RpmDebugCalibrationEnvelopeValidate(&missing, 0u) == 0u);

  proto.Signature ^= 1u;
  RPM_DEBUG_CALIBRATION_ENVELOPE badProto{};
  assert(RpmDebugCalibrationHandoffCopy(&badProto, &proto, &source) ==
         RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_BAD);
  assert(badProto.State == RPM_DEBUG_CALIBRATION_STATE_FAILED);
  std::printf("PASS: R2.76 record envelope, CRC, nonce and Darwin copy\n");
}

static bool WriteFixture(const char *path) {
  Fixture f;
  TestPass(&f);
  RPM_DEBUG_CALIBRATION_ENVELOPE source{};
  source.BootNonce = 0x2760000000000001ULL;
  source.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
  source.DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN;
  source.Record = f.record;
  if (RpmDebugCalibrationEnvelopeSeal(&source) != 0u) return false;
  RPM_DEBUG_CALIBRATION_PROTOCOL proto{};
  proto.Signature = RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE;
  proto.Version = RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION;
  proto.Size = (UINT32)sizeof(source);
  proto.BootNonce = source.BootNonce;
  proto.RecordAddress = (UINT64)(UINTN)&source;
  proto.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
  RPM_DEBUG_CALIBRATION_ENVELOPE copy{};
  if (RpmDebugCalibrationHandoffCopy(&copy, &proto, &source) != 0u) return false;
  FILE *out = std::fopen(path, "wb");
  if (out == nullptr) return false;
  const bool ok = std::fwrite(&copy, 1u, sizeof(copy), out) == sizeof(copy);
  std::fclose(out);
  return ok;
}

}  // namespace

int main(int argc, char **argv) {
  TestHandlerDirect();
  TestPass();
  TestNoHitUnknown();
  TestPartial();
  TestPreconditions();
  TestUnexpectedEvents();
  TestRestoreFailures();
  TestEnvelope();
  if (argc == 3 && std::strcmp(argv[1], "--write-fixture") == 0) {
    if (!WriteFixture(argv[2])) return 2;
  } else if (argc != 1) {
    return 2;
  }
  std::printf("PASS: R2.76 all host tests\n");
  return 0;
}
