// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.73 host-only end-to-end pipeline:
//   R2.72 isolated DxeCore glue -> DarwinBoot handoff/status ->
//   current XNU CheeseburgerRpmEbs.h captureSummary/emitSummary -> CB-REBS text.
// Only platform dependencies and the IOLog receiver are substituted.
#define main R272_CORE_ORIGINAL_MAIN
#include "cheeseburger_rpm_r272_pre_ebs_integration.cpp"
#undef main

#include "../../drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsHandoff.h"
#include "../../drivers/CheeseburgerInput/CheeseburgerRpmEbs.h"

#include <cstdio>

extern "C" volatile uint32_t cheeseburger_usb_console_tx_ready = 1U;

static void HostWriteRpmEbsHandoff(UINT8 slot[RPM_EBS_CAPTURE_SIZE],
                                   UINT8 statusRaw[RPM_EBS_STATUS_SIZE]) {
  RPM_EBS_STATUS status;
  RPM_EBS_HEADER header;
  UINT32 failure;
  UINT32 slotMagic;
  BOOLEAN slotZero = TRUE;

  RpmEbsStatusInit(&status);
  status.SlotLength = RPM_EBS_CAPTURE_SIZE;
  status.SlotZero = 1u;
  status.ProtocolFound = 1u;
  status.ProtocolSignature = mRpmEbsProtocol.Signature;
  status.ProtocolVersion = mRpmEbsProtocol.Version;
  status.ProtocolStage = mRpmEbsProtocol.Stage;
  status.ProtocolFailure = mRpmEbsProtocol.Failure;
  status.ProtocolFinalFailure = mRpmEbsProtocol.FinalFailure;
  status.CallbackMask = mRpmEbsProtocol.CallbackMask;
  status.RecordState = mRpmEbsProtocol.RecordState;
  status.Events = mRpmEbsProtocol.Events;
  status.BootNonce = mRpmEbsProtocol.BootNonce;
  status.RecordAddress = mRpmEbsProtocol.RecordAddress;

  failure = RpmEbsHandoffValidateAndCopyReason(
      slot, RPM_EBS_CAPTURE_SIZE, &mRpmEbsProtocol, mRpmEbsRecord);
  slotMagic = RpmEbsLoad32(slot);
  status.SlotMagic = slotMagic;
  for (UINT32 i = 0u; i < RPM_EBS_CAPTURE_SIZE; ++i) {
    if (slot[i] != 0u) { slotZero = FALSE; break; }
  }
  status.SlotZero = slotZero ? 1u : 0u;
  if ((slotMagic == RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) &&
      RpmEbsCaptureReadHeader(slot, &header)) {
    status.SlotState = header.State;
  }
  if (failure == RPM_EBS_FAIL_NONE) {
    status.DarwinResult = RPM_EBS_DARWIN_RESULT_COPIED;
    status.DarwinFailure = RPM_EBS_FAIL_NONE;
    status.CrcExpected = RpmEbsLoad32(slot + RPM_EBS_CAPTURE_CRC_OFFSET);
    status.CrcActual = RpmEbsCrc32(slot, RPM_EBS_CAPTURE_CRC_OFFSET);
  } else {
    status.DarwinResult = RPM_EBS_DARWIN_RESULT_INVALID_ZEROED;
    status.DarwinFailure = failure;
  }
  RpmEbsStatusEncode(&status, statusRaw);
}

static void EmitReaderScenario(FILE *out, const char *name,
                               const UINT8 slot[RPM_EBS_CAPTURE_SIZE],
                               const UINT8 status[RPM_EBS_STATUS_SIZE]) {
  r249_host::clearChosenProperties();
  r249_host::chosenPresent() = true;
  r249_host::setChosenProperty(RPM_EBS_CAPTURE_PROPERTY, slot, RPM_EBS_CAPTURE_SIZE);
  r249_host::setChosenProperty(RPM_EBS_STATUS_PROPERTY, status, RPM_EBS_STATUS_SIZE);
  r249_host::clearLog();
  cheeseburger_rpm_ebs_io::gSummary = {};
  cheeseburger_rpm_ebs_io::captureSummary();
  cheeseburger_rpm_ebs_io::emitSummary();
  std::fprintf(out, "R272-SCENARIO name=%s\n", name);
  std::fputs(r249_host::logText().c_str(), out);
  std::fprintf(out, "R272-END name=%s\n", name);
}

struct NpaSet {
  std::vector<UINT8> ctx;
  std::vector<UINT8> lists[4];
  UINT8 *base = nullptr;
  UINT8 *user = nullptr;
};

static void TrackNpaSetDirect(World &w, const Assets &a, NpaSet &set,
                              UINT32 messageId, const UINT32 counts[4]) {
  const UINT64 ra0 = Addr(a.dalsys.base) + 0x36f0u;
  const UINT64 ra1 = Addr(w.npa) + 0x12040u;
  const UINT64 raCtx = Addr(w.npa) + 0xdec8u;
  const UINT64 raList = Addr(w.npa) + 0xff54u;

  set.ctx.assign(0x100u, 0u);
  set.base = set.ctx.data();
  set.user = set.base + 4u;
  PutU32(set.base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(set.user, messageId);
  for (unsigned i = 0u; i < 4u; ++i) {
    set.lists[i].assign(0x100u, 0u);
    UINT8 *lb = set.lists[i].data();
    UINT8 *lu = lb + 4u;
    PutU32(lb, RPM_EBS_ALLOC_LIST_USER_SIZE);
    PutU32(lu + 4u, counts[i]);
    PutU64(set.user + RpmEbsAllocContextListOffset(i), Addr(lu));
    assert(RpmAllocTrackRecordAlloc(
        mRpmEbsTracker, Addr(lb), RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
        RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA, ra0, ra1, raList,
        GetPerformanceCounter(), nullptr) != 0);
  }
  assert(RpmAllocTrackRecordAlloc(
      mRpmEbsTracker, Addr(set.base), RPM_EBS_ALLOC_MQ_TRACKED_SIZE,
      RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA, ra0, ra1, raCtx,
      GetPerformanceCounter(), nullptr) != 0);
}

static void EmitFinish(FILE *out, const char *name) {
  UINT8 slot[RPM_EBS_CAPTURE_SIZE];
  UINT8 status[RPM_EBS_STATUS_SIZE];
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsActive == 0u);
  std::memset(slot, 0, sizeof(slot));
  std::memset(status, 0, sizeof(status));
  HostWriteRpmEbsHandoff(slot, status);
  EmitReaderScenario(out, name, slot, status);
}

int main(int argc, char **argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s <module-dir> <output.txt>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];
  FILE *out = std::fopen(argv[2], "wb");
  if (out == nullptr) { return 2; }

  Assets a;
  a.raw_dalsys = ReadFile(dir + "/dalsys.pe");
  a.raw_npa = ReadFile(dir + "/npa.pe");
  a.raw_glink = ReadFile(dir + "/glink.pe");
  a.dalsys = MakeAlignedImage(a.raw_dalsys);

  volatile UINT8 marker = 0x5au;
  const UINT64 markerPage = ((UINT64)(UINTN)&marker) & ~(UINT64)0xFFFu;
  const UINT64 hobBase = markerPage - 0x15000u;

  std::unique_ptr<World> w = BuildWorldBase(a, hobBase);
  LoadGlink(*w, a, 0x3333u);

  NpaSet set;
  const UINT32 counts[4] = {0u, 0u, 0u, 50u};
  TrackNpaSetDirect(*w, a, set, 42u, counts);
  PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, Addr(set.user));
  PutU32(w->npa + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u);
  InstallHostJump(w->npa + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify);
  InstallHostJump(w->glink + RPM_EBS_GLINK_ENTRY_RVA, (VOID *)HostGlinkNotify);
  InvokeNpa(*w);
  InvokeGlink(*w);
  assert(mRpmEbsNpaSamplesOk == 2u && mRpmEbsNpaSamplesFailed == 0u);
  assert(mRpmEbsGlinkHistoryImportCalls == 1u);
  EmitFinish(out, "wrapper_only_valid_npa");

  DestroyWorld(*w);
  std::fclose(out);
  return 0;
}
