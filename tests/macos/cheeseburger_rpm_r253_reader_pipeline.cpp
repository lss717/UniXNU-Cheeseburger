// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.53 host-only end-to-end pipeline:
//   R2.53 production DxeCore glue -> DarwinBoot handoff/status ->
//   current XNU CheeseburgerRpmEbs.h captureSummary/emitSummary -> CB-REBS text.
// Only platform dependencies and the IOLog receiver are substituted.
#define main R248_CORE_ORIGINAL_MAIN
#include "cheeseburger_rpm_r253_diag_core.cpp"
#undef main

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
  std::fprintf(out, "R253-SCENARIO name=%s\n", name);
  std::fputs(r249_host::logText().c_str(), out);
  std::fprintf(out, "R253-END name=%s\n", name);
}

static void EmitCurrentWorld(FILE *out, const char *name) {
  UINT8 slot[RPM_EBS_CAPTURE_SIZE];
  UINT8 status[RPM_EBS_STATUS_SIZE];
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsActive == 0u);
  std::memset(slot, 0, sizeof(slot));
  std::memset(status, 0, sizeof(status));
  HostWriteRpmEbsHandoff(slot, status);
  EmitReaderScenario(out, name, slot, status);
}

static void TrackNpaSetDirect(World &w, NpaSet &set, UINT32 messageId,
                              const UINT32 counts[4]) {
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
        RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA, w.ra0, w.ra1, w.ra_list,
        GetPerformanceCounter(), nullptr) != 0);
  }
  assert(RpmAllocTrackRecordAlloc(
      mRpmEbsTracker, Addr(set.base), RPM_EBS_ALLOC_MQ_TRACKED_SIZE,
      RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA, w.ra0, w.ra1, w.ra_ctx,
      GetPerformanceCounter(), nullptr) != 0);
}

static std::unique_ptr<World> BuildStackRangeWorld(const Assets &a, UINT64 frame) {
  std::unique_ptr<World> w(new World());
  w->npa = MapExecutableImage(a.raw_npa, &w->npa_mapped);
  w->glink = MapExecutableImage(a.raw_glink, &w->glink_mapped);
  assert(w->npa != nullptr && w->glink != nullptr);

  ResetWorld();
  mR247HostHobList = nullptr;  // Production EarlyInit must latch STACK_RANGE=23.
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 0u);
  assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_READY);
  assert(mRpmEbsTracker != nullptr && mRpmEbsRecord != nullptr);

  LoadImage(RPM_EBS_IMAGE_KIND_DALSYS, 0x1111u, kGuidDalsys, a.raw_dalsys,
            a.dalsys.base, a.dalsys.size, Addr(a.dalsys.base));
  LoadImage(RPM_EBS_IMAGE_KIND_NPA, 0x2222u, kGuidNpa, a.raw_npa,
            w->npa, a.raw_npa.size(), Addr(w->npa));
  LoadImage(RPM_EBS_IMAGE_KIND_GLINK, 0x3333u, kGuidGlink, a.raw_glink,
            w->glink, a.raw_glink.size(), Addr(w->glink));

  w->frame = frame;
  w->ra0 = Addr(a.dalsys.base) + 0x36f0u;
  w->ra1 = Addr(w->npa) + 0x12040u;
  w->ra_ctx = Addr(w->npa) + 0xdec8u;
  w->ra_list = Addr(w->npa) + 0xff54u;
  const UINT32 counts[4] = {0u, 0u, 0u, 50u};
  TrackNpaSetDirect(*w, w->npa1, 42u, counts);
  PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, Addr(w->npa1.user));
  PutU32(w->npa + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u && mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_CAPTURING);
  assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  InstallHostJump(w->npa + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify);
  InstallHostJump(w->glink + RPM_EBS_GLINK_ENTRY_RVA, (VOID *)HostGlinkNotify);
  return w;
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
  RpmSha256((const RPM_SHA_U8 *)a.raw_npa.data(), a.raw_npa.size(), a.sha_npa);
  RpmSha256((const RPM_SHA_U8 *)a.raw_glink.data(), a.raw_glink.size(), a.sha_glink);
  volatile UINT8 marker = 0x5au;
  const UINT64 markerPage = ((UINT64)(UINTN)&marker) & ~(UINT64)0xFFFu;
  const UINT64 hobBase = markerPage - 0x15000u;
  alignas(16) UINT8 frames[0x1000];
  std::memset(frames, 0, sizeof(frames));
  const UINT64 frame = Addr(frames);

  // 1. NPA -> GLINK success.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    InvokeNpa(*w); InvokeGlink(*w);
    assert(mRpmEbsNpaSamplesOk == 2u && mRpmEbsNpaSamplesFailed == 0u);
    EmitCurrentWorld(out, "npa_first");
    DestroyWorld(*w);
  }
  // 2. GLINK -> NPA success (different host nonce because gHostTicks advances).
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    InvokeGlink(*w); InvokeNpa(*w);
    assert(mRpmEbsNpaSamplesOk == 2u && mRpmEbsNpaSamplesFailed == 0u);
    EmitCurrentWorld(out, "glink_first");
    DestroyWorld(*w);
  }
  // 3. BEFORE capture failure (invalid NPA global), original callback still once.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, 0u);
    InvokeNpa(*w); InvokeGlink(*w);
    assert(w->npa_calls == 1u && w->glink_calls == 1u);
    assert(mRpmEbsNpaSamplesOk == 0u && mRpmEbsNpaSamplesFailed == 2u);
    EmitCurrentWorld(out, "before_failure");
    DestroyWorld(*w);
  }
  // 4. Free + same-address reallocation during original NPA callback.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, true);
    w->npa_action = 2u;
    InvokeNpa(*w); InvokeGlink(*w);
    assert(w->npa_calls == 1u && mRpmEbsNpaSamplesOk == 1u);
    assert(mRpmEbsNpaSamplesFailed == 1u);
    EmitCurrentWorld(out, "realloc_same_address");
    DestroyWorld(*w);
  }
  // 5. STACK_RANGE=23 from invalid/no HOB; record/status still follow production
  // formatter and XNU reader, allowing the parser to prove it refuses ready.
  {
    std::unique_ptr<World> w = BuildStackRangeWorld(a, frame);
    InvokeNpa(*w); InvokeGlink(*w);
    assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
    EmitCurrentWorld(out, "stack_range");
    DestroyWorld(*w);
  }
  // 6. R2.52 observed upper-bound working set: 267 candidate allocations.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    std::vector<std::vector<UINT8>> noise;
    AddValidNoise(*w, a, noise, 262u);
    assert(mRpmEbsTracker->AllocSuccess == 267u && mRpmEbsTracker->LiveCount == 267u);
    InvokeNpa(*w); InvokeGlink(*w);
    assert(mRpmEbsNpaSamplesOk == 2u && mRpmEbsNpaSamplesFailed == 0u);
    EmitCurrentWorld(out, "stress_267");
    DestroyWorld(*w);
  }
  // 7. Capacity close reason at the isolated 512-entry boundary.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    std::vector<std::vector<UINT8>> noise;
    AddValidNoise(*w, a, noise, 507u);
    std::vector<UINT8> extra(0x100u, 0u);
    BuildFrameChain(w->frame, w->ra1, w->ra_ctx);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, extra.data(), w->ra0, w->frame);
    assert(mRpmEbsTracker->CloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
    InvokeNpa(*w); InvokeGlink(*w);
    EmitCurrentWorld(out, "capacity_512");
    DestroyWorld(*w);
  }
  // 8. Duplicate-live close reason is distinguished from capacity.
  {
    std::unique_ptr<World> w = BuildWorld(a, hobBase, frame, false);
    BuildFrameChain(w->frame, w->ra1, w->ra_ctx);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, w->npa1.base, w->ra0, w->frame);
    assert(mRpmEbsTracker->CloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
    InvokeNpa(*w); InvokeGlink(*w);
    EmitCurrentWorld(out, "duplicate_live");
    DestroyWorld(*w);
  }
  std::fclose(out);
  return 0;
}
