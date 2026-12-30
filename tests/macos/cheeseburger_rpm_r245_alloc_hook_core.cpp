// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.45 host test: execute the production R2.41 RpmEbsR239AllocHook/FreeHook
// against real DALSys/NpaDxe PE bytes from the pinned R2.41 FD and controlled
// host frame-chain memory.  No device or firmware is modified.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

VOID *gDxeCoreImageHandle = nullptr;
VOID *gDxeCoreST = nullptr;
VOID *gDxeCoreRT = nullptr;
EFI_GUID gEfiLoadedImageProtocolGuid = {};

#include "rpm_ebs_dxe_glue.h"

UINT64 GetPerformanceCounter(VOID) { return 0x5555u; }
EFI_STATUS CoreAllocatePool(UINT32, UINTN, VOID **Buffer) {
  if (Buffer != nullptr) { *Buffer = nullptr; }
  return 1u;
}
EFI_STATUS CoreHandleProtocol(EFI_HANDLE, EFI_GUID *, VOID **Interface) {
  if (Interface != nullptr) { *Interface = nullptr; }
  return 1u;
}
EFI_STATUS CoreInstallMultipleProtocolInterfaces(EFI_HANDLE *, EFI_GUID *, VOID *, ...) {
  return 1u;
}

static std::vector<UINT8> ReadFile(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  assert(in.good());
  in.seekg(0, std::ios::end);
  const std::streamoff length = in.tellg();
  assert(length > 0);
  in.seekg(0, std::ios::beg);
  std::vector<UINT8> data((size_t)length);
  in.read(reinterpret_cast<char *>(data.data()), length);
  assert(in.good());
  return data;
}

struct AlignedImage {
  std::vector<UINT8> storage;
  UINT8 *base = nullptr;
  size_t size = 0;
};

static AlignedImage MakeAlignedImage(const std::vector<UINT8> &raw) {
  AlignedImage image;
  image.size = raw.size();
  image.storage.resize(raw.size() + 4096u);
  const uintptr_t aligned = ((uintptr_t)image.storage.data() + 4095u) & ~(uintptr_t)4095u;
  image.base = reinterpret_cast<UINT8 *>(aligned);
  std::memcpy(image.base, raw.data(), raw.size());
  return image;
}

static void PutU32(UINT8 *address, UINT32 value) {
  std::memcpy(address, &value, sizeof(value));
}

static void PutU64(UINT8 *address, UINT64 value) {
  std::memcpy(address, &value, sizeof(value));
}

static UINT64 FrameAddress(std::vector<UINT64> &frame) {
  return (UINT64)(UINTN)frame.data();
}

static void BuildFrameChain(std::vector<UINT64> &frame, UINT64 frame_addr,
                            UINT64 ra1, UINT64 ra2) {
  std::fill(frame.begin(), frame.end(), 0u);
  const UINT64 dalsys_fp = frame_addr + 0x80u;
  const UINT64 npa_fp = frame_addr + 0x100u;
  frame[0] = dalsys_fp;                         // CoreAllocatePool saved x29
  frame[(dalsys_fp - frame_addr) / 8u] = npa_fp; // DALSys saved x29
  frame[(dalsys_fp - frame_addr) / 8u + 1u] = ra1; // DALSys saved x30
  frame[(npa_fp - frame_addr) / 8u + 1u] = ra2;    // Npa wrapper saved x30
}

static void ResetHook(const AlignedImage &dalsys, const AlignedImage &npa,
                      RPM_ALLOC_TRACKER *tracker) {
  RpmEbsZero((RPM_EBS_U8 *)mRpmEbsImages, sizeof(mRpmEbsImages));
  assert(RpmEbsImageRecordBuild(&mRpmEbsImages[0], RPM_EBS_IMAGE_KIND_DALSYS,
                                0x1111u, dalsys.base, dalsys.size,
                                dalsys.base, (UINT64)(UINTN)dalsys.base,
                                dalsys.size, (UINT64)(UINTN)dalsys.base + 0x1000u,
                                1u) == 1);
  assert(RpmEbsImageRecordBuild(&mRpmEbsImages[1], RPM_EBS_IMAGE_KIND_NPA,
                                0x2222u, npa.base, npa.size,
                                npa.base, (UINT64)(UINTN)npa.base,
                                npa.size, (UINT64)(UINTN)npa.base + 0x1000u,
                                2u) == 1);
  RpmAllocTrackInit(tracker, 0x123456789abcdef0ull);
  mRpmEbsTracker = tracker;
  mRpmEbsEarlyReady = 1u;
  mRpmEbsInitializing = 0u;
  mRpmEbsGateHits = 0u;
  mRpmEbsGateRejects = 0u;
  mRpmEbsStackAnchor = 0u;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <module-dir>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];
  const std::vector<UINT8> dalsys_raw = ReadFile(dir + "/dalsys.pe");
  const std::vector<UINT8> npa_raw = ReadFile(dir + "/npa.pe");
  AlignedImage dalsys = MakeAlignedImage(dalsys_raw);
  AlignedImage npa = MakeAlignedImage(npa_raw);

  RPM_ALLOC_TRACKER tracker;
  ResetHook(dalsys, npa, &tracker);

  const UINT64 dalsys_base = (UINT64)(UINTN)dalsys.base;
  const UINT64 npa_base = (UINT64)(UINTN)npa.base;
  const UINT64 ra0 = dalsys_base + 0x36f0u;
  const UINT64 ra1 = npa_base + 0x12040u;
  const UINT64 ra_ctx = npa_base + 0xdec8u;
  const UINT64 ra_list = npa_base + 0xff54u;

  std::vector<UINT64> frame(0x3000u / 8u);
  const UINT64 frame_addr = FrameAddress(frame);
  BuildFrameChain(frame, frame_addr, ra1, ra_ctx);
  mRpmEbsStackAnchor = frame_addr;
  assert(RpmEbsAllocStackBoundsOkay(frame_addr) == TRUE);
  mRpmEbsStackAnchor = frame_addr + 0x200000u;
  assert(RpmEbsAllocStackBoundsOkay(frame_addr) == TRUE);
  mRpmEbsStackAnchor = frame_addr + 0x200001u;
  assert(RpmEbsAllocStackBoundsOkay(frame_addr) == FALSE);
  assert(RpmEbsAllocStackBoundsOkay(frame_addr + 4u) == FALSE);
  mRpmEbsStackAnchor = frame_addr;

  // Allocation backing context and four list headers.  The allocator receives
  // the pre-header base; Npa's 0x1201c returns base+4 as the user pointer.
  std::vector<UINT8> ctx_storage(0x100u, 0u);
  std::vector<std::vector<UINT8>> list_storage;
  for (unsigned i = 0; i < 4u; ++i) { list_storage.emplace_back(0x100u, 0u); }
  UINT8 *ctx_base = ctx_storage.data();
  UINT8 *ctx_user = ctx_base + 4u;
  PutU32(ctx_base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(ctx_user, 42u); // next message id observed at Ctx+0
  const UINT32 counts[4] = {0u, 0u, 0u, 50u};

  for (unsigned i = 0; i < 4u; ++i) {
    UINT8 *list_base = list_storage[i].data();
    UINT8 *list_user = list_base + 4u;
    PutU32(list_base, RPM_EBS_ALLOC_LIST_USER_SIZE);
    PutU32(list_user + 4u, counts[i]);
    // RpmEbsAllocContextListOffset order: +0x18, +0x10, +0x08, +0x20.
    PutU64(ctx_user + RpmEbsAllocContextListOffset(i), (UINT64)(UINTN)list_user);
    BuildFrameChain(frame, frame_addr, ra1, ra_list);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_base,
                        ra0, frame_addr);
  }
  assert(mRpmEbsGateHits == 4u);

  BuildFrameChain(frame, frame_addr, ra1, ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame_addr);
  assert(mRpmEbsGateHits == 5u);
  assert(tracker.AllocSuccess == 5u);

  // The real NPA global at +0x18c00 is now a pointer to the host context.
  PutU64(npa.base + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, (UINT64)(UINTN)ctx_user);
  PutU32(npa.base + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);

  RPM_ALLOC_VALIDATION v = {};
  assert(RpmAllocTrackValidate(&tracker, (UINT64)(UINTN)ctx_base,
                               RPM_EBS_ALLOC_MQ_TRACKED_SIZE, 4u, ra1, ra_ctx,
                               0u, &v) == 1 && v.Valid == 1u);
  assert(RpmAllocTrackValidate(&tracker, (UINT64)(UINTN)list_storage[0].data(),
                               RPM_EBS_ALLOC_LIST_TRACKED_SIZE, 4u, ra1, ra_list,
                               0u, &v) == 1 && v.Valid == 1u);

  RPM_EBS_ALLOC_TOKEN token = {};
  assert(RpmEbsAllocCaptureToken(&tracker, 1u, npa_base, RpmEbsRead64,
                                 RpmEbsRead32, nullptr, &token) == 1);
  assert(token.Valid == 1u && token.ListPresentMask == 0x0fu);
  assert(token.Context == (UINT64)(UINTN)ctx_user);
  assert(token.ContextGeneration != 0u && token.ContextSequence != 0u);

  RPM_EBS_ALLOC_SAMPLE sample = {};
  assert(RpmEbsAllocSample(&tracker, 1u, npa_base, &token, RPM_EBS_STAGE_NPA_BEFORE,
                           RpmEbsRead32, nullptr, &sample) == 1);
  assert(sample.Valid == 1u && sample.Reads.ContextValid == 1u);
  assert(sample.Reads.ListValidMask == 0x0fu && sample.Reads.ScalarValidMask == 0x03u);
  assert(sample.Reads.CountFirst[0] == 0u && sample.Reads.CountFirst[1] == 0u &&
         sample.Reads.CountFirst[2] == 0u && sample.Reads.CountFirst[3] == 50u);
  assert(sample.Reads.MessageIdFirst == 42u && sample.Reads.WaiterFirst == 0u);

  // Wrong pool type/size/buffer are ignored without allocating a tracker row.
  const UINT32 alloc_before = tracker.AllocSuccess;
  const UINT32 rejects_before = mRpmEbsGateRejects;
  std::vector<UINT8> unrelated(0x80u, 0u);
  RpmEbsR239AllocHook(3u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  RpmEbsR239AllocHook(4u, 0x31u, unrelated.data(), ra0, frame_addr);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, nullptr, ra0, frame_addr);
  assert(tracker.AllocSuccess == alloc_before);
  assert(mRpmEbsGateRejects == rejects_before);

  // Unaligned/out-of-anchor frame addresses are rejected before any frame read.
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr + 4u);
  mRpmEbsStackAnchor = frame_addr + 0x200001u;
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  assert(tracker.AllocSuccess == alloc_before);
  assert(mRpmEbsGateRejects == rejects_before);
  mRpmEbsStackAnchor = frame_addr;

  // A safe, wrong frame chain (DalsysFp below/equal frame) must not be read
  // through and must not record.
  BuildFrameChain(frame, frame_addr, ra1, ra_ctx);
  frame[0] = frame_addr; // DalsysFp <= FrameAddress, check precedes [DalsysFp+8]
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  assert(tracker.AllocSuccess == alloc_before);

  // Wrong return-address words are rejected by GateCode and do not record.
  BuildFrameChain(frame, frame_addr, ra1, ra_ctx);
  UINT8 saved_word[4];
  std::memcpy(saved_word, dalsys.base + 0x36ecu, 4u);
  PutU32(dalsys.base + 0x36ecu, 0u);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  std::memcpy(dalsys.base + 0x36ecu, saved_word, 4u);
  assert(tracker.AllocSuccess == alloc_before);
  assert(mRpmEbsGateRejects > rejects_before);

  // Wrong Npa wrapper code (Ra1's three gate words) must reject too.
  const UINT32 rejects_after_ra0 = mRpmEbsGateRejects;
  std::memcpy(saved_word, npa.base + 0x1203cu, 4u);
  PutU32(npa.base + 0x1203cu, 0u);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  std::memcpy(npa.base + 0x1203cu, saved_word, 4u);
  assert(tracker.AllocSuccess == alloc_before);
  assert(mRpmEbsGateRejects > rejects_after_ra0);

  // Wrong branch target in the Npa call site must also reject.
  const UINT32 rejects_after_ra1 = mRpmEbsGateRejects;
  std::memcpy(saved_word, npa.base + 0xdec4u, 4u);
  PutU32(npa.base + 0xdec4u, 0x94000000u);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, unrelated.data(), ra0, frame_addr);
  std::memcpy(npa.base + 0xdec4u, saved_word, 4u);
  assert(tracker.AllocSuccess == alloc_before);
  assert(mRpmEbsGateRejects > rejects_after_ra1);

  // FreeHook retires the live tracker row; old token cannot sample and a
  // same-address reallocation gets a new generation.
  RpmEbsR239FreeHook(ctx_base);
  assert(tracker.FreeSuccess == 1u);
  assert(RpmAllocTrackValidate(&tracker, (UINT64)(UINTN)ctx_base,
                               RPM_EBS_ALLOC_MQ_TRACKED_SIZE, 4u, ra1, ra_ctx,
                               0u, &v) == 0 && v.Status == RPM_ALLOC_VALIDATE_FREED);
  RPM_EBS_ALLOC_SAMPLE stale = {};
  assert(RpmEbsAllocSample(&tracker, 1u, npa_base, &token, RPM_EBS_STAGE_NPA_BEFORE,
                           RpmEbsRead32, nullptr, &stale) == 0);
  assert(stale.FailureReason == RPM_EBS_ALLOC_FAIL_TOKEN_STALE);

  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame_addr);
  assert(tracker.AllocSuccess == alloc_before + 1u);
  assert(tracker.ReuseDetected == 1u);
  assert(RpmEbsAllocCaptureToken(&tracker, 1u, npa_base, RpmEbsRead64,
                                 RpmEbsRead32, nullptr, &token) == 1);
  assert(token.Valid == 1u);
  assert(RpmEbsAllocSample(&tracker, 1u, npa_base, &token, RPM_EBS_STAGE_NPA_AFTER,
                           RpmEbsRead32, nullptr, &sample) == 1);
  assert(sample.Valid == 1u);

  // Freeing an untracked buffer must not fabricate a row.
  const UINT32 free_success = tracker.FreeSuccess;
  RpmEbsR239FreeHook(unrelated.data());
  assert(tracker.FreeSuccess == free_success && tracker.FreeUnknown > 0u);

  std::printf("PASS: R2.45 actual AllocHook/FreeHook frame-chain gate, context+list tracking, stale-token rejection, and unrelated-call filtering\n");
  return 0;
}
