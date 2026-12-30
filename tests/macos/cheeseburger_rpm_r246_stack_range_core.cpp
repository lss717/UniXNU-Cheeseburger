// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.46 host fixture: validate the proposed trusted-stack-range guard around
// the real R2.41 DALSys/NpaDxe frame-chain gate.  This is a host model only;
// it does not modify or replace the device glue.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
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

static const UINT64 kPrimaryStackSize = 0x10000u;
static const UINT64 kSecondaryStackSize = 0x1000u;
static const UINT64 kCoreCount = 8u;
static const UINT64 kSecondaryTotal = (kCoreCount - 1u) * kSecondaryStackSize; // 0x7000
static const UINT64 kTotalStackHobSize = kPrimaryStackSize + kSecondaryTotal; // 0x17000
static const UINT64 kMaxFrameDelta = 0x10000u;

struct StackSpan {
  UINT64  Base;
  UINT64  Size;
  BOOLEAN Trusted;
};

struct ReadLog {
  UINT32 Calls;
  UINT32 Rejects;
  UINT64 Addresses[64];
};

struct AlignedRegion {
  std::vector<UINT8> Storage;
  UINT8              *Base;
  size_t              Size;
};

struct AlignedImage {
  std::vector<UINT8> storage;
  UINT8              *base;
  size_t              size;
};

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

static AlignedRegion MakeRegion(size_t size) {
  AlignedRegion region;
  region.Size = size;
  region.Storage.resize(size + 4096u);
  const uintptr_t aligned = ((uintptr_t)region.Storage.data() + 4095u) & ~(uintptr_t)4095u;
  region.Base = reinterpret_cast<UINT8 *>(aligned);
  std::fill(region.Base, region.Base + size, 0u);
  return region;
}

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

static void PutU64(UINT64 address, UINT64 value) {
  std::memcpy(reinterpret_cast<void *>((uintptr_t)address), &value, sizeof(value));
}

static BOOLEAN SafeAdd64(UINT64 left, UINT64 right, UINT64 *out) {
  if ((out == nullptr) || (left > std::numeric_limits<UINT64>::max() - right)) {
    return FALSE;
  }
  *out = left + right;
  return TRUE;
}

static BOOLEAN RangeContains(const StackSpan &span, UINT64 address, UINT64 length) {
  if (!span.Trusted || (span.Size == 0u) || (length > span.Size) || (address < span.Base)) {
    return FALSE;
  }
  return (address - span.Base <= span.Size - length) ? TRUE : FALSE;
}

static BOOLEAN BuildPrimaryStackRange(UINT64 hob_base, UINT64 hob_length,
                                      BOOLEAN mp_core, StackSpan *out) {
  UINT64 secondary_total;
  UINT64 expected_total;
  UINT64 primary_base;
  UINT64 primary_end;
  UINT64 hob_end;

  if ((out == nullptr) || !mp_core || (kCoreCount == 0u) ||
      (kPrimaryStackSize == 0u) || (kSecondaryStackSize == 0u)) {
    return FALSE;
  }
  secondary_total = (kCoreCount - 1u) * kSecondaryStackSize;
  expected_total = kPrimaryStackSize + secondary_total;
  if ((hob_base == 0u) || ((hob_base & 0xFFFu) != 0u) || (hob_length != expected_total)) {
    return FALSE;
  }
  if (!SafeAdd64(hob_base, secondary_total, &primary_base) ||
      !SafeAdd64(primary_base, kPrimaryStackSize, &primary_end) ||
      !SafeAdd64(hob_base, hob_length, &hob_end) ||
      (primary_end != hob_end)) {
    return FALSE;
  }
  out->Base = primary_base;
  out->Size = kPrimaryStackSize;
  out->Trusted = TRUE;
  return TRUE;
}

static BOOLEAN GuardedRead64(const StackSpan &span, UINT64 address,
                             UINT64 *value, ReadLog *log) {
  if ((value == nullptr) || (address & 7u) != 0u ||
      !RangeContains(span, address, sizeof(UINT64))) {
    if (log != nullptr) { log->Rejects++; }
    return FALSE;
  }
  if (log != nullptr) {
    if (log->Calls < (sizeof(log->Addresses) / sizeof(log->Addresses[0]))) {
      log->Addresses[log->Calls] = address;
    }
    log->Calls++;
  }
  std::memcpy(value, reinterpret_cast<const void *>((uintptr_t)address), sizeof(*value));
  return TRUE;
}

static void BuildFrameChain(UINT64 frame_address, UINT64 ra1, UINT64 ra2) {
  const UINT64 dalsys_fp = frame_address + 0x80u;
  const UINT64 npa_fp = frame_address + 0x100u;
  PutU64(frame_address, dalsys_fp);
  PutU64(dalsys_fp, npa_fp);
  PutU64(dalsys_fp + 8u, ra1);
  PutU64(npa_fp + 8u, ra2);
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
  mRpmEbsActive = 0u;
  mRpmEbsAttempt = 0u;
  mRpmEbsSealed = 0u;
  mRpmEbsGateHits = 0u;
  mRpmEbsGateRejects = 0u;
  mRpmEbsStackAnchor = 0u;
}

/* Host model of the proposed device-side hook.  Every frame-chain read is
   preceded by the trusted primary-stack range/alignment check; no invalid
   address is passed to memcpy.  Production R2.41 is intentionally unchanged. */
static BOOLEAN GuardedAllocHook(UINT32 PoolType, UINT32 Size, VOID *Buffer,
                                UINT64 Ra0, UINT64 FrameAddress,
                                const StackSpan &span, BOOLEAN closed,
                                ReadLog *log) {
  RPM_EBS_IMAGE_RECORD *Dalsys;
  RPM_EBS_IMAGE_RECORD *Npa;
  UINT64 DalsysFp;
  UINT64 NpaFp;
  UINT64 Ra1;
  UINT64 Ra2;
  UINT64 Next;
  UINT32 Fail;

  if (closed || !span.Trusted || (mRpmEbsEarlyReady == 0u) ||
      (mRpmEbsInitializing != 0u) || (mRpmEbsTracker == nullptr)) {
    return FALSE;
  }
  Dalsys = &mRpmEbsImages[0];
  Npa = &mRpmEbsImages[1];
  if ((Dalsys->Valid == 0u) || (Npa->Valid == 0u) ||
      (PoolType != RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA) ||
      ((Size != RPM_EBS_ALLOC_MQ_TRACKED_SIZE) && (Size != RPM_EBS_ALLOC_LIST_TRACKED_SIZE)) ||
      (Buffer == nullptr) || (Ra0 < 16u) || ((Ra0 & 3u) != 0u)) {
    return FALSE;
  }
  if (!RpmEbsRangeContains(Dalsys->ImageBase, Dalsys->ImageSize, Ra0 - 16u, 16u) ||
      !RpmEbsRangeContains(Dalsys->ImageBase, Dalsys->ImageSize, Ra0 - 4u, 4u)) {
    return FALSE;
  }

  if (!GuardedRead64(span, FrameAddress, &DalsysFp, log)) { return FALSE; }
  if ((DalsysFp <= FrameAddress) || ((DalsysFp & 7u) != 0u) ||
      (DalsysFp - FrameAddress > kMaxFrameDelta)) {
    return FALSE;
  }
  if (!SafeAdd64(DalsysFp, 8u, &Next) || !GuardedRead64(span, Next, &Ra1, log)) {
    return FALSE;
  }
  if ((Ra1 < 12u) ||
      !RpmEbsRangeContains(Npa->ImageBase, Npa->ImageSize, Ra1 - 12u, 12u) ||
      !RpmEbsRangeContains(Npa->ImageBase, Npa->ImageSize, Ra1 - 4u, 4u)) {
    return FALSE;
  }
  if (!GuardedRead64(span, DalsysFp, &NpaFp, log)) { return FALSE; }
  if ((NpaFp <= DalsysFp) || ((NpaFp & 7u) != 0u) ||
      (NpaFp - DalsysFp > kMaxFrameDelta)) {
    return FALSE;
  }
  if (!SafeAdd64(NpaFp, 8u, &Next) || !GuardedRead64(span, Next, &Ra2, log)) {
    return FALSE;
  }
  if ((Ra2 < 4u) ||
      !RpmEbsRangeContains(Npa->ImageBase, Npa->ImageSize, Ra2 - 4u, 4u)) {
    return FALSE;
  }
  if (RpmEbsAllocGateCode(Ra0, Ra1, Ra2, RpmEbsRead32, NULL, &Fail) == 0) {
    mRpmEbsGateRejects++;
    return FALSE;
  }
  if (RpmAllocTrackRecordAlloc(mRpmEbsTracker, (UINT64)(UINTN)Buffer,
                               Size, PoolType, Ra0, Ra1, Ra2,
                               GetPerformanceCounter(), NULL) != 0) {
    mRpmEbsGateHits++;
    return TRUE;
  }
  return FALSE;
}

static BOOLEAN GuardedFreeHook(VOID *Buffer, BOOLEAN closed) {
  if (closed || (mRpmEbsEarlyReady == 0u) || (mRpmEbsTracker == nullptr) ||
      (Buffer == nullptr)) {
    return FALSE;
  }
  return RpmAllocTrackRecordFree(mRpmEbsTracker, (UINT64)(UINTN)Buffer, 0u,
                                 GetPerformanceCounter()) != 0;
}

static void ExpectNoReadReject(const AlignedImage &dalsys, const AlignedImage &npa,
                               RPM_ALLOC_TRACKER *tracker, const StackSpan &span,
                               UINT64 frame_address, UINT32 expected_reads,
                               UINT32 expected_rejects, const char *label) {
  ReadLog log = {};
  std::vector<UINT8> buffer(0x100u, 0u);
  ResetHook(dalsys, npa, tracker);
  assert(!GuardedAllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, buffer.data(),
                           (UINT64)(UINTN)dalsys.base + 0x36f0u,
                           frame_address, span, FALSE, &log));
  if (tracker->AllocSuccess != 0u || mRpmEbsGateHits != 0u ||
      log.Calls != expected_reads || log.Rejects != expected_rejects) {
    std::fprintf(stderr, "reject mismatch for %s: alloc=%u hits=%u calls=%u rejects=%u\n",
                 label, tracker->AllocSuccess, mRpmEbsGateHits, log.Calls, log.Rejects);
    assert(false);
  }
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
  const UINT64 dalsys_base = (UINT64)(UINTN)dalsys.base;
  const UINT64 npa_base = (UINT64)(UINTN)npa.base;
  const UINT64 ra0 = dalsys_base + 0x36f0u;
  const UINT64 ra1 = npa_base + 0x12040u;
  const UINT64 ra_ctx = npa_base + 0xdec8u;
  const UINT64 ra_list = npa_base + 0xff54u;

  // Pure range/overflow checks, including synthetic high addresses.
  StackSpan synthetic;
  assert(BuildPrimaryStackRange(0x16FFE9000ull, kTotalStackHobSize, TRUE, &synthetic));
  assert(synthetic.Base == 0x16FFF0000ull && synthetic.Size == kPrimaryStackSize && synthetic.Trusted);
  assert(!BuildPrimaryStackRange(0x16FFE9000ull, kTotalStackHobSize, FALSE, &synthetic));
  assert(!BuildPrimaryStackRange(0x16FFE9000ull, kPrimaryStackSize, TRUE, &synthetic));
  assert(!BuildPrimaryStackRange(0x16FFE9001ull, kTotalStackHobSize, TRUE, &synthetic));
  assert(!BuildPrimaryStackRange(std::numeric_limits<UINT64>::max() - 0x1000u,
                                 kTotalStackHobSize, TRUE, &synthetic));
  StackSpan near_top = { std::numeric_limits<UINT64>::max() - 0xFFFu, 0x1000u, TRUE };
  assert(RangeContains(near_top, std::numeric_limits<UINT64>::max() - 7u, 8u));
  assert(!RangeContains(near_top, std::numeric_limits<UINT64>::max() - 6u, 8u));
  assert(!RangeContains(near_top, std::numeric_limits<UINT64>::max() - 3u, 8u));
  UINT64 sum = 0u;
  assert(!SafeAdd64(std::numeric_limits<UINT64>::max() - 7u, 8u, &sum));

  AlignedRegion stack = MakeRegion((size_t)(kTotalStackHobSize + 0x1000u));
  const UINT64 stack_base = (UINT64)(UINTN)stack.Base;
  StackSpan primary;
  assert(BuildPrimaryStackRange(stack_base, kTotalStackHobSize, TRUE, &primary));
  const UINT64 frame_addr = stack_base + 0x10000u;
  BuildFrameChain(frame_addr, ra1, ra_ctx);

  RPM_ALLOC_TRACKER tracker;
  ReadLog log = {};

  // Valid stack/HOB geometry: the proposed guarded hook must preserve the
  // same five allocations (context + four list headers) as R2.45.
  ResetHook(dalsys, npa, &tracker);
  std::vector<UINT8> ctx_storage(0x100u, 0u);
  std::vector<std::vector<UINT8>> list_storage;
  for (unsigned i = 0u; i < 4u; ++i) { list_storage.emplace_back(0x100u, 0u); }
  UINT8 *ctx_base = ctx_storage.data();
  UINT8 *ctx_user = ctx_base + 4u;
  PutU32(ctx_base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(ctx_user, 42u);
  const UINT32 counts[4] = {0u, 0u, 0u, 50u};
  for (unsigned i = 0u; i < 4u; ++i) {
    UINT8 *list_base = list_storage[i].data();
    UINT8 *list_user = list_base + 4u;
    PutU32(list_base, RPM_EBS_ALLOC_LIST_USER_SIZE);
    PutU32(list_user + 4u, counts[i]);
    PutU64(ctx_user + RpmEbsAllocContextListOffset(i), (UINT64)(UINTN)list_user);
    BuildFrameChain(frame_addr, ra1, ra_list);
    assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_base,
                            ra0, frame_addr, primary, FALSE, &log));
  }
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base,
                          ra0, frame_addr, primary, FALSE, &log));
  assert(mRpmEbsGateHits == 5u && tracker.AllocSuccess == 5u && log.Calls == 20u && log.Rejects == 0u);

  PutU64(npa.base + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, (UINT64)(UINTN)ctx_user);
  PutU32(npa.base + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);
  RPM_EBS_ALLOC_TOKEN token = {};
  RPM_EBS_ALLOC_SAMPLE sample = {};
  assert(RpmEbsAllocCaptureToken(&tracker, 1u, npa_base, RpmEbsRead64,
                                 RpmEbsRead32, nullptr, &token) == 1);
  assert(token.Valid == 1u && token.Context == (UINT64)(UINTN)ctx_user);
  assert(RpmEbsAllocSample(&tracker, 1u, npa_base, &token, RPM_EBS_STAGE_NPA_BEFORE,
                           RpmEbsRead32, nullptr, &sample) == 1);
  assert(sample.Valid == 1u && sample.Reads.ContextValid == 1u);
  assert(sample.Reads.CountFirst[0] == 0u && sample.Reads.CountFirst[3] == 50u);
  assert(sample.Reads.MessageIdFirst == 42u && sample.Reads.WaiterFirst == 0u);

  // R2.45 actual production path remains the five-hit baseline on the same
  // valid frame chain, while R2.41 itself still lacks the range guard.
  ResetHook(dalsys, npa, &tracker);
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  mRpmEbsStackAnchor = frame_addr;
  for (unsigned i = 0u; i < 4u; ++i) {
    BuildFrameChain(frame_addr, ra1, ra_list);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                        list_storage[i].data(), ra0, frame_addr);
  }
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame_addr);
  assert(mRpmEbsGateHits == 5u && tracker.AllocSuccess == 5u);

  // Missing/duplicate geometry is rejected before a read.
  StackSpan missing = {0u, 0u, FALSE};
  ExpectNoReadReject(dalsys, npa, &tracker, missing, frame_addr, 0u, 0u, "missing range");
  ExpectNoReadReject(dalsys, npa, &tracker, primary, primary.Base - 8u, 0u, 1u,
                     "secondary-stack frame");
  ExpectNoReadReject(dalsys, npa, &tracker, primary, primary.Base + 4u, 0u, 1u,
                     "unaligned frame");
  ExpectNoReadReject(dalsys, npa, &tracker, primary, primary.Base + primary.Size,
                     0u, 1u, "frame at exact end");

  // FrameAddress itself is the first read; at end-8 it is legal, but the
  // saved x29 cannot lead to a second legal frame and is rejected without a
  // second dereference.
  PutU64(primary.Base + primary.Size - 8u, 0u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, primary.Base + primary.Size - 8u,
                     1u, 0u, "frame last word");

  // DalsysFp crossing the primary-stack boundary must not read DalsysFp+8.
  PutU64(frame_addr, primary.Base + primary.Size - 8u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 1u, 1u,
                     "DalsysFp+8 cross-boundary");

  // DalsysFp order/alignment checks happen before DalsysFp+8 is read.
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  PutU64(frame_addr, frame_addr);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 1u, 0u,
                     "DalsysFp not increasing");
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  PutU64(frame_addr, frame_addr + 0x81u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 1u, 0u,
                     "DalsysFp unaligned");

  // NpaFp order/alignment checks happen after reading NpaFp and before NpaFp+8.
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  PutU64(frame_addr + 0x80u, frame_addr + 0x80u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 3u, 0u,
                     "NpaFp not increasing");
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  PutU64(frame_addr + 0x80u, frame_addr + 0x81u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 3u, 0u,
                     "NpaFp unaligned");
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  PutU64(frame_addr + 0x80u, primary.Base + primary.Size - 8u);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, frame_addr, 3u, 1u,
                     "NpaFp+8 cross-boundary");

  // A stack switch into the secondary-stack portion of the very same HOB is
  // rejected, as is a switch to a separate host-only stack allocation.
  const UINT64 secondary_frame = stack_base + 0x1000u;
  BuildFrameChain(secondary_frame, ra1, ra_ctx);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, secondary_frame, 0u, 1u,
                     "same-HOB secondary stack");
  AlignedRegion outside = MakeRegion(0x4000u);
  const UINT64 outside_frame = (UINT64)(UINTN)outside.Base + 0x1000u;
  BuildFrameChain(outside_frame, ra1, ra_ctx);
  ExpectNoReadReject(dalsys, npa, &tracker, primary, outside_frame, 0u, 1u,
                     "separate switched stack");

  // Proposed finish semantics: an unconditional closed latch stops both
  // hooks, including the Begin-failed case where Active never became one.
  ResetHook(dalsys, npa, &tracker);
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  log = {};
  assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base,
                          ra0, frame_addr, primary, FALSE, &log));
  assert(tracker.AllocSuccess == 1u && log.Calls == 4u);
  log = {};
  assert(!GuardedAllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                           list_storage[0].data(), ra0, frame_addr, primary,
                           TRUE, &log));
  assert(tracker.AllocSuccess == 1u && log.Calls == 0u && log.Rejects == 0u);
  assert(!GuardedFreeHook(ctx_base, TRUE) && tracker.FreeSuccess == 0u);
  assert(GuardedFreeHook(ctx_base, FALSE) && tracker.FreeSuccess == 1u);

  // Normal pre-EBS tracking and failed-EBS retry remain open; a completed
  // EBS closes only after the callback return point.
  ResetHook(dalsys, npa, &tracker);
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  log = {};
  assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base,
                          ra0, frame_addr, primary, FALSE, &log));
  BuildFrameChain(frame_addr, ra1, ra_list);
  assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_storage[0].data(),
                          ra0, frame_addr, primary, FALSE, &log));
  // Failed CoreTerminateMemoryMap: no Begin/Finish, so the same open state is
  // reused for a retry and both pre-EBS allocations remain tracked.
  assert(GuardedAllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_storage[1].data(),
                          ra0, frame_addr, primary, FALSE, &log));
  assert(tracker.AllocSuccess == 3u);
  assert(!GuardedAllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_storage[2].data(),
                           ra0, frame_addr, primary, TRUE, &log));
  assert(tracker.AllocSuccess == 3u);

  // Reproduce the R2.41 gap explicitly: production AllocHook does not check
  // mRpmEbsSealed and therefore appends another row after sealing.  This is
  // the concrete reason the unchanged R2.41 candidate cannot carry the new
  // protection claim and must be repacked.
  ResetHook(dalsys, npa, &tracker);
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  mRpmEbsStackAnchor = frame_addr;
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame_addr);
  assert(tracker.AllocSuccess == 1u);
  mRpmEbsSealed = 1u;
  BuildFrameChain(frame_addr, ra1, ra_list);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                      list_storage[0].data(), ra0, frame_addr);
  assert(tracker.AllocSuccess == 2u);

  std::printf("PASS: R2.46 HOB primary range model accepts 5 records; rejects missing/out-of-range/boundary/switch cases before each read; closed hooks cannot mutate tracker; R2.41 production sealed-hook gap reproduced\n");
  return 0;
}



