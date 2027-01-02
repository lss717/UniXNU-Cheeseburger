// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.53 host integration test: production R2.53 DxeCore glue with the isolated
// 512-entry tracker, shared NPA token, header diagnostics and new tracker tail
// diagnostics. Host-only; no device, MMIO, or RPM access.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#if defined(__APPLE__) || defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

VOID *gDxeCoreImageHandle = (VOID *)(UINTN)0x1000u;
VOID *gDxeCoreST = (VOID *)(UINTN)0x2000u;
VOID *gDxeCoreRT = (VOID *)(UINTN)0x3000u;
EFI_GUID gEfiLoadedImageProtocolGuid = {};

#include "rpm_ebs_dxe_glue.h"
#include "RpmEbsHandoff.h"

static UINT8 gHostPool[0x20000];
static size_t gHostPoolUsed = 0u;
static LOADED_IMAGE_PRIVATE_DATA gLoaded[3];
static UINT64 gHostTicks = 0x1000u;
alignas(16) static UINT8 gHobBytes[0x300];

UINT64 GetPerformanceCounter(VOID) {
  gHostTicks += 16u;
  return gHostTicks;
}

EFI_STATUS CoreAllocatePool(UINT32 Type, UINTN Size, VOID **Buffer) {
  UINTN aligned;
  (void)Type;
  if (Buffer == nullptr) { return 1u; }
  aligned = (UINTN)((gHostPoolUsed + 15u) & ~(size_t)15u);
  if ((aligned > sizeof(gHostPool)) || (Size > sizeof(gHostPool) - aligned)) {
    *Buffer = nullptr;
    return 1u;
  }
  *Buffer = &gHostPool[aligned];
  gHostPoolUsed = (size_t)aligned + (size_t)Size;
  return 0u;
}

EFI_STATUS CoreHandleProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface) {
  UINT32 i;
  (void)Protocol;
  if (Interface == nullptr) { return 1u; }
  for (i = 0u; i < 3u; i++) {
    if ((gLoaded[i].Handle != nullptr) && (gLoaded[i].Handle == Handle)) {
      *Interface = &gLoaded[i].Info;
      return 0u;
    }
  }
  *Interface = nullptr;
  return 1u;
}

EFI_STATUS CoreInstallMultipleProtocolInterfaces(EFI_HANDLE *Handle, EFI_GUID *Guid,
                                                  VOID *Interface, ...) {
  (void)Handle; (void)Guid; (void)Interface;
  return 0u;
}

struct AlignedImage {
  std::vector<UINT8> storage;
  UINT8 *base = nullptr;
  size_t size = 0u;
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

static AlignedImage MakeAlignedImage(const std::vector<UINT8> &raw) {
  AlignedImage image;
  image.size = raw.size();
  image.storage.resize(raw.size() + 4096u);
  const uintptr_t aligned = ((uintptr_t)image.storage.data() + 4095u) & ~(uintptr_t)4095u;
  image.base = reinterpret_cast<UINT8 *>(aligned);
  std::memcpy(image.base, raw.data(), raw.size());
  return image;
}

#if defined(__APPLE__) || defined(__linux__)
static UINT8 *MapExecutableImage(const std::vector<UINT8> &raw, size_t *mapped) {
  const size_t len = (raw.size() + 4095u) & ~(size_t)4095u;
  void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(p != MAP_FAILED);
  std::memcpy(p, raw.data(), raw.size());
  *mapped = len;
  return (UINT8 *)p;
}
static void UnmapExecutableImage(UINT8 *p, size_t mapped) {
  if (p != nullptr) { assert(munmap(p, mapped) == 0); }
}
#else
static UINT8 *MapExecutableImage(const std::vector<UINT8> &, size_t *) { return nullptr; }
static void UnmapExecutableImage(UINT8 *, size_t) {}
#endif

static void PutU16(UINT8 *p, UINT16 v) {
  p[0] = (UINT8)(v & 0xffu);
  p[1] = (UINT8)(v >> 8);
}
static void PutU32(UINT8 *p, UINT32 v) { std::memcpy(p, &v, sizeof(v)); }
static void PutU64(UINT8 *p, UINT64 v) { std::memcpy(p, &v, sizeof(v)); }
static UINT64 Addr(const void *p) { return (UINT64)(UINTN)p; }

static void AppendNode(std::vector<UINT8> &path, UINT8 type, UINT8 subtype,
                       const UINT8 *payload, size_t payload_len) {
  const size_t start = path.size();
  const UINT16 length = (UINT16)(4u + payload_len);
  path.resize(start + length);
  path[start] = type;
  path[start + 1u] = subtype;
  PutU16(&path[start + 2u], length);
  if (payload_len != 0u) { std::memcpy(&path[start + 4u], payload, payload_len); }
}

static std::vector<UINT8> MakeFvPath(const UINT8 guid[16]) {
  std::vector<UINT8> path;
  UINT8 fv_guid[16];
  for (unsigned i = 0u; i < 16u; ++i) { fv_guid[i] = (UINT8)(0x40u + i); }
  AppendNode(path, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_VOL_DP, fv_guid, 16u);
  AppendNode(path, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_FILE_DP, guid, 16u);
  AppendNode(path, 0x7fu, 0xffu, nullptr, 0u);
  return path;
}

static const UINT8 kGuidDalsys[16] = {
  0x60,0xd1,0x9b,0x8e,0x84,0xb1,0xdf,0x11,0x94,0xe2,0x08,0x00,0x20,0x0c,0x9a,0x66
};
static const UINT8 kGuidNpa[16] = {
  0xd1,0xf4,0x29,0xcb,0x37,0x7f,0x92,0x46,0xa4,0x16,0x93,0xe8,0x2e,0x21,0x97,0x11
};
static const UINT8 kGuidGlink[16] = {
  0xeb,0xa7,0x42,0x79,0xd5,0xb7,0x2e,0x4e,0xb9,0x08,0x83,0x1e,0x4d,0xe5,0x5b,0x58
};

static void ResetWorld(void) {
  gHostPoolUsed = 0u;
  std::memset(gHostPool, 0, sizeof(gHostPool));
  std::memset(gLoaded, 0, sizeof(gLoaded));
  mR247HostHobList = nullptr;
  mRpmEbsTracker = nullptr;
  mRpmEbsRecord = nullptr;
  mRpmEbsHandle = nullptr;
  mRpmEbsBootNonce = 0u;
  mRpmEbsStackAnchor = 0u;
  mRpmEbsPrimaryStackBase = 0u;
  mRpmEbsPrimaryStackSize = 0u;
  mRpmEbsStackRangeValid = 0u;
  mRpmEbsClosed = 0u;
  RpmEbsZero((RPM_EBS_U8 *)mRpmEbsImages, (RPM_EBS_U32)sizeof(mRpmEbsImages));
  mRpmEbsLoadSerial = 0u;
  mRpmEbsEarlyReady = 0u;
  mRpmEbsInitializing = 0u;
  mRpmEbsActive = 0u;
  mRpmEbsAttempt = 0u;
  mRpmEbsSealed = 0u;
  mRpmEbsGateHits = 0u;
  mRpmEbsGateRejects = 0u;
  mRpmEbsGateLastReject = 0u;
  mRpmEbsAllocHookCalls = 0u;
  mRpmEbsAllocHookCandidates = 0u;
  mRpmEbsAllocHookRejects = 0u;
  mRpmEbsAllocFirstReject = 0u;
  mRpmEbsAllocRejectMask = 0u;
  mRpmEbsAllocBlockedState = 0u;
  mRpmEbsAllocFiltered = 0u;
  mRpmEbsNpaSamplesOk = 0u;
  mRpmEbsNpaSamplesFailed = 0u;
  mRpmEbsNpaBeforeTokenReason = 0u;
  mRpmEbsNpaBeforeSampleReason = 0u;
  mRpmEbsNpaAfterTokenReason = 0u;
  mRpmEbsNpaAfterSampleReason = 0u;
  RpmEbsZero((RPM_EBS_U8 *)&mRpmEbsProtocol, (RPM_EBS_U32)sizeof(mRpmEbsProtocol));
}

static void BuildValidHob(UINT64 base) {
  EFI_HOB_GENERIC_HEADER *h;
  EFI_HOB_MEMORY_ALLOCATION *m;
  std::memset(gHobBytes, 0, sizeof(gHobBytes));
  h = (EFI_HOB_GENERIC_HEADER *)gHobBytes;
  h->HobType = EFI_HOB_TYPE_HANDOFF;
  h->HobLength = 0x40u;
  m = (EFI_HOB_MEMORY_ALLOCATION *)(gHobBytes + 0x40u);
  m->Header.HobType = EFI_HOB_TYPE_MEMORY_ALLOCATION;
  m->Header.HobLength = (UINT16)sizeof(EFI_HOB_MEMORY_ALLOCATION);
  m->AllocDescriptor.Name.Data1 = 0x4ed4bf27u;
  m->AllocDescriptor.Name.Data2 = 0x4092u;
  m->AllocDescriptor.Name.Data3 = 0x42e9u;
  {
    static const UINT8 tail[8] = {0x80u,0x7du,0x52u,0x7bu,0x1du,0x00u,0xc9u,0xbdu};
    std::memcpy(m->AllocDescriptor.Name.Data4, tail, 8u);
  }
  m->AllocDescriptor.MemoryBaseAddress = base;
  m->AllocDescriptor.MemoryLength = 0x17000u;
  m->AllocDescriptor.MemoryType = EfiBootServicesData;
  h = (EFI_HOB_GENERIC_HEADER *)(gHobBytes + 0x40u + sizeof(EFI_HOB_MEMORY_ALLOCATION));
  h->HobType = EFI_HOB_TYPE_END_OF_HOB_LIST;
  h->HobLength = (UINT16)sizeof(EFI_HOB_GENERIC_HEADER);
  mR247HostHobList = gHobBytes;
}

static void BuildFrameChain(UINT64 frame, UINT64 ra1, UINT64 ra2) {
  const UINT64 dalsys_fp = frame + 0x80u;
  const UINT64 npa_fp = frame + 0x100u;
  PutU64((UINT8 *)(UINTN)frame, dalsys_fp);
  PutU64((UINT8 *)(UINTN)dalsys_fp, npa_fp);
  PutU64((UINT8 *)(UINTN)(dalsys_fp + 8u), ra1);
  PutU64((UINT8 *)(UINTN)(npa_fp + 8u), ra2);
}

static void LoadImage(UINT32 kind, UINT64 handle, const UINT8 guid[16],
                      const std::vector<UINT8> &raw, UINT8 *loaded, size_t loaded_size,
                      UINT64 entry) {
  std::vector<UINT8> path = MakeFvPath(guid);
  RpmEbsR239ObserveLoadedImage((VOID *)raw.data(), raw.size(), (VOID *)loaded,
                               loaded_size, entry, (EFI_HANDLE)(UINTN)handle,
                               (VOID *)path.data());
  assert(mRpmEbsImages[kind - 1u].Valid == 1u);
  gLoaded[kind - 1u].Handle = (EFI_HANDLE)(UINTN)handle;
  gLoaded[kind - 1u].EntryPoint = entry;
  gLoaded[kind - 1u].Info.ImageBase = (EFI_PHYSICAL_ADDRESS)(UINTN)loaded;
  gLoaded[kind - 1u].Info.ImageSize = loaded_size;
}

static void InstallHostJump(UINT8 *at, void *target) {
#if defined(__x86_64__)
  const UINT64 a = (UINT64)(UINTN)target;
  at[0] = 0x48u; at[1] = 0xb8u;
  std::memcpy(at + 2u, &a, 8u);
  at[10] = 0xffu; at[11] = 0xe0u;
#elif defined(__aarch64__)
  const UINT64 a = (UINT64)(UINTN)target;
  const UINT32 ldr_x16 = 0x58000070u;
  const UINT32 br_x16 = 0xd61f0200u;
  const UINT32 nop = 0xd503201fu;
  std::memcpy(at + 0u, &ldr_x16, 4u);
  std::memcpy(at + 4u, &br_x16, 4u);
  std::memcpy(at + 8u, &nop, 4u);
  std::memcpy(at + 12u, &a, 8u);
#else
  (void)at; (void)target;
  assert(false);
#endif
#if defined(__APPLE__) || defined(__linux__)
  {
    const uintptr_t page = ((uintptr_t)at) & ~(uintptr_t)0xFFFu;
    const size_t span = (size_t)((((uintptr_t)at + 32u + 0xFFFu) & ~(uintptr_t)0xFFFu) - page);
    assert(mprotect((void *)page, span == 0u ? 0x1000u : span, PROT_READ | PROT_EXEC) == 0);
  }
#endif
}

struct Assets {
  std::vector<UINT8> raw_dalsys;
  std::vector<UINT8> raw_npa;
  std::vector<UINT8> raw_glink;
  AlignedImage dalsys;
  RPM_EBS_U8 sha_npa[32];
  RPM_EBS_U8 sha_glink[32];
};

struct NpaSet {
  std::vector<UINT8> ctx;
  std::vector<UINT8> lists[4];
  UINT8 *base = nullptr;
  UINT8 *user = nullptr;
};

struct World {
  UINT8 *npa = nullptr;
  size_t npa_mapped = 0u;
  UINT8 *glink = nullptr;
  size_t glink_mapped = 0u;
  UINT64 ra0 = 0u;
  UINT64 ra1 = 0u;
  UINT64 ra_ctx = 0u;
  UINT64 ra_list = 0u;
  UINT64 frame = 0u;
  NpaSet npa1;
  NpaSet npa2;
  bool has_second = false;
  UINT32 npa_calls = 0u;
  UINT32 glink_calls = 0u;
  std::string order;
  // 0=none, 1=replace global with second live context, 2=free+realloc same address
  UINT32 npa_action = 0u;
  UINT8 copied[RPM_EBS_CAPTURE_SIZE];
};

static void InitNpaSet(NpaSet &set, UINT32 message_id, const UINT32 counts[4],
                       UINT64 frame, UINT64 ra0, UINT64 ra1, UINT64 ra_ctx, UINT64 ra_list) {
  set.ctx.assign(0x100u, 0u);
  set.base = set.ctx.data();
  set.user = set.base + 4u;
  PutU32(set.base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(set.user, message_id);
  for (unsigned i = 0u; i < 4u; ++i) {
    set.lists[i].assign(0x100u, 0u);
    UINT8 *lb = set.lists[i].data();
    UINT8 *lu = lb + 4u;
    PutU32(lb, RPM_EBS_ALLOC_LIST_USER_SIZE);
    PutU32(lu + 4u, counts[i]);
    PutU64(set.user + RpmEbsAllocContextListOffset(i), Addr(lu));
    BuildFrameChain(frame, ra1, ra_list);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, lb, ra0, frame);
  }
  BuildFrameChain(frame, ra1, ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, set.base, ra0, frame);
}

static VOID HostNpaNotify(VOID *Event, VOID *Context) {
  (void)Event;
  World *w = (World *)Context;
  assert(w != nullptr);
  assert(mRpmEbsClosed == 0u);
  w->npa_calls++;
  w->order.push_back('N');
  if (w->npa_action == 1u) {
    assert(w->has_second);
    PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, Addr(w->npa2.user));
  } else if (w->npa_action == 2u) {
    RpmEbsR239FreeHook(w->npa1.base);
    BuildFrameChain(w->frame, w->ra1, w->ra_ctx);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, w->npa1.base,
                        w->ra0, w->frame);
  }
}

static VOID HostGlinkNotify(VOID *Event, VOID *Context) {
  (void)Event;
  World *w = (World *)Context;
  assert(w != nullptr);
  assert(mRpmEbsClosed == 0u);
  w->glink_calls++;
  w->order.push_back('G');
}

static std::unique_ptr<World> BuildWorld(const Assets &a, UINT64 hob_base,
                                         UINT64 frame, bool with_second) {
  std::unique_ptr<World> w(new World());
  w->npa = MapExecutableImage(a.raw_npa, &w->npa_mapped);
  w->glink = MapExecutableImage(a.raw_glink, &w->glink_mapped);
  assert(w->npa != nullptr && w->glink != nullptr);

  ResetWorld();
  BuildValidHob(hob_base);
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_READY);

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
  InitNpaSet(w->npa1, 42u, counts, frame, w->ra0, w->ra1, w->ra_ctx, w->ra_list);
  assert(mRpmEbsGateHits == 5u && mRpmEbsTracker->AllocSuccess == 5u);
  if (with_second) {
    w->has_second = true;
    InitNpaSet(w->npa2, 77u, counts, frame, w->ra0, w->ra1, w->ra_ctx, w->ra_list);
    assert(mRpmEbsGateHits == 10u && mRpmEbsTracker->AllocSuccess == 10u);
  }
  PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, Addr(w->npa1.user));
  PutU32(w->npa + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u && mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_CAPTURING);
  InstallHostJump(w->npa + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify);
  InstallHostJump(w->glink + RPM_EBS_GLINK_ENTRY_RVA, (VOID *)HostGlinkNotify);
  return w;
}

static void InvokeNpa(World &w) {
  RpmEbsR239InvokeNotify((EFI_EVENT)(UINTN)0x101u,
                         (EFI_EVENT_NOTIFY)(UINTN)(w.npa + RPM_EBS_NPA_CALLBACK_RVA),
                         &w);
}
static void InvokeGlink(World &w) {
  RpmEbsR239InvokeNotify((EFI_EVENT)(UINTN)0x102u,
                         (EFI_EVENT_NOTIFY)(UINTN)(w.glink + RPM_EBS_GLINK_ENTRY_RVA),
                         &w);
}

static BOOLEAN FindEvent(const RPM_EBS_U8 *record, UINT32 stage, RPM_EBS_EVENT *out) {
  RPM_EBS_HEADER h;
  RPM_EBS_EVENT event;
  assert(out != nullptr && RpmEbsCaptureReadHeader(record, &h));
  for (UINT32 i = 0u; i < h.EventCount; ++i) {
    assert(RpmEbsCaptureReadEvent(record, i, &event));
    if (event.Stage == stage) { *out = event; return TRUE; }
  }
  return FALSE;
}

static RPM_EBS_DIAGNOSTICS ReadDiagnostics(const RPM_EBS_U8 *record) {
  RPM_EBS_DIAGNOSTICS d;
  std::memset(&d, 0, sizeof(d));
  RpmEbsCaptureReadDiagnostics(record, &d);
  assert(RpmEbsCaptureDiagnosticsValid(&d));
  return d;
}

static RPM_EBS_TRACKER_DIAGNOSTICS ReadTrackerDiagnostics(const RPM_EBS_U8 *record) {
  RPM_EBS_TRACKER_DIAGNOSTICS d;
  std::memset(&d, 0, sizeof(d));
  RpmEbsCaptureReadTrackerDiagnostics(record, &d);
  assert(RpmEbsCaptureTrackerDiagnosticsValid(&d));
  return d;
}

static const UINT32 kExternalBlockers = RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED |
                                         RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED |
                                         RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED;

static void FinishSealAndAssess(World &w, const Assets &a, RPM_EBS_ASSESSMENT *assess) {
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsSealed == 1u && mRpmEbsActive == 0u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_SEALED);
  std::memset(w.copied, 0xAA, sizeof(w.copied));
  assert(RpmEbsHandoffValidateAndCopyReason(w.copied, sizeof(w.copied),
                                            &mRpmEbsProtocol, mRpmEbsRecord) ==
         RPM_EBS_FAIL_NONE);
  std::memset(assess, 0, sizeof(*assess));
  assert(RpmEbsCaptureAssess(w.copied, mRpmEbsBootNonce,
                            a.sha_npa, a.sha_glink, assess) == 1u);
}

static void DestroyWorld(World &w) {
  UnmapExecutableImage(w.npa, w.npa_mapped);
  UnmapExecutableImage(w.glink, w.glink_mapped);
  w.npa = nullptr;
  w.glink = nullptr;
}

static void TestNormal(const Assets &a, UINT64 hob_base, UINT64 frame, bool npa_first) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  if (npa_first) { InvokeNpa(*w); InvokeGlink(*w); }
  else { InvokeGlink(*w); InvokeNpa(*w); }
  assert(w->npa_calls == 1u && w->glink_calls == 1u);
  assert(w->order == (npa_first ? "NG" : "GN"));
  assert(mRpmEbsNpaSamplesOk == 2u && mRpmEbsNpaSamplesFailed == 0u);

  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(assess.FormatValid && assess.Sealed && assess.CrcValid);
  assert(assess.ImageIdentityValid && assess.CaptureComplete);
  assert(assess.AttemptsUsed == 1u && assess.SuccessAttempt == 1u);
  assert(assess.CallbackOrderNpaBeforeGlink == (npa_first ? 1u : 0u));
  assert(assess.NpaBeforeSnapshotValid && assess.NpaAfterSnapshotValid);
  assert(assess.NpaContextStable && assess.NpaAllocationVerified);
  assert(assess.NpaAfterCounts[RPM_EBS_QUEUE_HOLDING] == 0u);
  assert(assess.NpaAfterCounts[RPM_EBS_QUEUE_IN_FLIGHT] == 0u);
  assert(assess.NpaAfterCounts[RPM_EBS_QUEUE_COMPLETED_UNRETIRED] == 0u);
  assert(assess.NpaAfterCounts[RPM_EBS_QUEUE_FREE] == 50u);
  assert(assess.NpaWaiterActivity == 0u && assess.NpaMessageIdNext == 42u);
  assert((assess.Blockers & ~kExternalBlockers) == 0u);
  assert(assess.Blockers == kExternalBlockers);

  RPM_EBS_EVENT before, after;
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_BEFORE, &before));
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_AFTER, &after));
  assert(before.FailureReason == RPM_EBS_FAILURE_NONE);
  assert(after.FailureReason == RPM_EBS_FAILURE_NONE);
  assert((before.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) != 0u);
  assert((after.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) != 0u);
  assert(before.AllocationGeneration != 0u);
  assert(before.AllocationGeneration == after.AllocationGeneration);
  assert(before.AllocationSequence == after.AllocationSequence);
  assert(before.MqContext == Addr(w->npa1.user));
  assert(after.MqContext == Addr(w->npa1.user));
  assert(w->npa_calls == 1u);
  {
    const RPM_EBS_DIAGNOSTICS d = ReadDiagnostics(w->copied);
    assert(d.Magic == RPM_EBS_DIAG_MAGIC && d.Version == RPM_EBS_DIAG_VERSION);
    assert((d.Flags & RPM_EBS_DIAG_FLAG_TRACKER_PRESENT) != 0u);
    assert(d.GateHits == 5u && d.GateRejects == 0u && d.GateLastReject == 0u);
    assert(d.AllocHookCandidates == 5u && d.AllocHookRejects == 0u);
    assert(d.AllocFirstReject == 0u && d.AllocRejectMask == 0u);
    assert(d.TrackerReady == 1u && d.TrackerFailClosed == 0u);
    assert(d.TrackerAllocSuccess == 5u && d.TrackerNextGeneration > 5u);
    assert(d.NpaSamplesOk == 2u && d.NpaSamplesFailed == 0u);
    assert(d.NpaBeforeTokenReason == 0u && d.NpaBeforeSampleReason == 0u);
    assert(d.NpaAfterTokenReason == 0u && d.NpaAfterSampleReason == 0u);
  }
  {
    const RPM_EBS_TRACKER_DIAGNOSTICS t = ReadTrackerDiagnostics(w->copied);
    assert(t.Magic == RPM_EBS_TRACKER_DIAG_MAGIC && t.Version == RPM_EBS_TRACKER_DIAG_VERSION);
    assert(t.TrackerCapacity == 512u && t.TrackerStructSize == sizeof(RPM_ALLOC_TRACKER));
    assert(t.TrackerReady == 1u && t.TrackerFailClosed == 0u && t.TrackerCloseReason == 0u);
    assert(t.AllocSuccess == 5u && t.RecordReject == 0u && t.FreeSuccess == 0u);
    assert(t.LiveCount == 5u && t.PeakLive == 5u && t.DuplicateLive == 0u);
    assert(t.EvictedTombstones == 0u && t.ReuseDetected == 0u);
  }

  // R2.47 closed-latch regression: after FinishEbs both hooks must reject
  // before touching the tracker, frame, or allocation table.
  {
    const UINT32 hits_before = mRpmEbsGateHits;
    const UINT32 alloc_before = mRpmEbsTracker->AllocSuccess;
    const UINT32 free_before = mRpmEbsTracker->FreeSuccess;
    std::vector<UINT8> tmp(0x100u, 0u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(),
                        w->ra0, w->frame);
    RpmEbsR239FreeHook(w->npa1.base);
    assert(mRpmEbsGateHits == hits_before);
    assert(mRpmEbsTracker->AllocSuccess == alloc_before);
    assert(mRpmEbsTracker->FreeSuccess == free_before);
  }
  DestroyWorld(*w);
}

static void TestGateRejectionDiagnostics(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  std::vector<UINT8> tmp(0x100u, 0u);
  BuildFrameChain(frame, w->ra1, w->ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, tmp.data(),
                      Addr(a.dalsys.base) + 0x1000u, frame);
  assert(mRpmEbsGateRejects == 1u && mRpmEbsGateLastReject == RPM_EBS_ALLOC_FAIL_GATE_CALLER0);
  assert(mRpmEbsAllocHookRejects == 1u && mRpmEbsAllocFirstReject == RPM_EBS_ALLOC_REJECT_GATE);
  InvokeNpa(*w);
  InvokeGlink(*w);
  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(assess.NpaAllocationVerified);
  const RPM_EBS_DIAGNOSTICS d = ReadDiagnostics(w->copied);
  assert(d.GateHits == 5u && d.GateRejects == 1u);
  assert(d.GateLastReject == RPM_EBS_ALLOC_FAIL_GATE_CALLER0);
  assert(d.AllocHookCandidates == 6u && d.AllocHookRejects == 1u);
  assert(d.AllocFirstReject == RPM_EBS_ALLOC_REJECT_GATE);
  assert(d.AllocRejectMask == (1u << (RPM_EBS_ALLOC_REJECT_GATE - 1u)));
  assert(d.NpaSamplesOk == 2u && d.NpaSamplesFailed == 0u);
  DestroyWorld(*w);
}

static void TestTokenHeaderFailureDiagnostics(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  PutU32(w->npa1.base, RPM_EBS_ALLOC_MQ_USER_SIZE + 1u);
  InvokeNpa(*w);
  InvokeGlink(*w);
  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(!assess.NpaAllocationVerified);
  const RPM_EBS_DIAGNOSTICS d = ReadDiagnostics(w->copied);
  assert(d.NpaSamplesOk == 0u && d.NpaSamplesFailed == 2u);
  assert(d.NpaBeforeTokenReason == RPM_EBS_ALLOC_FAIL_CONTEXT_HEADER);
  assert(d.NpaBeforeSampleReason == 0u);
  assert(d.NpaAfterTokenReason == RPM_EBS_ALLOC_FAIL_CONTEXT_HEADER);
  assert(d.NpaAfterSampleReason == RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID);
  RPM_EBS_EVENT before, after;
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_BEFORE, &before));
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_AFTER, &after));
  assert(before.FailureReason == RPM_EBS_FAILURE_ALLOCATION_UNVERIFIED);
  assert(after.FailureReason == RPM_EBS_FAILURE_TOKEN_STALE);
  DestroyWorld(*w);
}

static void TestContextChanged(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, true);
  w->npa_action = 1u;
  InvokeNpa(*w);
  InvokeGlink(*w);
  assert(w->npa_calls == 1u && w->glink_calls == 1u);
  assert(mRpmEbsNpaSamplesOk == 1u && mRpmEbsNpaSamplesFailed == 1u);
  assert(std::memcmp((const void *)(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA),
                     &w->npa2.user, sizeof(UINT64)) == 0);

  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(assess.FormatValid && assess.Sealed && assess.CrcValid);
  assert(assess.NpaBeforeSnapshotValid && !assess.NpaAfterSnapshotValid);
  assert(!assess.NpaContextStable && !assess.NpaAllocationVerified);
  assert((assess.Blockers & RPM_EBS_BLOCK_NPA_POST_SNAPSHOT) != 0u);
  assert((assess.Blockers & ~(kExternalBlockers | RPM_EBS_BLOCK_NPA_POST_SNAPSHOT)) == 0u);
  RPM_EBS_EVENT after;
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_AFTER, &after));
  assert(after.FailureReason == RPM_EBS_FAILURE_CONTEXT_INVALID);
  assert((after.Flags & RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED) != 0u);
  assert((after.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) == 0u);
  DestroyWorld(*w);
}

static void TestReallocated(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  w->npa_action = 2u;
  InvokeNpa(*w);
  InvokeGlink(*w);
  assert(w->npa_calls == 1u && w->glink_calls == 1u);
  assert(mRpmEbsNpaSamplesOk == 1u && mRpmEbsNpaSamplesFailed == 1u);
  assert(mRpmEbsGateHits == 6u);
  assert(mRpmEbsTracker->FreeSuccess == 1u && mRpmEbsTracker->ReuseDetected == 1u);

  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(assess.NpaBeforeSnapshotValid && !assess.NpaAfterSnapshotValid);
  assert(!assess.NpaAllocationVerified);
  assert((assess.Blockers & RPM_EBS_BLOCK_NPA_POST_SNAPSHOT) != 0u);
  RPM_EBS_EVENT after;
  assert(FindEvent(w->copied, RPM_EBS_STAGE_NPA_AFTER, &after));
  assert(after.FailureReason == RPM_EBS_FAILURE_TOKEN_STALE);
  {
    const RPM_EBS_TRACKER_DIAGNOSTICS t = ReadTrackerDiagnostics(w->copied);
    assert(t.TrackerFailClosed == 0u && t.TrackerCloseReason == 0u);
    assert(t.LiveCount == 5u && t.PeakLive == 5u);
    assert(t.FreeSuccess == 1u && t.ReuseDetected == 1u && t.RecordReject == 0u);
    assert(t.EvictedTombstones == 0u && t.DuplicateLive == 0u);
  }
  DestroyWorld(*w);
}

static void TestBeforeFailure(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  PutU64(w->npa + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, 0u);
  InvokeNpa(*w);
  assert(w->npa_calls == 1u);
  assert(mRpmEbsNpaSamplesOk == 0u && mRpmEbsNpaSamplesFailed == 2u);
  RPM_EBS_EVENT before, after;
  assert(FindEvent(mRpmEbsRecord, RPM_EBS_STAGE_NPA_BEFORE, &before));
  assert(FindEvent(mRpmEbsRecord, RPM_EBS_STAGE_NPA_AFTER, &after));
  assert(before.FailureReason == RPM_EBS_FAILURE_READ_FAILED);
  assert(after.FailureReason == RPM_EBS_FAILURE_TOKEN_STALE);
  assert((before.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) == 0u);
  assert((after.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) == 0u);
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsActive == 0u);
  {
    const RPM_EBS_DIAGNOSTICS d = ReadDiagnostics(mRpmEbsRecord);
    assert(d.NpaSamplesOk == 0u && d.NpaSamplesFailed == 2u);
    assert(d.NpaBeforeTokenReason == RPM_EBS_ALLOC_FAIL_CONTEXT_READ);
    assert(d.NpaBeforeSampleReason == 0u);
    assert(d.NpaAfterTokenReason == RPM_EBS_ALLOC_FAIL_CONTEXT_READ);
    assert(d.NpaAfterSampleReason == RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID);
  }
  DestroyWorld(*w);
}

static void AddValidNoise(World &w, const Assets &a, std::vector<std::vector<UINT8>> &noise,
                          size_t count) {
  noise.assign(count, std::vector<UINT8>(0x100u, 0u));
  for (size_t i = 0u; i < count; ++i) {
    BuildFrameChain(w.frame, w.ra1, w.ra_ctx);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, noise[i].data(),
                        w.ra0, w.frame);
  }
  (void)a;
}

static void Test267CandidatesAndFullChain(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  std::vector<std::vector<UINT8>> noise;
  AddValidNoise(*w, a, noise, 262u);
  assert(mRpmEbsAllocHookCandidates == 267u && mRpmEbsGateHits == 267u);
  assert(mRpmEbsTracker->AllocSuccess == 267u && mRpmEbsTracker->LiveCount == 267u);
  assert(mRpmEbsTracker->PeakLive == 267u && mRpmEbsTracker->FailClosed == 0u);
  InvokeNpa(*w);
  InvokeGlink(*w);
  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(assess.NpaAllocationVerified == 1u && assess.NpaContextStable == 1u);
  assert(assess.NpaBeforeSnapshotValid == 1u && assess.NpaAfterSnapshotValid == 1u);
  assert(assess.Blockers == kExternalBlockers);
  const RPM_EBS_DIAGNOSTICS d = ReadDiagnostics(w->copied);
  assert(d.GateHits == 267u && d.AllocHookCandidates == 267u && d.AllocHookRejects == 0u);
  assert(d.NpaSamplesOk == 2u && d.NpaSamplesFailed == 0u);
  const RPM_EBS_TRACKER_DIAGNOSTICS t = ReadTrackerDiagnostics(w->copied);
  assert(t.TrackerCapacity == 512u && t.TrackerFailClosed == 0u && t.TrackerCloseReason == 0u);
  assert(t.LiveCount == 267u && t.PeakLive == 267u && t.AllocSuccess == 267u);
  assert(t.RecordReject == 0u && t.DuplicateLive == 0u && t.EvictedTombstones == 0u);
  DestroyWorld(*w);
}

static void TestCapacityCloseReason(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  std::vector<std::vector<UINT8>> noise;
  AddValidNoise(*w, a, noise, 507u);
  assert(mRpmEbsTracker->LiveCount == 512u && mRpmEbsTracker->FailClosed == 0u);
  std::vector<UINT8> extra(0x100u, 0u);
  BuildFrameChain(w->frame, w->ra1, w->ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, extra.data(), w->ra0, w->frame);
  assert(mRpmEbsTracker->FailClosed == 1u);
  assert(mRpmEbsTracker->CloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
  assert(mRpmEbsTracker->AllocSuccess == 512u && mRpmEbsTracker->LiveCount == 512u);
  assert(mRpmEbsTracker->PeakLive == 512u && mRpmEbsTracker->RecordReject == 1u);
  assert(mRpmEbsTracker->DuplicateLive == 0u && mRpmEbsTracker->EvictedTombstones == 0u);
  InvokeNpa(*w);
  InvokeGlink(*w);
  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(!assess.NpaAllocationVerified);
  const RPM_EBS_TRACKER_DIAGNOSTICS t = ReadTrackerDiagnostics(w->copied);
  assert(t.TrackerFailClosed == 1u && t.TrackerCloseReason == RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
  assert(t.LiveCount == 512u && t.PeakLive == 512u && t.RecordReject == 1u);
  assert(t.DuplicateLive == 0u);
  DestroyWorld(*w);
}

static void TestDuplicateCloseReason(const Assets &a, UINT64 hob_base, UINT64 frame) {
  std::unique_ptr<World> w = BuildWorld(a, hob_base, frame, false);
  BuildFrameChain(w->frame, w->ra1, w->ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, w->npa1.base, w->ra0, w->frame);
  assert(mRpmEbsTracker->FailClosed == 1u);
  assert(mRpmEbsTracker->CloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
  assert(mRpmEbsTracker->DuplicateLive == 1u && mRpmEbsTracker->RecordReject == 1u);
  assert(mRpmEbsTracker->LiveCount == 5u && mRpmEbsTracker->PeakLive == 5u);
  InvokeNpa(*w);
  InvokeGlink(*w);
  RPM_EBS_ASSESSMENT assess;
  FinishSealAndAssess(*w, a, &assess);
  assert(!assess.NpaAllocationVerified);
  const RPM_EBS_TRACKER_DIAGNOSTICS t = ReadTrackerDiagnostics(w->copied);
  assert(t.TrackerFailClosed == 1u && t.TrackerCloseReason == RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
  assert(t.DuplicateLive == 1u && t.RecordReject == 1u);
  assert(t.LiveCount == 5u && t.PeakLive == 5u);
  DestroyWorld(*w);
}

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <module-dir>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];
  Assets a;
  a.raw_dalsys = ReadFile(dir + "/dalsys.pe");
  a.raw_npa = ReadFile(dir + "/npa.pe");
  a.raw_glink = ReadFile(dir + "/glink.pe");
  a.dalsys = MakeAlignedImage(a.raw_dalsys);
  RpmSha256((const RPM_SHA_U8 *)a.raw_npa.data(), a.raw_npa.size(), a.sha_npa);
  RpmSha256((const RPM_SHA_U8 *)a.raw_glink.data(), a.raw_glink.size(), a.sha_glink);

  volatile UINT8 marker = 0x5au;
  const UINT64 marker_page = ((UINT64)(UINTN)&marker) & ~(UINT64)0xFFFu;
  const UINT64 hob_base = marker_page - 0x15000u;
  alignas(16) UINT8 frames[0x1000];
  std::memset(frames, 0, sizeof(frames));
  const UINT64 frame = Addr(frames);

  TestNormal(a, hob_base, frame, true);
  TestNormal(a, hob_base, frame, false);
  TestGateRejectionDiagnostics(a, hob_base, frame);
  TestTokenHeaderFailureDiagnostics(a, hob_base, frame);
  Test267CandidatesAndFullChain(a, hob_base, frame);
  TestCapacityCloseReason(a, hob_base, frame);
  TestDuplicateCloseReason(a, hob_base, frame);
  TestContextChanged(a, hob_base, frame);
  TestReallocated(a, hob_base, frame);
  TestBeforeFailure(a, hob_base, frame);

  std::printf("PASS: R2.53 512-entry tracker, exact close reasons, and full diagnostics\n");
  return 0;
}
