// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.72 host integration: compile the isolated DxeCore glue with the real
// pre-EBS sidecar lifecycle. Host-only; no device, firmware, MMIO or RPM I/O.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

VOID *gDxeCoreImageHandle = (VOID *)(UINTN)0x1000u;
VOID *gDxeCoreST = (VOID *)(UINTN)0x2000u;
VOID *gDxeCoreRT = (VOID *)(UINTN)0x3000u;
EFI_GUID gEfiLoadedImageProtocolGuid = {};

#include "rpm_ebs_dxe_glue.h"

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
  if (Buffer == nullptr) return 1u;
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
  (void)Protocol;
  if (Interface == nullptr) return 1u;
  for (UINT32 i = 0u; i < 3u; ++i) {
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

struct Assets {
  std::vector<UINT8> raw_dalsys;
  std::vector<UINT8> raw_npa;
  std::vector<UINT8> raw_glink;
  AlignedImage dalsys;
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

static UINT8 *MapExecutableImage(const std::vector<UINT8> &raw, size_t *mapped) {
  const size_t len = (raw.size() + 0xFFFu) & ~(size_t)0xFFFu;
#if defined(_WIN32)
  void *p = VirtualAlloc(nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  assert(p != nullptr);
#else
  void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(p != MAP_FAILED);
#endif
  std::memcpy(p, raw.data(), raw.size());
  *mapped = len;
  return static_cast<UINT8 *>(p);
}

static void UnmapExecutableImage(UINT8 *p, size_t mapped) {
#if defined(_WIN32)
  (void)mapped;
  if (p != nullptr) assert(VirtualFree(p, 0, MEM_RELEASE) != 0);
#else
  if (p != nullptr) assert(munmap(p, mapped) == 0);
#endif
}

static void InstallHostJump(UINT8 *at, void *target) {
#if defined(__x86_64__) || defined(_M_X64)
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
#error unsupported host architecture
#endif
#if !defined(_WIN32)
  const uintptr_t page = ((uintptr_t)at) & ~(uintptr_t)0xFFFu;
  const size_t span = (size_t)((((uintptr_t)at + 32u + 0xFFFu) & ~(uintptr_t)0xFFFu) - page);
  assert(mprotect((void *)page, span == 0u ? 0x1000u : span, PROT_READ | PROT_EXEC) == 0);
#endif
}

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
  if (payload_len != 0u) std::memcpy(&path[start + 4u], payload, payload_len);
}

static std::vector<UINT8> MakeFvPath(const UINT8 guid[16]) {
  std::vector<UINT8> path;
  UINT8 fv_guid[16];
  for (unsigned i = 0u; i < 16u; ++i) fv_guid[i] = (UINT8)(0x40u + i);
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
  gHostTicks = 0x1000u;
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
  mRpmEbsNpaSamplesOk = 0u;
  mRpmEbsNpaSamplesFailed = 0u;
  mRpmEbsGateLastReject = 0u;
  mRpmEbsAllocHookCalls = 0u;
  mRpmEbsAllocHookCandidates = 0u;
  mRpmEbsAllocHookRejects = 0u;
  mRpmEbsAllocFirstReject = 0u;
  mRpmEbsAllocRejectMask = 0u;
  mRpmEbsAllocBlockedState = 0u;
  mRpmEbsAllocFiltered = 0u;
  mRpmEbsNpaBeforeTokenReason = 0u;
  mRpmEbsNpaBeforeSampleReason = 0u;
  mRpmEbsNpaAfterTokenReason = 0u;
  mRpmEbsNpaAfterSampleReason = 0u;
  RpmEbsZero((RPM_EBS_U8 *)&mRpmEbsProtocol, (RPM_EBS_U32)sizeof(mRpmEbsProtocol));
  std::memset(&mRpmEbsGlinkPreHistory, 0, sizeof(mRpmEbsGlinkPreHistory));
  mRpmEbsGlinkHistoryBound = 0u;
  mRpmEbsGlinkHistoryFreezeCalls = 0u;
  mRpmEbsGlinkHistoryImportCalls = 0u;
  mRpmEbsGlinkHistoryImportSuccess = 0u;
  mRpmEbsGlinkHistoryLastState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  mRpmEbsGlinkHistoryLastCallback = 0u;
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

struct World {
  UINT8 *npa = nullptr;
  size_t npa_mapped = 0u;
  UINT8 *glink = nullptr;
  size_t glink_mapped = 0u;
  UINT32 npa_calls = 0u;
  UINT32 glink_calls = 0u;
  std::string order;
};

static VOID HostNpaNotify(VOID *Event, VOID *Context) {
  (void)Event;
  World *w = (World *)Context;
  w->npa_calls++;
  w->order.push_back('N');
}

static VOID HostGlinkNotify(VOID *Event, VOID *Context) {
  (void)Event;
  World *w = (World *)Context;
  w->glink_calls++;
  w->order.push_back('G');
}

static std::unique_ptr<World> BuildWorldBase(const Assets &a, UINT64 hob_base) {
  std::unique_ptr<World> w(new World());
  w->npa = MapExecutableImage(a.raw_npa, &w->npa_mapped);
  assert(w->npa != nullptr);

  ResetWorld();
  BuildValidHob(hob_base);
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  assert(mRpmEbsGlinkPreHistory.Magic == RPM_GLINK_PRE_EBS_HISTORY_MAGIC);
  assert(mRpmEbsGlinkPreHistory.Armed == 0u);
  assert(mRpmEbsGlinkHistoryBound == 0u);

  LoadImage(RPM_EBS_IMAGE_KIND_DALSYS, 0x1111u, kGuidDalsys, a.raw_dalsys,
            a.dalsys.base, a.dalsys.size, Addr(a.dalsys.base));
  LoadImage(RPM_EBS_IMAGE_KIND_NPA, 0x2222u, kGuidNpa, a.raw_npa,
            w->npa, a.raw_npa.size(), Addr(w->npa));
  assert(mRpmEbsGlinkHistoryBound == 0u);
  return w;
}

static void LoadGlink(World &w, const Assets &a, UINT64 handle = 0x3333u) {
  w.glink = MapExecutableImage(a.raw_glink, &w.glink_mapped);
  assert(w.glink != nullptr);
  LoadImage(RPM_EBS_IMAGE_KIND_GLINK, handle, kGuidGlink, a.raw_glink,
            w.glink, a.raw_glink.size(), Addr(w.glink));
  assert(mRpmEbsGlinkHistoryBound == 1u);
  assert(mRpmEbsGlinkPreHistory.Armed == 1u);
  assert(mRpmEbsGlinkPreHistory.ProducerConnected == 0u);
  assert(mRpmEbsGlinkPreHistory.ImageBase == Addr(w.glink));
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

static bool FindStage(const RPM_EBS_U8 *record, UINT32 stage, UINT32 *index,
                      RPM_EBS_EVENT *event) {
  RPM_EBS_HEADER h;
  RPM_EBS_EVENT e;
  if (!RpmEbsCaptureReadHeader(record, &h)) return false;
  for (UINT32 i = 0u; i < h.EventCount; ++i) {
    if (!RpmEbsCaptureReadEvent(record, i, &e)) return false;
    if (e.Stage == stage) {
      if (index != nullptr) *index = i;
      if (event != nullptr) *event = e;
      return true;
    }
  }
  return false;
}

static void DestroyWorld(World &w) {
  UnmapExecutableImage(w.npa, w.npa_mapped);
  UnmapExecutableImage(w.glink, w.glink_mapped);
  w.npa = nullptr;
  w.glink = nullptr;
}

static void TestActualDxeOrderNpaWindowWrapperOnlyAndNoProducer(const Assets &a,
                                                                 UINT64 hob_base) {
  std::unique_ptr<World> w = BuildWorldBase(a, hob_base);
  LoadGlink(*w, a, 0x3333u);

  const RPM_EBS_IMAGE_RECORD glink_slot = mRpmEbsImages[2];
  const RPM_GLINK_PRE_EBS_HISTORY history_at_load = mRpmEbsGlinkPreHistory;
  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_CAPTURING);
  assert(std::memcmp(&glink_slot, &mRpmEbsImages[2], sizeof(glink_slot)) == 0);
  assert(std::memcmp(&history_at_load, &mRpmEbsGlinkPreHistory,
                     sizeof(history_at_load)) == 0);
  assert(mRpmEbsGlinkPreHistory.Armed == 1u);
  assert(mRpmEbsGlinkPreHistory.ProducerConnected == 0u);
  assert(mRpmEbsGlinkPreHistory.Frozen == 0u);
  assert(mRpmEbsGlinkHistoryBound == 1u);

  InstallHostJump(w->npa + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify);
  InstallHostJump(w->glink + RPM_EBS_GLINK_ENTRY_RVA, (VOID *)HostGlinkNotify);

  InvokeNpa(*w);
  assert(mRpmEbsGlinkHistoryFreezeCalls == 0u);
  assert(mRpmEbsGlinkHistoryImportCalls == 0u);
  assert(mRpmEbsGlinkPreHistory.Frozen == 0u);

  InvokeGlink(*w);
  assert(w->glink_calls == 1u);
  assert(w->order == "NG");
  assert(mRpmEbsGlinkHistoryFreezeCalls == 1u);
  assert(mRpmEbsGlinkHistoryImportCalls == 1u);
  assert(mRpmEbsGlinkHistoryImportSuccess == 1u);
  assert(mRpmEbsGlinkHistoryLastState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(mRpmEbsGlinkHistoryLastCallback == Addr(w->glink) + RPM_EBS_GLINK_ENTRY_RVA);
  assert(mRpmEbsGlinkPreHistory.Frozen == 1u);
  assert(mRpmEbsGlinkPreHistory.ProducerConnected == 0u);
  assert(mRpmEbsGlinkPreHistory.CoverageComplete == 0u);

  const UINT32 count_before_duplicate = RpmEbsLoad32(mRpmEbsRecord + RPM_EBS_HDR_EVENT_COUNT);
  RpmEbsR272GlinkEnterProbe(mRpmEbsGlinkHistoryLastCallback);
  assert(mRpmEbsGlinkHistoryImportCalls == 1u);
  assert(RpmEbsLoad32(mRpmEbsRecord + RPM_EBS_HDR_EVENT_COUNT) ==
         count_before_duplicate);

  RpmEbsR239FinishEbs();
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_SEALED);
  assert(mRpmEbsSealed == 1u);

  UINT32 before_index = 0u;
  UINT32 enter_index = 0u;
  UINT32 after_index = 0u;
  UINT32 success_index = 0u;
  RPM_EBS_EVENT enter_event{};
  assert(FindStage(mRpmEbsRecord, RPM_EBS_STAGE_GLINK_BEFORE, &before_index, nullptr));
  assert(FindStage(mRpmEbsRecord, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER, &enter_index,
                   &enter_event));
  assert(FindStage(mRpmEbsRecord, RPM_EBS_STAGE_GLINK_AFTER, &after_index, nullptr));
  assert(FindStage(mRpmEbsRecord, RPM_EBS_STAGE_EBS_SUCCESS, &success_index, nullptr));
  assert(before_index < enter_index && enter_index < after_index &&
         after_index < success_index);
  assert(enter_event.ImageBase == Addr(w->glink));
  assert(enter_event.CallbackAddress == Addr(w->glink) + RPM_EBS_GLINK_ENTRY_RVA);
  assert((enter_event.Flags & RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER) != 0u);
  assert((enter_event.Flags & RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID) == 0u);
  assert(RpmGlinkHandoffPayloadWord(&enter_event,
                                    RPM_GLINK_HANDOFF_ENTER_HISTORY_STATE) ==
         RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(RpmGlinkHandoffPayloadWord(&enter_event,
                                    RPM_GLINK_HANDOFF_ENTER_PROBE_ORIGIN) ==
         RPM_GLINK_HANDOFF_PROBE_ORIGIN_DXE_WRAPPER);
  assert(RpmGlinkHandoffPayloadWord(&enter_event,
                                    RPM_GLINK_HANDOFF_ENTER_PRODUCER_CONNECTED) == 0u);

  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(mRpmEbsRecord, mRpmEbsBootNonce, nullptr,
                        Addr(w->glink), &out);
  assert(out.FormatValid == 1u);
  assert(out.HistoryState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  assert(out.CoverageValid == 0u);
  assert(out.LocalPathComplete == 0u);
  assert(out.Outcome == RPM_GLINK_HANDOFF_OUTCOME_INSUFFICIENT_EVIDENCE);
  assert((out.Blockers & RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY) != 0u);
  assert(out.RemoteResetProven == 0u && out.GlobalExclusionProven == 0u);
  DestroyWorld(*w);
}

static void TestMissingGlinkStopsBegin(const Assets &a, UINT64 hob_base) {
  std::unique_ptr<World> w = BuildWorldBase(a, hob_base);
  assert(mRpmEbsGlinkHistoryBound == 0u);
  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 0u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_FAILED);
  assert(mRpmEbsGlinkHistoryImportCalls == 0u);
  DestroyWorld(*w);
}

static void TestUnloadReloadInvalidatesHistoryAndWiring(const Assets &a, UINT64 hob_base) {
  std::unique_ptr<World> w = BuildWorldBase(a, hob_base);
  LoadGlink(*w, a, 0x3333u);
  const UINT64 old_base = Addr(w->glink);
  RpmEbsR239ObserveUnloadedImage((EFI_HANDLE)(UINTN)0x3333u, old_base);
  assert(mRpmEbsImages[2].Valid == 0u);
  assert(mRpmEbsGlinkPreHistory.IntegrityFailures != 0u);
  assert(mRpmEbsGlinkPreHistory.CoverageComplete == 0u);

  LoadImage(RPM_EBS_IMAGE_KIND_GLINK, 0x4444u, kGuidGlink, a.raw_glink,
            w->glink, a.raw_glink.size(), Addr(w->glink));
  assert(mRpmEbsGlinkHistoryBound == 0u);
  assert(mRpmEbsGlinkPreHistory.IntegrityFailures != 0u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u);
  InstallHostJump(w->npa + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify);
  InstallHostJump(w->glink + RPM_EBS_GLINK_ENTRY_RVA, (VOID *)HostGlinkNotify);
  InvokeNpa(*w);
  InvokeGlink(*w);
  assert(mRpmEbsGlinkHistoryImportCalls == 1u);
  assert(mRpmEbsGlinkHistoryImportSuccess == 0u);
  assert(mRpmEbsGlinkHistoryLastState == RPM_GLINK_HANDOFF_HISTORY_UNKNOWN);
  RpmEbsR239FinishEbs();

  UINT32 enter_index = 0u;
  assert(!FindStage(mRpmEbsRecord, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER,
                    &enter_index, nullptr));
  RPM_GLINK_HANDOFF_ASSESSMENT out{};
  RpmGlinkHandoffAssess(mRpmEbsRecord, mRpmEbsBootNonce, nullptr,
                        Addr(w->glink), &out);
  assert(out.Outcome != RPM_GLINK_HANDOFF_OUTCOME_ESTABLISHED_LOCAL_COMPLETE);
  assert(out.Outcome != RPM_GLINK_HANDOFF_OUTCOME_CLEANUP_ONLY_LOCAL_COMPLETE);
  assert(out.CoverageValid == 0u && out.LocalPathComplete == 0u);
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

  volatile UINT8 marker = 0x5au;
  const UINT64 marker_page = ((UINT64)(UINTN)&marker) & ~(UINT64)0xFFFu;
  const UINT64 hob_base = marker_page - 0x15000u;

  TestActualDxeOrderNpaWindowWrapperOnlyAndNoProducer(a, hob_base);
  TestMissingGlinkStopsBegin(a, hob_base);
  TestUnloadReloadInvalidatesHistoryAndWiring(a, hob_base);
  std::printf("PASS: R2.72 isolated DxeCore pre-EBS wiring\n");
  return 0;
}
