// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.47 host integration test: compile the actual isolated DxeCore glue and
// exercise the R2.44 image/GUID path, R2.45 NPA frame-chain gate, R2.46 stack
// range guard, and the R2.47 closed/sealed EBS lifecycle.  Host-only.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

#if defined(__APPLE__) || defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

VOID *gDxeCoreImageHandle = (VOID *)(UINTN)0x1000u;
VOID *gDxeCoreST = (VOID *)(UINTN)0x2000u;
VOID *gDxeCoreRT = (VOID *)(UINTN)0x3000u;
EFI_GUID gEfiLoadedImageProtocolGuid = { 0x5b1b31a1u, 0x9562u, 0x11d2u, { 0x8eu, 0x3fu, 0x00u, 0xa0u, 0xc9u, 0x69u, 0x72u, 0x3bu } };

#include "rpm_ebs_dxe_glue.h"

static UINT8 gHostPool[0x20000];
static size_t gHostPoolUsed = 0u;
static LOADED_IMAGE_PRIVATE_DATA gLoaded[3];

UINT64 GetPerformanceCounter(VOID) { return 0x5555u; }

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

EFI_STATUS CoreInstallMultipleProtocolInterfaces(EFI_HANDLE *Handle, EFI_GUID *Guid, VOID *Interface, ...) {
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

static void PutU16(UINT8 *p, UINT16 v) {
  p[0] = (UINT8)(v & 0xffu);
  p[1] = (UINT8)(v >> 8);
}

static void PutU32(UINT8 *address, UINT32 value) {
  std::memcpy(address, &value, sizeof(value));
}

static void PutU64(UINT64 address, UINT64 value) {
  std::memcpy(reinterpret_cast<void *>((uintptr_t)address), &value, sizeof(value));
}

static void PutU64(UINT8 *address, UINT64 value) {
  std::memcpy(address, &value, sizeof(value));
}

static void AppendNode(std::vector<UINT8> &path, UINT8 type, UINT8 subtype,
                       const UINT8 *payload, size_t payload_len) {
  size_t start = path.size();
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
static const UINT8 kGuidSpi[16] = {
  0x23,0xbd,0x32,0x7a,0x35,0xf7,0x57,0x4f,0xaa,0x1a,0x44,0x7d,0x2f,0xe3,0xbe,0x0d
};

struct HostHobList {
  alignas(8) UINT8 bytes[0x300];
  size_t used;
};

static void HobZero(HostHobList *list) {
  std::memset(list, 0, sizeof(*list));
}

static void AppendHandoffHob(HostHobList *list) {
  EFI_HOB_GENERIC_HEADER *h;
  assert(list->used + 0x40u <= sizeof(list->bytes));
  h = (EFI_HOB_GENERIC_HEADER *)(list->bytes + list->used);
  h->HobType = EFI_HOB_TYPE_HANDOFF;
  h->HobLength = 0x40u;
  h->Reserved = 0u;
  list->used += 0x40u;
}

static void AppendStackHob(HostHobList *list, UINT64 base, UINT64 length,
                           BOOLEAN right_guid, UINT16 force_length = 0u) {
  EFI_HOB_MEMORY_ALLOCATION *h;
  const UINT16 length_field = force_length ? force_length : (UINT16)sizeof(EFI_HOB_MEMORY_ALLOCATION);
  assert(list->used + length_field <= sizeof(list->bytes));
  h = (EFI_HOB_MEMORY_ALLOCATION *)(list->bytes + list->used);
  h->Header.HobType = EFI_HOB_TYPE_MEMORY_ALLOCATION;
  h->Header.HobLength = length_field;
  h->Header.Reserved = 0u;
  if (right_guid) {
    h->AllocDescriptor.Name.Data1 = 0x4ed4bf27u;
    h->AllocDescriptor.Name.Data2 = 0x4092u;
    h->AllocDescriptor.Name.Data3 = 0x42e9u;
    static const UINT8 d4[8] = {0x80u,0x7du,0x52u,0x7bu,0x1du,0x00u,0xc9u,0xbdu};
    std::memcpy(h->AllocDescriptor.Name.Data4, d4, 8u);
  } else {
    h->AllocDescriptor.Name.Data1 = 0x12345678u;
  }
  h->AllocDescriptor.MemoryBaseAddress = base;
  h->AllocDescriptor.MemoryLength = length;
  h->AllocDescriptor.MemoryType = EfiBootServicesData;
  list->used += length_field;
}

static void AppendEndHob(HostHobList *list) {
  EFI_HOB_GENERIC_HEADER *h;
  assert(list->used + sizeof(EFI_HOB_GENERIC_HEADER) <= sizeof(list->bytes));
  h = (EFI_HOB_GENERIC_HEADER *)(list->bytes + list->used);
  h->HobType = EFI_HOB_TYPE_END_OF_HOB_LIST;
  h->HobLength = sizeof(EFI_HOB_GENERIC_HEADER);
  h->Reserved = 0u;
  list->used += sizeof(EFI_HOB_GENERIC_HEADER);
}

static void BuildValidHob(HostHobList *list, UINT64 base) {
  HobZero(list);
  AppendHandoffHob(list);
  AppendStackHob(list, base, 0x17000u, TRUE);
  AppendEndHob(list);
}

static HostHobList gHob;
static std::vector<std::string> gCallOrder;

static void ResetWorld(void) {
  gHostPoolUsed = 0u;
  std::memset(gHostPool, 0, sizeof(gHostPool));
  std::memset(gLoaded, 0, sizeof(gLoaded));
  gCallOrder.clear();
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
  RpmEbsZero((RPM_EBS_U8 *)&mRpmEbsProtocol, (RPM_EBS_U32)sizeof(mRpmEbsProtocol));
}

static void InitValidWorld(UINT64 hobBase) {
  ResetWorld();
  BuildValidHob(&gHob, hobBase);
  mR247HostHobList = &gHob;
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  assert(mRpmEbsPrimaryStackBase == hobBase + 0x7000u);
  assert(mRpmEbsPrimaryStackSize == 0x10000u);
  assert(mRpmEbsClosed == 0u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_READY);
}

static void BuildFrameChain(UINT64 frame_address, UINT64 ra1, UINT64 ra2) {
  const UINT64 dalsys_fp = frame_address + 0x80u;
  const UINT64 npa_fp = frame_address + 0x100u;
  PutU64(frame_address, dalsys_fp);
  PutU64(dalsys_fp, npa_fp);
  PutU64(dalsys_fp + 8u, ra1);
  PutU64(npa_fp + 8u, ra2);
}

static void LoadFixtureImage(UINT32 kind, UINT64 handle, const UINT8 guid[16],
                             const std::vector<UINT8> &raw, AlignedImage &loaded,
                             UINT64 entry_offset) {
  std::vector<UINT8> path = MakeFvPath(guid);
  const UINT64 entry = (UINT64)(UINTN)loaded.base + entry_offset;
  RpmEbsR239ObserveLoadedImage((VOID *)raw.data(), raw.size(),
                               (VOID *)loaded.base, loaded.size,
                               entry, (EFI_HANDLE)(UINTN)handle,
                               (VOID *)path.data());
  assert(mRpmEbsImages[kind - 1u].Valid == 1u);
  gLoaded[kind - 1u].Handle = (EFI_HANDLE)(UINTN)handle;
  gLoaded[kind - 1u].EntryPoint = entry;
  gLoaded[kind - 1u].Info.ImageBase = (EFI_PHYSICAL_ADDRESS)(UINTN)loaded.base;
  gLoaded[kind - 1u].Info.ImageSize = loaded.size;
}

static VOID HostNpaNotify(VOID *Event, VOID *Context) {
  (void)Event; (void)Context;
  assert(mRpmEbsClosed == 0u);
  gCallOrder.push_back("npa");
}

static std::vector<UINT8> gInsideCallbackList;
static UINT64 gInsideCallbackFrameAddress = 0u;
static UINT64 gInsideCallbackRa0 = 0u;
static UINT32 gInsideCallbackHits = 0u;

static VOID HostGlinkNotifyWithAllocation(VOID *Event, VOID *Context) {
  (void)Event; (void)Context;
  assert(mRpmEbsClosed == 0u);
  gCallOrder.push_back("glink");
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE,
                      gInsideCallbackList.data(), gInsideCallbackRa0,
                      gInsideCallbackFrameAddress);
  gInsideCallbackHits = mRpmEbsGateHits;
}

#if defined(__APPLE__) || defined(__linux__)
static VOID *MapGuardPage(VOID) {
  void *p = mmap(nullptr, 4096u, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(p != MAP_FAILED);
  return p;
}
static void UnmapGuardPage(VOID *p) { assert(munmap(p, 4096u) == 0); }
#else
static VOID *MapGuardPage(VOID) { return (VOID *)(UINTN)0x100000000ull; }
static void UnmapGuardPage(VOID *p) { (void)p; }
#endif

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <module-dir>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];
  const std::vector<UINT8> dalsys_raw = ReadFile(dir + "/dalsys.pe");
  const std::vector<UINT8> npa_raw = ReadFile(dir + "/npa.pe");
  const std::vector<UINT8> glink_raw = ReadFile(dir + "/glink.pe");
  const std::vector<UINT8> spi_raw = ReadFile(dir + "/spi.pe");
  AlignedImage dalsys = MakeAlignedImage(dalsys_raw);
  AlignedImage npa = MakeAlignedImage(npa_raw);
  AlignedImage glink = MakeAlignedImage(glink_raw);
  AlignedImage spi = MakeAlignedImage(spi_raw);

  volatile UINT8 stack_marker = 0x5au;
  const UINT64 marker_page = ((UINT64)(UINTN)&stack_marker) & ~(UINT64)0xFFFu;
  const UINT64 hob_base = marker_page - 0x15000u;
  const UINT64 expected_primary_base = hob_base + 0x7000u;
  const UINT64 expected_primary_end = hob_base + 0x17000u;
  alignas(16) UINT8 frame_storage[0x1000];
  const UINT64 frame_addr = (UINT64)(UINTN)&frame_storage[0];
  RpmEbsZero(frame_storage, sizeof(frame_storage));

  {
    HostHobList bad;
    void *guard;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u);
    assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_READY);
    assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
    guard = MapGuardPage();
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, frame_storage,
                        (UINT64)(UINTN)dalsys.base + 0x36f0u,
                        (UINT64)(UINTN)guard);
    UnmapGuardPage(guard);
  }

  {
    HostHobList bad;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendStackHob(&bad, hob_base, 0x17000u, TRUE);
    AppendStackHob(&bad, hob_base, 0x17000u, TRUE);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u);
    assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  }

  {
    HostHobList bad;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendStackHob(&bad, hob_base, 0x10000u, TRUE);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u && mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  }

  {
    HostHobList bad;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendStackHob(&bad, hob_base | 1u, 0x17000u, TRUE);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u && mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  }

  {
    HostHobList bad;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendStackHob(&bad, 0xFFFFFFFFFFFFF000ull, 0x17000u, TRUE);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u && mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  }

  {
    HostHobList bad;
    ResetWorld();
    HobZero(&bad);
    AppendHandoffHob(&bad);
    AppendStackHob(&bad, hob_base, 0x17000u, FALSE);
    AppendEndHob(&bad);
    mR247HostHobList = &bad;
    RpmEbsR239EarlyInit();
    assert(mRpmEbsStackRangeValid == 0u && mRpmEbsProtocol.Failure == RPM_EBS_FAIL_STACK_RANGE);
  }

  InitValidWorld(hob_base);
  assert(frame_addr >= expected_primary_base && frame_addr + 0x400u <= expected_primary_end);
  { EFI_GUID parsed = {}; std::vector<UINT8> p = MakeFvPath(kGuidSpi); assert(RpmEbsFvGuidFromDevicePath(p.data(), &parsed) == TRUE); assert(std::memcmp(&parsed, kGuidSpi, 16u) == 0); }
  assert(RpmEbsImageKindForFvGuid(kGuidSpi) == 0u);
  {
    std::vector<UINT8> spi_path = MakeFvPath(kGuidSpi);
    const UINT32 before_serial = mRpmEbsLoadSerial;
    const UINT32 before_failure = mRpmEbsProtocol.Failure;
    RpmEbsR239ObserveLoadedImage((VOID *)spi_raw.data(), spi_raw.size(),
                                 (VOID *)spi.base, spi.size,
                                 (UINT64)(UINTN)spi.base + 0x1000u,
                                 (EFI_HANDLE)(UINTN)0x9999u,
                                 (VOID *)spi_path.data());
    assert(mRpmEbsLoadSerial == before_serial);
    assert(mRpmEbsProtocol.Failure == before_failure);
  }
  LoadFixtureImage(RPM_EBS_IMAGE_KIND_DALSYS, 0x1111u, kGuidDalsys, dalsys_raw, dalsys, 0u);
  LoadFixtureImage(RPM_EBS_IMAGE_KIND_NPA, 0x2222u, kGuidNpa, npa_raw, npa, 0u);
  LoadFixtureImage(RPM_EBS_IMAGE_KIND_GLINK, 0x3333u, kGuidGlink, glink_raw, glink, 0u);

  const UINT64 ra0 = (UINT64)(UINTN)dalsys.base + 0x36f0u;
  const UINT64 ra1 = (UINT64)(UINTN)npa.base + 0x12040u;
  const UINT64 ra_ctx = (UINT64)(UINTN)npa.base + 0xdec8u;
  const UINT64 ra_list = (UINT64)(UINTN)npa.base + 0xff54u;
  std::vector<UINT8> ctx_storage(0x100u, 0u);
  std::vector<std::vector<UINT8>> list_storage;
  std::vector<UINT8> pre_buffer1(0x100u, 0u), pre_buffer2(0x100u, 0u);
  std::vector<UINT8> post_finish_buffer(0x100u, 0u);
  std::vector<UINT8> fail_finish_buffer(0x100u, 0u), inactive_finish_buffer(0x100u, 0u);
  for (unsigned i = 0u; i < 4u; ++i) { list_storage.emplace_back(0x100u, 0u); }
  UINT8 *ctx_base = ctx_storage.data();
  UINT8 *ctx_user = ctx_base + 4u;
  PutU32(ctx_base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(ctx_user, 42u);
  const UINT32 counts[4] = {0u,0u,0u,50u};
  for (unsigned i = 0u; i < 4u; ++i) {
    UINT8 *list_base = list_storage[i].data();
    UINT8 *list_user = list_base + 4u;
    PutU32(list_base, RPM_EBS_ALLOC_LIST_USER_SIZE);
    PutU32(list_user + 4u, counts[i]);
    PutU64(ctx_user + RpmEbsAllocContextListOffset(i), (UINT64)(UINTN)list_user);
    BuildFrameChain(frame_addr, ra1, ra_list);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, list_base, ra0, frame_addr);
  }
  BuildFrameChain(frame_addr, ra1, ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame_addr);
  assert(mRpmEbsGateHits == 5u && mRpmEbsTracker->AllocSuccess == 5u);
  PutU64(npa.base + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, (UINT64)(UINTN)ctx_user);
  PutU32(npa.base + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);
  RPM_EBS_ALLOC_TOKEN token = {};
  RPM_EBS_ALLOC_SAMPLE sample = {};
  assert(RpmEbsAllocCaptureToken(mRpmEbsTracker, 1u, (UINT64)(UINTN)npa.base,
                                 RpmEbsRead64, RpmEbsRead32, nullptr, &token) == 1);
  assert(token.Valid == 1u && token.Context == (UINT64)(UINTN)ctx_user);
  assert(RpmEbsAllocSample(mRpmEbsTracker, 1u, (UINT64)(UINTN)npa.base, &token,
                           RPM_EBS_STAGE_NPA_BEFORE, RpmEbsRead32, nullptr, &sample) == 1);
  assert(sample.Valid == 1u && sample.Reads.ContextValid == 1u);
  assert(sample.Reads.CountFirst[0] == 0u && sample.Reads.CountFirst[3] == 50u);
  assert(sample.Reads.MessageIdFirst == 42u && sample.Reads.WaiterFirst == 0u);

  {
    void *guard = MapGuardPage();
    const UINT64 guard_addr = (UINT64)(UINTN)guard;
    const UINT32 hits_before = mRpmEbsGateHits;
    std::vector<UINT8> tmp(0x100u, 0u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, guard_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr, guard_addr);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr + 0x80u, guard_addr);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    PutU64(frame_addr, expected_primary_end - 8u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr + 0x80u, expected_primary_end - 8u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr + 4u);
    // Order and alignment failures inside the trusted range still reject
    // before the next frame field is read.
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr, frame_addr);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr, frame_addr + 0x84u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr + 0x80u, frame_addr + 0x80u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    BuildFrameChain(frame_addr, ra1, ra_list);
    PutU64(frame_addr + 0x80u, frame_addr + 0x81u);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, tmp.data(), ra0, frame_addr);
    assert(mRpmEbsGateHits == hits_before);
    UnmapGuardPage(guard);
  }

  BuildFrameChain(frame_addr, ra1, ra_list);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, pre_buffer1.data(), ra0, frame_addr);
  assert(mRpmEbsClosed == 0u && mRpmEbsGateHits == 6u);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, pre_buffer2.data(), ra0, frame_addr);
  assert(mRpmEbsClosed == 0u && mRpmEbsGateHits == 7u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u && mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_CAPTURING);
  assert(mRpmEbsClosed == 0u);

  {
    UINT64 realNpaBase = mRpmEbsImages[1].ImageBase;
    RPM_ALLOC_TRACKER *realTracker = mRpmEbsTracker;
    UINT64 fakeNpaBase = (UINT64)(UINTN)&HostNpaNotify - RPM_EBS_NPA_CALLBACK_RVA;
    mRpmEbsImages[1].ImageBase = fakeNpaBase;
    mRpmEbsTracker = nullptr;
    RpmEbsR239InvokeNotify((EFI_EVENT)(UINTN)1u, HostNpaNotify, nullptr);
    mRpmEbsTracker = realTracker;
    mRpmEbsImages[1].ImageBase = realNpaBase;
    assert((mRpmEbsProtocol.CallbackMask & 0x03u) == 0x03u);

    gInsideCallbackList.assign(0x100u, 0u);
    gInsideCallbackFrameAddress = frame_addr;
    gInsideCallbackRa0 = ra0;
    BuildFrameChain(frame_addr, ra1, ra_list);
    gInsideCallbackHits = 0u;
    {
      UINT64 realGlinkBase = mRpmEbsImages[2].ImageBase;
      UINT64 fakeGlinkBase = (UINT64)(UINTN)&HostGlinkNotifyWithAllocation - RPM_EBS_GLINK_ENTRY_RVA;
      mRpmEbsImages[2].ImageBase = fakeGlinkBase;
      RpmEbsR239InvokeNotify((EFI_EVENT)(UINTN)2u, HostGlinkNotifyWithAllocation, nullptr);
      mRpmEbsImages[2].ImageBase = realGlinkBase;
    }
    assert((mRpmEbsProtocol.CallbackMask & 0x0fu) == 0x0fu);
    assert(gCallOrder.size() == 2u && gCallOrder[0] == "npa" && gCallOrder[1] == "glink");
    assert(gInsideCallbackHits == 8u && mRpmEbsGateHits == 8u);
  }

  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsSealed == 1u);
  assert(mRpmEbsActive == 0u && mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_SEALED);
  {
    const UINT32 hits_before = mRpmEbsGateHits;
    const UINT32 alloc_before = mRpmEbsTracker->AllocSuccess;
    const UINT32 free_before = mRpmEbsTracker->FreeSuccess;
    const UINT32 free_unknown_before = mRpmEbsTracker->FreeUnknown;
    void *guard = MapGuardPage();
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, post_finish_buffer.data(),
                        ra0, (UINT64)(UINTN)guard);
    RpmEbsR239FreeHook(ctx_base);
    UnmapGuardPage(guard);
    assert(mRpmEbsGateHits == hits_before);
    assert(mRpmEbsTracker->AllocSuccess == alloc_before);
    assert(mRpmEbsTracker->FreeSuccess == free_before);
    assert(mRpmEbsTracker->FreeUnknown == free_unknown_before);
  }

  ResetWorld();
  BuildValidHob(&gHob, hob_base);
  mR247HostHobList = &gHob;
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  mRpmEbsActive = 1u;
  mRpmEbsAttempt = 0u;
  mRpmEbsSealed = 0u;
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsSealed == 0u);
  assert(mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_FAILED);
  {
    const UINT32 alloc_before = mRpmEbsTracker->AllocSuccess;
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, fail_finish_buffer.data(),
                        ra0, frame_addr);
    RpmEbsR239FreeHook(ctx_base);
    assert(mRpmEbsTracker->AllocSuccess == alloc_before);
    assert(mRpmEbsTracker->FreeSuccess == 0u && mRpmEbsTracker->FreeUnknown == 0u);
  }

  ResetWorld();
  BuildValidHob(&gHob, hob_base);
  mR247HostHobList = &gHob;
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  mRpmEbsActive = 0u;
  RpmEbsR239FinishEbs();
  assert(mRpmEbsClosed == 1u && mRpmEbsSealed == 0u);
  {
    const UINT32 alloc_before = mRpmEbsTracker->AllocSuccess;
    const UINT32 free_unknown_before = mRpmEbsTracker->FreeUnknown;
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, inactive_finish_buffer.data(),
                        ra0, frame_addr);
    RpmEbsR239FreeHook(ctx_base);
    assert(mRpmEbsTracker->AllocSuccess == alloc_before);
    assert(mRpmEbsTracker->FreeUnknown == free_unknown_before);
  }

  std::printf("PASS: R2.47 production glue HOB range/guard, R2.44 GUID identity, R2.45 five-hit gate, callback-time tracking, retry, and closed/sealed Finish paths\n");
  return 0;
}



