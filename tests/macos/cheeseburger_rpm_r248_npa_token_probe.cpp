// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.48 reproduction probe.  Compiles against either uefi-r247 or uefi-r248.
// It invokes the production InvokeNotify with a non-null tracker and a real
// executable NPA image, then reports whether NPA BEFORE/AFTER both sampled.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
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

static UINT8 gPool[0x20000];
static size_t gPoolUsed;
static LOADED_IMAGE_PRIVATE_DATA gLoaded[3];

UINT64 GetPerformanceCounter(VOID) { return 0x5555u; }

EFI_STATUS CoreAllocatePool(UINT32 Type, UINTN Size, VOID **Buffer) {
  UINTN o;
  (void)Type;
  o = (UINTN)((gPoolUsed + 15u) & ~(size_t)15u);
  if ((Buffer == nullptr) || (o > sizeof(gPool)) || (Size > sizeof(gPool) - o)) { return 1u; }
  *Buffer = &gPool[o];
  gPoolUsed = (size_t)o + (size_t)Size;
  return 0u;
}

EFI_STATUS CoreInstallMultipleProtocolInterfaces(EFI_HANDLE *H, EFI_GUID *G, VOID *I, ...) {
  (void)H; (void)G; (void)I; return 0u;
}

EFI_STATUS CoreHandleProtocol(EFI_HANDLE Handle, EFI_GUID *Guid, VOID **Interface) {
  UINT32 i;
  (void)Guid;
  if (Interface == nullptr) { return 1u; }
  for (i = 0u; i < 3u; i++) {
    if ((gLoaded[i].Handle != nullptr) && (gLoaded[i].Handle == Handle)) {
      *Interface = &gLoaded[i].Info;
      return 0u;
    }
  }
  return 1u;
}

static std::vector<UINT8> ReadFile(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  assert(in.good());
  in.seekg(0, std::ios::end);
  const std::streamoff n = in.tellg();
  assert(n > 0);
  in.seekg(0, std::ios::beg);
  std::vector<UINT8> data((size_t)n);
  in.read(reinterpret_cast<char *>(data.data()), n);
  return data;
}

static void PutU16(UINT8 *p, UINT16 v) { p[0] = (UINT8)v; p[1] = (UINT8)(v >> 8); }
static void PutU32(UINT8 *p, UINT32 v) { std::memcpy(p, &v, 4u); }
static void PutU64(UINT8 *p, UINT64 v) { std::memcpy(p, &v, 8u); }
static UINT64 Addr(const void *p) { return (UINT64)(UINTN)p; }

static void AppendNode(std::vector<UINT8> &path, UINT8 type, UINT8 subtype,
                       const UINT8 *payload, size_t n) {
  size_t q = path.size();
  path.resize(q + 4u + n);
  path[q] = type; path[q + 1u] = subtype; PutU16(&path[q + 2u], (UINT16)(4u + n));
  if (n != 0u) { std::memcpy(&path[q + 4u], payload, n); }
}

static std::vector<UINT8> MakeFvPath(const UINT8 guid[16]) {
  std::vector<UINT8> p;
  UINT8 fv[16];
  for (unsigned i = 0u; i < 16u; ++i) { fv[i] = (UINT8)(0x40u + i); }
  AppendNode(p, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_VOL_DP, fv, 16u);
  AppendNode(p, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_FILE_DP, guid, 16u);
  AppendNode(p, 0x7fu, 0xffu, nullptr, 0u);
  return p;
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

struct AlignedBytes {
  std::vector<UINT8> storage;
  UINT8 *base = nullptr;
  size_t size = 0u;
};

static AlignedBytes MakeAligned(const std::vector<UINT8> &raw) {
  AlignedBytes a;
  a.size = raw.size();
  a.storage.resize(raw.size() + 4096u);
  const uintptr_t q = ((uintptr_t)a.storage.data() + 4095u) & ~(uintptr_t)4095u;
  a.base = (UINT8 *)q;
  std::memcpy(a.base, raw.data(), raw.size());
  return a;
}

#if defined(__APPLE__) || defined(__linux__)
static UINT8 *MapExecutableImage(const std::vector<UINT8> &raw, size_t *mapped) {
  size_t len = (raw.size() + 4095u) & ~(size_t)4095u;
  void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(p != MAP_FAILED);
  std::memcpy(p, raw.data(), raw.size());
  *mapped = len;
  return (UINT8 *)p;
}
static void UnmapImage(UINT8 *p, size_t len) { assert(munmap(p, len) == 0); }
#else
static UINT8 *MapExecutableImage(const std::vector<UINT8> &, size_t *) { return nullptr; }
static void UnmapImage(UINT8 *, size_t) {}
#endif

static void HostBindLoaded(UINT32 slot, UINT64 handle, UINT64 entry, UINT8 *base, size_t size) {
  gLoaded[slot].Handle = (EFI_HANDLE)(UINTN)handle;
  gLoaded[slot].EntryPoint = entry;
  gLoaded[slot].Info.ImageBase = (EFI_PHYSICAL_ADDRESS)(UINTN)base;
  gLoaded[slot].Info.ImageSize = size;
}

static void LoadImage(UINT32 kind, UINT64 handle, const UINT8 guid[16],
                      const std::vector<UINT8> &raw, UINT8 *loaded, size_t loaded_size,
                      UINT64 entry) {
  std::vector<UINT8> path = MakeFvPath(guid);
  RpmEbsR239ObserveLoadedImage((VOID *)raw.data(), raw.size(), (VOID *)loaded,
                               loaded_size, entry, (EFI_HANDLE)(UINTN)handle,
                               (VOID *)path.data());
  assert(mRpmEbsImages[kind - 1u].Valid == 1u);
  HostBindLoaded(kind - 1u, handle, entry, loaded, loaded_size);
}

struct HobList { alignas(8) UINT8 bytes[0x300]; size_t used; };
static HobList gHob;

static void BuildHob(UINT64 base) {
  EFI_HOB_GENERIC_HEADER *h;
  EFI_HOB_MEMORY_ALLOCATION *m;
  std::memset(&gHob, 0, sizeof(gHob));
  h = (EFI_HOB_GENERIC_HEADER *)gHob.bytes;
  h->HobType = EFI_HOB_TYPE_HANDOFF; h->HobLength = 0x40u; gHob.used = 0x40u;
  m = (EFI_HOB_MEMORY_ALLOCATION *)(gHob.bytes + gHob.used);
  m->Header.HobType = EFI_HOB_TYPE_MEMORY_ALLOCATION;
  m->Header.HobLength = (UINT16)sizeof(EFI_HOB_MEMORY_ALLOCATION);
  m->AllocDescriptor.Name.Data1 = 0x4ed4bf27u;
  m->AllocDescriptor.Name.Data2 = 0x4092u;
  m->AllocDescriptor.Name.Data3 = 0x42e9u;
  { static const UINT8 d[8] = {0x80u,0x7du,0x52u,0x7bu,0x1du,0x00u,0xc9u,0xbdu};
    std::memcpy(m->AllocDescriptor.Name.Data4, d, 8u); }
  m->AllocDescriptor.MemoryBaseAddress = base;
  m->AllocDescriptor.MemoryLength = 0x17000u;
  m->AllocDescriptor.MemoryType = EfiBootServicesData;
  gHob.used += sizeof(EFI_HOB_MEMORY_ALLOCATION);
  h = (EFI_HOB_GENERIC_HEADER *)(gHob.bytes + gHob.used);
  h->HobType = EFI_HOB_TYPE_END_OF_HOB_LIST; h->HobLength = sizeof(*h);
  gHob.used += sizeof(*h);
  mR247HostHobList = &gHob;
}

static void BuildFrameChain(UINT64 frame, UINT64 ra1, UINT64 ra2) {
  PutU64((UINT8 *)(UINTN)frame, frame + 0x80u);
  PutU64((UINT8 *)(UINTN)(frame + 0x80u), frame + 0x100u);
  PutU64((UINT8 *)(UINTN)(frame + 0x88u), ra1);
  PutU64((UINT8 *)(UINTN)(frame + 0x108u), ra2);
}

static UINT32 gCallbackCalls = 0u;
static VOID HostNpaNotify(VOID *Event, VOID *Context) {
  (void)Event; (void)Context;
  gCallbackCalls++;
  assert(mRpmEbsClosed == 0u);
}

static void InstallHostJump(UINT8 *at, void *target, size_t mapped) {
  (void)mapped;
#if defined(__x86_64__)
  const UINT64 a = (UINT64)(UINTN)target;
  at[0] = 0x48u; at[1] = 0xb8u;
  std::memcpy(at + 2u, &a, 8u);
  at[10] = 0xffu; at[11] = 0xe0u;
  {
    const uintptr_t page = ((uintptr_t)at) & ~(uintptr_t)0xFFFu;
    const size_t span = (size_t)((((uintptr_t)at + 16u + 0xFFFu) & ~(uintptr_t)0xFFFu) - page);
    assert(mprotect((void *)page, span == 0u ? 0x1000u : span, PROT_READ | PROT_EXEC) == 0);
  }
#elif defined(__aarch64__)
  const UINT64 a = (UINT64)(UINTN)target;
  const UINT32 ldr_x16 = 0x58000070u;
  const UINT32 br_x16 = 0xd61f0200u;
  const UINT32 nop = 0xd503201fu;
  std::memcpy(at + 0u, &ldr_x16, 4u);
  std::memcpy(at + 4u, &br_x16, 4u);
  std::memcpy(at + 8u, &nop, 4u);
  std::memcpy(at + 12u, &a, 8u);
  {
    const uintptr_t page = ((uintptr_t)at) & ~(uintptr_t)0xFFFu;
    const size_t span = (size_t)((((uintptr_t)at + 20u + 0xFFFu) & ~(uintptr_t)0xFFFu) - page);
    assert(mprotect((void *)page, span == 0u ? 0x1000u : span, PROT_READ | PROT_EXEC) == 0);
  }
#else
  (void)at; (void)target; (void)mapped;
  assert(false);
#endif
}

int main(int argc, char **argv) {
  bool expect_r247_bug = false;
  std::string dir = ".";
  for (int i = 1; i < argc; i++) {
    if (std::strcmp(argv[i], "--expect-r247-bug") == 0) { expect_r247_bug = true; }
    else { dir = argv[i]; }
  }
  const std::vector<UINT8> dalsys_raw = ReadFile(dir + "/dalsys.pe");
  const std::vector<UINT8> npa_raw = ReadFile(dir + "/npa.pe");
  const std::vector<UINT8> glink_raw = ReadFile(dir + "/glink.pe");
  AlignedBytes dalsys = MakeAligned(dalsys_raw);
  AlignedBytes glink = MakeAligned(glink_raw);
  size_t npa_mapped = 0u;
  UINT8 *npa_base = MapExecutableImage(npa_raw, &npa_mapped);
  assert(npa_base != nullptr);

  volatile UINT8 marker = 0x5au;
  const UINT64 page = ((UINT64)(UINTN)&marker) & ~(UINT64)0xFFFu;
  const UINT64 hob_base = page - 0x15000u;
  alignas(16) UINT8 frames[0x1000];
  std::memset(frames, 0, sizeof(frames));
  const UINT64 frame = (UINT64)(UINTN)&frames[0];

  BuildHob(hob_base);
  RpmEbsR239EarlyInit();
  assert(mRpmEbsStackRangeValid == 1u);
  LoadImage(RPM_EBS_IMAGE_KIND_DALSYS, 0x1111u, kGuidDalsys, dalsys_raw, dalsys.base, dalsys.size, Addr(dalsys.base));
  LoadImage(RPM_EBS_IMAGE_KIND_NPA, 0x2222u, kGuidNpa, npa_raw, npa_base, npa_raw.size(), Addr(npa_base));
  LoadImage(RPM_EBS_IMAGE_KIND_GLINK, 0x3333u, kGuidGlink, glink_raw, glink.base, glink.size, Addr(glink.base));

  const UINT64 ra0 = Addr(dalsys.base) + 0x36f0u;
  const UINT64 ra1 = Addr(npa_base) + 0x12040u;
  const UINT64 ra_ctx = Addr(npa_base) + 0xdec8u;
  const UINT64 ra_list = Addr(npa_base) + 0xff54u;
  std::vector<UINT8> ctx(0x100u, 0u);
  std::vector<std::vector<UINT8>> lists;
  for (unsigned i = 0u; i < 4u; ++i) { lists.emplace_back(0x100u, 0u); }
  UINT8 *ctx_base = ctx.data();
  UINT8 *ctx_user = ctx_base + 4u;
  PutU32(ctx_base, RPM_EBS_ALLOC_MQ_USER_SIZE);
  PutU32(ctx_user, 42u);
  const UINT32 counts[4] = {0u,0u,0u,50u};
  for (unsigned i = 0u; i < 4u; ++i) {
    UINT8 *lb = lists[i].data(); UINT8 *lu = lb + 4u;
    PutU32(lb, RPM_EBS_ALLOC_LIST_USER_SIZE); PutU32(lu + 4u, counts[i]);
    PutU64(ctx_user + RpmEbsAllocContextListOffset(i), Addr(lu));
    BuildFrameChain(frame, ra1, ra_list);
    RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_LIST_TRACKED_SIZE, lb, ra0, frame);
  }
  BuildFrameChain(frame, ra1, ra_ctx);
  RpmEbsR239AllocHook(4u, RPM_EBS_ALLOC_MQ_TRACKED_SIZE, ctx_base, ra0, frame);
  assert(mRpmEbsGateHits == 5u);
  PutU64(npa_base + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA, Addr(ctx_user));
  PutU32(npa_base + RPM_EBS_ALLOC_NPA_WAITER_RVA, 0u);

  RpmEbsR239BeginEbs();
  assert(mRpmEbsActive == 1u);
  InstallHostJump(npa_base + RPM_EBS_NPA_CALLBACK_RVA, (VOID *)HostNpaNotify, npa_mapped);
  RpmEbsR239InvokeNotify((EFI_EVENT)(UINTN)1u,
                         (EFI_EVENT_NOTIFY)(UINTN)(npa_base + RPM_EBS_NPA_CALLBACK_RVA),
                         nullptr);
  const bool bug = (mRpmEbsNpaSamplesOk == 1u) && (mRpmEbsNpaSamplesFailed == 1u);
  const bool fixed = (mRpmEbsNpaSamplesOk == 2u) && (mRpmEbsNpaSamplesFailed == 0u);
  std::printf("R2.48 NPA probe: callback_calls=%u ok=%u failed=%u before/after=%s%s\n",
              gCallbackCalls, mRpmEbsNpaSamplesOk, mRpmEbsNpaSamplesFailed,
              bug ? "r247-bug" : "", fixed ? "r248-fixed" : "");
  if (expect_r247_bug) { assert(bug); }
  else { assert(fixed); }
  UnmapImage(npa_base, npa_mapped);
  return 0;
}
