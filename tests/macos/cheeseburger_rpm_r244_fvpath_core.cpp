// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.44 host test: compile the actual R2.41 DxeCore glue and production
// RpmEbsImage helpers with small EDK2 host stubs, then feed real FFS GUIDs and
// PE images extracted from the pinned A-main FD.  No firmware is modified.
#include "Hand/Handle.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

VOID *gDxeCoreImageHandle = nullptr;
VOID *gDxeCoreST = nullptr;
VOID *gDxeCoreRT = nullptr;
EFI_GUID gEfiLoadedImageProtocolGuid = {};

#include "rpm_ebs_dxe_glue.h"

UINT64 GetPerformanceCounter(VOID) { return 0x1234u; }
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
static const UINT8 kGuidUsbKb[16] = {
  0xcf,0x62,0x2e,0x2d,0xcf,0x9e,0xb7,0x43,0x82,0x19,0x94,0xe7,0xfc,0x71,0x3d,0xfe
};
static const UINT8 kGuidPcd[16] = {
  0x57,0x72,0xcf,0x80,0xab,0x87,0xf9,0x47,0xa3,0xfe,0xd5,0x0b,0x76,0xd8,0x95,0x41
};
static const UINT8 kGuidUsbMassStorage[16] = {
  0xa7,0xb4,0xb4,0x9f,0xc0,0x42,0xcd,0x4b,0x85,0x40,0x9b,0xcc,0x67,0x1f,0x83,0xe0
};
static const UINT8 kGuidPartition[16] = {
  0x9e,0xf3,0xa1,0x1f,0xff,0xfe,0xae,0x4a,0xbd,0x7b,0x38,0xa0,0x70,0xa3,0xb6,0x09
};

static void PutU16(UINT8 *p, UINT16 v) {
  p[0] = (UINT8)(v & 0xffu);
  p[1] = (UINT8)(v >> 8);
}

static void AppendNode(std::vector<UINT8> &path, UINT8 type, UINT8 subtype,
                       const UINT8 *payload, size_t payload_len) {
  size_t start = path.size();
  const UINT16 length = (UINT16)(4u + payload_len);
  path.resize(start + length);
  path[start] = type;
  path[start + 1] = subtype;
  PutU16(&path[start + 2], length);
  if (payload_len != 0u) {
    std::memcpy(&path[start + 4], payload, payload_len);
  }
}

static void AppendEnd(std::vector<UINT8> &path) {
  AppendNode(path, 0x7f, 0xff, nullptr, 0);
}

static std::vector<UINT8> MakeFvPath(const UINT8 guid[16], bool with_prefix,
                                     bool with_file_node, UINT16 file_node_length = 20,
                                     bool two_prefixes = false) {
  std::vector<UINT8> path;
  if (with_prefix) {
    UINT8 fv_guid[16];
    for (unsigned i = 0; i < 16; ++i) { fv_guid[i] = (UINT8)(0x40u + i); }
    AppendNode(path, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_VOL_DP, fv_guid, 16);
    if (two_prefixes) {
      UINT8 msg[4] = {0x01, 0x02, 0x03, 0x04};
      AppendNode(path, 0x03, 0x18, msg, sizeof(msg));
    }
  }
  if (with_file_node) {
    std::vector<UINT8> file(file_node_length > 4 ? file_node_length - 4u : 0u, 0u);
    if (file.size() >= 16u) {
      std::memcpy(file.data(), guid, 16u);
    } else {
      std::memcpy(file.data(), guid, file.size());
    }
    AppendNode(path, MEDIA_DEVICE_PATH, MEDIA_PIWG_FW_FILE_DP,
               file.empty() ? nullptr : file.data(), file.size());
  }
  AppendEnd(path);
  return path;
}

static BOOLEAN ParseGuid(const std::vector<UINT8> &path, EFI_GUID *out) {
  return RpmEbsFvGuidFromDevicePath((VOID *)path.data(), out);
}

static bool IsGuid(const EFI_GUID &guid, const UINT8 expected[16]) {
  return std::memcmp(&guid, expected, 16u) == 0;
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

static void ResetHookState() {
  mRpmEbsEarlyReady = 1u;
  mRpmEbsLoadSerial = 0u;
  RpmEbsZero((RPM_EBS_U8 *)mRpmEbsImages, sizeof(mRpmEbsImages));
  RpmEbsZero((RPM_EBS_U8 *)&mRpmEbsProtocol, sizeof(mRpmEbsProtocol));
}

static RPM_EBS_IMAGE_RECORD *Slot(UINT32 kind) {
  assert(kind >= RPM_EBS_IMAGE_KIND_DALSYS && kind <= RPM_EBS_IMAGE_KIND_GLINK);
  return &mRpmEbsImages[kind - 1u];
}

static void CheckTarget(const UINT8 guid[16], UINT32 kind,
                        const std::vector<UINT8> &pe,
                        std::vector<UINT8> &loaded,
                        UINT64 handle, UINT64 base, UINT64 entry,
                        UINT64 *out_serial) {
  assert(RpmEbsImageKindForFvGuid(guid) == kind);
  assert(RpmEbsImageExpectedSize(kind) == pe.size());
  assert(loaded.size() == pe.size());

  std::vector<UINT8> path = MakeFvPath(guid, true, true, 20, true);
  EFI_GUID parsed = {};
  assert(ParseGuid(path, &parsed));
  assert(IsGuid(parsed, guid));
  assert(RpmEbsImageKindForFvGuid((const RPM_EBS_U8 *)&parsed) == kind);

  RpmEbsR239ObserveLoadedImage((VOID *)pe.data(), pe.size(), (VOID *)loaded.data(),
                               loaded.size(), entry, (EFI_HANDLE)(UINTN)handle,
                               (VOID *)path.data());
  RPM_EBS_IMAGE_RECORD *record = Slot(kind);
  assert(record->Valid == 1u);
  assert(record->Kind == kind);
  assert(record->Handle == handle);
  assert(record->ImageBase == base);
  assert(record->ImageSize == pe.size());
  assert(record->EntryPoint == entry);
  assert(record->LoadSerial == mRpmEbsLoadSerial);
  assert(RpmEbsImageMemEqual(record->RawFileSha256,
                             RpmEbsImageExpectedFileSha256(kind), 32u));
  assert(RpmEbsImageRecordValidate(record, handle, base, loaded.size(), entry, loaded.data()) == 1);
  assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NONE);
  assert(mRpmEbsProtocol.FinalFailure == RPM_EBS_FAIL_NONE);
  *out_serial = record->LoadSerial;
}

static void CheckIgnoredPath(const UINT8 guid[16], std::vector<UINT8> &loaded,
                             UINT64 handle, UINT64 base) {
  std::vector<UINT8> path = MakeFvPath(guid, true, true, 20, true);
  const UINT32 before_serial = mRpmEbsLoadSerial;
  const UINT32 failure_before = mRpmEbsProtocol.Failure;
  const RPM_EBS_IMAGE_RECORD before[3] = {
    mRpmEbsImages[0], mRpmEbsImages[1], mRpmEbsImages[2]
  };
  RpmEbsR239ObserveLoadedImage((VOID *)loaded.data(), loaded.size(), (VOID *)loaded.data(),
                               loaded.size(), base + 0x1000u,
                               (EFI_HANDLE)(UINTN)handle, (VOID *)path.data());
  assert(RpmEbsImageKindForFvGuid(guid) == 0u);
  assert(mRpmEbsLoadSerial == before_serial);
  assert(mRpmEbsProtocol.Failure == failure_before);
  assert(std::memcmp(before, mRpmEbsImages, sizeof(before)) == 0);
}

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <module-dir>\n", argv[0]);
    return 2;
  }
  const std::string module_dir = argv[1];
  const std::vector<UINT8> dalsys_pe = ReadFile(module_dir + "/dalsys.pe");
  const std::vector<UINT8> npa_pe = ReadFile(module_dir + "/npa.pe");
  const std::vector<UINT8> glink_pe = ReadFile(module_dir + "/glink.pe");
  const std::vector<UINT8> spi_pe = ReadFile(module_dir + "/spi.pe");

  assert(sizeof(EFI_DEVICE_PATH_PROTOCOL) == 4u);
  assert(sizeof(MEDIA_FW_VOL_FILEPATH_DEVICE_PATH) == 20u);
  assert(std::memcmp(RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_DALSYS), kGuidDalsys, 16u) == 0);
  assert(std::memcmp(RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_NPA), kGuidNpa, 16u) == 0);
  assert(std::memcmp(RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_GLINK), kGuidGlink, 16u) == 0);
  assert(RpmEbsImageKindForFvGuid(kGuidSpi) == 0u);
  assert(RpmEbsImageKindForFvGuid(kGuidUsbKb) == 0u);
  assert(RpmEbsImageKindForFvGuid(kGuidPcd) == 0u);
  assert(RpmEbsImageKindForFvGuid(kGuidUsbMassStorage) == 0u);
  assert(RpmEbsImageKindForFvGuid(kGuidPartition) == 0u);

  EFI_GUID parsed = {};
  std::vector<UINT8> target_path = MakeFvPath(kGuidGlink, true, true, 20, true);
  assert(ParseGuid(target_path, &parsed));
  assert(IsGuid(parsed, kGuidGlink));

  std::vector<UINT8> prefix_only = MakeFvPath(kGuidGlink, true, false);
  assert(!ParseGuid(prefix_only, &parsed));
  std::vector<UINT8> short_file_node = MakeFvPath(kGuidGlink, true, true, 16);
  assert(!ParseGuid(short_file_node, &parsed));
  std::vector<UINT8> bad_prefix = target_path;
  bad_prefix[2] = 2;
  bad_prefix[3] = 0;
  assert(!ParseGuid(bad_prefix, &parsed));
  assert(!RpmEbsFvGuidFromDevicePath(nullptr, &parsed));
  assert(!RpmEbsFvGuidFromDevicePath(target_path.data(), nullptr));

  ResetHookState();
  std::vector<UINT8> loaded_dalsys = dalsys_pe;
  std::vector<UINT8> loaded_npa = npa_pe;
  std::vector<UINT8> loaded_glink = glink_pe;
  std::vector<UINT8> loaded_spi = spi_pe;
  UINT64 base_dalsys = (UINT64)(UINTN)loaded_dalsys.data();
  UINT64 base_npa = (UINT64)(UINTN)loaded_npa.data();
  UINT64 base_glink = (UINT64)(UINTN)loaded_glink.data();
  UINT64 base_spi = (UINT64)(UINTN)loaded_spi.data();
  UINT64 dalsys_serial = 0, npa_serial = 0, glink_serial = 0;
  CheckTarget(kGuidDalsys, RPM_EBS_IMAGE_KIND_DALSYS, dalsys_pe, loaded_dalsys,
              0x1111u, base_dalsys, base_dalsys + 0x1000u, &dalsys_serial);
  CheckTarget(kGuidNpa, RPM_EBS_IMAGE_KIND_NPA, npa_pe, loaded_npa,
              0x2222u, base_npa, base_npa + 0x1000u, &npa_serial);
  CheckTarget(kGuidGlink, RPM_EBS_IMAGE_KIND_GLINK, glink_pe, loaded_glink,
              0x3333u, base_glink, base_glink + 0x1000u, &glink_serial);
  assert(dalsys_serial == 1u && npa_serial == 2u && glink_serial == 3u);

  // Real same-size non-target GUIDs must be ignored without touching target
  // slots or the latched failure state.
  const UINT32 valid_slots_before = 3u;
  CheckIgnoredPath(kGuidSpi, loaded_spi, 0x4444u, base_spi);
  CheckIgnoredPath(kGuidUsbKb, loaded_spi, 0x4445u, base_spi);
  CheckIgnoredPath(kGuidPcd, loaded_spi, 0x4446u, base_spi);
  CheckIgnoredPath(kGuidUsbMassStorage, loaded_spi, 0x4447u, base_spi);
  CheckIgnoredPath(kGuidPartition, loaded_spi, 0x4448u, base_spi);
  UINT32 valid_slots_after = 0;
  for (unsigned i = 0; i < 3u; ++i) { valid_slots_after += (mRpmEbsImages[i].Valid != 0u); }
  assert(valid_slots_after == valid_slots_before);

  // Target GUID with wrong PE: Glink path fed SPI's same-size PE must fail
  // closed and latch LOAD_RECORD_REJECTED.  Glink PE under SPI GUID must be
  // ignored earlier.
  ResetHookState();
  std::vector<UINT8> glink_path = MakeFvPath(kGuidGlink, true, true, 20, true);
  RpmEbsR239ObserveLoadedImage((VOID *)spi_pe.data(), spi_pe.size(),
      (VOID *)loaded_spi.data(), loaded_spi.size(), base_spi + 0x1000u,
      (EFI_HANDLE)(UINTN)0x5555u, (VOID *)glink_path.data());
  assert(Slot(RPM_EBS_IMAGE_KIND_GLINK)->Valid == 0u);
  assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_LOAD_RECORD_REJECTED);
  assert(mRpmEbsProtocol.FinalFailure == RPM_EBS_FAIL_LOAD_RECORD_REJECTED);

  ResetHookState();
  std::vector<UINT8> spi_path = MakeFvPath(kGuidSpi, true, true, 20, true);
  RpmEbsR239ObserveLoadedImage((VOID *)glink_pe.data(), glink_pe.size(),
      (VOID *)loaded_glink.data(), loaded_glink.size(), base_glink + 0x1000u,
      (EFI_HANDLE)(UINTN)0x5556u, (VOID *)spi_path.data());
  assert(Slot(RPM_EBS_IMAGE_KIND_GLINK)->Valid == 0u);
  assert(mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NONE);
  assert(mRpmEbsProtocol.FinalFailure == RPM_EBS_FAIL_NONE);

  // Unload invalidates the live record; same-address reload gets a new
  // handle/base identity, and the stale copy cannot be revalidated.
  ResetHookState();
  RpmEbsR239ObserveLoadedImage((VOID *)glink_pe.data(), glink_pe.size(),
      (VOID *)loaded_glink.data(), loaded_glink.size(), base_glink + 0x1000u,
      (EFI_HANDLE)(UINTN)0x6666u, (VOID *)glink_path.data());
  RPM_EBS_IMAGE_RECORD old_record = *Slot(RPM_EBS_IMAGE_KIND_GLINK);
  assert(old_record.Valid == 1u);
  assert(RpmEbsImageRecordValidate(&old_record, 0x6666u, base_glink,
                                   loaded_glink.size(), base_glink + 0x1000u, loaded_glink.data()) == 1u);
  RpmEbsR239ObserveUnloadedImage((EFI_HANDLE)(UINTN)0x6666u, base_glink);
  assert(Slot(RPM_EBS_IMAGE_KIND_GLINK)->Valid == 0u);
  assert(RpmEbsImageRecordValidate(Slot(RPM_EBS_IMAGE_KIND_GLINK), 0x6666u, base_glink,
                                   loaded_glink.size(), base_glink + 0x1000u, loaded_glink.data()) == 0u);

  RpmEbsR239ObserveLoadedImage((VOID *)glink_pe.data(), glink_pe.size(),
      (VOID *)loaded_glink.data(), loaded_glink.size(), base_glink + 0x1000u,
      (EFI_HANDLE)(UINTN)0x6667u, (VOID *)glink_path.data());
  RPM_EBS_IMAGE_RECORD *new_record = Slot(RPM_EBS_IMAGE_KIND_GLINK);
  assert(new_record->Valid == 1u && new_record->Handle == 0x6667u);
  assert(new_record->LoadSerial == 2u);
  assert(RpmEbsImageRecordValidate(new_record, 0x6667u, base_glink,
                                   loaded_glink.size(), base_glink + 0x1000u, loaded_glink.data()) == 1u);
  assert(RpmEbsImageRecordValidate(&old_record, 0x6667u, base_glink,
                                   loaded_glink.size(), base_glink + 0x1000u, loaded_glink.data()) == 0u);

  // A changed .text byte invalidates the same live instance.
  std::vector<UINT8> tampered = glink_pe;
  UINT32 text_rva = 0, text_size = 0;
  assert(RpmEbsImageParseTextSection(tampered.data(), tampered.size(), &text_rva, &text_size));
  assert(text_rva + text_size <= tampered.size());
  tampered[text_rva + text_size / 2u] ^= 0x01u;
  assert(RpmEbsImageRecordValidate(new_record, 0x6667u, base_glink,
                                   loaded_glink.size(), base_glink + 0x1000u, tampered.data()) == 0u);

  std::printf("PASS: R2.44 actual DxeCore glue FV device-path parsing, "
              "target/non-target filtering, PE identity records, wrong-PE rejection, "
              "and unload/reload invalidation\n");
  return 0;
}
