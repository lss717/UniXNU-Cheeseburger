// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.95 default-off, read-only USB firmware-state diagnostic wire format.
// This is NOT USB::FirmwareStop and MUST NOT be copied into
// qcom,usb-firmware-stop.  It records bounded observations and explicit
// unknown/failure states only; it grants no RPM/SCM/SSR, USB, DMA or power
// authority and is not consumed by the production RPM path.
#pragma once

#include <stdint.h>

#define RPM_USB_DIAG_PROPERTY            "unixnu,rpm-usb-diag-v1"
#define RPM_USB_DIAG_MAGIC               0x44425355u  /* "USBD" in memory */
#define RPM_USB_DIAG_VERSION             2u
#define RPM_USB_DIAG_SIZE                640u
#define RPM_USB_DIAG_HEADER_SIZE         64u
#define RPM_USB_DIAG_PHASE_SIZE          192u
#define RPM_USB_DIAG_PHASE0_OFFSET       0x040u
#define RPM_USB_DIAG_PHASE1_OFFSET       0x100u
#define RPM_USB_DIAG_CALLBACK_OFFSET     0x1c0u
#define RPM_USB_DIAG_CALLBACK_SIZE       128u
#define RPM_USB_DIAG_TRAILER_OFFSET      0x240u
#define RPM_USB_DIAG_CRC_OFFSET          0x27cu
#define RPM_USB_DIAG_CONSOLE_CHUNK_BYTES 96u

#define RPM_USB_DIAG_PHASE_PRE_MAP       0u
#define RPM_USB_DIAG_PHASE_POST_EBS      1u
#define RPM_USB_DIAG_PHASE_COUNT         2u

/* Phase/callback states: every non-observed state is explicit. */
#define RPM_USB_DIAG_STATE_NOT_RUN           0u
#define RPM_USB_DIAG_STATE_OBSERVED          1u
#define RPM_USB_DIAG_STATE_IMAGE_ABSENT      2u
#define RPM_USB_DIAG_STATE_IDENTITY_MISMATCH 3u
#define RPM_USB_DIAG_STATE_STALE_OR_UNLOADED 4u
#define RPM_USB_DIAG_STATE_READ_FAILED       5u
#define RPM_USB_DIAG_STATE_PARTIAL           6u
#define RPM_USB_DIAG_STATE_UNOBSERVABLE      7u

#define RPM_USB_DIAG_CALLBACK_NOT_RUN        0u
#define RPM_USB_DIAG_CALLBACK_ENTERED        1u
#define RPM_USB_DIAG_CALLBACK_RETURNED       2u
#define RPM_USB_DIAG_CALLBACK_INVALID        3u

/* Failure codes are data, not inferred booleans. */
#define RPM_USB_DIAG_FAIL_NONE                0u
#define RPM_USB_DIAG_FAIL_GATE_DISABLED       1u
#define RPM_USB_DIAG_FAIL_PROTOCOL_NOT_FOUND  2u
#define RPM_USB_DIAG_FAIL_PROTOCOL_INVALID    3u
#define RPM_USB_DIAG_FAIL_SLOT_MISSING        4u
#define RPM_USB_DIAG_FAIL_IMAGE_NOT_SEEN      5u
#define RPM_USB_DIAG_FAIL_IMAGE_IDENTITY      6u
#define RPM_USB_DIAG_FAIL_IMAGE_UNLOADED      7u
#define RPM_USB_DIAG_FAIL_IMAGE_CHANGED       8u
#define RPM_USB_DIAG_FAIL_MAP_NO_LONGER_COVERS 9u
#define RPM_USB_DIAG_FAIL_POST_EBS_UNSAFE     10u
#define RPM_USB_DIAG_FAIL_CALLBACK_MISSING    11u
#define RPM_USB_DIAG_FAIL_CALLBACK_DUPLICATE  12u
#define RPM_USB_DIAG_FAIL_READ_FAILED         13u

/* Header flags. */
#define RPM_USB_DIAG_FLAG_READ_ONLY               (1u << 0)
#define RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD       (1u << 1)
#define RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES (1u << 2)
#define RPM_USB_DIAG_FLAG_SYNTHETIC               (1u << 3)

/* Phase flags. */
#define RPM_USB_DIAG_PHASE_FLAG_IDENTITY_VERIFIED (1u << 0)
#define RPM_USB_DIAG_PHASE_FLAG_RANGE_VALID       (1u << 1)
#define RPM_USB_DIAG_PHASE_FLAG_MAP_VALID         (1u << 2)
#define RPM_USB_DIAG_PHASE_FLAG_RAW_WORDS_READ    (1u << 3)
#define RPM_USB_DIAG_PHASE_FLAG_CALLBACK_OBSERVED (1u << 4)

/* Callback boundary flags. */
#define RPM_USB_DIAG_CALLBACK_FLAG_IDENTITY_VERIFIED (1u << 0)
#define RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED   (1u << 1)
#define RPM_USB_DIAG_CALLBACK_FLAG_AFTER_CAPTURED    (1u << 2)

/* Source provenance bits, kept separate from numeric observations. */
#define RPM_USB_DIAG_SOURCE_UEFI_PRE_MAP          (1u << 0)
#define RPM_USB_DIAG_SOURCE_UEFI_POST_EBS         (1u << 1)
#define RPM_USB_DIAG_SOURCE_REBS_NONCE_LINK       (1u << 2)
#define RPM_USB_DIAG_SOURCE_STATIC_AUDIT          (1u << 3)
#define RPM_USB_DIAG_SOURCE_HOST_MODEL            (1u << 4)
#define RPM_USB_DIAG_SOURCE_SYNTHETIC             (1u << 5)
#define RPM_USB_DIAG_SOURCE_DXE_CALLBACK_BOUNDARY (1u << 6)

/* Possible-writer classification.  These are not observations of a request. */
#define RPM_USB_DIAG_WRITER_NPA_GLINK_BOUNDARY_STATIC (1u << 0)
#define RPM_USB_DIAG_WRITER_USBCONFIG_NPA_STATIC      (1u << 1)
#define RPM_USB_DIAG_WRITER_CLOCK_NPA_STATIC          (1u << 2)
#define RPM_USB_DIAG_WRITER_PMIC_NPA_STATIC           (1u << 3)
#define RPM_USB_DIAG_WRITER_USB_RPM_REQUEST_OBSERVED  (1u << 4)

/* Trailer classification; HandoffRecordValid is never allowed to be 1. */
#define RPM_USB_DIAG_HANDOFF_NONE             0u
#define RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY  1u

typedef struct {
  uint32_t Magic;
  uint16_t Version;
  uint16_t HeaderSize;
  uint32_t TotalSize;
  uint32_t Flags;
  uint64_t BootNonce;
  uint8_t  UsbImageSha256[32];
  uint32_t SourceMask;
  uint32_t Failure;
} RPM_USB_DIAG_HEADER;

typedef struct {
  uint32_t State;
  uint32_t Flags;
  uint32_t Failure;
  uint32_t ReadCount;
  uint64_t ImageBase;
  uint64_t ImageSize;
  uint64_t RootInterface;
  uint64_t ClientInterface;
  uint64_t RootRevision;
  uint64_t ClientRevision;
  uint64_t EventEbs;
  uint64_t EventToggle;
  uint64_t EventStart;
  uint64_t EventTimer;
  uint64_t Override;
  uint64_t HostOwner;
  uint64_t DeviceOwner;
  uint64_t RootCoreMode;
  uint64_t ClientCoreMode;
  uint64_t Reserved[7];
} RPM_USB_DIAG_PHASE;

typedef struct {
  uint32_t State;
  uint32_t Flags;
  uint32_t Failure;
  uint32_t EnterCount;
  uint32_t ReturnCount;
  uint32_t Reserved0;
  uint64_t EventBefore[4];
  uint64_t EventAfter[4];
  uint64_t Reserved[5];
} RPM_USB_DIAG_CALLBACK;

typedef struct {
  uint32_t HandoffRecordValid;  /* MUST remain 0 */
  uint32_t HandoffKind;         /* RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY */
  uint32_t WriterMask;
  uint32_t PhaseMask;
  uint32_t Reserved[11];
  uint32_t Crc32;               /* CRC-32 over bytes [0, 0x27c) */
} RPM_USB_DIAG_TRAILER;

typedef struct {
  RPM_USB_DIAG_HEADER  Header;
  RPM_USB_DIAG_PHASE   Phases[RPM_USB_DIAG_PHASE_COUNT];
  RPM_USB_DIAG_CALLBACK Callback;
  RPM_USB_DIAG_TRAILER Trailer;
} RPM_USB_DIAG_RECORD;

static inline uint32_t
RpmUsbDiagCrc32 (const uint8_t *Data, uint32_t Length)
{
  uint32_t Crc = 0xffffffffu;
  uint32_t i;
  uint32_t bit;
  for (i = 0u; i < Length; ++i) {
    Crc ^= Data[i];
    for (bit = 0u; bit < 8u; ++bit) {
      Crc = (Crc >> 1u) ^ (0xedb88320u & (0u - (Crc & 1u)));
    }
  }
  return Crc ^ 0xffffffffu;
}

#ifdef __cplusplus
static_assert(sizeof(RPM_USB_DIAG_HEADER) == RPM_USB_DIAG_HEADER_SIZE,
              "R2.95 USB diagnostic header size");
static_assert(sizeof(RPM_USB_DIAG_PHASE) == RPM_USB_DIAG_PHASE_SIZE,
              "R2.95 USB diagnostic phase size");
static_assert(sizeof(RPM_USB_DIAG_CALLBACK) == RPM_USB_DIAG_CALLBACK_SIZE,
              "R2.95 USB diagnostic callback size");
static_assert(sizeof(RPM_USB_DIAG_TRAILER) == 64u,
              "R2.95 USB diagnostic trailer size");
static_assert(sizeof(RPM_USB_DIAG_RECORD) == RPM_USB_DIAG_SIZE,
              "R2.95 USB diagnostic record size");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Phases[0]) == RPM_USB_DIAG_PHASE0_OFFSET,
              "R2.95 USB diagnostic phase0 offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Phases[1]) == RPM_USB_DIAG_PHASE1_OFFSET,
              "R2.95 USB diagnostic phase1 offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Callback) == RPM_USB_DIAG_CALLBACK_OFFSET,
              "R2.95 USB diagnostic callback offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Trailer) == RPM_USB_DIAG_TRAILER_OFFSET,
              "R2.95 USB diagnostic trailer offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_TRAILER, Crc32) == 60u,
              "R2.95 USB diagnostic CRC offset");
#endif
