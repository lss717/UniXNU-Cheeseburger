// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.93 default-off, read-only USB firmware-state diagnostic wire format.
// This is NOT USB::FirmwareStop and MUST NOT be copied into
// qcom,usb-firmware-stop.  It records bounded observations and explicit
// unknown/failure states only; it grants no RPM/SCM/SSR, USB, DMA or power
// authority and is not consumed by the production RPM path.
#pragma once

#include <stdint.h>

#define RPM_USB_DIAG_PROPERTY            "unixnu,rpm-usb-diag-v1"
#define RPM_USB_DIAG_MAGIC               0x44425355u  /* "USBD" in memory */
#define RPM_USB_DIAG_VERSION             1u
#define RPM_USB_DIAG_SIZE                512u
#define RPM_USB_DIAG_HEADER_SIZE         64u
#define RPM_USB_DIAG_PHASE_SIZE          192u
#define RPM_USB_DIAG_PHASE0_OFFSET       0x040u
#define RPM_USB_DIAG_PHASE1_OFFSET       0x100u
#define RPM_USB_DIAG_TRAILER_OFFSET      0x1c0u
#define RPM_USB_DIAG_CRC_OFFSET          0x1fcu

#define RPM_USB_DIAG_PHASE_PRE_MAP       0u
#define RPM_USB_DIAG_PHASE_POST_EBS      1u
#define RPM_USB_DIAG_PHASE_COUNT         2u

/* Phase state: every non-observed state is explicit; failures are not zero. */
#define RPM_USB_DIAG_STATE_NOT_RUN           0u
#define RPM_USB_DIAG_STATE_OBSERVED          1u
#define RPM_USB_DIAG_STATE_IMAGE_ABSENT      2u
#define RPM_USB_DIAG_STATE_IDENTITY_MISMATCH 3u
#define RPM_USB_DIAG_STATE_STALE_OR_UNLOADED 4u
#define RPM_USB_DIAG_STATE_READ_FAILED       5u
#define RPM_USB_DIAG_STATE_PARTIAL           6u
#define RPM_USB_DIAG_STATE_UNOBSERVABLE      7u

/* Header flags. */
#define RPM_USB_DIAG_FLAG_READ_ONLY               (1u << 0)
#define RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD       (1u << 1)
#define RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES (1u << 2)
#define RPM_USB_DIAG_FLAG_SYNTHETIC               (1u << 3)

/* Source provenance bits, kept separate from numeric observations. */
#define RPM_USB_DIAG_SOURCE_UEFI_PRE_MAP          (1u << 0)
#define RPM_USB_DIAG_SOURCE_UEFI_POST_EBS         (1u << 1)
#define RPM_USB_DIAG_SOURCE_REBS_NONCE_LINK       (1u << 2)
#define RPM_USB_DIAG_SOURCE_STATIC_AUDIT          (1u << 3)
#define RPM_USB_DIAG_SOURCE_HOST_MODEL            (1u << 4)
#define RPM_USB_DIAG_SOURCE_SYNTHETIC             (1u << 5)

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
  uint64_t ReadCount;
  uint64_t Reserved[7];
} RPM_USB_DIAG_PHASE;

typedef struct {
  uint32_t HandoffRecordValid;  /* MUST remain 0 */
  uint32_t HandoffKind;         /* RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY */
  uint32_t WriterMask;
  uint32_t PhaseMask;
  uint32_t Reserved[11];
  uint32_t Crc32;               /* CRC-32 over bytes [0, 0x1fc) */
} RPM_USB_DIAG_TRAILER;

typedef struct {
  RPM_USB_DIAG_HEADER  Header;
  RPM_USB_DIAG_PHASE   Phases[RPM_USB_DIAG_PHASE_COUNT];
  RPM_USB_DIAG_TRAILER Trailer;
} RPM_USB_DIAG_RECORD;

#ifdef __cplusplus
static_assert(sizeof(RPM_USB_DIAG_HEADER) == RPM_USB_DIAG_HEADER_SIZE,
              "R2.93 USB diagnostic header size");
static_assert(sizeof(RPM_USB_DIAG_PHASE) == RPM_USB_DIAG_PHASE_SIZE,
              "R2.93 USB diagnostic phase size");
static_assert(sizeof(RPM_USB_DIAG_TRAILER) == 64u,
              "R2.93 USB diagnostic trailer size");
static_assert(sizeof(RPM_USB_DIAG_RECORD) == RPM_USB_DIAG_SIZE,
              "R2.93 USB diagnostic record size");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Phases[0]) == RPM_USB_DIAG_PHASE0_OFFSET,
              "R2.93 USB diagnostic phase0 offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Phases[1]) == RPM_USB_DIAG_PHASE1_OFFSET,
              "R2.93 USB diagnostic phase1 offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_RECORD, Trailer) == RPM_USB_DIAG_TRAILER_OFFSET,
              "R2.93 USB diagnostic trailer offset");
static_assert(__builtin_offsetof(RPM_USB_DIAG_TRAILER, Crc32) == 60u,
              "R2.93 USB diagnostic CRC offset");
#endif
