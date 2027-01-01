// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.97 bounded same-boot RPM trace bundle wire format.
//
// This record only summarizes already-read REBS/NPA/Glink, CB-RAD/AP
// descriptor and USB diagnostic data.  It is not a handoff record and grants
// no RPM, SCM, SSR, USB, power or R3 authority.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "RpmUsbDiag.h"
#include "RpmEbsCapture.h"

#define RPM_TRACE_BUNDLE_MAGIC                 0x52323937u /* bytes "792R" in memory = "R297" */
#define RPM_TRACE_BUNDLE_VERSION               1u
#define RPM_TRACE_BUNDLE_HEADER_SIZE           64u
#define RPM_TRACE_BUNDLE_MAX_EVENTS            8u
#define RPM_TRACE_BUNDLE_AP_COUNT              3u
#define RPM_TRACE_BUNDLE_SIZE                  1560u
#define RPM_TRACE_BUNDLE_CRC_OFFSET            (RPM_TRACE_BUNDLE_SIZE - 4u)
#define RPM_TRACE_ORDER_MAGIC                  0x31544f44u /* "DOT1" */
#define RPM_TRACE_ORDER_VERSION                1u
#define RPM_TRACE_ORDER_KIND_COUNT             7u

#define RPM_TRACE_BUNDLE_FLAG_USB_PRESENT      (1u << 0)
#define RPM_TRACE_BUNDLE_FLAG_USB_VALID        (1u << 1)
#define RPM_TRACE_BUNDLE_FLAG_USB_CALLBACK     (1u << 2)
#define RPM_TRACE_BUNDLE_FLAG_EBS_PRESENT      (1u << 3)
#define RPM_TRACE_BUNDLE_FLAG_EBS_VALID        (1u << 4)
#define RPM_TRACE_BUNDLE_FLAG_EBS_ORDER        (1u << 5)
#define RPM_TRACE_BUNDLE_FLAG_RAD_POSTEBS      (1u << 6)
#define RPM_TRACE_BUNDLE_FLAG_RAD_FIRST        (1u << 7)
#define RPM_TRACE_BUNDLE_FLAG_RAD_PRELOCAL     (1u << 8)
#define RPM_TRACE_BUNDLE_FLAG_NONCE_MATCH      (1u << 9)
#define RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE    (1u << 10)
#define RPM_TRACE_BUNDLE_FLAG_NO_FW_ACTIONS    (1u << 11)
#define RPM_TRACE_BUNDLE_FLAG_GLINK_HANDOFF     (1u << 12)
#define RPM_TRACE_BUNDLE_FLAG_GLINK_HANDOFF_VALID (1u << 13)

#define RPM_TRACE_BUNDLE_FAIL_USB_MISSING      (1u << 0)
#define RPM_TRACE_BUNDLE_FAIL_USB_INVALID      (1u << 1)
#define RPM_TRACE_BUNDLE_FAIL_USB_CALLBACK     (1u << 2)
#define RPM_TRACE_BUNDLE_FAIL_EBS_MISSING      (1u << 3)
#define RPM_TRACE_BUNDLE_FAIL_EBS_INVALID      (1u << 4)
#define RPM_TRACE_BUNDLE_FAIL_EBS_ORDER        (1u << 5)
#define RPM_TRACE_BUNDLE_FAIL_EVENT_TRUNCATED  (1u << 6)
#define RPM_TRACE_BUNDLE_FAIL_RAD_MISSING      (1u << 7)
#define RPM_TRACE_BUNDLE_FAIL_RAD_INVALID      (1u << 8)
#define RPM_TRACE_BUNDLE_FAIL_NONCE_MISMATCH   (1u << 9)
#define RPM_TRACE_BUNDLE_FAIL_BOOT_ID_MISSING  (1u << 10)
#define RPM_TRACE_BUNDLE_FAIL_OFFER           (1u << 11)
#define RPM_TRACE_BUNDLE_FAIL_EBS_COVERAGE    (1u << 12)

#define RPM_TRACE_PART_NOT_SELECTED           0u
#define RPM_TRACE_PART_MISSING                1u
#define RPM_TRACE_PART_INVALID                2u
#define RPM_TRACE_PART_VALID                  3u

#define RPM_TRACE_EBS_ORDER_UNKNOWN           0u
#define RPM_TRACE_EBS_ORDER_NPA_FIRST         1u
#define RPM_TRACE_EBS_ORDER_GLINK_FIRST       2u

#define RPM_TRACE_EBS_FLAG_HEADER_VALID        (1u << 0)
#define RPM_TRACE_EBS_FLAG_ASSESS_VALID        (1u << 1)
#define RPM_TRACE_EBS_FLAG_SEALED              (1u << 2)
#define RPM_TRACE_EBS_FLAG_CRC_VALID           (1u << 3)
#define RPM_TRACE_EBS_FLAG_IMAGE_IDENTITY      (1u << 4)
#define RPM_TRACE_EBS_FLAG_CAPTURE_COMPLETE    (1u << 5)
#define RPM_TRACE_EBS_FLAG_ORDER_VALID         (1u << 6)
#define RPM_TRACE_EBS_FLAG_ALLOC_VERIFIED      (1u << 7)
#define RPM_TRACE_EBS_FLAG_GLINK_HANDOFF       (1u << 8)
#define RPM_TRACE_EBS_FLAG_GLINK_HANDOFF_VALID (1u << 9)

#define RPM_TRACE_EBS_NPA_PRE_VALID            (1u << 0)
#define RPM_TRACE_EBS_NPA_POST_VALID           (1u << 1)
#define RPM_TRACE_EBS_NPA_CONTEXT_STABLE       (1u << 2)
#define RPM_TRACE_EBS_NPA_ALLOC_VERIFIED       (1u << 3)
#define RPM_TRACE_EBS_NPA_QUEUES_EMPTY         (1u << 4)
#define RPM_TRACE_EBS_NPA_UNFINISHED           (1u << 5)
#define RPM_TRACE_EBS_NPA_COMPLETED_UNRETIRED  (1u << 6)
#define RPM_TRACE_EBS_NPA_WAITER_ACTIVE        (1u << 7)
#define RPM_TRACE_EBS_NPA_COUNTS_COMPARABLE    (1u << 8)

#define RPM_TRACE_AP_POSTEBS                   1u
#define RPM_TRACE_AP_FIRST                     2u
#define RPM_TRACE_AP_PRELOCAL                  3u

#define RPM_TRACE_AP_STATUS_NOT_OBSERVED       0u
#define RPM_TRACE_AP_STATUS_VALID              1u
#define RPM_TRACE_AP_STATUS_INVALID            2u
#define RPM_TRACE_AP_STATUS_GATE_SKIPPED       3u
#define RPM_TRACE_AP_STATUS_ACCESS_BUSY        4u

#define RPM_TRACE_AP_FLAG_VALID                 (1u << 0)
#define RPM_TRACE_AP_FLAG_TX_VALID              (1u << 1)
#define RPM_TRACE_AP_FLAG_RX_VALID              (1u << 2)
#define RPM_TRACE_AP_FLAG_TX_STABLE             (1u << 3)
#define RPM_TRACE_AP_FLAG_RX_STABLE             (1u << 4)

typedef struct {
  uint32_t Magic;
  uint16_t Version;
  uint16_t HeaderSize;
  uint32_t TotalSize;
  uint32_t Flags;
  uint32_t FailureMask;
  uint32_t BootId;
  uint32_t UsbStatus;
  uint32_t EbsStatus;
  uint32_t RadarStatus;
  uint32_t Reserved0;
  uint64_t BootNonce;
  uint64_t SampleTimer;
  uint64_t Reserved1;
} RPM_TRACE_BUNDLE_HEADER;

typedef struct {
  uint32_t Status;
  uint32_t Flags;
  uint32_t Failure;
  uint32_t FinalFailure;
  uint32_t Stage;
  uint32_t State;
  uint32_t CallbackMask;
  uint32_t EventCount;
  uint32_t EventStored;
  uint32_t AttemptsUsed;
  uint32_t SuccessAttempt;
  uint32_t Order;
  uint32_t CountBefore[4];
  uint32_t CountAfter[4];
  uint32_t WaiterBefore;
  uint32_t WaiterAfter;
  uint32_t MessageIdBefore;
  uint32_t MessageIdAfter;
  uint32_t ContextStable;
  uint32_t NpaFlags;
  uint32_t Blockers;
  uint32_t Reserved;
  uint64_t BootNonce;
} RPM_TRACE_EBS_SUMMARY;

typedef struct {
  uint32_t Sequence;
  uint32_t Attempt;
  uint32_t Stage;
  uint32_t Flags;
  uint32_t FailureReason;
  uint32_t WaiterFirst;
  uint32_t MessageIdFirst;
  uint32_t AllocationGeneration;
  uint64_t Tick;
  uint64_t CallbackAddress;
} RPM_TRACE_EBS_EVENT;

typedef struct {
  uint32_t Phase;
  uint32_t Status;
  uint32_t Gate;
  uint32_t ChangeClass;
  uint32_t DeltaMask;
  uint32_t LocalOps;
  uint32_t LocalOpsDelta;
  uint32_t Reads;
  uint32_t TxOffset;
  uint32_t TxBytes;
  uint32_t RxOffset;
  uint32_t RxBytes;
  uint32_t TxRead;
  uint32_t TxWrite;
  uint32_t RxRead;
  uint32_t RxWrite;
  uint32_t TxRead2;
  uint32_t TxWrite2;
  uint32_t RxRead2;
  uint32_t RxWrite2;
  uint32_t ValidityFlags;
  uint32_t TocRc;
  uint64_t Nonce;
} RPM_TRACE_AP_SAMPLE;

/* R2.100 independent, versioned compact ordering summary. It occupies the
   trailer's formerly reserved 60 bytes, so the 1560-byte type-5 envelope and
   every existing field offset remain unchanged. Sequence words use the same
   nested high-bit convention as RPM_EBS_ORDER_DIAGNOSTICS. */
typedef struct {
  uint32_t Magic;
  uint32_t Version;
  uint32_t Flags;
  uint32_t Attempt;
  uint32_t NextSequence;
  uint32_t AttemptMask;
  uint32_t CompleteMask;
  uint32_t ObservedMask;
  uint32_t Sequence[RPM_TRACE_ORDER_KIND_COUNT];
} RPM_TRACE_ORDER_DIAGNOSTICS;

typedef struct {
  RPM_TRACE_ORDER_DIAGNOSTICS Order;
  uint32_t Crc32;
} RPM_TRACE_BUNDLE_TRAILER;

typedef struct {
  RPM_TRACE_BUNDLE_HEADER  Header;
  RPM_USB_DIAG_RECORD      Usb;
  RPM_TRACE_EBS_SUMMARY    Ebs;
  RPM_TRACE_EBS_EVENT      Events[RPM_TRACE_BUNDLE_MAX_EVENTS];
  RPM_TRACE_AP_SAMPLE      Ap[RPM_TRACE_BUNDLE_AP_COUNT];
  RPM_TRACE_BUNDLE_TRAILER Trailer;
} RPM_TRACE_BUNDLE;


#define RPM_TRACE_BUNDLE_CHECK_OK                0u
#define RPM_TRACE_BUNDLE_CHECK_BOUNDS            1u
#define RPM_TRACE_BUNDLE_CHECK_MAGIC             2u
#define RPM_TRACE_BUNDLE_CHECK_VERSION_SIZE      3u
#define RPM_TRACE_BUNDLE_CHECK_TOTAL_SIZE        4u
#define RPM_TRACE_BUNDLE_CHECK_CRC               5u
#define RPM_TRACE_BUNDLE_CHECK_EVENT_COUNT       6u
#define RPM_TRACE_BUNDLE_CHECK_TRUNCATION_FLAG   7u
#define RPM_TRACE_BUNDLE_CHECK_COMPLETE_FLAGS    8u

static inline uint32_t RpmTraceBundleCrc32(const uint8_t *data, uint32_t length);
static inline uint32_t RpmTraceBundleValidationCode(const uint8_t *Data,
                                                    uint32_t Length);

/* Structural validation shared by the UXNL producer and host tests.  The
 * detailed code is retained by the transport so rejects can be diagnosed
 * without changing the immutable diagnostic envelope. */
static inline int RpmTraceBundleBasicValid(const uint8_t *Data, uint32_t Length)
{
  return RpmTraceBundleValidationCode(Data, Length) ==
         RPM_TRACE_BUNDLE_CHECK_OK ? 1 : 0;
}

static inline uint32_t RpmTraceBundleCrc32(const uint8_t *data, uint32_t length)
{
  uint32_t crc = 0xffffffffu;
  uint32_t i, bit;
  for (i = 0u; i < length; ++i) {
    crc ^= data[i];
    for (bit = 0u; bit < 8u; ++bit) {
      crc = (crc >> 1u) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
  }
  return crc ^ 0xffffffffu;
}

static inline uint32_t RpmTraceBundleValidationCode(const uint8_t *Data,
                                                    uint32_t Length)
{
  RPM_TRACE_BUNDLE Bundle;
  const uint32_t Need =
      RPM_TRACE_BUNDLE_FLAG_USB_VALID |
      RPM_TRACE_BUNDLE_FLAG_USB_CALLBACK |
      RPM_TRACE_BUNDLE_FLAG_EBS_VALID |
      RPM_TRACE_BUNDLE_FLAG_EBS_ORDER |
      RPM_TRACE_BUNDLE_FLAG_RAD_POSTEBS |
      RPM_TRACE_BUNDLE_FLAG_RAD_FIRST |
      RPM_TRACE_BUNDLE_FLAG_RAD_PRELOCAL |
      RPM_TRACE_BUNDLE_FLAG_NONCE_MATCH;
  if ((Data == NULL) || (Length != RPM_TRACE_BUNDLE_SIZE))
    return RPM_TRACE_BUNDLE_CHECK_BOUNDS;
  memcpy(&Bundle, Data, sizeof(Bundle));
  if (Bundle.Header.Magic != RPM_TRACE_BUNDLE_MAGIC)
    return RPM_TRACE_BUNDLE_CHECK_MAGIC;
  if ((Bundle.Header.Version != RPM_TRACE_BUNDLE_VERSION) ||
      (Bundle.Header.HeaderSize != RPM_TRACE_BUNDLE_HEADER_SIZE))
    return RPM_TRACE_BUNDLE_CHECK_VERSION_SIZE;
  if (Bundle.Header.TotalSize != RPM_TRACE_BUNDLE_SIZE)
    return RPM_TRACE_BUNDLE_CHECK_TOTAL_SIZE;
  if (Bundle.Trailer.Crc32 !=
      RpmTraceBundleCrc32(Data, RPM_TRACE_BUNDLE_CRC_OFFSET))
    return RPM_TRACE_BUNDLE_CHECK_CRC;
  if ((Bundle.Ebs.EventStored > RPM_TRACE_BUNDLE_MAX_EVENTS) ||
      (Bundle.Ebs.EventStored !=
       (Bundle.Ebs.EventCount > RPM_TRACE_BUNDLE_MAX_EVENTS
        ? RPM_TRACE_BUNDLE_MAX_EVENTS : Bundle.Ebs.EventCount)))
    return RPM_TRACE_BUNDLE_CHECK_EVENT_COUNT;
  if ((Bundle.Ebs.EventCount > RPM_TRACE_BUNDLE_MAX_EVENTS) &&
      ((Bundle.Header.FailureMask & RPM_TRACE_BUNDLE_FAIL_EVENT_TRUNCATED) == 0u))
    return RPM_TRACE_BUNDLE_CHECK_TRUNCATION_FLAG;
  if ((Bundle.Header.Flags & RPM_TRACE_BUNDLE_FLAG_DIAG_COMPLETE) != 0u) {
    if ((Bundle.Header.FailureMask != 0u) ||
        ((Bundle.Header.Flags & Need) != Need) ||
        (Bundle.Header.BootNonce == 0u) ||
        (Bundle.Header.BootId == 0u))
      return RPM_TRACE_BUNDLE_CHECK_COMPLETE_FLAGS;
  }
  return RPM_TRACE_BUNDLE_CHECK_OK;
}
#if defined(__cplusplus)
static_assert(sizeof(RPM_TRACE_BUNDLE_HEADER) == RPM_TRACE_BUNDLE_HEADER_SIZE,
              "R2.97 bundle header size");
static_assert(sizeof(RPM_TRACE_EBS_SUMMARY) == 120u,
              "R2.97 EBS summary size");
static_assert(sizeof(RPM_TRACE_EBS_EVENT) == 48u,
              "R2.97 EBS event size");
static_assert(sizeof(RPM_TRACE_AP_SAMPLE) == 96u,
              "R2.97 AP sample size");
static_assert(sizeof(RPM_TRACE_ORDER_DIAGNOSTICS) == 60u,
              "R2.100 trace order diagnostic size");
static_assert(sizeof(RPM_TRACE_BUNDLE_TRAILER) == 64u,
              "R2.97 bundle trailer size");
static_assert(sizeof(RPM_TRACE_BUNDLE) == RPM_TRACE_BUNDLE_SIZE,
              "R2.97 bundle size");
static_assert(offsetof(RPM_TRACE_BUNDLE, Usb) == 64u,
              "R2.97 USB offset");
static_assert(offsetof(RPM_TRACE_BUNDLE, Ebs) == 704u,
              "R2.97 EBS offset");
static_assert(offsetof(RPM_TRACE_BUNDLE, Events) == 824u,
              "R2.97 events offset");
static_assert(offsetof(RPM_TRACE_BUNDLE, Ap) == 1208u,
              "R2.97 AP offset");
static_assert(offsetof(RPM_TRACE_BUNDLE, Trailer) == 1496u,
              "R2.97 trailer offset");
static_assert(offsetof(RPM_TRACE_BUNDLE_TRAILER, Crc32) == 60u,
              "R2.97 CRC offset");
#endif
