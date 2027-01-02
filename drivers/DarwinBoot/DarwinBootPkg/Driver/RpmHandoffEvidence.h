/** @file
  R2.118 independent local handoff-boundary diagnostic record.

  This 256-byte record is not the 40-byte RPMTransportCold handoff, not the
  64-byte USB FirmwareStop record, and not a ninth REBS event. It carries only
  same-boot protocol-instance evidence, a normalized GlinkDxe image pin and
  boundary validity/error metadata. Raw pointers are hashed internally and
  never stored. The record is diagnostic-only and grants no RPM authority.
**/
#ifndef DARWINBOOT_RPM_HANDOFF_EVIDENCE_H_
#define DARWINBOOT_RPM_HANDOFF_EVIDENCE_H_

#include "RpmEbsCapture.h"
#include "RpmSha256.h"

#define RPM_HANDOFF_EVIDENCE_PROPERTY       "unixnu,rpm-handoff-evidence-v1"
#define RPM_HANDOFF_EVIDENCE_MAGIC          0x31454852u /* "RHE1" LE */
#define RPM_HANDOFF_EVIDENCE_VERSION        1u
#define RPM_HANDOFF_EVIDENCE_SIZE           256u
#define RPM_HANDOFF_EVIDENCE_HEADER_SIZE    64u
#define RPM_HANDOFF_EVIDENCE_CRC_OFFSET     (RPM_HANDOFF_EVIDENCE_SIZE - 4u)

#define RPM_HANDOFF_EVIDENCE_STAGE_NONE             0u
#define RPM_HANDOFF_EVIDENCE_STAGE_PRE_EBS          1u
#define RPM_HANDOFF_EVIDENCE_STAGE_POST_EBS_SUCCESS 2u
#define RPM_HANDOFF_EVIDENCE_STAGE_FAILED           3u

/* Flags describe which non-address observations were actually made. */
#define RPM_HANDOFF_EV_FLAG_PRE_EBS_READY             (1u << 0)
#define RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES          (1u << 1)
#define RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE          (1u << 2)
#define RPM_HANDOFF_EV_FLAG_MULTI_HANDLE_SAME_IFACE   (1u << 3)
#define RPM_HANDOFF_EV_FLAG_LOADED_IMAGE_VALID        (1u << 4)
#define RPM_HANDOFF_EV_FLAG_IMAGE_PIN_VALID           (1u << 5)
#define RPM_HANDOFF_EV_FLAG_INSTANCE_DIGEST_VALID     (1u << 6)
#define RPM_HANDOFF_EV_FLAG_INTERFACE_DIGEST_VALID    (1u << 7)
#define RPM_HANDOFF_EV_FLAG_MEMORY_MAP_VALID          (1u << 8)
#define RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN          (1u << 9)
#define RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS (1u << 10)
#define RPM_HANDOFF_EV_FLAG_TOC_UNAVAILABLE           (1u << 11)
#define RPM_HANDOFF_EV_FLAG_LOCAL_QUEUE_UNOBSERVED    (1u << 12)

/* Explicitly unavailable evidence; no zero value may be interpreted as proof. */
#define RPM_HANDOFF_UNKNOWN_PRODUCER_STOP             (1u << 0)
#define RPM_HANDOFF_UNKNOWN_LOCAL_FENCE               (1u << 1)
#define RPM_HANDOFF_UNKNOWN_UNIQUE_WRITER             (1u << 2)
#define RPM_HANDOFF_UNKNOWN_RX_PREFIX                 (1u << 3)
#define RPM_HANDOFF_UNKNOWN_NEXT_MESSAGE_ID           (1u << 4)
#define RPM_HANDOFF_UNKNOWN_FULL_TOC_DIGEST           (1u << 5)
#define RPM_HANDOFF_UNKNOWN_LOCAL_QUEUE               (1u << 6)
#define RPM_HANDOFF_UNKNOWN_ALL                       (0x7fu)

#define RPM_HANDOFF_EV_FAIL_NONE                      0u
#define RPM_HANDOFF_EV_FAIL_NOT_RUN                   1u
#define RPM_HANDOFF_EV_FAIL_GATE_DISABLED             2u
#define RPM_HANDOFF_EV_FAIL_SLOT_MISSING              3u
#define RPM_HANDOFF_EV_FAIL_SLOT_INVALID              4u
#define RPM_HANDOFF_EV_FAIL_PROTOCOL_NOT_FOUND        5u
#define RPM_HANDOFF_EV_FAIL_PROTOCOL_INVALID          6u
#define RPM_HANDOFF_EV_FAIL_HANDLE_ENUMERATION        7u
#define RPM_HANDOFF_EV_FAIL_HANDLE_LIMIT              8u
#define RPM_HANDOFF_EV_FAIL_HANDLE_PROTOCOL           9u
#define RPM_HANDOFF_EV_FAIL_NO_HANDLES                10u
#define RPM_HANDOFF_EV_FAIL_MULTIPLE_INTERFACES       11u
#define RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_NOT_FOUND    12u
#define RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_AMBIGUOUS    13u
#define RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID      14u
#define RPM_HANDOFF_EV_FAIL_MAP_RANGE_INVALID         15u
#define RPM_HANDOFF_EV_FAIL_IMAGE_PIN_MISMATCH        16u
#define RPM_HANDOFF_EV_FAIL_DESTINATION_INVALID       17u
#define RPM_HANDOFF_EV_FAIL_NONCE_MISSING             18u
#define RPM_HANDOFF_EV_FAIL_EBS_RETURN_FAILED         19u
#define RPM_HANDOFF_EV_FAIL_CRC_BAD                   20u

#define RPM_HANDOFF_EV_SOURCE_PRE_EBS_BOOT_SERVICES   (1u << 0)
#define RPM_HANDOFF_EV_SOURCE_POST_EBS_LOCAL          (1u << 1)
#define RPM_HANDOFF_EV_SOURCE_MEMORY_MAP              (1u << 2)
#define RPM_HANDOFF_EV_SOURCE_LOADED_IMAGE            (1u << 3)
#define RPM_HANDOFF_EV_SOURCE_REBS_NONCE              (1u << 4)

#define RPM_HANDOFF_EV_PRE_EBS_MARKER                 0x31524550u /* "PER1" */
#define RPM_HANDOFF_EV_POST_EBS_MARKER                0x31534550u /* "PES1" */
#define RPM_HANDOFF_EV_GLINK_INTERFACE_RVA            0x00009090u
#define RPM_HANDOFF_EV_GLINK_IMAGE_SIZE               0x0000c000u

/* Final 256-byte wire offsets. */
#define RPM_HANDOFF_EV_OFF_MAGIC                      0x00u
#define RPM_HANDOFF_EV_OFF_VERSION                    0x04u
#define RPM_HANDOFF_EV_OFF_HEADER_SIZE                0x06u
#define RPM_HANDOFF_EV_OFF_TOTAL_SIZE                 0x08u
#define RPM_HANDOFF_EV_OFF_FLAGS                      0x0cu
#define RPM_HANDOFF_EV_OFF_FAILURE                    0x10u
#define RPM_HANDOFF_EV_OFF_STAGE                      0x14u
#define RPM_HANDOFF_EV_OFF_BOOT_NONCE                 0x18u
#define RPM_HANDOFF_EV_OFF_ATTEMPT                    0x20u
#define RPM_HANDOFF_EV_OFF_PROTOCOL_HANDLE_COUNT      0x24u
#define RPM_HANDOFF_EV_OFF_UNIQUE_INTERFACE_COUNT     0x28u
#define RPM_HANDOFF_EV_OFF_GLINK_IMAGE_SIZE           0x2cu
#define RPM_HANDOFF_EV_OFF_PRE_EBS_TICK               0x30u
#define RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STATE        0x38u
#define RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STAGE        0x3cu
#define RPM_HANDOFF_EV_OFF_IMAGE_PIN_SHA256           0x40u
#define RPM_HANDOFF_EV_OFF_INSTANCE_SHA256            0x60u
#define RPM_HANDOFF_EV_OFF_INTERFACE_SHA256           0x80u
#define RPM_HANDOFF_EV_OFF_TOC_SHA256                 0xa0u
#define RPM_HANDOFF_EV_OFF_TOC_STATUS                 0xc0u
#define RPM_HANDOFF_EV_OFF_TOC_READ_COUNT             0xc4u
#define RPM_HANDOFF_EV_OFF_LOCAL_QUEUE_STATUS         0xc8u
#define RPM_HANDOFF_EV_OFF_ENUMERATION_FLAGS          0xccu
#define RPM_HANDOFF_EV_OFF_PRE_EBS_MARKER             0xd0u
#define RPM_HANDOFF_EV_OFF_POST_EBS_MARKER            0xd4u
#define RPM_HANDOFF_EV_OFF_EBS_RETURN_STATUS          0xd8u
#define RPM_HANDOFF_EV_OFF_EBS_ATTEMPTS_USED          0xdcu
#define RPM_HANDOFF_EV_OFF_POST_EBS_SAMPLED           0xe0u
#define RPM_HANDOFF_EV_OFF_SOURCE_MASK                0xe4u
#define RPM_HANDOFF_EV_OFF_UNKNOWN_MASK               0xe8u
#define RPM_HANDOFF_EV_OFF_RESERVED0                  0xecu
#define RPM_HANDOFF_EV_OFF_RESERVED1                  0xf0u
#define RPM_HANDOFF_EV_OFF_RESERVED2                  0xf4u
#define RPM_HANDOFF_EV_OFF_RESERVED3                  0xf8u
#define RPM_HANDOFF_EV_OFF_CRC32                      0xfcu

/* Expected digest over the fixed normalized interface table below. */
#define RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256 \
  { 0x87,0xb3,0x6d,0xb9,0x21,0x30,0x20,0x36,0x49,0x95,0x14,0x97,0x83,0x4f,0x0e,0x19, \
    0xa7,0xd4,0x2f,0x1b,0xc4,0x11,0x13,0x7b,0xa4,0x03,0x2e,0x7f,0x28,0x8f,0xf3,0xef }

typedef struct {
  RPM_EBS_U32 Magic;
  RPM_EBS_U16 Version;
  RPM_EBS_U16 HeaderSize;
  RPM_EBS_U32 TotalSize;
  RPM_EBS_U32 Flags;
  RPM_EBS_U32 Failure;
  RPM_EBS_U32 Stage;
  RPM_EBS_U64 BootNonce;
  RPM_EBS_U32 Attempt;
  RPM_EBS_U32 ProtocolHandleCount;
  RPM_EBS_U32 UniqueInterfaceCount;
  RPM_EBS_U32 GlinkImageSize;
  RPM_EBS_U64 PreEbsTick;
  RPM_EBS_U32 RpmEbsProtocolState;
  RPM_EBS_U32 RpmEbsProtocolStage;
  RPM_EBS_U8  ImagePinSha256[32];
  RPM_EBS_U8  InstanceSha256[32];
  RPM_EBS_U8  InterfaceSha256[32];
  RPM_EBS_U8  TocSha256[32];
  RPM_EBS_U32 TocStatus;
  RPM_EBS_U32 TocReadCount;
  RPM_EBS_U32 LocalQueueStatus;
  RPM_EBS_U32 EnumerationFlags;
  RPM_EBS_U32 PreEbsMarker;
  RPM_EBS_U32 PostEbsMarker;
  RPM_EBS_U32 EbsReturnStatus;
  RPM_EBS_U32 EbsAttemptsUsed;
  RPM_EBS_U32 PostEbsSampled;
  RPM_EBS_U32 SourceMask;
  RPM_EBS_U32 UnknownMask;
  RPM_EBS_U32 StoredCrc32;
  RPM_EBS_U32 ActualCrc32;
} RPM_HANDOFF_EVIDENCE_VIEW;

static inline void
RpmHandoffEvidenceStore16 (
  RPM_EBS_U8  *Data,
  RPM_EBS_U16  Value
  )
{
  Data[0] = (RPM_EBS_U8)Value;
  Data[1] = (RPM_EBS_U8)(Value >> 8);
}

static inline void
RpmHandoffEvidenceStore32 (
  RPM_EBS_U8  *Data,
  RPM_EBS_U32  Value
  )
{
  Data[0] = (RPM_EBS_U8)Value;
  Data[1] = (RPM_EBS_U8)(Value >> 8);
  Data[2] = (RPM_EBS_U8)(Value >> 16);
  Data[3] = (RPM_EBS_U8)(Value >> 24);
}

static inline void
RpmHandoffEvidenceStore64 (
  RPM_EBS_U8  *Data,
  RPM_EBS_U64  Value
  )
{
  RpmHandoffEvidenceStore32 (Data, (RPM_EBS_U32)Value);
  RpmHandoffEvidenceStore32 (Data + 4, (RPM_EBS_U32)(Value >> 32));
}

static inline RPM_EBS_U16
RpmHandoffEvidenceLoad16 (
  const RPM_EBS_U8  *Data
  )
{
  return (RPM_EBS_U16)Data[0] | ((RPM_EBS_U16)Data[1] << 8);
}

static inline RPM_EBS_U32
RpmHandoffEvidenceLoad32 (
  const RPM_EBS_U8  *Data
  )
{
  return (RPM_EBS_U32)Data[0] |
         ((RPM_EBS_U32)Data[1] << 8) |
         ((RPM_EBS_U32)Data[2] << 16) |
         ((RPM_EBS_U32)Data[3] << 24);
}

static inline RPM_EBS_U64
RpmHandoffEvidenceLoad64 (
  const RPM_EBS_U8  *Data
  )
{
  return (RPM_EBS_U64)RpmHandoffEvidenceLoad32 (Data) |
         ((RPM_EBS_U64)RpmHandoffEvidenceLoad32 (Data + 4) << 32);
}

static inline void
RpmHandoffEvidenceInit (
  RPM_EBS_U8   *Record,
  RPM_EBS_U64   BootNonce,
  RPM_EBS_U64   PreEbsTick,
  RPM_EBS_U32   RpmEbsProtocolState,
  RPM_EBS_U32   RpmEbsProtocolStage
  )
{
  RPM_EBS_U32  Index;
  if (Record == (RPM_EBS_U8 *)0) { return; }
  for (Index = 0u; Index < RPM_HANDOFF_EVIDENCE_SIZE; Index++) {
    Record[Index] = 0u;
  }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_MAGIC,
                             RPM_HANDOFF_EVIDENCE_MAGIC);
  RpmHandoffEvidenceStore16 (Record + RPM_HANDOFF_EV_OFF_VERSION,
                             RPM_HANDOFF_EVIDENCE_VERSION);
  RpmHandoffEvidenceStore16 (Record + RPM_HANDOFF_EV_OFF_HEADER_SIZE,
                             RPM_HANDOFF_EVIDENCE_HEADER_SIZE);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_TOTAL_SIZE,
                             RPM_HANDOFF_EVIDENCE_SIZE);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_STAGE,
                             RPM_HANDOFF_EVIDENCE_STAGE_NONE);
  RpmHandoffEvidenceStore64 (Record + RPM_HANDOFF_EV_OFF_BOOT_NONCE,
                             BootNonce);
  RpmHandoffEvidenceStore64 (Record + RPM_HANDOFF_EV_OFF_PRE_EBS_TICK,
                             PreEbsTick);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STATE,
                             RpmEbsProtocolState);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STAGE,
                             RpmEbsProtocolStage);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_UNKNOWN_MASK,
                             RPM_HANDOFF_UNKNOWN_ALL);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK,
                             0u);
}

static inline void
RpmHandoffEvidenceSetFailure (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Failure
  )
{
  RPM_EBS_U32  Current;
  if ((Record == (RPM_EBS_U8 *)0) || (Failure == RPM_HANDOFF_EV_FAIL_NONE)) {
    return;
  }
  Current = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FAILURE);
  if (Current == RPM_HANDOFF_EV_FAIL_NONE) {
    RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FAILURE, Failure);
  }
}

static inline void
RpmHandoffEvidenceAddSource (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   SourceMask
  )
{
  if (Record == (RPM_EBS_U8 *)0) { return; }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK,
                             RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK) |
                             SourceMask);
}

static inline void
RpmHandoffEvidenceSetEnumeration (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   HandleCount,
  RPM_EBS_U32   UniqueInterfaceCount,
  RPM_EBS_U32   Flags
  )
{
  RPM_EBS_U32  Current;
  if (Record == (RPM_EBS_U8 *)0) { return; }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_PROTOCOL_HANDLE_COUNT,
                             HandleCount);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_UNIQUE_INTERFACE_COUNT,
                             UniqueInterfaceCount);
  Current = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FLAGS);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FLAGS, Current | Flags);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_ENUMERATION_FLAGS, Flags);
}

static inline void
RpmHandoffEvidenceSetGlinkIdentity (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   ImageSize,
  const RPM_EBS_U8  *ImagePin,
  const RPM_EBS_U8  *Instance,
  const RPM_EBS_U8  *Interface
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Flags;
  if ((Record == (RPM_EBS_U8 *)0) || (ImagePin == (const RPM_EBS_U8 *)0) ||
      (Instance == (const RPM_EBS_U8 *)0) || (Interface == (const RPM_EBS_U8 *)0)) {
    return;
  }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_GLINK_IMAGE_SIZE,
                             ImageSize);
  for (Index = 0u; Index < 32u; Index++) {
    Record[RPM_HANDOFF_EV_OFF_IMAGE_PIN_SHA256 + Index] = ImagePin[Index];
    Record[RPM_HANDOFF_EV_OFF_INSTANCE_SHA256 + Index] = Instance[Index];
    Record[RPM_HANDOFF_EV_OFF_INTERFACE_SHA256 + Index] = Interface[Index];
  }
  Flags = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FLAGS);
  Flags |= RPM_HANDOFF_EV_FLAG_LOADED_IMAGE_VALID |
           RPM_HANDOFF_EV_FLAG_IMAGE_PIN_VALID |
           RPM_HANDOFF_EV_FLAG_INSTANCE_DIGEST_VALID |
           RPM_HANDOFF_EV_FLAG_INTERFACE_DIGEST_VALID |
           RPM_HANDOFF_EV_FLAG_MEMORY_MAP_VALID;
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FLAGS, Flags);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK,
                             RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK) |
                             RPM_HANDOFF_EV_SOURCE_MEMORY_MAP |
                             RPM_HANDOFF_EV_SOURCE_LOADED_IMAGE);
}

static inline void
RpmHandoffEvidenceFinalizePreEbs (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   FlagsToAdd
  )
{
  RPM_EBS_U32  Flags;
  if (Record == (RPM_EBS_U8 *)0) { return; }
  Flags = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FLAGS) | FlagsToAdd;
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FLAGS, Flags);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_PRE_EBS_MARKER,
                             RPM_HANDOFF_EV_PRE_EBS_MARKER);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_STAGE,
                             RPM_HANDOFF_EVIDENCE_STAGE_PRE_EBS);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_TOC_STATUS, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_TOC_READ_COUNT, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_LOCAL_QUEUE_STATUS, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_UNKNOWN_MASK,
                             RPM_HANDOFF_UNKNOWN_ALL);
}

static inline void
RpmHandoffEvidenceBeginAttempt (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt
  )
{
  RPM_EBS_U32  Flags;
  if (Record == (RPM_EBS_U8 *)0) { return; }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_ATTEMPT, Attempt);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_POST_EBS_MARKER, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_EBS_RETURN_STATUS, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_EBS_ATTEMPTS_USED, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_POST_EBS_SAMPLED, 0u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_CRC32, 0u);
  Flags = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FLAGS) &
          ~(RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN |
            RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FLAGS, Flags);
}

static inline void
RpmHandoffEvidenceFinalizePostEbs (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   EfiStatus
  )
{
  RPM_EBS_U32  Flags;
  if (Record == (RPM_EBS_U8 *)0) { return; }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_ATTEMPT, Attempt);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_EBS_ATTEMPTS_USED, Attempt);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_EBS_RETURN_STATUS, EfiStatus);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_POST_EBS_SAMPLED, 1u);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_POST_EBS_MARKER,
                             RPM_HANDOFF_EV_POST_EBS_MARKER);
  Flags = RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_FLAGS) |
          RPM_HANDOFF_EV_FLAG_POST_EBS_WRITTEN;
  Flags &= ~RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS;
  if (EfiStatus == 0u) {
    Flags |= RPM_HANDOFF_EV_FLAG_EBS_CALL_RETURNED_SUCCESS;
    RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_STAGE,
                               RPM_HANDOFF_EVIDENCE_STAGE_POST_EBS_SUCCESS);
  } else {
    RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_STAGE,
                               RPM_HANDOFF_EVIDENCE_STAGE_FAILED);
    RpmHandoffEvidenceSetFailure (Record, RPM_HANDOFF_EV_FAIL_EBS_RETURN_FAILED);
  }
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_FLAGS, Flags);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK,
                             RpmHandoffEvidenceLoad32 (Record + RPM_HANDOFF_EV_OFF_SOURCE_MASK) |
                             RPM_HANDOFF_EV_SOURCE_POST_EBS_LOCAL);
  RpmHandoffEvidenceStore32 (Record + RPM_HANDOFF_EV_OFF_CRC32,
                             RpmEbsCrc32 (Record, RPM_HANDOFF_EVIDENCE_CRC_OFFSET));
}

static inline void
RpmHandoffEvidenceCopy (
  RPM_EBS_U8        *Destination,
  const RPM_EBS_U8  *Source
  )
{
  RPM_EBS_U32  Index;
  if ((Destination == (RPM_EBS_U8 *)0) || (Source == (const RPM_EBS_U8 *)0)) {
    return;
  }
  for (Index = 0u; Index < RPM_HANDOFF_EVIDENCE_SIZE; Index++) {
    Destination[Index] = Source[Index];
  }
}

static inline int
RpmHandoffEvidenceParse (
  const RPM_EBS_U8       *Raw,
  RPM_EBS_U32             Size,
  RPM_HANDOFF_EVIDENCE_VIEW  *View
  )
{
  RPM_EBS_U32  Index;
  if ((Raw == (const RPM_EBS_U8 *)0) || (View == (RPM_HANDOFF_EVIDENCE_VIEW *)0)) {
    return 0;
  }
  for (Index = 0u; Index < (RPM_EBS_U32)sizeof (*View); Index++) {
    ((RPM_EBS_U8 *)View)[Index] = 0u;
  }
  View->Magic = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_MAGIC);
  View->Version = RpmHandoffEvidenceLoad16 (Raw + RPM_HANDOFF_EV_OFF_VERSION);
  View->HeaderSize = RpmHandoffEvidenceLoad16 (Raw + RPM_HANDOFF_EV_OFF_HEADER_SIZE);
  View->TotalSize = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_TOTAL_SIZE);
  View->Flags = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_FLAGS);
  View->Failure = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_FAILURE);
  View->Stage = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_STAGE);
  View->BootNonce = RpmHandoffEvidenceLoad64 (Raw + RPM_HANDOFF_EV_OFF_BOOT_NONCE);
  View->Attempt = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_ATTEMPT);
  View->ProtocolHandleCount = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_PROTOCOL_HANDLE_COUNT);
  View->UniqueInterfaceCount = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_UNIQUE_INTERFACE_COUNT);
  View->GlinkImageSize = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_GLINK_IMAGE_SIZE);
  View->PreEbsTick = RpmHandoffEvidenceLoad64 (Raw + RPM_HANDOFF_EV_OFF_PRE_EBS_TICK);
  View->RpmEbsProtocolState = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STATE);
  View->RpmEbsProtocolStage = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_REBS_PROTOCOL_STAGE);
  for (Index = 0u; Index < 32u; Index++) {
    View->ImagePinSha256[Index] = Raw[RPM_HANDOFF_EV_OFF_IMAGE_PIN_SHA256 + Index];
    View->InstanceSha256[Index] = Raw[RPM_HANDOFF_EV_OFF_INSTANCE_SHA256 + Index];
    View->InterfaceSha256[Index] = Raw[RPM_HANDOFF_EV_OFF_INTERFACE_SHA256 + Index];
    View->TocSha256[Index] = Raw[RPM_HANDOFF_EV_OFF_TOC_SHA256 + Index];
  }
  View->TocStatus = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_TOC_STATUS);
  View->TocReadCount = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_TOC_READ_COUNT);
  View->LocalQueueStatus = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_LOCAL_QUEUE_STATUS);
  View->EnumerationFlags = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_ENUMERATION_FLAGS);
  View->PreEbsMarker = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_PRE_EBS_MARKER);
  View->PostEbsMarker = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_POST_EBS_MARKER);
  View->EbsReturnStatus = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_EBS_RETURN_STATUS);
  View->EbsAttemptsUsed = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_EBS_ATTEMPTS_USED);
  View->PostEbsSampled = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_POST_EBS_SAMPLED);
  View->SourceMask = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_SOURCE_MASK);
  View->UnknownMask = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_UNKNOWN_MASK);
  View->StoredCrc32 = RpmHandoffEvidenceLoad32 (Raw + RPM_HANDOFF_EV_OFF_CRC32);
  View->ActualCrc32 = RpmEbsCrc32 (Raw, RPM_HANDOFF_EVIDENCE_CRC_OFFSET);
  if ((Size != RPM_HANDOFF_EVIDENCE_SIZE) ||
      (View->Magic != RPM_HANDOFF_EVIDENCE_MAGIC) ||
      (View->Version != RPM_HANDOFF_EVIDENCE_VERSION) ||
      (View->HeaderSize != RPM_HANDOFF_EVIDENCE_HEADER_SIZE) ||
      (View->TotalSize != RPM_HANDOFF_EVIDENCE_SIZE) ||
      (View->StoredCrc32 != View->ActualCrc32)) {
    return 0;
  }
  return 1;
}

static inline const char *
RpmHandoffEvidenceFailureName (
  RPM_EBS_U32  Failure
  )
{
  switch (Failure) {
  case RPM_HANDOFF_EV_FAIL_NONE: return "none";
  case RPM_HANDOFF_EV_FAIL_NOT_RUN: return "not-run";
  case RPM_HANDOFF_EV_FAIL_GATE_DISABLED: return "gate-disabled";
  case RPM_HANDOFF_EV_FAIL_SLOT_MISSING: return "slot-missing";
  case RPM_HANDOFF_EV_FAIL_SLOT_INVALID: return "slot-invalid";
  case RPM_HANDOFF_EV_FAIL_PROTOCOL_NOT_FOUND: return "protocol-not-found";
  case RPM_HANDOFF_EV_FAIL_PROTOCOL_INVALID: return "protocol-invalid";
  case RPM_HANDOFF_EV_FAIL_HANDLE_ENUMERATION: return "handle-enumeration";
  case RPM_HANDOFF_EV_FAIL_HANDLE_LIMIT: return "handle-limit";
  case RPM_HANDOFF_EV_FAIL_HANDLE_PROTOCOL: return "handle-protocol";
  case RPM_HANDOFF_EV_FAIL_NO_HANDLES: return "no-handles";
  case RPM_HANDOFF_EV_FAIL_MULTIPLE_INTERFACES: return "multiple-interfaces";
  case RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_NOT_FOUND: return "loaded-image-not-found";
  case RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_AMBIGUOUS: return "loaded-image-ambiguous";
  case RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID: return "loaded-image-invalid";
  case RPM_HANDOFF_EV_FAIL_MAP_RANGE_INVALID: return "map-range-invalid";
  case RPM_HANDOFF_EV_FAIL_IMAGE_PIN_MISMATCH: return "image-pin-mismatch";
  case RPM_HANDOFF_EV_FAIL_DESTINATION_INVALID: return "destination-invalid";
  case RPM_HANDOFF_EV_FAIL_NONCE_MISSING: return "nonce-missing";
  case RPM_HANDOFF_EV_FAIL_EBS_RETURN_FAILED: return "ebs-return-failed";
  case RPM_HANDOFF_EV_FAIL_CRC_BAD: return "crc-bad";
  default: return "invalid";
  }
}

#endif
