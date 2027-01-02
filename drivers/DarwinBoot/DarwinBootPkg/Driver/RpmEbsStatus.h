/** @file
  Shared R2.40 staged-status sidecar for the DxeCore -> DarwinBoot -> XNU
  diagnostic path. The 96-byte ADT property lets XNU distinguish:
    - not filled by DarwinBoot (property all zero / absent),
    - DarwinBoot ran but could not find/validate the DxeCore protocol/record,
    - record was produced but failed validation and was cleared,
    - record copied successfully (assessed separately by RpmEbsCapture.h).
  Pure byte logic; no hardware access.
**/
#ifndef DARWINBOOT_RPM_EBS_STATUS_H_
#define DARWINBOOT_RPM_EBS_STATUS_H_

#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"

#define RPM_EBS_STATUS_PROPERTY   "unixnu,rpm-ebs-status-v1"
#define RPM_EBS_STATUS_SIZE       96u
#define RPM_EBS_STATUS_VERSION    1u
#define RPM_EBS_STATUS_MAGIC      0x53534552u /* "RESS" little-endian */

/* Protocol/record lifecycle stages. */
#define RPM_EBS_STAGE_NONE                       0u
#define RPM_EBS_STAGE_LOAD_RECORD                1u
#define RPM_EBS_STAGE_EARLY_INIT                 2u
#define RPM_EBS_STAGE_TRACKER_READY              3u
#define RPM_EBS_STAGE_PROTOCOL_INSTALLED         4u
#define RPM_EBS_STAGE_PROTOCOL_INSTALL_FAILED    5u
#define RPM_EBS_STAGE_EBS_BEGIN                  6u
#define RPM_EBS_STAGE_IMAGES_VALID               7u
#define RPM_EBS_STAGE_ENTRIES_VALID              8u
#define RPM_EBS_STAGE_CAPTURE_INIT               9u
#define RPM_EBS_STAGE_CAPTURE_BEGIN              10u
#define RPM_EBS_STAGE_EBS_NOTIFY_DONE            11u
#define RPM_EBS_STAGE_CAPTURE_FINISHED           12u
#define RPM_EBS_STAGE_SEALED                     13u
#define RPM_EBS_STAGE_DARWIN_ENTER               20u
#define RPM_EBS_STAGE_DARWIN_PROTOCOL_OK         21u
#define RPM_EBS_STAGE_DARWIN_PROTOCOL_MISSING    22u
#define RPM_EBS_STAGE_DARWIN_VALID               23u
#define RPM_EBS_STAGE_DARWIN_INVALID             24u
#define RPM_EBS_STAGE_DARWIN_STATUS_WRITTEN      25u

/* Deterministic failure codes. */
#define RPM_EBS_FAIL_NONE                        0u
#define RPM_EBS_FAIL_NOT_RUN                     1u
#define RPM_EBS_FAIL_ALLOC                       2u
#define RPM_EBS_FAIL_PROTOCOL_INSTALL            3u
#define RPM_EBS_FAIL_PROTOCOL_NOT_FOUND          4u
#define RPM_EBS_FAIL_PROTOCOL_BAD_SIGNATURE      5u
#define RPM_EBS_FAIL_IMAGE_RECORD_MISSING        6u
#define RPM_EBS_FAIL_IMAGE_INSTANCE_INVALID      7u
#define RPM_EBS_FAIL_IMAGE_CODE_CHANGED          8u
#define RPM_EBS_FAIL_ENTRY_WORD_MISMATCH         9u
#define RPM_EBS_FAIL_CAPTURE_INIT                10u
#define RPM_EBS_FAIL_CAPTURE_BEGIN               11u
#define RPM_EBS_FAIL_CALLBACK_SAMPLE             12u
#define RPM_EBS_FAIL_CAPTURE_FINISH              13u
#define RPM_EBS_FAIL_CAPTURE_SEAL                14u
#define RPM_EBS_FAIL_SLOT_NOT_WRITTEN            15u
#define RPM_EBS_FAIL_SLOT_INVALID                16u
#define RPM_EBS_FAIL_CRC_BAD                     17u
#define RPM_EBS_FAIL_NONCE_MISMATCH              18u
#define RPM_EBS_FAIL_DARWIN_COPY                 19u
#define RPM_EBS_FAIL_LOAD_RECORD_REJECTED        20u
#define RPM_EBS_FAIL_PROTOCOL_STATE              21u
#define RPM_EBS_FAIL_PROTOCOL_NOT_READY          22u
#define RPM_EBS_FAIL_STACK_RANGE                 23u

#define RPM_EBS_DARWIN_RESULT_NONE               0u
#define RPM_EBS_DARWIN_RESULT_COPIED             1u
#define RPM_EBS_DARWIN_RESULT_INVALID_ZEROED     2u

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  ProtocolFound;
  RPM_EBS_U32  ProtocolSignature;
  RPM_EBS_U32  ProtocolVersion;
  RPM_EBS_U32  ProtocolStage;
  RPM_EBS_U32  ProtocolFailure; /* latched first failure */
  RPM_EBS_U32  CallbackMask;
  RPM_EBS_U32  RecordState;
  RPM_EBS_U32  Events;
  RPM_EBS_U32  DarwinResult;
  RPM_EBS_U32  DarwinFailure;
  RPM_EBS_U32  SlotMagic;
  RPM_EBS_U32  SlotZero;
  RPM_EBS_U32  SlotLength;
  RPM_EBS_U32  SlotState;
  RPM_EBS_U64  BootNonce;
  RPM_EBS_U64  RecordAddress;
  RPM_EBS_U32  CrcExpected;
  RPM_EBS_U32  CrcActual;
  RPM_EBS_U32  ProtocolFinalFailure; /* latest EBS/capture failure */
  RPM_EBS_U32  Reserved;
} RPM_EBS_STATUS;

static inline void
RpmEbsStatusInit (
  RPM_EBS_STATUS  *Status
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U8  *Raw = (RPM_EBS_U8 *)Status;
  for (Index = 0u; Index < (RPM_EBS_U32)sizeof (*Status); Index++) { Raw[Index] = 0u; }
  Status->Magic = RPM_EBS_STATUS_MAGIC;
  Status->Version = RPM_EBS_STATUS_VERSION;
  Status->ProtocolFailure = RPM_EBS_FAIL_NOT_RUN;
  Status->ProtocolFinalFailure = RPM_EBS_FAIL_NOT_RUN;
  Status->DarwinFailure = RPM_EBS_FAIL_NOT_RUN;
  Status->SlotZero = 1u;
}

static inline void
RpmEbsStatusEncode (
  const RPM_EBS_STATUS  *Status,
  RPM_EBS_U8            *Out
  )
{
  RpmEbsZero (Out, RPM_EBS_STATUS_SIZE);
  RpmEbsStore32 (Out + 0u,  Status->Magic);
  RpmEbsStore32 (Out + 4u,  Status->Version);
  RpmEbsStore32 (Out + 8u,  Status->ProtocolFound);
  RpmEbsStore32 (Out + 12u, Status->ProtocolSignature);
  RpmEbsStore32 (Out + 16u, Status->ProtocolVersion);
  RpmEbsStore32 (Out + 20u, Status->ProtocolStage);
  RpmEbsStore32 (Out + 24u, Status->ProtocolFailure);
  RpmEbsStore32 (Out + 28u, Status->CallbackMask);
  RpmEbsStore32 (Out + 32u, Status->RecordState);
  RpmEbsStore32 (Out + 36u, Status->Events);
  RpmEbsStore32 (Out + 40u, Status->DarwinResult);
  RpmEbsStore32 (Out + 44u, Status->DarwinFailure);
  RpmEbsStore32 (Out + 48u, Status->SlotMagic);
  RpmEbsStore32 (Out + 52u, Status->SlotZero);
  RpmEbsStore32 (Out + 56u, Status->SlotLength);
  RpmEbsStore32 (Out + 60u, Status->SlotState);
  RpmEbsStore64 (Out + 64u, Status->BootNonce);
  RpmEbsStore64 (Out + 72u, Status->RecordAddress);
  RpmEbsStore32 (Out + 80u, Status->CrcExpected);
  RpmEbsStore32 (Out + 84u, Status->CrcActual);
  RpmEbsStore32 (Out + 88u, Status->ProtocolFinalFailure);
  RpmEbsStore32 (Out + 92u, Status->Reserved);
}

static inline int
RpmEbsStatusDecode (
  const RPM_EBS_U8  *Raw,
  RPM_EBS_U32        Length,
  RPM_EBS_STATUS    *Status
  )
{
  if ((Raw == (const RPM_EBS_U8 *)0) || (Status == (RPM_EBS_STATUS *)0) ||
      (Length != RPM_EBS_STATUS_SIZE)) {
    return 0;
  }
  Status->Magic = RpmEbsLoad32 (Raw + 0u);
  Status->Version = RpmEbsLoad32 (Raw + 4u);
  Status->ProtocolFound = RpmEbsLoad32 (Raw + 8u);
  Status->ProtocolSignature = RpmEbsLoad32 (Raw + 12u);
  Status->ProtocolVersion = RpmEbsLoad32 (Raw + 16u);
  Status->ProtocolStage = RpmEbsLoad32 (Raw + 20u);
  Status->ProtocolFailure = RpmEbsLoad32 (Raw + 24u);
  Status->CallbackMask = RpmEbsLoad32 (Raw + 28u);
  Status->RecordState = RpmEbsLoad32 (Raw + 32u);
  Status->Events = RpmEbsLoad32 (Raw + 36u);
  Status->DarwinResult = RpmEbsLoad32 (Raw + 40u);
  Status->DarwinFailure = RpmEbsLoad32 (Raw + 44u);
  Status->SlotMagic = RpmEbsLoad32 (Raw + 48u);
  Status->SlotZero = RpmEbsLoad32 (Raw + 52u);
  Status->SlotLength = RpmEbsLoad32 (Raw + 56u);
  Status->SlotState = RpmEbsLoad32 (Raw + 60u);
  Status->BootNonce = RpmEbsLoad64 (Raw + 64u);
  Status->RecordAddress = RpmEbsLoad64 (Raw + 72u);
  Status->CrcExpected = RpmEbsLoad32 (Raw + 80u);
  Status->CrcActual = RpmEbsLoad32 (Raw + 84u);
  Status->ProtocolFinalFailure = RpmEbsLoad32 (Raw + 88u);
  Status->Reserved = RpmEbsLoad32 (Raw + 92u);
  return (Status->Magic == RPM_EBS_STATUS_MAGIC) &&
         (Status->Version == RPM_EBS_STATUS_VERSION) ? 1 : 0;
}

/* Exact whole-token match for DarwinBoot's CommandLine buffer: name=1. */
static inline int
RpmEbsBootArgIsOne (
  const char  *CommandLine,
  const char  *Name
  )
{
  const char  *P;
  const char  *Q;
  RPM_EBS_U32  Index;

  if ((CommandLine == (const char *)0) || (Name == (const char *)0)) { return 0; }
  P = CommandLine;
  while (*P != 0) {
    while ((*P == ' ') || (*P == '\t')) { P++; }
    if (*P == 0) { break; }
    Q = P;
    while ((*Q != 0) && (*Q != ' ') && (*Q != '\t')) { Q++; }
    Index = 0u;
    while ((Name[Index] != 0) && (P + Index < Q) && (P[Index] == Name[Index])) { Index++; }
    if ((Name[Index] == 0) && (P + Index + 2u == Q) &&
        (P[Index] == '=') && (P[Index + 1u] == '1')) {
      return 1;
    }
    P = Q;
  }
  return 0;
}

#endif
