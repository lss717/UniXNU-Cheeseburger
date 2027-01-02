/** @file
  Same-boot NPA EBS observation wire format and bounded host validator.

  This header is pure integer/byte logic. It never reads MMIO, allocates,
  modifies firmware, or authorizes an RPM transaction. The producer must
  preallocate the fixed 4608-byte record and seal it before handing it to
  DarwinBoot/XNU. Unknown counts use RPM_EBS_CAPTURE_COUNT_UNKNOWN; a failed
  read is never encoded as zero.
**/
#ifndef DARWINBOOT_RPM_EBS_CAPTURE_H_
#define DARWINBOOT_RPM_EBS_CAPTURE_H_

#define RPM_EBS_CAPTURE_PROPERTY                 "unixnu,rpm-ebs-capture-v1"
#define RPM_EBS_CAPTURE_VERSION                  1u
#define RPM_EBS_CAPTURE_SIZE                     4608u
#define RPM_EBS_CAPTURE_HEADER_SIZE              256u
#define RPM_EBS_CAPTURE_EVENT_SIZE               128u
#define RPM_EBS_CAPTURE_MAX_EVENTS               32u
#define RPM_EBS_CAPTURE_MAX_ATTEMPTS             4u
#define RPM_EBS_CAPTURE_CRC_OFFSET               (RPM_EBS_CAPTURE_SIZE - 4u)
#define RPM_EBS_CAPTURE_COUNT_UNKNOWN            0xffffffffu

#define RPM_EBS_NPA_IMAGE_SIZE                   0x0001b000u
#define RPM_EBS_GLINK_IMAGE_SIZE                 0x0000c000u
#define RPM_EBS_NPA_CALLBACK_RVA                 0x00001548u
/* DxeCore invokes the Event->NotifyFunction registered by GlinkDxe, which is
   ImageBase+0x1464: a 4-byte 'b 0x4c18' trampoline to the real GLINK cleanup
   body at ImageBase+0x4c18. The capture records the registered entry; R2.39
   audits verify the trampoline and the audit/validation use the entry. */
#define RPM_EBS_GLINK_ENTRY_RVA                  0x00001464u
#define RPM_EBS_GLINK_BODY_RVA                   0x00004c18u
#define RPM_EBS_GLINK_TRAMPOLINE_WORD            0x14000dedu
#define RPM_EBS_GLINK_CALLBACK_RVA               RPM_EBS_GLINK_ENTRY_RVA
#define RPM_EBS_NPA_MQ_POINTER_RVA               0x00018c00u
#define RPM_EBS_NPA_MQ_CONTEXT_SIZE              0x00000028u
#define RPM_EBS_NPA_LIST_HEADER_SIZE             0x00000018u
#define RPM_EBS_NPA_LIST_LINK_OFFSET             0x00000020u
#define RPM_EBS_NPA_WAITER_ACTIVITY_RVA          0x00018c60u
#define RPM_EBS_NPA_INITIAL_FREE_NODES           50u

#define RPM_EBS_QUEUE_HOLDING                    0u
#define RPM_EBS_QUEUE_IN_FLIGHT                  1u
#define RPM_EBS_QUEUE_COMPLETED_UNRETIRED        2u
#define RPM_EBS_QUEUE_FREE                       3u
#define RPM_EBS_QUEUE_MASK_HOLDING               (1u << 0)
#define RPM_EBS_QUEUE_MASK_IN_FLIGHT             (1u << 1)
#define RPM_EBS_QUEUE_MASK_COMPLETED_UNRETIRED   (1u << 2)
#define RPM_EBS_QUEUE_MASK_FREE                  (1u << 3)

#define RPM_EBS_STAGE_ATTEMPT_BEGIN              1u
#define RPM_EBS_STAGE_NPA_BEFORE                 2u
#define RPM_EBS_STAGE_NPA_AFTER                  3u
#define RPM_EBS_STAGE_GLINK_BEFORE               4u
#define RPM_EBS_STAGE_GLINK_AFTER                5u
#define RPM_EBS_STAGE_EBS_SUCCESS                6u
#define RPM_EBS_STAGE_EBS_FAILED                 7u

#define RPM_EBS_EVENT_FLAG_PRESENT               0x00000001u
#define RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED     0x00000002u
#define RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK     0x00000004u
#define RPM_EBS_EVENT_FLAG_CONTEXT_VALID         0x00000008u
#define RPM_EBS_EVENT_FLAG_SNAPSHOT_PRESENT      0x00000010u
#define RPM_EBS_EVENT_FLAG_SNAPSHOT_VALID        0x00000020u
#define RPM_EBS_EVENT_FLAG_QUEUE_STABLE          0x00000040u
#define RPM_EBS_EVENT_FLAG_SCALAR_STABLE         0x00000080u
#define RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED   0x00000100u

#define RPM_EBS_FAILURE_NONE                     0u
#define RPM_EBS_FAILURE_CONTEXT_INVALID          1u
#define RPM_EBS_FAILURE_LIST_INVALID             2u
#define RPM_EBS_FAILURE_COUNT_CHANGED            3u
#define RPM_EBS_FAILURE_SCALAR_INVALID           4u
#define RPM_EBS_FAILURE_SCALAR_CHANGED           5u
#define RPM_EBS_FAILURE_SNAPSHOT_NOT_ATTEMPTED   6u
#define RPM_EBS_FAILURE_CALLBACK_IDENTITY        7u
#define RPM_EBS_FAILURE_ALLOCATION_UNVERIFIED    8u
#define RPM_EBS_FAILURE_OWNER_UNVERIFIED         9u
#define RPM_EBS_FAILURE_TOKEN_STALE              10u
#define RPM_EBS_FAILURE_READ_FAILED              11u
#define RPM_EBS_FAILURE_STAGE_INVALID            12u

#define RPM_EBS_CAPTURE_FAIL_OVERFLOW            0x00000001u
#define RPM_EBS_CAPTURE_FAIL_NON_MONOTONIC       0x00000002u
#define RPM_EBS_CAPTURE_FAIL_ATTEMPT_ORDER       0x00000004u
#define RPM_EBS_CAPTURE_FAIL_ALREADY_SEALED      0x00000008u

#define RPM_EBS_BLOCK_FORMAT                     0x00000001u
#define RPM_EBS_BLOCK_NOT_SEALED                 0x00000002u
#define RPM_EBS_BLOCK_CRC                        0x00000004u
#define RPM_EBS_BLOCK_CROSS_BOOT                 0x00000008u
#define RPM_EBS_BLOCK_RECORDING_FAILURE          0x00000010u
#define RPM_EBS_BLOCK_SEQUENCE                   0x00000020u
#define RPM_EBS_BLOCK_MONOTONIC_TIME             0x00000040u
#define RPM_EBS_BLOCK_ATTEMPT_ORDER              0x00000080u
#define RPM_EBS_BLOCK_NO_SUCCESS                 0x00000100u
#define RPM_EBS_BLOCK_INCONSISTENT               0x00000200u
#define RPM_EBS_BLOCK_DUPLICATE_STAGE            0x00000400u
#define RPM_EBS_BLOCK_MISSING_STAGE              0x00000800u
#define RPM_EBS_BLOCK_CALLBACK_ORDER             0x00001000u
#define RPM_EBS_BLOCK_CALLBACK_IDENTITY          0x00002000u
#define RPM_EBS_BLOCK_NPA_PRE_SNAPSHOT           0x00004000u
#define RPM_EBS_BLOCK_NPA_POST_SNAPSHOT          0x00008000u
#define RPM_EBS_BLOCK_CONTEXT_CHANGED            0x00010000u
#define RPM_EBS_BLOCK_NPA_UNFINISHED             0x00020000u
#define RPM_EBS_BLOCK_NPA_COMPLETED_UNRETIRED    0x00040000u
#define RPM_EBS_BLOCK_NPA_WAITER_ACTIVE          0x00080000u
#define RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED      0x00100000u
#define RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED     0x00200000u
#define RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED 0x00400000u

typedef unsigned char       RPM_EBS_U8;
typedef unsigned short      RPM_EBS_U16;
typedef unsigned int        RPM_EBS_U32;
typedef unsigned long long  RPM_EBS_U64;

static inline RPM_EBS_U32
RpmEbsGlinkEntryIsTrampoline (
  RPM_EBS_U32 Word
  )
{
  return (Word == RPM_EBS_GLINK_TRAMPOLINE_WORD) ? 1u : 0u;
}

typedef struct {
  RPM_EBS_U32  ContextValid;
  RPM_EBS_U64  Context;
  RPM_EBS_U32  ListValidMask;
  RPM_EBS_U32  CountFirst[4];
  RPM_EBS_U32  CountSecond[4];
  RPM_EBS_U32  WaiterFirst;
  RPM_EBS_U32  WaiterSecond;
  RPM_EBS_U32  MessageIdFirst;
  RPM_EBS_U32  MessageIdSecond;
  RPM_EBS_U32  ScalarValidMask;
} RPM_EBS_READ_SET;

typedef struct {
  RPM_EBS_U32  ContextValid;
  RPM_EBS_U64  Context;
  RPM_EBS_U32  QueueValidMask;
  RPM_EBS_U32  QueueStableMask;
  RPM_EBS_U32  CountFirst[4];
  RPM_EBS_U32  CountSecond[4];
  RPM_EBS_U32  WaiterFirst;
  RPM_EBS_U32  WaiterSecond;
  RPM_EBS_U32  MessageIdFirst;
  RPM_EBS_U32  MessageIdSecond;
  RPM_EBS_U32  ScalarValidMask;
  RPM_EBS_U32  ScalarStableMask;
  RPM_EBS_U32  FailureReason;
  RPM_EBS_U32  SnapshotValid;
} RPM_EBS_SNAPSHOT;

typedef struct {
  RPM_EBS_U16  Version;
  RPM_EBS_U16  HeaderSize;
  RPM_EBS_U32  TotalSize;
  RPM_EBS_U32  State;
  RPM_EBS_U64  BootNonce;
  RPM_EBS_U32  EventCount;
  RPM_EBS_U32  NextSequence;
  RPM_EBS_U64  LastTick;
  RPM_EBS_U32  AttemptsUsed;
  RPM_EBS_U32  LastSuccessAttempt;
  RPM_EBS_U64  NpaImageBase;
  RPM_EBS_U64  NpaImageSize;
  RPM_EBS_U64  GlinkImageBase;
  RPM_EBS_U64  GlinkImageSize;
  /* Measured SHA-256 of the original PE source buffer (not loaded .text).
     The producer compares it to its fixed A identity and records the actual
     measured bytes; XNU compares those bytes to the same expected file SHA. */
  RPM_EBS_U8   NpaSha256[32];
  RPM_EBS_U8   GlinkSha256[32];
  RPM_EBS_U32  CaptureFailures;
} RPM_EBS_HEADER;

typedef struct {
  RPM_EBS_U32  Sequence;
  RPM_EBS_U32  Attempt;
  RPM_EBS_U32  Stage;
  RPM_EBS_U32  Flags;
  RPM_EBS_U64  Tick;
  RPM_EBS_U64  ImageBase;
  RPM_EBS_U64  CallbackAddress;
  RPM_EBS_U64  MqContext;
  RPM_EBS_U32  CountFirst[4];
  RPM_EBS_U32  CountSecond[4];
  RPM_EBS_U32  QueueValidMask;
  RPM_EBS_U32  QueueStableMask;
  RPM_EBS_U32  WaiterFirst;
  RPM_EBS_U32  WaiterSecond;
  RPM_EBS_U32  MessageIdFirst;
  RPM_EBS_U32  MessageIdSecond;
  RPM_EBS_U32  ScalarValidMask;
  RPM_EBS_U32  ScalarStableMask;
  RPM_EBS_U32  FailureReason;
  RPM_EBS_U32  AllocationGeneration;
  RPM_EBS_U32  AllocationSequence;
} RPM_EBS_EVENT;

typedef struct {
  RPM_EBS_U32  FormatValid;
  RPM_EBS_U32  Sealed;
  RPM_EBS_U32  CrcValid;
  RPM_EBS_U32  ImageIdentityValid;
  RPM_EBS_U32  CaptureComplete;
  RPM_EBS_U32  AttemptsUsed;
  RPM_EBS_U32  SuccessAttempt;
  RPM_EBS_U32  CallbackOrderNpaBeforeGlink;
  RPM_EBS_U32  NpaBeforeSnapshotValid;
  RPM_EBS_U32  NpaAfterSnapshotValid;
  RPM_EBS_U32  NpaContextStable;
  RPM_EBS_U32  NpaAllocationVerified;
  RPM_EBS_U32  NpaBeforeCounts[4];
  RPM_EBS_U32  NpaAfterCounts[4];
  RPM_EBS_U32  NpaWaiterActivity;
  RPM_EBS_U32  NpaMessageIdNext;
  RPM_EBS_U32  NpaQueuesEmptyObserved;
  RPM_EBS_U32  NpaUnfinishedObserved;
  RPM_EBS_U32  NpaCompletedUnretiredObserved;
  RPM_EBS_U32  NpaWaiterActiveObserved;
  RPM_EBS_U32  NpaDrainProven;
  RPM_EBS_U32  RemoteResetProven;
  RPM_EBS_U32  GlobalExclusionProven;
  RPM_EBS_U32  Blockers;
} RPM_EBS_ASSESSMENT;

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  Flags;
  RPM_EBS_U32  GateHits;
  RPM_EBS_U32  GateRejects;
  RPM_EBS_U32  GateLastReject;
  RPM_EBS_U32  AllocHookCalls;
  RPM_EBS_U32  AllocHookCandidates;
  RPM_EBS_U32  AllocHookRejects;
  RPM_EBS_U32  AllocFirstReject;
  RPM_EBS_U32  AllocRejectMask;
  RPM_EBS_U32  AllocBlockedState;
  RPM_EBS_U32  AllocFiltered;
  RPM_EBS_U32  TrackerReady;
  RPM_EBS_U32  TrackerFailClosed;
  RPM_EBS_U32  TrackerAllocSuccess;
  RPM_EBS_U32  TrackerAllocFailure;
  RPM_EBS_U32  TrackerNextGeneration;
  RPM_EBS_U32  TrackerNextSequence;
  RPM_EBS_U32  NpaSamplesOk;
  RPM_EBS_U32  NpaSamplesFailed;
  RPM_EBS_U32  NpaBeforeTokenReason;
  RPM_EBS_U32  NpaBeforeSampleReason;
  RPM_EBS_U32  NpaAfterTokenReason;
  RPM_EBS_U32  NpaAfterSampleReason;
  RPM_EBS_U32  Reserved;
} RPM_EBS_DIAGNOSTICS;

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  TrackerVersion;
  RPM_EBS_U32  TrackerCapacity;
  RPM_EBS_U32  TrackerStructSize;
  RPM_EBS_U32  TrackerReady;
  RPM_EBS_U32  TrackerFailClosed;
  RPM_EBS_U32  TrackerCloseReason;
  RPM_EBS_U32  AllocSuccess;
  RPM_EBS_U32  AllocFailure;
  RPM_EBS_U32  RecordReject;
  RPM_EBS_U32  FreeSuccess;
  RPM_EBS_U32  FreeUnknown;
  RPM_EBS_U32  FreeDouble;
  RPM_EBS_U32  ReuseDetected;
  RPM_EBS_U32  EvictedTombstones;
  RPM_EBS_U32  DuplicateLive;
  RPM_EBS_U32  InvalidArguments;
  RPM_EBS_U32  NextGeneration;
  RPM_EBS_U32  NextSequence;
  RPM_EBS_U32  LiveCount;
  RPM_EBS_U32  PeakLive;
} RPM_EBS_TRACKER_DIAGNOSTICS;

/* R2.100 optional unified callback-order diagnostic. It sits after the R2.53
   tracker summary in the existing 252-byte reserved tail, is covered by the
   same REBS CRC, and does not alter the REBS header/event format or its
   acceptance result. Magic/version must both match before any field is used. */
#define RPM_EBS_ORDER_DIAG_OFFSET                 (RPM_EBS_TRACKER_DIAG_OFFSET + RPM_EBS_TRACKER_DIAG_DATA_SIZE)
#define RPM_EBS_ORDER_DIAG_SIZE                   144u
#define RPM_EBS_TAIL_DIAG_OFFSET                  (RPM_EBS_ORDER_DIAG_OFFSET + RPM_EBS_ORDER_DIAG_SIZE)
#define RPM_EBS_TAIL_DIAG_SIZE                    RPM_EBS_TAIL_DIAG_RAW_SIZE
#define RPM_EBS_ORDER_DIAG_MAGIC                  0x31524f44u /* "DOR1" */
#define RPM_EBS_ORDER_DIAG_VERSION                1u
#define RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS           RPM_EBS_CAPTURE_MAX_ATTEMPTS
#define RPM_EBS_ORDER_DIAG_KIND_COUNT             7u
#define RPM_EBS_ORDER_DIAG_MAX_SEQUENCE          0x7fffffffu
#define RPM_EBS_ORDER_DIAG_SEQUENCE_MASK          0x7fffffffu
#define RPM_EBS_ORDER_DIAG_NESTED_BIT             0x80000000u
#define RPM_EBS_ORDER_DIAG_MAX_DEPTH              16u

#define RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED       (1u << 0)
#define RPM_EBS_ORDER_DIAG_FLAG_OVERFLOW          (1u << 1)
#define RPM_EBS_ORDER_DIAG_FLAG_DUPLICATE         (1u << 2)
#define RPM_EBS_ORDER_DIAG_FLAG_NESTED            (1u << 3)
#define RPM_EBS_ORDER_DIAG_FLAG_INVALID_ARGUMENT  (1u << 4)
#define RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER     (1u << 5)
#define RPM_EBS_ORDER_DIAG_FLAG_NESTING_OVERFLOW  (1u << 6)
#define RPM_EBS_ORDER_DIAG_FLAG_RETRY             (1u << 7)
#define RPM_EBS_ORDER_DIAG_ERROR_MASK             (RPM_EBS_ORDER_DIAG_FLAG_OVERFLOW | \
                                                   RPM_EBS_ORDER_DIAG_FLAG_DUPLICATE | \
                                                   RPM_EBS_ORDER_DIAG_FLAG_INVALID_ARGUMENT | \
                                                   RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER | \
                                                   RPM_EBS_ORDER_DIAG_FLAG_NESTING_OVERFLOW)

#define RPM_EBS_ORDER_KIND_USB_ENTER              0u
#define RPM_EBS_ORDER_KIND_USB_RETURN             1u
#define RPM_EBS_ORDER_KIND_NPA_ENTER              2u
#define RPM_EBS_ORDER_KIND_NPA_RETURN             3u
#define RPM_EBS_ORDER_KIND_GLINK_ENTER            4u
#define RPM_EBS_ORDER_KIND_GLINK_RETURN           5u
#define RPM_EBS_ORDER_KIND_EBS_SUCCESS            6u

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  Flags;
  RPM_EBS_U32  LastAttempt;
  RPM_EBS_U32  NextSequence;
  RPM_EBS_U32  AttemptMask;
  RPM_EBS_U32  CompleteMask;
  RPM_EBS_U32  Reserved;
  RPM_EBS_U32  Sequence[RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS][RPM_EBS_ORDER_DIAG_KIND_COUNT];
} RPM_EBS_ORDER_DIAGNOSTICS;

/* R2.105/R2.106 20-byte REBS tail diagnostic. It occupies 4584..4603,
   immediately before the existing CRC; the 4608-byte record ABI is unchanged. */
#define RPM_EBS_TAIL_DIAG_RAW_MAGIC       0x31525445u /* "ETR1" little-endian */
#define RPM_EBS_TAIL_DIAG_RAW_VERSION     1u
#define RPM_EBS_TAIL_DIAG_RAW_SIZE        20u
#define RPM_EBS_TAIL_DIAG_MAX_ATTEMPTS    4u
#define RPM_EBS_TAIL_FLAG_VALID             (1u << 0)
#define RPM_EBS_TAIL_FLAG_HOOK_RAN          (1u << 1)
#define RPM_EBS_TAIL_FLAG_NON_TARGET_SEEN   (1u << 2)
#define RPM_EBS_TAIL_FLAG_NESTED_SEEN       (1u << 3)
#define RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN  (1u << 4)
#define RPM_EBS_TAIL_FLAG_GLINK_RETURN_SEEN (1u << 5)
#define RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN  (1u << 6)
#define RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK    (1u << 7)
#define RPM_EBS_TAIL_FLAG_DEPTH_OVERFLOW    (1u << 8)
#define RPM_EBS_TAIL_FLAG_COUNTER_OVERFLOW  (1u << 9)
#define RPM_EBS_TAIL_FLAG_SEALED            (1u << 10)
#define RPM_EBS_TAIL_FLAG_DUPLICATE_GLINK   (1u << 11)
#define RPM_EBS_TAIL_FLAG_REENTER_AFTER_SEAL (1u << 12)
#define RPM_EBS_TAIL_FLAG_INCONSISTENT      (1u << 13)
#define RPM_EBS_TAIL_REQUIRED_COMPLETE_MASK \
  (RPM_EBS_TAIL_FLAG_VALID | RPM_EBS_TAIL_FLAG_HOOK_RAN | \
   RPM_EBS_TAIL_FLAG_GLINK_ENTER_SEEN | RPM_EBS_TAIL_FLAG_GLINK_RETURN_SEEN | \
   RPM_EBS_TAIL_FLAG_EBS_SUCCESS_SEEN | RPM_EBS_TAIL_FLAG_SEALED)
#define RPM_EBS_TAIL_INVALID_MASK \
  (RPM_EBS_TAIL_FLAG_DEPTH_OVERFLOW | RPM_EBS_TAIL_FLAG_COUNTER_OVERFLOW | \
   RPM_EBS_TAIL_FLAG_DUPLICATE_GLINK | RPM_EBS_TAIL_FLAG_REENTER_AFTER_SEAL | \
   RPM_EBS_TAIL_FLAG_INCONSISTENT)
#define RPM_EBS_TAIL_ZERO_FORBIDDEN_MASK \
  (RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK | RPM_EBS_TAIL_INVALID_MASK)
#define RPM_EBS_TAIL_CB_NONE   0u
#define RPM_EBS_TAIL_CB_USB    1u
#define RPM_EBS_TAIL_CB_NPA    2u
#define RPM_EBS_TAIL_CB_GLINK  3u
#define RPM_EBS_TAIL_CB_OTHER  4u
#define RPM_EBS_TAIL_TPL_NONE     0u
#define RPM_EBS_TAIL_TPL_CALLBACK 1u
#define RPM_EBS_TAIL_TPL_NOTIFY   2u
#define RPM_EBS_TAIL_TPL_OTHER    3u

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U16  Version;
  RPM_EBS_U16  Flags;
  RPM_EBS_U16  AfterGlinkEntries;
  RPM_EBS_U16  OuterResumesAfterGlink;
  RPM_EBS_U8   DepthAtGlinkEnter;
  RPM_EBS_U8   DepthAtGlinkReturn;
  RPM_EBS_U8   DepthAtEbsSuccess;
  RPM_EBS_U8   MaxDepthAfterGlink;
  RPM_EBS_U8   FirstAfterKind;
  RPM_EBS_U8   FirstAfterTpl;
  RPM_EBS_U16  Attempt;
} RPM_EBS_TAIL_DIAG_RAW;
/* Header byte offsets. */
#define RPM_EBS_HDR_MAGIC                        0u
#define RPM_EBS_HDR_VERSION                      4u
#define RPM_EBS_HDR_HEADER_SIZE                  6u
#define RPM_EBS_HDR_TOTAL_SIZE                   8u
#define RPM_EBS_HDR_STATE                        12u
#define RPM_EBS_HDR_BOOT_NONCE                   16u
#define RPM_EBS_HDR_EVENT_COUNT                  24u
#define RPM_EBS_HDR_NEXT_SEQUENCE                28u
#define RPM_EBS_HDR_LAST_TICK                    32u
#define RPM_EBS_HDR_ATTEMPTS_USED                40u
#define RPM_EBS_HDR_LAST_SUCCESS_ATTEMPT         44u
#define RPM_EBS_HDR_NPA_IMAGE_BASE               48u
#define RPM_EBS_HDR_NPA_IMAGE_SIZE               56u
#define RPM_EBS_HDR_GLINK_IMAGE_BASE             64u
#define RPM_EBS_HDR_GLINK_IMAGE_SIZE             72u
#define RPM_EBS_HDR_NPA_SHA256                   80u
#define RPM_EBS_HDR_GLINK_SHA256                 112u
#define RPM_EBS_HDR_CAPTURE_FAILURES             144u
/* R2.52 optional diagnostic extension, wholly inside the existing 256-byte
   header and CRC-covered. Old R1 records leave it zero; readers must require
   both magic and version before interpreting any field. */
#define RPM_EBS_DIAG_MAGIC                       0x47414944u /* "DIAG" */
#define RPM_EBS_DIAG_VERSION                     1u
#define RPM_EBS_DIAG_FLAG_TRACKER_PRESENT        0x00000001u
#define RPM_EBS_DIAG_SAMPLE_CONTEXT_CHANGED      0x00000100u
#define RPM_EBS_HDR_DIAG_MAGIC                   148u
#define RPM_EBS_HDR_DIAG_VERSION                 152u
#define RPM_EBS_HDR_DIAG_FLAGS                   156u
#define RPM_EBS_HDR_DIAG_GATE_HITS               160u
#define RPM_EBS_HDR_DIAG_GATE_REJECTS            164u
#define RPM_EBS_HDR_DIAG_GATE_LAST_REJECT        168u
#define RPM_EBS_HDR_DIAG_ALLOC_HOOK_CALLS         172u
#define RPM_EBS_HDR_DIAG_ALLOC_HOOK_CANDIDATES    176u
#define RPM_EBS_HDR_DIAG_ALLOC_HOOK_REJECTS       180u
#define RPM_EBS_HDR_DIAG_ALLOC_FIRST_REJECT       184u
#define RPM_EBS_HDR_DIAG_ALLOC_REJECT_MASK        188u
#define RPM_EBS_HDR_DIAG_ALLOC_BLOCKED_STATE      192u
#define RPM_EBS_HDR_DIAG_ALLOC_FILTERED           196u
#define RPM_EBS_HDR_DIAG_TRACKER_READY            200u
#define RPM_EBS_HDR_DIAG_TRACKER_FAIL_CLOSED      204u
#define RPM_EBS_HDR_DIAG_TRACKER_ALLOC_SUCCESS    208u
#define RPM_EBS_HDR_DIAG_TRACKER_ALLOC_FAILURE    212u
#define RPM_EBS_HDR_DIAG_TRACKER_NEXT_GEN         216u
#define RPM_EBS_HDR_DIAG_TRACKER_NEXT_SEQ         220u
#define RPM_EBS_HDR_DIAG_NPA_SAMPLES_OK           224u
#define RPM_EBS_HDR_DIAG_NPA_SAMPLES_FAILED       228u
#define RPM_EBS_HDR_DIAG_NPA_BEFORE_TOKEN_REASON  232u
#define RPM_EBS_HDR_DIAG_NPA_BEFORE_SAMPLE_REASON 236u
#define RPM_EBS_HDR_DIAG_NPA_AFTER_TOKEN_REASON   240u
#define RPM_EBS_HDR_DIAG_NPA_AFTER_SAMPLE_REASON  244u
#define RPM_EBS_HDR_DIAG_RESERVED                 248u
#define RPM_EBS_DIAG_REGION_SIZE                  108u

/* R2.53 optional tracker summary lives in the existing 252-byte reserved
   region between the fixed event array and the CRC. It is covered by the same
   CRC and does not alter the 4608-byte record, header/event format, or older
   readers. Magic/version are required before any field is interpreted. */
#define RPM_EBS_TRACKER_DIAG_OFFSET               (RPM_EBS_CAPTURE_HEADER_SIZE + RPM_EBS_CAPTURE_MAX_EVENTS * RPM_EBS_CAPTURE_EVENT_SIZE)
#define RPM_EBS_TRACKER_DIAG_REGION_SIZE          (RPM_EBS_CAPTURE_CRC_OFFSET - RPM_EBS_TRACKER_DIAG_OFFSET)
#define RPM_EBS_TRACKER_DIAG_MAGIC                0x32524944u /* "DIR2" */
#define RPM_EBS_TRACKER_DIAG_VERSION              1u
#define RPM_EBS_TRACKER_DIAG_MAGIC_OFF            0u
#define RPM_EBS_TRACKER_DIAG_VERSION_OFF          4u
#define RPM_EBS_TRACKER_DIAG_TRACKER_VERSION_OFF  8u
#define RPM_EBS_TRACKER_DIAG_CAPACITY_OFF         12u
#define RPM_EBS_TRACKER_DIAG_STRUCT_SIZE_OFF      16u
#define RPM_EBS_TRACKER_DIAG_READY_OFF            20u
#define RPM_EBS_TRACKER_DIAG_FAIL_CLOSED_OFF      24u
#define RPM_EBS_TRACKER_DIAG_CLOSE_REASON_OFF     28u
#define RPM_EBS_TRACKER_DIAG_ALLOC_SUCCESS_OFF    32u
#define RPM_EBS_TRACKER_DIAG_ALLOC_FAILURE_OFF    36u
#define RPM_EBS_TRACKER_DIAG_RECORD_REJECT_OFF    40u
#define RPM_EBS_TRACKER_DIAG_FREE_SUCCESS_OFF     44u
#define RPM_EBS_TRACKER_DIAG_FREE_UNKNOWN_OFF     48u
#define RPM_EBS_TRACKER_DIAG_FREE_DOUBLE_OFF      52u
#define RPM_EBS_TRACKER_DIAG_REUSE_OFF            56u
#define RPM_EBS_TRACKER_DIAG_EVICTED_OFF          60u
#define RPM_EBS_TRACKER_DIAG_DUPLICATE_OFF        64u
#define RPM_EBS_TRACKER_DIAG_INVALID_ARGS_OFF     68u
#define RPM_EBS_TRACKER_DIAG_NEXT_GENERATION_OFF  72u
#define RPM_EBS_TRACKER_DIAG_NEXT_SEQUENCE_OFF    76u
#define RPM_EBS_TRACKER_DIAG_LIVE_COUNT_OFF       80u
#define RPM_EBS_TRACKER_DIAG_PEAK_LIVE_OFF        84u
#define RPM_EBS_TRACKER_DIAG_DATA_SIZE            88u
#if RPM_EBS_TRACKER_DIAG_DATA_SIZE > RPM_EBS_TRACKER_DIAG_REGION_SIZE
#error "R2.53 tracker diagnostics exceed the reserved record tail"
#endif
#if (RPM_EBS_TRACKER_DIAG_OFFSET + RPM_EBS_TRACKER_DIAG_REGION_SIZE) != RPM_EBS_CAPTURE_CRC_OFFSET
#error "R2.53 tracker diagnostics must end at the capture CRC"
#endif
#if (RPM_EBS_ORDER_DIAG_OFFSET + RPM_EBS_ORDER_DIAG_SIZE) > RPM_EBS_CAPTURE_CRC_OFFSET
#error "R2.100 order diagnostics exceed the reserved record tail"
#endif
#if (RPM_EBS_TAIL_DIAG_OFFSET + RPM_EBS_TAIL_DIAG_SIZE) != RPM_EBS_CAPTURE_CRC_OFFSET
#error "R2.106 tail diagnostics must end at the capture CRC"
#endif
/* R2.101: the R2.53 tracker summary owns only its 88-byte prefix.  The
   R2.100 order extension occupies the following 144 bytes in the same
   CRC-covered reserved tail.  A tracker rewrite must never clear it. */
#if (RPM_EBS_TRACKER_DIAG_PEAK_LIVE_OFF + 4u) != RPM_EBS_TRACKER_DIAG_DATA_SIZE
#error "R2.53 tracker diagnostics size does not match its final field"
#endif
#if (RPM_EBS_TRACKER_DIAG_OFFSET + RPM_EBS_TRACKER_DIAG_DATA_SIZE) > RPM_EBS_ORDER_DIAG_OFFSET
#error "R2.53 tracker diagnostics overlap R2.100 order diagnostics"
#endif

/* Event byte offsets. */
#define RPM_EBS_EVT_SEQUENCE                     0u
#define RPM_EBS_EVT_ATTEMPT                      4u
#define RPM_EBS_EVT_STAGE                        8u
#define RPM_EBS_EVT_FLAGS                        12u
#define RPM_EBS_EVT_TICK                         16u
#define RPM_EBS_EVT_IMAGE_BASE                   24u
#define RPM_EBS_EVT_CALLBACK                     32u
#define RPM_EBS_EVT_MQ_CONTEXT                   40u
#define RPM_EBS_EVT_COUNT_FIRST                  48u
#define RPM_EBS_EVT_COUNT_SECOND                 64u
#define RPM_EBS_EVT_QUEUE_VALID_MASK             80u
#define RPM_EBS_EVT_QUEUE_STABLE_MASK            84u
#define RPM_EBS_EVT_WAITER_FIRST                 88u
#define RPM_EBS_EVT_WAITER_SECOND                92u
#define RPM_EBS_EVT_MSGID_FIRST                  96u
#define RPM_EBS_EVT_MSGID_SECOND                 100u
#define RPM_EBS_EVT_SCALAR_VALID_MASK            104u
#define RPM_EBS_EVT_SCALAR_STABLE_MASK           108u
#define RPM_EBS_EVT_FAILURE_REASON               112u
#define RPM_EBS_EVT_RESERVED                     116u
#define RPM_EBS_EVT_ALLOCATION_GENERATION        120u
#define RPM_EBS_EVT_ALLOCATION_SEQUENCE          124u

static inline RPM_EBS_U16
RpmEbsLoad16 (
  const RPM_EBS_U8  *Source
  )
{
  return (RPM_EBS_U16)Source[0] | ((RPM_EBS_U16)Source[1] << 8);
}

static inline RPM_EBS_U32
RpmEbsLoad32 (
  const RPM_EBS_U8  *Source
  )
{
  return (RPM_EBS_U32)Source[0] |
         ((RPM_EBS_U32)Source[1] << 8) |
         ((RPM_EBS_U32)Source[2] << 16) |
         ((RPM_EBS_U32)Source[3] << 24);
}

static inline RPM_EBS_U64
RpmEbsLoad64 (
  const RPM_EBS_U8  *Source
  )
{
  return (RPM_EBS_U64)RpmEbsLoad32 (Source) |
         ((RPM_EBS_U64)RpmEbsLoad32 (Source + 4) << 32);
}

static inline void
RpmEbsStore16 (
  RPM_EBS_U8   *Destination,
  RPM_EBS_U16   Value
  )
{
  Destination[0] = (RPM_EBS_U8)Value;
  Destination[1] = (RPM_EBS_U8)(Value >> 8);
}

static inline void
RpmEbsStore32 (
  RPM_EBS_U8   *Destination,
  RPM_EBS_U32   Value
  )
{
  Destination[0] = (RPM_EBS_U8)Value;
  Destination[1] = (RPM_EBS_U8)(Value >> 8);
  Destination[2] = (RPM_EBS_U8)(Value >> 16);
  Destination[3] = (RPM_EBS_U8)(Value >> 24);
}

static inline void
RpmEbsStore64 (
  RPM_EBS_U8   *Destination,
  RPM_EBS_U64   Value
  )
{
  RpmEbsStore32 (Destination, (RPM_EBS_U32)Value);
  RpmEbsStore32 (Destination + 4, (RPM_EBS_U32)(Value >> 32));
}

static inline void
RpmEbsZero (
  RPM_EBS_U8  *Data,
  RPM_EBS_U32  Length
  )
{
  RPM_EBS_U32  Index;

  for (Index = 0; Index < Length; Index++) { Data[Index] = 0; }
}

static inline void
RpmEbsCaptureWriteTailDiag (
  RPM_EBS_U8                     *Record,
  const RPM_EBS_TAIL_DIAG_RAW    *Tail
  )
{
  RPM_EBS_U8  *Raw;

  if ((Record == (RPM_EBS_U8 *)0) || (Tail == (const RPM_EBS_TAIL_DIAG_RAW *)0)) { return; }
  Raw = Record + RPM_EBS_TAIL_DIAG_OFFSET;
  RpmEbsStore32 (Raw + 0u,  Tail->Magic);
  RpmEbsStore16 (Raw + 4u,  Tail->Version);
  RpmEbsStore16 (Raw + 6u,  Tail->Flags);
  RpmEbsStore16 (Raw + 8u,  Tail->AfterGlinkEntries);
  RpmEbsStore16 (Raw + 10u, Tail->OuterResumesAfterGlink);
  Raw[12] = Tail->DepthAtGlinkEnter;
  Raw[13] = Tail->DepthAtGlinkReturn;
  Raw[14] = Tail->DepthAtEbsSuccess;
  Raw[15] = Tail->MaxDepthAfterGlink;
  Raw[16] = Tail->FirstAfterKind;
  Raw[17] = Tail->FirstAfterTpl;
  RpmEbsStore16 (Raw + 18u, Tail->Attempt);
}

static inline RPM_EBS_U32
RpmEbsCaptureReadTailDiag (
  const RPM_EBS_U8          *Record,
  RPM_EBS_TAIL_DIAG_RAW     *Tail
  )
{
  const RPM_EBS_U8  *Raw;

  if ((Record == (const RPM_EBS_U8 *)0) || (Tail == (RPM_EBS_TAIL_DIAG_RAW *)0)) { return 0u; }
  Raw = Record + RPM_EBS_TAIL_DIAG_OFFSET;
  Tail->Magic                  = RpmEbsLoad32 (Raw + 0u);
  Tail->Version                = RpmEbsLoad16 (Raw + 4u);
  Tail->Flags                  = RpmEbsLoad16 (Raw + 6u);
  Tail->AfterGlinkEntries      = RpmEbsLoad16 (Raw + 8u);
  Tail->OuterResumesAfterGlink = RpmEbsLoad16 (Raw + 10u);
  Tail->DepthAtGlinkEnter      = Raw[12];
  Tail->DepthAtGlinkReturn     = Raw[13];
  Tail->DepthAtEbsSuccess      = Raw[14];
  Tail->MaxDepthAfterGlink     = Raw[15];
  Tail->FirstAfterKind         = Raw[16];
  Tail->FirstAfterTpl          = Raw[17];
  Tail->Attempt                = RpmEbsLoad16 (Raw + 18u);
  return ((Tail->Magic == RPM_EBS_TAIL_DIAG_RAW_MAGIC) &&
          (Tail->Version == RPM_EBS_TAIL_DIAG_RAW_VERSION)) ? 1u : 0u;
}
static inline RPM_EBS_U32
RpmEbsCrc32 (
  const RPM_EBS_U8  *Data,
  RPM_EBS_U32        Length
  )
{
  RPM_EBS_U32  Crc;
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Bit;

  Crc = 0xffffffffu;
  for (Index = 0; Index < Length; Index++) {
    Crc ^= Data[Index];
    for (Bit = 0; Bit < 8; Bit++) {
      Crc = (Crc >> 1) ^ ((0u - (Crc & 1u)) & 0xedb88320u);
    }
  }
  return Crc ^ 0xffffffffu;
}

static inline RPM_EBS_U8 *
RpmEbsEventAddress (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Index
  )
{
  return Record + RPM_EBS_CAPTURE_HEADER_SIZE + Index * RPM_EBS_CAPTURE_EVENT_SIZE;
}

static inline RPM_EBS_U32
RpmEbsEventStageCount (
  const RPM_EBS_U8  *Record,
  RPM_EBS_U32        Attempt,
  RPM_EBS_U32        Stage
  )
{
  RPM_EBS_U32  Count;
  RPM_EBS_U32  Index;
  RPM_EBS_U32  EventCount;

  EventCount = RpmEbsLoad32 (Record + RPM_EBS_HDR_EVENT_COUNT);
  Count = 0;
  for (Index = 0; Index < EventCount; Index++) {
    const RPM_EBS_U8 *Event = Record + RPM_EBS_CAPTURE_HEADER_SIZE +
                              Index * RPM_EBS_CAPTURE_EVENT_SIZE;
    if ((RpmEbsLoad32 (Event + RPM_EBS_EVT_ATTEMPT) == Attempt) &&
        (RpmEbsLoad32 (Event + RPM_EBS_EVT_STAGE) == Stage)) {
      Count++;
    }
  }
  return Count;
}

static inline RPM_EBS_U32
RpmEbsAttemptEnded (
  const RPM_EBS_U8  *Record,
  RPM_EBS_U32        Attempt
  )
{
  return (RpmEbsEventStageCount (Record, Attempt, RPM_EBS_STAGE_EBS_SUCCESS) != 0) ||
         (RpmEbsEventStageCount (Record, Attempt, RPM_EBS_STAGE_EBS_FAILED) != 0);
}

static inline void
RpmEbsCaptureReadDiagnostics (
  const RPM_EBS_U8       *Record,
  RPM_EBS_DIAGNOSTICS    *Diagnostics
  )
{
  if ((Record == (const RPM_EBS_U8 *)0) || (Diagnostics == (RPM_EBS_DIAGNOSTICS *)0)) {
    return;
  }
  Diagnostics->Magic                  = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_MAGIC);
  Diagnostics->Version                = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_VERSION);
  Diagnostics->Flags                  = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_FLAGS);
  Diagnostics->GateHits               = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_GATE_HITS);
  Diagnostics->GateRejects            = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_GATE_REJECTS);
  Diagnostics->GateLastReject         = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_GATE_LAST_REJECT);
  Diagnostics->AllocHookCalls         = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_CALLS);
  Diagnostics->AllocHookCandidates    = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_CANDIDATES);
  Diagnostics->AllocHookRejects       = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_REJECTS);
  Diagnostics->AllocFirstReject       = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_FIRST_REJECT);
  Diagnostics->AllocRejectMask        = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_REJECT_MASK);
  Diagnostics->AllocBlockedState      = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_BLOCKED_STATE);
  Diagnostics->AllocFiltered          = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_ALLOC_FILTERED);
  Diagnostics->TrackerReady           = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_READY);
  Diagnostics->TrackerFailClosed      = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_FAIL_CLOSED);
  Diagnostics->TrackerAllocSuccess    = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_ALLOC_SUCCESS);
  Diagnostics->TrackerAllocFailure    = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_ALLOC_FAILURE);
  Diagnostics->TrackerNextGeneration  = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_NEXT_GEN);
  Diagnostics->TrackerNextSequence    = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_TRACKER_NEXT_SEQ);
  Diagnostics->NpaSamplesOk           = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_SAMPLES_OK);
  Diagnostics->NpaSamplesFailed       = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_SAMPLES_FAILED);
  Diagnostics->NpaBeforeTokenReason   = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_BEFORE_TOKEN_REASON);
  Diagnostics->NpaBeforeSampleReason  = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_BEFORE_SAMPLE_REASON);
  Diagnostics->NpaAfterTokenReason    = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_AFTER_TOKEN_REASON);
  Diagnostics->NpaAfterSampleReason   = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_NPA_AFTER_SAMPLE_REASON);
  Diagnostics->Reserved               = RpmEbsLoad32 (Record + RPM_EBS_HDR_DIAG_RESERVED);
}

static inline void
RpmEbsCaptureWriteDiagnostics (
  RPM_EBS_U8                   *Record,
  const RPM_EBS_DIAGNOSTICS    *Diagnostics
  )
{
  if ((Record == (RPM_EBS_U8 *)0) || (Diagnostics == (const RPM_EBS_DIAGNOSTICS *)0)) {
    return;
  }
  RpmEbsZero (Record + RPM_EBS_HDR_DIAG_MAGIC, RPM_EBS_DIAG_REGION_SIZE);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_MAGIC, Diagnostics->Magic);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_VERSION, Diagnostics->Version);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_FLAGS, Diagnostics->Flags);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_GATE_HITS, Diagnostics->GateHits);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_GATE_REJECTS, Diagnostics->GateRejects);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_GATE_LAST_REJECT, Diagnostics->GateLastReject);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_CALLS, Diagnostics->AllocHookCalls);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_CANDIDATES, Diagnostics->AllocHookCandidates);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_HOOK_REJECTS, Diagnostics->AllocHookRejects);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_FIRST_REJECT, Diagnostics->AllocFirstReject);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_REJECT_MASK, Diagnostics->AllocRejectMask);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_BLOCKED_STATE, Diagnostics->AllocBlockedState);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_ALLOC_FILTERED, Diagnostics->AllocFiltered);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_READY, Diagnostics->TrackerReady);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_FAIL_CLOSED, Diagnostics->TrackerFailClosed);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_ALLOC_SUCCESS, Diagnostics->TrackerAllocSuccess);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_ALLOC_FAILURE, Diagnostics->TrackerAllocFailure);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_NEXT_GEN, Diagnostics->TrackerNextGeneration);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_TRACKER_NEXT_SEQ, Diagnostics->TrackerNextSequence);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_SAMPLES_OK, Diagnostics->NpaSamplesOk);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_SAMPLES_FAILED, Diagnostics->NpaSamplesFailed);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_BEFORE_TOKEN_REASON, Diagnostics->NpaBeforeTokenReason);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_BEFORE_SAMPLE_REASON, Diagnostics->NpaBeforeSampleReason);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_AFTER_TOKEN_REASON, Diagnostics->NpaAfterTokenReason);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_NPA_AFTER_SAMPLE_REASON, Diagnostics->NpaAfterSampleReason);
  RpmEbsStore32 (Record + RPM_EBS_HDR_DIAG_RESERVED, Diagnostics->Reserved);
}

static inline int
RpmEbsCaptureDiagnosticsValid (
  const RPM_EBS_DIAGNOSTICS  *Diagnostics
  )
{
  return ((Diagnostics != (const RPM_EBS_DIAGNOSTICS *)0) &&
          (Diagnostics->Magic == RPM_EBS_DIAG_MAGIC) &&
          (Diagnostics->Version == RPM_EBS_DIAG_VERSION)) ? 1 : 0;
}

static inline void
RpmEbsCaptureReadTrackerDiagnostics (
  const RPM_EBS_U8               *Record,
  RPM_EBS_TRACKER_DIAGNOSTICS    *Diagnostics
  )
{
  const RPM_EBS_U8  *Raw;

  if ((Record == (const RPM_EBS_U8 *)0) ||
      (Diagnostics == (RPM_EBS_TRACKER_DIAGNOSTICS *)0)) {
    return;
  }
  Raw = Record + RPM_EBS_TRACKER_DIAG_OFFSET;
  Diagnostics->Magic                 = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_MAGIC_OFF);
  Diagnostics->Version               = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_VERSION_OFF);
  Diagnostics->TrackerVersion        = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_TRACKER_VERSION_OFF);
  Diagnostics->TrackerCapacity       = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_CAPACITY_OFF);
  Diagnostics->TrackerStructSize     = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_STRUCT_SIZE_OFF);
  Diagnostics->TrackerReady          = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_READY_OFF);
  Diagnostics->TrackerFailClosed     = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_FAIL_CLOSED_OFF);
  Diagnostics->TrackerCloseReason    = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_CLOSE_REASON_OFF);
  Diagnostics->AllocSuccess          = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_ALLOC_SUCCESS_OFF);
  Diagnostics->AllocFailure          = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_ALLOC_FAILURE_OFF);
  Diagnostics->RecordReject          = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_RECORD_REJECT_OFF);
  Diagnostics->FreeSuccess           = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_SUCCESS_OFF);
  Diagnostics->FreeUnknown           = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_UNKNOWN_OFF);
  Diagnostics->FreeDouble            = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_DOUBLE_OFF);
  Diagnostics->ReuseDetected         = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_REUSE_OFF);
  Diagnostics->EvictedTombstones     = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_EVICTED_OFF);
  Diagnostics->DuplicateLive         = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_DUPLICATE_OFF);
  Diagnostics->InvalidArguments      = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_INVALID_ARGS_OFF);
  Diagnostics->NextGeneration        = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_NEXT_GENERATION_OFF);
  Diagnostics->NextSequence          = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_NEXT_SEQUENCE_OFF);
  Diagnostics->LiveCount             = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_LIVE_COUNT_OFF);
  Diagnostics->PeakLive              = RpmEbsLoad32 (Raw + RPM_EBS_TRACKER_DIAG_PEAK_LIVE_OFF);
}

static inline void
RpmEbsCaptureWriteTrackerDiagnostics (
  RPM_EBS_U8                         *Record,
  const RPM_EBS_TRACKER_DIAGNOSTICS  *Diagnostics
  )
{
  RPM_EBS_U8  *Raw;

  if ((Record == (RPM_EBS_U8 *)0) ||
      (Diagnostics == (const RPM_EBS_TRACKER_DIAGNOSTICS *)0)) {
    return;
  }
  Raw = Record + RPM_EBS_TRACKER_DIAG_OFFSET;
  RpmEbsZero (Raw, RPM_EBS_TRACKER_DIAG_DATA_SIZE);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_MAGIC_OFF, Diagnostics->Magic);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_VERSION_OFF, Diagnostics->Version);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_TRACKER_VERSION_OFF, Diagnostics->TrackerVersion);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_CAPACITY_OFF, Diagnostics->TrackerCapacity);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_STRUCT_SIZE_OFF, Diagnostics->TrackerStructSize);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_READY_OFF, Diagnostics->TrackerReady);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_FAIL_CLOSED_OFF, Diagnostics->TrackerFailClosed);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_CLOSE_REASON_OFF, Diagnostics->TrackerCloseReason);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_ALLOC_SUCCESS_OFF, Diagnostics->AllocSuccess);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_ALLOC_FAILURE_OFF, Diagnostics->AllocFailure);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_RECORD_REJECT_OFF, Diagnostics->RecordReject);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_SUCCESS_OFF, Diagnostics->FreeSuccess);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_UNKNOWN_OFF, Diagnostics->FreeUnknown);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_FREE_DOUBLE_OFF, Diagnostics->FreeDouble);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_REUSE_OFF, Diagnostics->ReuseDetected);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_EVICTED_OFF, Diagnostics->EvictedTombstones);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_DUPLICATE_OFF, Diagnostics->DuplicateLive);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_INVALID_ARGS_OFF, Diagnostics->InvalidArguments);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_NEXT_GENERATION_OFF, Diagnostics->NextGeneration);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_NEXT_SEQUENCE_OFF, Diagnostics->NextSequence);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_LIVE_COUNT_OFF, Diagnostics->LiveCount);
  RpmEbsStore32 (Raw + RPM_EBS_TRACKER_DIAG_PEAK_LIVE_OFF, Diagnostics->PeakLive);
}

static inline int
RpmEbsCaptureTrackerDiagnosticsValid (
  const RPM_EBS_TRACKER_DIAGNOSTICS  *Diagnostics
  )
{
  return ((Diagnostics != (const RPM_EBS_TRACKER_DIAGNOSTICS *)0) &&
          (Diagnostics->Magic == RPM_EBS_TRACKER_DIAG_MAGIC) &&
          (Diagnostics->Version == RPM_EBS_TRACKER_DIAG_VERSION)) ? 1 : 0;
}

static inline RPM_EBS_U32
RpmEbsCaptureReadHeader (
  const RPM_EBS_U8  *Record,
  RPM_EBS_HEADER    *Header
  )
{
  RPM_EBS_U32  Index;

  if ((Record == (const RPM_EBS_U8 *)0) || (Header == (RPM_EBS_HEADER *)0)) {
    return 0;
  }
  if ((Record[0] != 'R') || (Record[1] != 'E') || (Record[2] != 'B') || (Record[3] != 'S')) {
    return 0;
  }
  Header->Version             = RpmEbsLoad16 (Record + RPM_EBS_HDR_VERSION);
  Header->HeaderSize          = RpmEbsLoad16 (Record + RPM_EBS_HDR_HEADER_SIZE);
  Header->TotalSize           = RpmEbsLoad32 (Record + RPM_EBS_HDR_TOTAL_SIZE);
  Header->State               = RpmEbsLoad32 (Record + RPM_EBS_HDR_STATE);
  Header->BootNonce           = RpmEbsLoad64 (Record + RPM_EBS_HDR_BOOT_NONCE);
  Header->EventCount          = RpmEbsLoad32 (Record + RPM_EBS_HDR_EVENT_COUNT);
  Header->NextSequence        = RpmEbsLoad32 (Record + RPM_EBS_HDR_NEXT_SEQUENCE);
  Header->LastTick            = RpmEbsLoad64 (Record + RPM_EBS_HDR_LAST_TICK);
  Header->AttemptsUsed        = RpmEbsLoad32 (Record + RPM_EBS_HDR_ATTEMPTS_USED);
  Header->LastSuccessAttempt  = RpmEbsLoad32 (Record + RPM_EBS_HDR_LAST_SUCCESS_ATTEMPT);
  Header->NpaImageBase        = RpmEbsLoad64 (Record + RPM_EBS_HDR_NPA_IMAGE_BASE);
  Header->NpaImageSize        = RpmEbsLoad64 (Record + RPM_EBS_HDR_NPA_IMAGE_SIZE);
  Header->GlinkImageBase      = RpmEbsLoad64 (Record + RPM_EBS_HDR_GLINK_IMAGE_BASE);
  Header->GlinkImageSize      = RpmEbsLoad64 (Record + RPM_EBS_HDR_GLINK_IMAGE_SIZE);
  for (Index = 0; Index < 32u; Index++) {
    Header->NpaSha256[Index] = Record[RPM_EBS_HDR_NPA_SHA256 + Index];
    Header->GlinkSha256[Index] = Record[RPM_EBS_HDR_GLINK_SHA256 + Index];
  }
  Header->CaptureFailures     = RpmEbsLoad32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES);

  if ((Header->Version != RPM_EBS_CAPTURE_VERSION) ||
      (Header->HeaderSize != RPM_EBS_CAPTURE_HEADER_SIZE) ||
      (Header->TotalSize != RPM_EBS_CAPTURE_SIZE) ||
      (Header->EventCount > RPM_EBS_CAPTURE_MAX_EVENTS) ||
      ((Header->State != 1u) && (Header->State != 2u))) {
    return 0;
  }
  return 1;
}

static inline RPM_EBS_U32
RpmEbsCaptureReadEvent (
  const RPM_EBS_U8  *Record,
  RPM_EBS_U32        Index,
  RPM_EBS_EVENT     *Event
  )
{
  const RPM_EBS_U8  *Raw;
  RPM_EBS_U32        Field;

  if ((Record == (const RPM_EBS_U8 *)0) || (Event == (RPM_EBS_EVENT *)0)) {
    return 0;
  }
  if ((Index >= RPM_EBS_CAPTURE_MAX_EVENTS) ||
      (Index >= RpmEbsLoad32 (Record + RPM_EBS_HDR_EVENT_COUNT))) {
    return 0;
  }
  Raw = Record + RPM_EBS_CAPTURE_HEADER_SIZE + Index * RPM_EBS_CAPTURE_EVENT_SIZE;
  Event->Sequence         = RpmEbsLoad32 (Raw + RPM_EBS_EVT_SEQUENCE);
  Event->Attempt          = RpmEbsLoad32 (Raw + RPM_EBS_EVT_ATTEMPT);
  Event->Stage            = RpmEbsLoad32 (Raw + RPM_EBS_EVT_STAGE);
  Event->Flags            = RpmEbsLoad32 (Raw + RPM_EBS_EVT_FLAGS);
  Event->Tick             = RpmEbsLoad64 (Raw + RPM_EBS_EVT_TICK);
  Event->ImageBase        = RpmEbsLoad64 (Raw + RPM_EBS_EVT_IMAGE_BASE);
  Event->CallbackAddress  = RpmEbsLoad64 (Raw + RPM_EBS_EVT_CALLBACK);
  Event->MqContext        = RpmEbsLoad64 (Raw + RPM_EBS_EVT_MQ_CONTEXT);
  for (Field = 0; Field < 4u; Field++) {
    Event->CountFirst[Field]  = RpmEbsLoad32 (Raw + RPM_EBS_EVT_COUNT_FIRST + Field * 4u);
    Event->CountSecond[Field] = RpmEbsLoad32 (Raw + RPM_EBS_EVT_COUNT_SECOND + Field * 4u);
  }
  Event->QueueValidMask    = RpmEbsLoad32 (Raw + RPM_EBS_EVT_QUEUE_VALID_MASK);
  Event->QueueStableMask   = RpmEbsLoad32 (Raw + RPM_EBS_EVT_QUEUE_STABLE_MASK);
  Event->WaiterFirst       = RpmEbsLoad32 (Raw + RPM_EBS_EVT_WAITER_FIRST);
  Event->WaiterSecond      = RpmEbsLoad32 (Raw + RPM_EBS_EVT_WAITER_SECOND);
  Event->MessageIdFirst    = RpmEbsLoad32 (Raw + RPM_EBS_EVT_MSGID_FIRST);
  Event->MessageIdSecond   = RpmEbsLoad32 (Raw + RPM_EBS_EVT_MSGID_SECOND);
  Event->ScalarValidMask   = RpmEbsLoad32 (Raw + RPM_EBS_EVT_SCALAR_VALID_MASK);
  Event->ScalarStableMask  = RpmEbsLoad32 (Raw + RPM_EBS_EVT_SCALAR_STABLE_MASK);
  Event->FailureReason     = RpmEbsLoad32 (Raw + RPM_EBS_EVT_FAILURE_REASON);
  Event->AllocationGeneration = RpmEbsLoad32 (Raw + RPM_EBS_EVT_ALLOCATION_GENERATION);
  Event->AllocationSequence   = RpmEbsLoad32 (Raw + RPM_EBS_EVT_ALLOCATION_SEQUENCE);
  return 1;
}
static inline void
RpmEbsCaptureNormalizeSnapshot (
  const RPM_EBS_READ_SET  *Reads,
  RPM_EBS_SNAPSHOT        *Snapshot
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U32  ListInvalid;
  RPM_EBS_U32  CountChanged;
  RPM_EBS_U32  ScalarInvalid;
  RPM_EBS_U32  ScalarChanged;

  if (Snapshot == (RPM_EBS_SNAPSHOT *)0) { return; }
  Snapshot->ContextValid      = 0;
  Snapshot->Context           = 0;
  Snapshot->QueueValidMask    = 0;
  Snapshot->QueueStableMask   = 0;
  for (Index = 0; Index < 4u; Index++) {
    Snapshot->CountFirst[Index]  = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot->CountSecond[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  }
  Snapshot->WaiterFirst       = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Snapshot->WaiterSecond      = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Snapshot->MessageIdFirst    = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Snapshot->MessageIdSecond   = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  Snapshot->ScalarValidMask   = 0;
  Snapshot->ScalarStableMask  = 0;
  Snapshot->FailureReason     = RPM_EBS_FAILURE_CONTEXT_INVALID;
  Snapshot->SnapshotValid     = 0;

  if ((Reads == (const RPM_EBS_READ_SET *)0) ||
      (Reads->ContextValid == 0) || (Reads->Context == 0)) {
    return;
  }
  Snapshot->ContextValid = 1;
  Snapshot->Context      = Reads->Context;

  ListInvalid = 0;
  CountChanged = 0;
  for (Index = 0; Index < 4u; Index++) {
    if ((Reads->ListValidMask & (1u << Index)) != 0u) {
      if ((Reads->CountFirst[Index] == RPM_EBS_CAPTURE_COUNT_UNKNOWN) ||
          (Reads->CountSecond[Index] == RPM_EBS_CAPTURE_COUNT_UNKNOWN)) {
        ListInvalid = 1;
      } else {
        Snapshot->CountFirst[Index]  = Reads->CountFirst[Index];
        Snapshot->CountSecond[Index] = Reads->CountSecond[Index];
        Snapshot->QueueValidMask |= (1u << Index);
        if (Reads->CountFirst[Index] == Reads->CountSecond[Index]) {
          Snapshot->QueueStableMask |= (1u << Index);
        } else {
          CountChanged = 1;
        }
      }
    } else {
      ListInvalid = 1;
    }
  }

  ScalarInvalid = 0;
  ScalarChanged = 0;
  if ((Reads->ScalarValidMask & 1u) != 0u) {
    if ((Reads->WaiterFirst == RPM_EBS_CAPTURE_COUNT_UNKNOWN) ||
        (Reads->WaiterSecond == RPM_EBS_CAPTURE_COUNT_UNKNOWN)) {
      ScalarInvalid = 1;
    } else {
      Snapshot->WaiterFirst  = Reads->WaiterFirst;
      Snapshot->WaiterSecond = Reads->WaiterSecond;
      Snapshot->ScalarValidMask |= 1u;
      if (Reads->WaiterFirst == Reads->WaiterSecond) {
        Snapshot->ScalarStableMask |= 1u;
      } else {
        ScalarChanged = 1;
      }
    }
  } else {
    ScalarInvalid = 1;
  }
  if ((Reads->ScalarValidMask & 2u) != 0u) {
    if ((Reads->MessageIdFirst == RPM_EBS_CAPTURE_COUNT_UNKNOWN) ||
        (Reads->MessageIdSecond == RPM_EBS_CAPTURE_COUNT_UNKNOWN)) {
      ScalarInvalid = 1;
    } else {
      Snapshot->MessageIdFirst  = Reads->MessageIdFirst;
      Snapshot->MessageIdSecond = Reads->MessageIdSecond;
      Snapshot->ScalarValidMask |= 2u;
      if (Reads->MessageIdFirst == Reads->MessageIdSecond) {
        Snapshot->ScalarStableMask |= 2u;
      } else {
        ScalarChanged = 1;
      }
    }
  } else {
    ScalarInvalid = 1;
  }

  if (ListInvalid != 0u) {
    Snapshot->FailureReason = RPM_EBS_FAILURE_LIST_INVALID;
  } else if (CountChanged != 0u) {
    Snapshot->FailureReason = RPM_EBS_FAILURE_COUNT_CHANGED;
  } else if (ScalarInvalid != 0u) {
    Snapshot->FailureReason = RPM_EBS_FAILURE_SCALAR_INVALID;
  } else if (ScalarChanged != 0u) {
    Snapshot->FailureReason = RPM_EBS_FAILURE_SCALAR_CHANGED;
  } else {
    Snapshot->FailureReason = RPM_EBS_FAILURE_NONE;
  }

  if ((Snapshot->QueueValidMask == 0x0fu) &&
      (Snapshot->QueueStableMask == 0x0fu) &&
      (Snapshot->ScalarValidMask == 0x03u) &&
      (Snapshot->ScalarStableMask == 0x03u) &&
      (Snapshot->FailureReason == RPM_EBS_FAILURE_NONE)) {
    Snapshot->SnapshotValid = 1;
  }
}

static inline RPM_EBS_U32
RpmEbsCaptureEffectiveCount (
  const RPM_EBS_SNAPSHOT  *Snapshot,
  RPM_EBS_U32              Queue
  )
{
  RPM_EBS_U32  Bit;

  if ((Snapshot == (const RPM_EBS_SNAPSHOT *)0) || (Queue >= 4u)) {
    return RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  }
  Bit = 1u << Queue;
  if ((Snapshot->QueueValidMask & Bit) == 0u) { return RPM_EBS_CAPTURE_COUNT_UNKNOWN; }
  if ((Snapshot->QueueStableMask & Bit) == 0u) { return RPM_EBS_CAPTURE_COUNT_UNKNOWN; }
  if (Snapshot->CountFirst[Queue] == RPM_EBS_CAPTURE_COUNT_UNKNOWN) {
    return RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  }
  return Snapshot->CountFirst[Queue];
}

static inline RPM_EBS_U32
RpmEbsCaptureAppendEventEx (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U32   Flags,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U64   MqContext,
  const RPM_EBS_SNAPSHOT  *Snapshot,
  RPM_EBS_U32   FailureReason,
  RPM_EBS_U32   AllocationGeneration,
  RPM_EBS_U32   AllocationSequence
  )
{
  RPM_EBS_U8  *Raw;
  RPM_EBS_U32  Count;
  RPM_EBS_U32  Sequence;
  RPM_EBS_U64  LastTick;
  RPM_EBS_U32  Failures;
  RPM_EBS_U32  Index;

  if ((Record == (RPM_EBS_U8 *)0) ||
      (RpmEbsLoad32 (Record + RPM_EBS_HDR_STATE) != 1u)) {
    return 0;
  }
  Count = RpmEbsLoad32 (Record + RPM_EBS_HDR_EVENT_COUNT);
  if (Count >= RPM_EBS_CAPTURE_MAX_EVENTS) {
    Failures = RpmEbsLoad32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES) |
               RPM_EBS_CAPTURE_FAIL_OVERFLOW;
    RpmEbsStore32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES, Failures);
    return 0;
  }
  LastTick = RpmEbsLoad64 (Record + RPM_EBS_HDR_LAST_TICK);
  if ((Count != 0u) && (Tick < LastTick)) {
    Failures = RpmEbsLoad32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES) |
               RPM_EBS_CAPTURE_FAIL_NON_MONOTONIC;
    RpmEbsStore32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES, Failures);
    return 0;
  }
  Sequence = RpmEbsLoad32 (Record + RPM_EBS_HDR_NEXT_SEQUENCE);
  if (Sequence == 0u) { Sequence = 1u; }

  Raw = RpmEbsEventAddress (Record, Count);
  RpmEbsZero (Raw, RPM_EBS_CAPTURE_EVENT_SIZE);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_SEQUENCE, Sequence);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_ATTEMPT, Attempt);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_STAGE, Stage);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_FLAGS, Flags | RPM_EBS_EVENT_FLAG_PRESENT);
  RpmEbsStore64 (Raw + RPM_EBS_EVT_TICK, Tick);
  RpmEbsStore64 (Raw + RPM_EBS_EVT_IMAGE_BASE, ImageBase);
  RpmEbsStore64 (Raw + RPM_EBS_EVT_CALLBACK, CallbackAddress);
  RpmEbsStore64 (Raw + RPM_EBS_EVT_MQ_CONTEXT, MqContext);
  for (Index = 0; Index < 4u; Index++) {
    if (Snapshot != (const RPM_EBS_SNAPSHOT *)0) {
      RpmEbsStore32 (Raw + RPM_EBS_EVT_COUNT_FIRST + Index * 4u, Snapshot->CountFirst[Index]);
      RpmEbsStore32 (Raw + RPM_EBS_EVT_COUNT_SECOND + Index * 4u, Snapshot->CountSecond[Index]);
    } else {
      RpmEbsStore32 (Raw + RPM_EBS_EVT_COUNT_FIRST + Index * 4u, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
      RpmEbsStore32 (Raw + RPM_EBS_EVT_COUNT_SECOND + Index * 4u, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    }
  }
  if (Snapshot != (const RPM_EBS_SNAPSHOT *)0) {
    RpmEbsStore32 (Raw + RPM_EBS_EVT_QUEUE_VALID_MASK, Snapshot->QueueValidMask);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_QUEUE_STABLE_MASK, Snapshot->QueueStableMask);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_WAITER_FIRST, Snapshot->WaiterFirst);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_WAITER_SECOND, Snapshot->WaiterSecond);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_MSGID_FIRST, Snapshot->MessageIdFirst);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_MSGID_SECOND, Snapshot->MessageIdSecond);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_SCALAR_VALID_MASK, Snapshot->ScalarValidMask);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_SCALAR_STABLE_MASK, Snapshot->ScalarStableMask);
  } else {
    RpmEbsStore32 (Raw + RPM_EBS_EVT_QUEUE_VALID_MASK, 0u);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_QUEUE_STABLE_MASK, 0u);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_WAITER_FIRST, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_WAITER_SECOND, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_MSGID_FIRST, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_MSGID_SECOND, RPM_EBS_CAPTURE_COUNT_UNKNOWN);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_SCALAR_VALID_MASK, 0u);
    RpmEbsStore32 (Raw + RPM_EBS_EVT_SCALAR_STABLE_MASK, 0u);
  }
  RpmEbsStore32 (Raw + RPM_EBS_EVT_FAILURE_REASON, FailureReason);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_ALLOCATION_GENERATION, AllocationGeneration);
  RpmEbsStore32 (Raw + RPM_EBS_EVT_ALLOCATION_SEQUENCE, AllocationSequence);
  RpmEbsStore32 (Record + RPM_EBS_HDR_EVENT_COUNT, Count + 1u);
  RpmEbsStore32 (Record + RPM_EBS_HDR_NEXT_SEQUENCE, Sequence + 1u);
  RpmEbsStore64 (Record + RPM_EBS_HDR_LAST_TICK, Tick);
  return 1;
}

static inline RPM_EBS_U32
RpmEbsCaptureAppendEvent (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U32   Flags,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U64   MqContext,
  const RPM_EBS_SNAPSHOT  *Snapshot,
  RPM_EBS_U32   FailureReason
  )
{
  return RpmEbsCaptureAppendEventEx (Record, Attempt, Stage, Flags, Tick,
                                     ImageBase, CallbackAddress, MqContext,
                                     Snapshot, FailureReason, 0u, 0u);
}

static inline RPM_EBS_U32
RpmEbsCaptureInit (
  RPM_EBS_U8   *Record,
  RPM_EBS_U64   BootNonce,
  RPM_EBS_U64   NpaImageBase,
  RPM_EBS_U64   NpaImageSize,
  const RPM_EBS_U8 NpaSha256[32],
  RPM_EBS_U64   GlinkImageBase,
  RPM_EBS_U64   GlinkImageSize,
  const RPM_EBS_U8 GlinkSha256[32]
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U32  NpaNonZero;
  RPM_EBS_U32  GlinkNonZero;

  if ((Record == (RPM_EBS_U8 *)0) || (BootNonce == 0u) ||
      (NpaImageBase == 0u) || (GlinkImageBase == 0u) ||
      (NpaImageSize != RPM_EBS_NPA_IMAGE_SIZE) ||
      (GlinkImageSize != RPM_EBS_GLINK_IMAGE_SIZE) ||
      (NpaSha256 == (const RPM_EBS_U8 *)0) ||
      (GlinkSha256 == (const RPM_EBS_U8 *)0)) {
    return 0;
  }
  if (!(NpaImageBase + NpaImageSize <= GlinkImageBase) &&
      !(GlinkImageBase + GlinkImageSize <= NpaImageBase)) {
    return 0;
  }
  RpmEbsZero (Record, RPM_EBS_CAPTURE_SIZE);
  Record[0] = 'R'; Record[1] = 'E'; Record[2] = 'B'; Record[3] = 'S';
  RpmEbsStore16 (Record + RPM_EBS_HDR_VERSION, RPM_EBS_CAPTURE_VERSION);
  RpmEbsStore16 (Record + RPM_EBS_HDR_HEADER_SIZE, RPM_EBS_CAPTURE_HEADER_SIZE);
  RpmEbsStore32 (Record + RPM_EBS_HDR_TOTAL_SIZE, RPM_EBS_CAPTURE_SIZE);
  RpmEbsStore32 (Record + RPM_EBS_HDR_STATE, 1u);
  RpmEbsStore64 (Record + RPM_EBS_HDR_BOOT_NONCE, BootNonce);
  RpmEbsStore32 (Record + RPM_EBS_HDR_NEXT_SEQUENCE, 1u);
  RpmEbsStore64 (Record + RPM_EBS_HDR_NPA_IMAGE_BASE, NpaImageBase);
  RpmEbsStore64 (Record + RPM_EBS_HDR_NPA_IMAGE_SIZE, NpaImageSize);
  RpmEbsStore64 (Record + RPM_EBS_HDR_GLINK_IMAGE_BASE, GlinkImageBase);
  RpmEbsStore64 (Record + RPM_EBS_HDR_GLINK_IMAGE_SIZE, GlinkImageSize);
  NpaNonZero = 0;
  GlinkNonZero = 0;
  for (Index = 0; Index < 32u; Index++) {
    Record[RPM_EBS_HDR_NPA_SHA256 + Index] = NpaSha256[Index];
    Record[RPM_EBS_HDR_GLINK_SHA256 + Index] = GlinkSha256[Index];
    NpaNonZero |= NpaSha256[Index];
    GlinkNonZero |= GlinkSha256[Index];
  }
  return (NpaNonZero != 0u) && (GlinkNonZero != 0u);
}

static inline RPM_EBS_U32
RpmEbsCaptureBeginAttempt (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U64   Tick
  )
{
  RPM_EBS_U32  Used;

  if ((Record == (RPM_EBS_U8 *)0) ||
      (RpmEbsLoad32 (Record + RPM_EBS_HDR_STATE) != 1u) ||
      (Attempt == 0u) || (Attempt > RPM_EBS_CAPTURE_MAX_ATTEMPTS)) {
    return 0;
  }
  Used = RpmEbsLoad32 (Record + RPM_EBS_HDR_ATTEMPTS_USED);
  if ((Attempt != Used + 1u) || ((Used != 0u) && (RpmEbsAttemptEnded (Record, Used) == 0u))) {
    RPM_EBS_U32 Failures = RpmEbsLoad32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES) |
                           RPM_EBS_CAPTURE_FAIL_ATTEMPT_ORDER;
    RpmEbsStore32 (Record + RPM_EBS_HDR_CAPTURE_FAILURES, Failures);
    return 0;
  }
  if (RpmEbsCaptureAppendEvent (Record, Attempt, RPM_EBS_STAGE_ATTEMPT_BEGIN, 0u,
                                Tick, 0u, 0u, 0u, (const RPM_EBS_SNAPSHOT *)0,
                                RPM_EBS_FAILURE_NONE) == 0u) {
    return 0;
  }
  RpmEbsStore32 (Record + RPM_EBS_HDR_ATTEMPTS_USED, Attempt);
  return 1;
}

static inline RPM_EBS_U32
RpmEbsCaptureRecordBoundaryInternal (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U32   ImageIdentityOk,
  const RPM_EBS_READ_SET *Reads,
  RPM_EBS_U32   FailureOverride,
  RPM_EBS_U32   AllocationGeneration,
  RPM_EBS_U32   AllocationSequence
  )
{
  RPM_EBS_HEADER   Header;
  RPM_EBS_SNAPSHOT Snapshot;
  RPM_EBS_SNAPSHOT *SnapshotPtr;
  RPM_EBS_U32      Used;
  RPM_EBS_U32      Flags;
  RPM_EBS_U32      Failure;
  RPM_EBS_U32      IsNpa;
  RPM_EBS_U32      IdentityOk;

  if ((Record == (RPM_EBS_U8 *)0) || !RpmEbsCaptureReadHeader (Record, &Header) ||
      (Header.State != 1u) ||
      (Attempt == 0u) || (Attempt != Header.AttemptsUsed) ||
      (RpmEbsAttemptEnded (Record, Attempt) != 0u)) {
    return 0;
  }
  if ((Stage != RPM_EBS_STAGE_NPA_BEFORE) && (Stage != RPM_EBS_STAGE_NPA_AFTER) &&
      (Stage != RPM_EBS_STAGE_GLINK_BEFORE) && (Stage != RPM_EBS_STAGE_GLINK_AFTER)) {
    return 0;
  }
  IsNpa = (Stage == RPM_EBS_STAGE_NPA_BEFORE) || (Stage == RPM_EBS_STAGE_NPA_AFTER);
  IdentityOk = (ImageIdentityOk != 0u) &&
               (Header.NpaImageSize == RPM_EBS_NPA_IMAGE_SIZE) &&
               (Header.GlinkImageSize == RPM_EBS_GLINK_IMAGE_SIZE);
  if (IsNpa != 0u) {
    IdentityOk = IdentityOk &&
                 (ImageBase == Header.NpaImageBase) &&
                 (CallbackAddress == Header.NpaImageBase + RPM_EBS_NPA_CALLBACK_RVA);
  } else {
    IdentityOk = IdentityOk &&
                 (ImageBase == Header.GlinkImageBase) &&
                 (CallbackAddress == Header.GlinkImageBase + RPM_EBS_GLINK_CALLBACK_RVA);
  }

  RpmEbsCaptureNormalizeSnapshot (Reads, &Snapshot);
  SnapshotPtr = (Reads != (const RPM_EBS_READ_SET *)0) ? &Snapshot :
                                                     (RPM_EBS_SNAPSHOT *)0;
  if (IdentityOk == 0u) {
    RPM_EBS_U32 UnknownIndex;
    RpmEbsZero ((RPM_EBS_U8 *)&Snapshot, sizeof (Snapshot));
    for (UnknownIndex = 0; UnknownIndex < 4u; UnknownIndex++) {
      Snapshot.CountFirst[UnknownIndex]  = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
      Snapshot.CountSecond[UnknownIndex] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    }
    Snapshot.WaiterFirst       = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.WaiterSecond      = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.MessageIdFirst    = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.MessageIdSecond   = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.ContextValid      = 0;
    Snapshot.QueueValidMask    = 0;
    Snapshot.QueueStableMask   = 0;
    Snapshot.ScalarValidMask   = 0;
    Snapshot.ScalarStableMask  = 0;
    Snapshot.FailureReason     = RPM_EBS_FAILURE_CALLBACK_IDENTITY;
    Snapshot.SnapshotValid     = 0;
    SnapshotPtr = &Snapshot;
  }
  if ((FailureOverride != RPM_EBS_FAILURE_NONE) && (IdentityOk != 0u)) {
    RPM_EBS_U32 UnknownIndex;
    RpmEbsZero ((RPM_EBS_U8 *)&Snapshot, sizeof (Snapshot));
    for (UnknownIndex = 0; UnknownIndex < 4u; UnknownIndex++) {
      Snapshot.CountFirst[UnknownIndex]  = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
      Snapshot.CountSecond[UnknownIndex] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    }
    Snapshot.WaiterFirst       = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.WaiterSecond      = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.MessageIdFirst    = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.MessageIdSecond   = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.ContextValid      = 0;
    Snapshot.QueueValidMask    = 0;
    Snapshot.QueueStableMask   = 0;
    Snapshot.ScalarValidMask   = 0;
    Snapshot.ScalarStableMask  = 0;
    Snapshot.FailureReason     = FailureOverride;
    Snapshot.SnapshotValid     = 0;
    SnapshotPtr = &Snapshot;
  }

  Flags = 0u;
  if (IdentityOk != 0u) { Flags |= RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK; }
  if ((Stage == RPM_EBS_STAGE_NPA_AFTER) || (Stage == RPM_EBS_STAGE_GLINK_AFTER)) {
    Flags |= RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED;
  }
  Failure = RPM_EBS_FAILURE_NONE;
  if (SnapshotPtr != (RPM_EBS_SNAPSHOT *)0) {
    Flags |= RPM_EBS_EVENT_FLAG_SNAPSHOT_PRESENT;
    if (Snapshot.ContextValid != 0u) { Flags |= RPM_EBS_EVENT_FLAG_CONTEXT_VALID; }
    if (Snapshot.SnapshotValid != 0u) {
      Flags |= RPM_EBS_EVENT_FLAG_SNAPSHOT_VALID;
      if (Snapshot.QueueStableMask == 0x0fu) { Flags |= RPM_EBS_EVENT_FLAG_QUEUE_STABLE; }
      if (Snapshot.ScalarStableMask == 0x03u) { Flags |= RPM_EBS_EVENT_FLAG_SCALAR_STABLE; }
    }
    Failure = Snapshot.FailureReason;
  } else if (IsNpa != 0u) {
    Failure = RPM_EBS_FAILURE_SNAPSHOT_NOT_ATTEMPTED;
  }

  if ((AllocationGeneration != 0u) && (AllocationSequence != 0u) &&
      (IdentityOk != 0u) && (FailureOverride == RPM_EBS_FAILURE_NONE) &&
      (SnapshotPtr != (RPM_EBS_SNAPSHOT *)0) && (Snapshot.SnapshotValid != 0u)) {
    Flags |= RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED;
  } else {
    AllocationGeneration = 0u;
    AllocationSequence = 0u;
  }
  Used = RpmEbsLoad32 (Record + RPM_EBS_HDR_ATTEMPTS_USED);
  if (Attempt != Used) { return 0; }
  return RpmEbsCaptureAppendEventEx (
           Record, Attempt, Stage, Flags, Tick, ImageBase, CallbackAddress,
           (SnapshotPtr != (RPM_EBS_SNAPSHOT *)0) ? Snapshot.Context : 0u,
           SnapshotPtr, Failure, AllocationGeneration, AllocationSequence);
}

static inline RPM_EBS_U32
RpmEbsCaptureRecordBoundary (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U32   ImageIdentityOk,
  const RPM_EBS_READ_SET *Reads
  )
{
  return RpmEbsCaptureRecordBoundaryInternal (Record, Attempt, Stage, Tick,
                                              ImageBase, CallbackAddress,
                                              ImageIdentityOk, Reads,
                                              RPM_EBS_FAILURE_NONE, 0u, 0u);
}

static inline RPM_EBS_U32
RpmEbsCaptureRecordBoundaryAllocation (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U32   ImageIdentityOk,
  const RPM_EBS_READ_SET *Reads,
  RPM_EBS_U32   AllocationGeneration,
  RPM_EBS_U32   AllocationSequence
  )
{
  return RpmEbsCaptureRecordBoundaryInternal (Record, Attempt, Stage, Tick,
                                              ImageBase, CallbackAddress,
                                              ImageIdentityOk, Reads,
                                              RPM_EBS_FAILURE_NONE,
                                              AllocationGeneration,
                                              AllocationSequence);
}

static inline RPM_EBS_U32
RpmEbsCaptureRecordBoundaryFailure (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Stage,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U32   ImageIdentityOk,
  RPM_EBS_U32   FailureReason
  )
{
  return RpmEbsCaptureRecordBoundaryInternal (Record, Attempt, Stage, Tick,
                                              ImageBase, CallbackAddress,
                                              ImageIdentityOk,
                                              (const RPM_EBS_READ_SET *)0,
                                              FailureReason, 0u, 0u);
}

static inline RPM_EBS_U32
RpmEbsCaptureFinishAttempt (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U32   Success,
  RPM_EBS_U64   Tick,
  RPM_EBS_U32   Status
  )
{
  RPM_EBS_U32  Used;
  RPM_EBS_U32  Stage;

  if ((Record == (RPM_EBS_U8 *)0) ||
      (RpmEbsLoad32 (Record + RPM_EBS_HDR_STATE) != 1u)) {
    return 0;
  }
  Used = RpmEbsLoad32 (Record + RPM_EBS_HDR_ATTEMPTS_USED);
  if ((Attempt != Used) || (RpmEbsAttemptEnded (Record, Attempt) != 0u)) {
    return 0;
  }
  Stage = (Success != 0u) ? RPM_EBS_STAGE_EBS_SUCCESS : RPM_EBS_STAGE_EBS_FAILED;
  if (RpmEbsCaptureAppendEvent (Record, Attempt, Stage,
                                (Success != 0u) ? RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED : 0u,
                                Tick, 0u, 0u, 0u,
                                (const RPM_EBS_SNAPSHOT *)0, Status) == 0u) {
    return 0;
  }
  if (Success != 0u) {
    RpmEbsStore32 (Record + RPM_EBS_HDR_LAST_SUCCESS_ATTEMPT, Attempt);
  }
  return 1;
}

static inline RPM_EBS_U32
RpmEbsCaptureSeal (
  RPM_EBS_U8  *Record
  )
{
  RPM_EBS_U32  State;
  RPM_EBS_U32  ExpectedCrc;
  RPM_EBS_U32  ActualCrc;

  if (Record == (RPM_EBS_U8 *)0) { return 0; }
  State = RpmEbsLoad32 (Record + RPM_EBS_HDR_STATE);
  if (State == 2u) {
    ExpectedCrc = RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET);
    ActualCrc = RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET);
    return (ExpectedCrc == ActualCrc) ? 1u : 0u;
  }
  if (State != 1u) { return 0; }
  RpmEbsStore32 (Record + RPM_EBS_HDR_STATE, 2u);
  ActualCrc = RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET);
  RpmEbsStore32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET, ActualCrc);
  return 1;
}

static inline void
RpmEbsOrderDiagInitState (
  RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics
  )
{
  if (Diagnostics == (RPM_EBS_ORDER_DIAGNOSTICS *)0) { return; }
  RpmEbsZero ((RPM_EBS_U8 *)Diagnostics, (RPM_EBS_U32)sizeof (*Diagnostics));
  Diagnostics->Magic = RPM_EBS_ORDER_DIAG_MAGIC;
  Diagnostics->Version = RPM_EBS_ORDER_DIAG_VERSION;
  Diagnostics->Flags = RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED;
  Diagnostics->NextSequence = 1u;
}

static inline void
RpmEbsOrderDiagEncode (
  RPM_EBS_U8                       *Record,
  const RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics
  )
{
  RPM_EBS_U8   *Raw;
  RPM_EBS_U32   Attempt;
  RPM_EBS_U32   Kind;
  RPM_EBS_U32   Offset;

  if ((Record == (RPM_EBS_U8 *)0) || (Diagnostics == (RPM_EBS_ORDER_DIAGNOSTICS *)0)) { return; }
  Raw = Record + RPM_EBS_ORDER_DIAG_OFFSET;
  RpmEbsZero (Raw, RPM_EBS_ORDER_DIAG_SIZE);
  RpmEbsStore32 (Raw + 0u,  Diagnostics->Magic);
  RpmEbsStore32 (Raw + 4u,  Diagnostics->Version);
  RpmEbsStore32 (Raw + 8u,  Diagnostics->Flags);
  RpmEbsStore32 (Raw + 12u, Diagnostics->LastAttempt);
  RpmEbsStore32 (Raw + 16u, Diagnostics->NextSequence);
  RpmEbsStore32 (Raw + 20u, Diagnostics->AttemptMask);
  RpmEbsStore32 (Raw + 24u, Diagnostics->CompleteMask);
  RpmEbsStore32 (Raw + 28u, Diagnostics->Reserved);
  Offset = 32u;
  for (Attempt = 0u; Attempt < RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS; Attempt++) {
    for (Kind = 0u; Kind < RPM_EBS_ORDER_DIAG_KIND_COUNT; Kind++) {
      RpmEbsStore32 (Raw + Offset, Diagnostics->Sequence[Attempt][Kind]);
      Offset += 4u;
    }
  }
}

static inline RPM_EBS_U32
RpmEbsOrderDiagDecode (
  const RPM_EBS_U8                 *Record,
  RPM_EBS_ORDER_DIAGNOSTICS        *Diagnostics
  )
{
  const RPM_EBS_U8  *Raw;
  RPM_EBS_U32        Attempt;
  RPM_EBS_U32        Kind;
  RPM_EBS_U32        Offset;

  if ((Record == (const RPM_EBS_U8 *)0) ||
      (Diagnostics == (RPM_EBS_ORDER_DIAGNOSTICS *)0)) {
    return 0u;
  }
  Raw = Record + RPM_EBS_ORDER_DIAG_OFFSET;
  RpmEbsZero ((RPM_EBS_U8 *)Diagnostics, (RPM_EBS_U32)sizeof (*Diagnostics));
  Diagnostics->Magic = RpmEbsLoad32 (Raw + 0u);
  Diagnostics->Version = RpmEbsLoad32 (Raw + 4u);
  Diagnostics->Flags = RpmEbsLoad32 (Raw + 8u);
  Diagnostics->LastAttempt = RpmEbsLoad32 (Raw + 12u);
  Diagnostics->NextSequence = RpmEbsLoad32 (Raw + 16u);
  Diagnostics->AttemptMask = RpmEbsLoad32 (Raw + 20u);
  Diagnostics->CompleteMask = RpmEbsLoad32 (Raw + 24u);
  Diagnostics->Reserved = RpmEbsLoad32 (Raw + 28u);
  Offset = 32u;
  for (Attempt = 0u; Attempt < RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS; Attempt++) {
    for (Kind = 0u; Kind < RPM_EBS_ORDER_DIAG_KIND_COUNT; Kind++) {
      Diagnostics->Sequence[Attempt][Kind] = RpmEbsLoad32 (Raw + Offset);
      Offset += 4u;
    }
  }
  return ((Diagnostics->Magic == RPM_EBS_ORDER_DIAG_MAGIC) &&
          (Diagnostics->Version == RPM_EBS_ORDER_DIAG_VERSION)) ? 1u : 0u;
}

static inline RPM_EBS_U32
RpmEbsOrderDiagObservedMask (
  const RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics,
  RPM_EBS_U32                       Attempt
  )
{
  RPM_EBS_U32  Mask;
  RPM_EBS_U32  Kind;
  RPM_EBS_U32  Index;

  if ((Diagnostics == (const RPM_EBS_ORDER_DIAGNOSTICS *)0) ||
      (Attempt == 0u) || (Attempt > RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    return 0u;
  }
  Mask = 0u;
  Index = Attempt - 1u;
  for (Kind = 0u; Kind < RPM_EBS_ORDER_DIAG_KIND_COUNT; Kind++) {
    if ((Diagnostics->Sequence[Index][Kind] &
         RPM_EBS_ORDER_DIAG_SEQUENCE_MASK) != 0u) {
      Mask |= (1u << Kind);
    }
  }
  return Mask;
}

static inline RPM_EBS_U32
RpmEbsOrderDiagBeginAttempt (
  RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics,
  RPM_EBS_U32                 Attempt
  )
{
  RPM_EBS_U32  Bit;

  if (Diagnostics == (RPM_EBS_ORDER_DIAGNOSTICS *)0) { return 0u; }
  if ((Diagnostics->Magic != RPM_EBS_ORDER_DIAG_MAGIC) ||
      (Diagnostics->Version != RPM_EBS_ORDER_DIAG_VERSION) ||
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED) == 0u)) {
    return 0u;
  }
  if ((Attempt == 0u) || (Attempt > RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_INVALID_ARGUMENT;
    return 0u;
  }
  Bit = 1u << (Attempt - 1u);
  if (((Diagnostics->AttemptMask & Bit) != 0u) ||
      ((Diagnostics->LastAttempt != 0u) &&
       (Attempt != Diagnostics->LastAttempt + 1u))) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER;
    return 0u;
  }
  if ((Diagnostics->LastAttempt == 0u) && (Attempt != 1u)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER;
    return 0u;
  }
  Diagnostics->LastAttempt = Attempt;
  Diagnostics->AttemptMask |= Bit;
  if (Attempt > 1u) { Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_RETRY; }
  return 1u;
}

static inline RPM_EBS_U32
RpmEbsOrderDiagRecord (
  RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics,
  RPM_EBS_U32                 Attempt,
  RPM_EBS_U32                 Kind,
  RPM_EBS_U32                 Depth
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Bit;
  RPM_EBS_U32  Sequence;
  RPM_EBS_U32  Observed;

  if (Diagnostics == (RPM_EBS_ORDER_DIAGNOSTICS *)0) { return 0u; }
  if ((Diagnostics->Magic != RPM_EBS_ORDER_DIAG_MAGIC) ||
      (Diagnostics->Version != RPM_EBS_ORDER_DIAG_VERSION) ||
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED) == 0u)) {
    return 0u;
  }
  if ((Attempt == 0u) || (Attempt > RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS) ||
      (Kind >= RPM_EBS_ORDER_DIAG_KIND_COUNT) || (Depth > RPM_EBS_ORDER_DIAG_MAX_DEPTH)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_INVALID_ARGUMENT;
    if (Depth > RPM_EBS_ORDER_DIAG_MAX_DEPTH) {
      Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_NESTING_OVERFLOW;
    }
    return 0u;
  }
  if ((Attempt != Diagnostics->LastAttempt) ||
      ((Diagnostics->AttemptMask & (1u << (Attempt - 1u))) == 0u)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_ATTEMPT_ORDER;
    return 0u;
  }
  if ((Kind == RPM_EBS_ORDER_KIND_EBS_SUCCESS) ? (Depth != 0u) : (Depth == 0u)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_INVALID_ARGUMENT;
    return 0u;
  }
  Index = Attempt - 1u;
  if (Diagnostics->Sequence[Index][Kind] != 0u) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_DUPLICATE;
    return 0u;
  }
  Sequence = Diagnostics->NextSequence;
  if ((Sequence == 0u) || (Sequence > RPM_EBS_ORDER_DIAG_MAX_SEQUENCE)) {
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_OVERFLOW;
    Diagnostics->NextSequence = 0u;
    return 0u;
  }
  Diagnostics->Sequence[Index][Kind] = Sequence;
  if (Depth > 1u) {
    Diagnostics->Sequence[Index][Kind] |= RPM_EBS_ORDER_DIAG_NESTED_BIT;
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_NESTED;
  }
  if (Sequence >= RPM_EBS_ORDER_DIAG_MAX_SEQUENCE) {
    Diagnostics->NextSequence = 0u;
    Diagnostics->Flags |= RPM_EBS_ORDER_DIAG_FLAG_OVERFLOW;
  } else {
    Diagnostics->NextSequence = Sequence + 1u;
  }
  Bit = 1u << Index;
  Diagnostics->AttemptMask |= Bit;
  Observed = RpmEbsOrderDiagObservedMask (Diagnostics, Attempt);
  if (Observed == ((1u << RPM_EBS_ORDER_DIAG_KIND_COUNT) - 1u)) {
    Diagnostics->CompleteMask |= Bit;
  }
  return 1u;
}

static inline RPM_EBS_U32
RpmEbsOrderDiagValidate (
  const RPM_EBS_ORDER_DIAGNOSTICS  *Diagnostics
  )
{
  RPM_EBS_U32  Seen[RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS * RPM_EBS_ORDER_DIAG_KIND_COUNT];
  RPM_EBS_U32  SeenCount;
  RPM_EBS_U32  Attempt;
  RPM_EBS_U32  Kind;
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Word;
  RPM_EBS_U32  Low;
  RPM_EBS_U32  Observed;
  RPM_EBS_U32  MaxSequence;
  RPM_EBS_U32  RequiredMask;
  RPM_EBS_U32  NestedSeen;

  if (Diagnostics == (const RPM_EBS_ORDER_DIAGNOSTICS *)0) { return 0u; }
  if ((Diagnostics->Magic != RPM_EBS_ORDER_DIAG_MAGIC) ||
      (Diagnostics->Version != RPM_EBS_ORDER_DIAG_VERSION) ||
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_FLAG_INITIALIZED) == 0u) ||
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_ERROR_MASK) != 0u)) {
    return 0u;
  }
  if ((Diagnostics->LastAttempt == 0u) ||
      (Diagnostics->LastAttempt > RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS)) {
    return 0u;
  }
  RequiredMask = (1u << Diagnostics->LastAttempt) - 1u;
  if ((Diagnostics->AttemptMask != RequiredMask) ||
      ((Diagnostics->CompleteMask & ~Diagnostics->AttemptMask) != 0u)) {
    return 0u;
  }
  SeenCount = 0u;
  MaxSequence = 0u;
  NestedSeen = 0u;
  for (Attempt = 0u; Attempt < RPM_EBS_ORDER_DIAG_MAX_ATTEMPTS; Attempt++) {
    Observed = RpmEbsOrderDiagObservedMask (Diagnostics, Attempt + 1u);
    if ((Diagnostics->AttemptMask & (1u << Attempt)) == 0u) {
      if (Observed != 0u) { return 0u; }
      if ((Diagnostics->CompleteMask & (1u << Attempt)) != 0u) { return 0u; }
      continue;
    }
    if (Observed == 0u) { return 0u; }
    if (((Diagnostics->CompleteMask >> Attempt) & 1u) !=
        ((Observed == ((1u << RPM_EBS_ORDER_DIAG_KIND_COUNT) - 1u)) ? 1u : 0u)) {
      return 0u;
    }
    for (Kind = 0u; Kind < RPM_EBS_ORDER_DIAG_KIND_COUNT; Kind++) {
      Word = Diagnostics->Sequence[Attempt][Kind];
      if (Word == 0u) { continue; }
      Low = Word & RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      if (Low == 0u) { return 0u; }
      if ((Word & RPM_EBS_ORDER_DIAG_NESTED_BIT) != 0u) {
        NestedSeen = 1u;
        if (Kind == RPM_EBS_ORDER_KIND_EBS_SUCCESS) { return 0u; }
      }
      for (Index = 0u; Index < SeenCount; Index++) {
        if (Seen[Index] == Low) { return 0u; }
      }
      Seen[SeenCount++] = Low;
      if (Low > MaxSequence) { MaxSequence = Low; }
    }
    if ((Diagnostics->CompleteMask & (1u << Attempt)) != 0u) {
      const RPM_EBS_U32  UsbEnter = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_ENTER] &
                                     RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  UsbReturn = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_RETURN] &
                                      RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  NpaEnter = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_ENTER] &
                                     RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  NpaReturn = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_RETURN] &
                                      RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  GlinkEnter = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_ENTER] &
                                       RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  GlinkReturn = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_RETURN] &
                                        RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      const RPM_EBS_U32  EbsSuccess = Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_EBS_SUCCESS] &
                                       RPM_EBS_ORDER_DIAG_SEQUENCE_MASK;
      if ((UsbEnter >= UsbReturn) || (NpaEnter >= NpaReturn) ||
          (GlinkEnter >= GlinkReturn) ||
          (EbsSuccess <= UsbReturn) || (EbsSuccess <= NpaReturn) ||
          (EbsSuccess <= GlinkReturn)) {
        return 0u;
      }
      if ((NpaEnter < UsbEnter) && (UsbReturn < NpaReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
      if ((UsbEnter < NpaEnter) && (NpaReturn < UsbReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
      if ((GlinkEnter < UsbEnter) && (UsbReturn < GlinkReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_USB_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
      if ((UsbEnter < GlinkEnter) && (GlinkReturn < UsbReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
      if ((GlinkEnter < NpaEnter) && (NpaReturn < GlinkReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_NPA_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
      if ((NpaEnter < GlinkEnter) && (GlinkReturn < NpaReturn) &&
          (((Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_ENTER] &
             Diagnostics->Sequence[Attempt][RPM_EBS_ORDER_KIND_GLINK_RETURN]) &
            RPM_EBS_ORDER_DIAG_NESTED_BIT) != RPM_EBS_ORDER_DIAG_NESTED_BIT)) {
        return 0u;
      }
    }
  }
  if ((NestedSeen != 0u) &&
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_FLAG_NESTED) == 0u)) { return 0u; }
  if ((NestedSeen == 0u) &&
      ((Diagnostics->Flags & RPM_EBS_ORDER_DIAG_FLAG_NESTED) != 0u)) { return 0u; }
  if ((MaxSequence == 0u) || (SeenCount != MaxSequence) ||
      (Diagnostics->NextSequence != MaxSequence + 1u)) { return 0u; }
  return 1u;
}

static inline RPM_EBS_U32
RpmEbsEventSnapshotValid (
  const RPM_EBS_EVENT  *Event
  )
{
  RPM_EBS_U32  Index;

  if ((Event->Flags & (RPM_EBS_EVENT_FLAG_PRESENT |
                       RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK |
                       RPM_EBS_EVENT_FLAG_CONTEXT_VALID |
                       RPM_EBS_EVENT_FLAG_SNAPSHOT_PRESENT |
                       RPM_EBS_EVENT_FLAG_SNAPSHOT_VALID)) !=
      (RPM_EBS_EVENT_FLAG_PRESENT | RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK |
       RPM_EBS_EVENT_FLAG_CONTEXT_VALID | RPM_EBS_EVENT_FLAG_SNAPSHOT_PRESENT |
       RPM_EBS_EVENT_FLAG_SNAPSHOT_VALID)) {
    return 0;
  }
  if ((Event->QueueValidMask != 0x0fu) || (Event->QueueStableMask != 0x0fu) ||
      (Event->ScalarValidMask != 0x03u) || (Event->ScalarStableMask != 0x03u) ||
      (Event->FailureReason != RPM_EBS_FAILURE_NONE)) {
    return 0;
  }
  for (Index = 0; Index < 4u; Index++) {
    if ((Event->CountFirst[Index] == RPM_EBS_CAPTURE_COUNT_UNKNOWN) ||
        (Event->CountSecond[Index] == RPM_EBS_CAPTURE_COUNT_UNKNOWN) ||
        (Event->CountFirst[Index] != Event->CountSecond[Index])) {
      return 0;
    }
  }
  return (Event->WaiterFirst == Event->WaiterSecond) &&
         (Event->MessageIdFirst == Event->MessageIdSecond);
}
static inline void
RpmEbsCopyUnknownCounts (
  RPM_EBS_U32  *Dest
  )
{
  RPM_EBS_U32  Index;
  for (Index = 0; Index < 4u; Index++) { Dest[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN; }
}

static inline RPM_EBS_U32
RpmEbsCaptureAssess (
  const RPM_EBS_U8  *Record,
  RPM_EBS_U64        ExpectedBootNonce,
  /* SHA-256 of the original PE files, matching the producer's measured raw
     file hashes rather than the loaded .text digest. */
  const RPM_EBS_U8   ExpectedNpaSha256[32],
  const RPM_EBS_U8   ExpectedGlinkSha256[32],
  RPM_EBS_ASSESSMENT *Assessment
  )
{
  RPM_EBS_HEADER  Header;
  RPM_EBS_EVENT   Event;
  RPM_EBS_EVENT   NpaBefore;
  RPM_EBS_EVENT   NpaAfter;
  RPM_EBS_EVENT   GlinkBefore;
  RPM_EBS_EVENT   GlinkAfter;
  RPM_EBS_EVENT   SuccessEvent;
  RPM_EBS_U32     Index;
  RPM_EBS_U32     HaveBegin;
  RPM_EBS_U32     HaveNpaBefore;
  RPM_EBS_U32     HaveNpaAfter;
  RPM_EBS_U32     HaveGlinkBefore;
  RPM_EBS_U32     HaveGlinkAfter;
  RPM_EBS_U32     HaveSuccess;
  RPM_EBS_U32     LastAttempt;
  RPM_EBS_U64     LastTick;
  RPM_EBS_U32     HashMatches;

  if (Assessment == (RPM_EBS_ASSESSMENT *)0) { return 0; }
  RpmEbsZero ((RPM_EBS_U8 *)Assessment, sizeof (*Assessment));
  RpmEbsCopyUnknownCounts (Assessment->NpaBeforeCounts);
  RpmEbsCopyUnknownCounts (Assessment->NpaAfterCounts);
  Assessment->CallbackOrderNpaBeforeGlink = RPM_EBS_CAPTURE_COUNT_UNKNOWN;

  if (!RpmEbsCaptureReadHeader (Record, &Header)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_FORMAT;
    return 0;
  }
  Assessment->FormatValid = 1u;
  Assessment->AttemptsUsed = Header.AttemptsUsed;
  Assessment->Sealed = (Header.State == 2u) ? 1u : 0u;
  if (Assessment->Sealed == 0u) { Assessment->Blockers |= RPM_EBS_BLOCK_NOT_SEALED; }
  if (Assessment->Sealed != 0u) {
    if (RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET) ==
        RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET)) {
      Assessment->CrcValid = 1u;
    } else {
      Assessment->Blockers |= RPM_EBS_BLOCK_CRC;
    }
  }
  if ((ExpectedBootNonce == 0u) || (Header.BootNonce != ExpectedBootNonce)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_CROSS_BOOT;
  }
  if (Header.CaptureFailures != 0u) {
    Assessment->Blockers |= RPM_EBS_BLOCK_RECORDING_FAILURE;
  }

  HashMatches = ((ExpectedNpaSha256 != (const RPM_EBS_U8 *)0) &&
                 (ExpectedGlinkSha256 != (const RPM_EBS_U8 *)0)) ? 1u : 0u;
  if (ExpectedNpaSha256 != (const RPM_EBS_U8 *)0) {
    for (Index = 0; Index < 32u; Index++) {
      if (Header.NpaSha256[Index] != ExpectedNpaSha256[Index]) { HashMatches = 0u; }
    }
  }
  if (ExpectedGlinkSha256 != (const RPM_EBS_U8 *)0) {
    for (Index = 0; Index < 32u; Index++) {
      if (Header.GlinkSha256[Index] != ExpectedGlinkSha256[Index]) { HashMatches = 0u; }
    }
  }
  if ((HashMatches != 0u) &&
      (Header.NpaImageSize == RPM_EBS_NPA_IMAGE_SIZE) &&
      (Header.GlinkImageSize == RPM_EBS_GLINK_IMAGE_SIZE)) {
    Assessment->ImageIdentityValid = 1u;
  } else {
    Assessment->Blockers |= RPM_EBS_BLOCK_CALLBACK_IDENTITY;
  }

  if ((Header.EventCount > RPM_EBS_CAPTURE_MAX_EVENTS) ||
      (Header.NextSequence != Header.EventCount + 1u)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_SEQUENCE;
  }
  LastTick = 0u;
  LastAttempt = 0u;
  HaveSuccess = 0u;
  RpmEbsZero ((RPM_EBS_U8 *)&SuccessEvent, sizeof (SuccessEvent));
  for (Index = 0; Index < Header.EventCount; Index++) {
    if (!RpmEbsCaptureReadEvent (Record, Index, &Event)) {
      Assessment->Blockers |= RPM_EBS_BLOCK_FORMAT;
      return 0;
    }
    if ((Event.Flags & RPM_EBS_EVENT_FLAG_PRESENT) == 0u) {
      Assessment->Blockers |= RPM_EBS_BLOCK_FORMAT;
    }
    if (Event.Sequence != Index + 1u) {
      Assessment->Blockers |= RPM_EBS_BLOCK_SEQUENCE;
    }
    if ((Index != 0u) && (Event.Tick < LastTick)) {
      Assessment->Blockers |= RPM_EBS_BLOCK_MONOTONIC_TIME;
    }
    if ((Event.Attempt == 0u) || (Event.Attempt > RPM_EBS_CAPTURE_MAX_ATTEMPTS) ||
        ((Index != 0u) && (Event.Attempt < LastAttempt))) {
      Assessment->Blockers |= RPM_EBS_BLOCK_ATTEMPT_ORDER;
    }
    if (Event.Stage == RPM_EBS_STAGE_EBS_SUCCESS) {
      HaveSuccess++;
      SuccessEvent = Event;
    }
    LastTick = Event.Tick;
    LastAttempt = Event.Attempt;
  }
  if ((Header.EventCount != 0u) && (Header.LastTick != LastTick)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_INCONSISTENT;
  }
  if ((HaveSuccess == 0u) || (Header.LastSuccessAttempt == 0u)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_NO_SUCCESS;
  } else if ((HaveSuccess != 1u) || (Header.LastSuccessAttempt != SuccessEvent.Attempt) ||
             (Header.AttemptsUsed != SuccessEvent.Attempt)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_INCONSISTENT;
  }

  Assessment->SuccessAttempt = Header.LastSuccessAttempt;
  HaveBegin = 0u;
  HaveNpaBefore = 0u;
  HaveNpaAfter = 0u;
  HaveGlinkBefore = 0u;
  HaveGlinkAfter = 0u;
  RpmEbsZero ((RPM_EBS_U8 *)&NpaBefore, sizeof (NpaBefore));
  RpmEbsZero ((RPM_EBS_U8 *)&NpaAfter, sizeof (NpaAfter));
  RpmEbsZero ((RPM_EBS_U8 *)&GlinkBefore, sizeof (GlinkBefore));
  RpmEbsZero ((RPM_EBS_U8 *)&GlinkAfter, sizeof (GlinkAfter));

  if (Header.LastSuccessAttempt != 0u) {
    for (Index = 0; Index < Header.EventCount; Index++) {
      (void)RpmEbsCaptureReadEvent (Record, Index, &Event);
      if (Event.Attempt != Header.LastSuccessAttempt) { continue; }
      switch (Event.Stage) {
        case RPM_EBS_STAGE_ATTEMPT_BEGIN:
          HaveBegin++;
          break;
        case RPM_EBS_STAGE_NPA_BEFORE:
          HaveNpaBefore++;
          NpaBefore = Event;
          break;
        case RPM_EBS_STAGE_NPA_AFTER:
          HaveNpaAfter++;
          NpaAfter = Event;
          break;
        case RPM_EBS_STAGE_GLINK_BEFORE:
          HaveGlinkBefore++;
          GlinkBefore = Event;
          break;
        case RPM_EBS_STAGE_GLINK_AFTER:
          HaveGlinkAfter++;
          GlinkAfter = Event;
          break;
        default:
          break;
      }
    }
  }

  if ((HaveBegin != 1u) || (HaveNpaBefore != 1u) || (HaveNpaAfter != 1u) ||
      (HaveGlinkBefore != 1u) || (HaveGlinkAfter != 1u)) {
    if ((HaveBegin > 1u) || (HaveNpaBefore > 1u) || (HaveNpaAfter > 1u) ||
        (HaveGlinkBefore > 1u) || (HaveGlinkAfter > 1u)) {
      Assessment->Blockers |= RPM_EBS_BLOCK_DUPLICATE_STAGE;
    }
    Assessment->Blockers |= RPM_EBS_BLOCK_MISSING_STAGE;
    Assessment->Blockers |= RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED |
                            RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED |
                            RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED;
    return (Assessment->FormatValid && Assessment->CrcValid) ? 1u : 0u;
  }

  if ((NpaBefore.Sequence >= NpaAfter.Sequence) ||
      (GlinkBefore.Sequence >= GlinkAfter.Sequence) ||
      (NpaAfter.Sequence >= SuccessEvent.Sequence) ||
      (GlinkAfter.Sequence >= SuccessEvent.Sequence)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_CALLBACK_ORDER;
  }
  if (NpaAfter.Sequence < GlinkBefore.Sequence) {
    Assessment->CallbackOrderNpaBeforeGlink = 1u;
  } else if (GlinkAfter.Sequence < NpaBefore.Sequence) {
    Assessment->CallbackOrderNpaBeforeGlink = 0u;
  } else {
    Assessment->Blockers |= RPM_EBS_BLOCK_CALLBACK_ORDER;
  }

  if ((NpaBefore.ImageBase != Header.NpaImageBase) ||
      (NpaBefore.CallbackAddress != Header.NpaImageBase + RPM_EBS_NPA_CALLBACK_RVA) ||
      (NpaAfter.ImageBase != Header.NpaImageBase) ||
      (NpaAfter.CallbackAddress != Header.NpaImageBase + RPM_EBS_NPA_CALLBACK_RVA) ||
      (GlinkBefore.ImageBase != Header.GlinkImageBase) ||
      (GlinkBefore.CallbackAddress != Header.GlinkImageBase + RPM_EBS_GLINK_CALLBACK_RVA) ||
      (GlinkAfter.ImageBase != Header.GlinkImageBase) ||
      (GlinkAfter.CallbackAddress != Header.GlinkImageBase + RPM_EBS_GLINK_CALLBACK_RVA) ||
      ((NpaBefore.Flags & RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK) == 0u) ||
      ((NpaAfter.Flags & RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK) == 0u) ||
      ((GlinkBefore.Flags & RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK) == 0u) ||
      ((GlinkAfter.Flags & RPM_EBS_EVENT_FLAG_IMAGE_IDENTITY_OK) == 0u) ||
      ((NpaAfter.Flags & RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED) == 0u) ||
      ((GlinkAfter.Flags & RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED) == 0u)) {
    Assessment->Blockers |= RPM_EBS_BLOCK_CALLBACK_IDENTITY;
  } else {
    Assessment->CaptureComplete = 1u;
  }

  if (RpmEbsEventSnapshotValid (&NpaBefore) != 0u) {
    Assessment->NpaBeforeSnapshotValid = 1u;
    for (Index = 0; Index < 4u; Index++) {
      Assessment->NpaBeforeCounts[Index] = NpaBefore.CountFirst[Index];
    }
  } else {
    Assessment->Blockers |= RPM_EBS_BLOCK_NPA_PRE_SNAPSHOT;
  }
  if (RpmEbsEventSnapshotValid (&NpaAfter) != 0u) {
    Assessment->NpaAfterSnapshotValid = 1u;
    for (Index = 0; Index < 4u; Index++) {
      Assessment->NpaAfterCounts[Index] = NpaAfter.CountFirst[Index];
    }
    Assessment->NpaWaiterActivity = NpaAfter.WaiterFirst;
    Assessment->NpaMessageIdNext = NpaAfter.MessageIdFirst;
    if ((Assessment->NpaBeforeSnapshotValid != 0u) &&
        (NpaBefore.MqContext == NpaAfter.MqContext) &&
        (NpaAfter.MqContext != 0u)) {
      Assessment->NpaContextStable = 1u;
    } else {
      Assessment->Blockers |= RPM_EBS_BLOCK_CONTEXT_CHANGED;
    }
    if ((Assessment->NpaAfterCounts[RPM_EBS_QUEUE_HOLDING] == 0u) &&
        (Assessment->NpaAfterCounts[RPM_EBS_QUEUE_IN_FLIGHT] == 0u) &&
        (Assessment->NpaAfterCounts[RPM_EBS_QUEUE_COMPLETED_UNRETIRED] == 0u)) {
      Assessment->NpaQueuesEmptyObserved = 1u;
    }
    if ((Assessment->NpaAfterCounts[RPM_EBS_QUEUE_HOLDING] != 0u) ||
        (Assessment->NpaAfterCounts[RPM_EBS_QUEUE_IN_FLIGHT] != 0u)) {
      Assessment->NpaUnfinishedObserved = 1u;
      Assessment->Blockers |= RPM_EBS_BLOCK_NPA_UNFINISHED;
    }
    if (Assessment->NpaAfterCounts[RPM_EBS_QUEUE_COMPLETED_UNRETIRED] != 0u) {
      Assessment->NpaCompletedUnretiredObserved = 1u;
      Assessment->Blockers |= RPM_EBS_BLOCK_NPA_COMPLETED_UNRETIRED;
    }
    if (NpaAfter.WaiterFirst != 0u) {
      Assessment->NpaWaiterActiveObserved = 1u;
      Assessment->Blockers |= RPM_EBS_BLOCK_NPA_WAITER_ACTIVE;
    }
  } else {
    Assessment->Blockers |= RPM_EBS_BLOCK_NPA_POST_SNAPSHOT;
  }

  if (((NpaBefore.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) != 0u) &&
      ((NpaAfter.Flags & RPM_EBS_EVENT_FLAG_ALLOCATION_VERIFIED) != 0u) &&
      (NpaBefore.AllocationGeneration != 0u) &&
      (NpaBefore.AllocationGeneration == NpaAfter.AllocationGeneration) &&
      (NpaBefore.AllocationSequence == NpaAfter.AllocationSequence)) {
    Assessment->NpaAllocationVerified = 1u;
  }
  Assessment->NpaDrainProven = 0u;
  Assessment->RemoteResetProven = 0u;
  Assessment->GlobalExclusionProven = 0u;
  Assessment->Blockers |= RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED |
                           RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED |
                           RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED;
  return (Assessment->FormatValid && Assessment->CrcValid) ? 1u : 0u;
}

#endif