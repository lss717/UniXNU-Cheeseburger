/** @file
  R2.76 independent, versioned, non-RPM AArch64 debug-calibration record.

  The producer runs once in an isolated DxeCore build after R2.72 EarlyInit.
  DarwinBoot copies this envelope into the dedicated ADT property only after a
  successful ExitBootServices.  XNU prints it only under cb-dbgcal=1.  It is
  deliberately separate from the RPM REBS record, tracker, FIFO and SCM paths.
**/
#ifndef RPM_DEBUG_CALIBRATION_RECORD_H_
#define RPM_DEBUG_CALIBRATION_RECORD_H_

#include <stddef.h>
#include <stdint.h>

#define RPM_DEBUG_CALIBRATION_RECORD_PROPERTY "unixnu,aarch64-debug-cal-v1"
#define RPM_DEBUG_CALIBRATION_RECORD_MAGIC    0x36373252u
#define RPM_DEBUG_CALIBRATION_RECORD_VERSION  2u

#define RPM_DEBUG_CALIBRATION_ENVELOPE_MAGIC  0x314C4143444E5555ULL
#define RPM_DEBUG_CALIBRATION_ENVELOPE_VERSION 1u
#define RPM_DEBUG_CALIBRATION_ENVELOPE_SIZE   ((uint32_t)sizeof (RPM_DEBUG_CALIBRATION_ENVELOPE))

#define RPM_DEBUG_CALIBRATION_STATE_UNINIT   0u
#define RPM_DEBUG_CALIBRATION_STATE_PRODUCED 1u
#define RPM_DEBUG_CALIBRATION_STATE_COPIED   2u
#define RPM_DEBUG_CALIBRATION_STATE_FAILED   3u

#define RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN 0u
#define RPM_DEBUG_CALIBRATION_DARWIN_COPIED  1u
#define RPM_DEBUG_CALIBRATION_DARWIN_FAILED  2u

#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE             0u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_MISSING 1u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_BAD     2u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_NOT_READY 3u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_POINTER   4u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_BAD       5u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NOT_COMPLETED    6u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_CRC       7u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONCE            8u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_SLOT_INVALID     9u
#define RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_ENVELOPE_CRC     10u

#define RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE 0xCA1B2763ULL
#define RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION   1u

#define RPM_DEBUG_CALIBRATION_MAX_SLOTS 16u

#define RPM_DEBUG_PHASE_NONE  0u
#define RPM_DEBUG_PHASE_EXEC  1u
#define RPM_DEBUG_PHASE_WRITE 2u

#define RPM_DEBUG_RESULT_NOT_RUN        0u
#define RPM_DEBUG_RESULT_PASS           1u
#define RPM_DEBUG_RESULT_UNKNOWN_NO_HIT 2u
#define RPM_DEBUG_RESULT_FAILED         3u

#define RPM_DEBUG_OVERALL_NOT_RUN        0u
#define RPM_DEBUG_OVERALL_PASS           1u
#define RPM_DEBUG_OVERALL_PARTIAL        2u
#define RPM_DEBUG_OVERALL_UNKNOWN        3u
#define RPM_DEBUG_OVERALL_FAILED         4u
#define RPM_DEBUG_OVERALL_RESTORE_FAILED 5u

#define RPM_DEBUG_FAIL_NONE                 0u
#define RPM_DEBUG_FAIL_INVALID_ARGUMENT     1u
#define RPM_DEBUG_FAIL_WRONG_EL             2u
#define RPM_DEBUG_FAIL_NO_DEBUG_ARCH        3u
#define RPM_DEBUG_FAIL_NO_SLOTS             4u
#define RPM_DEBUG_FAIL_HANDLER_INSTALL      5u
#define RPM_DEBUG_FAIL_OS_LOCKED            6u
#define RPM_DEBUG_FAIL_EXISTING_DEBUG       7u
#define RPM_DEBUG_FAIL_MDSCR_WRITE          8u
#define RPM_DEBUG_FAIL_CONTROL_WRITE        9u
#define RPM_DEBUG_FAIL_BASELINE_PROBE       10u
#define RPM_DEBUG_FAIL_UNEXPECTED_EXCEPTION 11u
#define RPM_DEBUG_FAIL_RESTORE_MISMATCH     12u
#define RPM_DEBUG_FAIL_HANDLER_REMOVE       13u
#define RPM_DEBUG_FAIL_ALIGNMENT            14u
#define RPM_DEBUG_FAIL_AUTH_DISABLED        15u
#define RPM_DEBUG_FAIL_DAIF_DEBUG_MASKED    16u

typedef struct {
  uint32_t  Magic;
  uint32_t  Version;
  uint32_t  Completed;
  uint32_t  Overall;
  uint32_t  Stage;
  uint32_t  Failure;
  uint32_t  CurrentEl;
  uint32_t  DebugVer;
  uint32_t  BrpCount;
  uint32_t  WrpCount;
  uint32_t  HandlerInstalled;
  uint32_t  HandlerRemoved;
  uint32_t  ExistingBreakpointMask;
  uint32_t  ExistingWatchpointMask;
  uint32_t  ExecResult;
  uint32_t  WriteResult;
  uint32_t  RestoreResult;
  uint32_t  BreakpointRestoreMismatchMask;
  uint32_t  WatchpointRestoreMismatchMask;
  uint32_t  MdscrRestoreMismatch;
  uint32_t  DaifRestoreMismatch;
  uint32_t  OslsrAfterLocked;
  uint32_t  UnexpectedCount;

  uint64_t  DaifBefore;
  uint64_t  DaifAfter;
  uint64_t  IdAa64Dfr0;
  uint64_t  MdscrBefore;
  uint64_t  MdscrAfter;
  uint64_t  OslsrBefore;
  uint64_t  OslsrAfter;
  uint64_t  DbgAuthStatus;

  uint64_t  ExecAddress;
  uint64_t  ExecBaselineCount;
  uint64_t  ExecArmedCount;
  uint64_t  ExecHitCount;
  uint64_t  ExecControlAfterProbe;
  uint64_t  ExecHitElr;
  uint64_t  ExecHitSpsr;
  uint64_t  ExecHitEsr;
  uint64_t  ExecHitFar;

  uint64_t  WriteAddress;
  uint64_t  WriteBaselineCount;
  uint64_t  WriteArmedCount;
  uint64_t  WriteHitCount;
  uint64_t  WriteValueBefore;
  uint64_t  WriteValueAfter;
  uint64_t  WriteControlAfterProbe;
  uint64_t  WriteHitElr;
  uint64_t  WriteHitSpsr;
  uint64_t  WriteHitEsr;
  uint64_t  WriteHitFar;

  uint64_t  UnexpectedElr;
  uint64_t  UnexpectedSpsr;
  uint64_t  UnexpectedEsr;
  uint64_t  UnexpectedFar;

  uint64_t  Bcr0Before;
  uint64_t  Bvr0Before;
  uint64_t  Wcr0Before;
  uint64_t  Wvr0Before;
  uint64_t  Bcr0AfterRestore;
  uint64_t  Bvr0AfterRestore;
  uint64_t  Wcr0AfterRestore;
  uint64_t  Wvr0AfterRestore;
} RPM_DEBUG_CALIBRATION_RECORD;

typedef struct {
  uint64_t                         Magic;
  uint32_t                         Version;
  uint32_t                         Size;
  uint64_t                         BootNonce;
  uint32_t                         State;
  uint32_t                         ProducerFailure;
  uint32_t                         DarwinResult;
  uint32_t                         DarwinFailure;
  uint64_t                         RecordCrc32;
  RPM_DEBUG_CALIBRATION_RECORD   Record;
  uint64_t                         EnvelopeCrc32;
} RPM_DEBUG_CALIBRATION_ENVELOPE;

typedef struct {
  uint64_t  Signature;
  uint32_t  Version;
  uint32_t  Size;
  uint64_t  BootNonce;
  uint64_t  RecordAddress;
  uint32_t  State;
  uint32_t  Failure;
} RPM_DEBUG_CALIBRATION_PROTOCOL;

static inline uint32_t
RpmDebugCalibrationCrc32 (
  const uint8_t  *Data,
  uint32_t        Length
  )
{
  uint32_t  Crc;
  uint32_t  Index;
  uint32_t  Bit;

  Crc = 0xffffffffu;
  for (Index = 0u; Index < Length; Index++) {
    Crc ^= (uint32_t)Data[Index];
    for (Bit = 0u; Bit < 8u; Bit++) {
      Crc = (Crc >> 1) ^ (0xedb88320u & (0u - (Crc & 1u)));
    }
  }
  return ~Crc;
}

static inline uint64_t
RpmDebugCalibrationLoad64 (
  const uint8_t  *Data
  )
{
  uint64_t  Value;
  uint32_t  Index;

  Value = 0u;
  for (Index = 0u; Index < 8u; Index++) {
    Value |= ((uint64_t)Data[Index]) << (Index * 8u);
  }
  return Value;
}

static inline uint32_t
RpmDebugCalibrationLoad32 (
  const uint8_t  *Data
  )
{
  return (uint32_t)Data[0] |
         ((uint32_t)Data[1] << 8) |
         ((uint32_t)Data[2] << 16) |
         ((uint32_t)Data[3] << 24);
}

static inline void
RpmDebugCalibrationZeroBytes (
  uint8_t   *Data,
  uint32_t   Size
  )
{
  uint32_t  Index;

  for (Index = 0u; Index < Size; Index++) {
    Data[Index] = 0u;
  }
}

static inline uint32_t
RpmDebugCalibrationEnvelopeSeal (
  RPM_DEBUG_CALIBRATION_ENVELOPE  *Envelope
  )
{
  uint8_t   *Bytes;
  uint32_t  Offset;

  if (Envelope == NULL) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_SLOT_INVALID;
  }
  Envelope->Magic = RPM_DEBUG_CALIBRATION_ENVELOPE_MAGIC;
  Envelope->Version = RPM_DEBUG_CALIBRATION_ENVELOPE_VERSION;
  Envelope->Size = (uint32_t)sizeof (*Envelope);
  Envelope->RecordCrc32 = RpmDebugCalibrationCrc32 (
                            (const uint8_t *)&Envelope->Record,
                            (uint32_t)sizeof (Envelope->Record)
                            );
  Envelope->EnvelopeCrc32 = 0u;
  Bytes = (uint8_t *)Envelope;
  Offset = (uint32_t)offsetof (RPM_DEBUG_CALIBRATION_ENVELOPE, EnvelopeCrc32);
  Envelope->EnvelopeCrc32 = RpmDebugCalibrationCrc32 (Bytes, Offset);
  return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
}

static inline uint32_t
RpmDebugCalibrationEnvelopeValidate (
  const RPM_DEBUG_CALIBRATION_ENVELOPE  *Envelope,
  uint64_t                                 ExpectedNonce
  )
{
  const uint8_t  *Bytes;
  uint32_t        Offset;
  uint32_t        Crc;

  if (Envelope == NULL) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_SLOT_INVALID;
  }
  if ((Envelope->Magic != RPM_DEBUG_CALIBRATION_ENVELOPE_MAGIC) ||
      (Envelope->Version != RPM_DEBUG_CALIBRATION_ENVELOPE_VERSION) ||
      (Envelope->Size != (uint32_t)sizeof (*Envelope))) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_BAD;
  }
  if ((ExpectedNonce != 0u) && (Envelope->BootNonce != ExpectedNonce)) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONCE;
  }
  Bytes = (const uint8_t *)Envelope;
  Offset = (uint32_t)offsetof (RPM_DEBUG_CALIBRATION_ENVELOPE, EnvelopeCrc32);
  Crc = RpmDebugCalibrationCrc32 (Bytes, Offset);
  if ((uint64_t)Crc != Envelope->EnvelopeCrc32) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_ENVELOPE_CRC;
  }
  if (RpmDebugCalibrationCrc32 (
        (const uint8_t *)&Envelope->Record,
        (uint32_t)sizeof (Envelope->Record)
        ) != (uint32_t)Envelope->RecordCrc32) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_CRC;
  }
  if (Envelope->State == RPM_DEBUG_CALIBRATION_STATE_FAILED) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
  }
  if ((Envelope->Record.Magic != RPM_DEBUG_CALIBRATION_RECORD_MAGIC) ||
      (Envelope->Record.Version != RPM_DEBUG_CALIBRATION_RECORD_VERSION)) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_BAD;
  }
  if (Envelope->Record.Completed != 1u) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NOT_COMPLETED;
  }
  return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
}

static inline uint32_t
RpmDebugCalibrationHandoffCopy (
  RPM_DEBUG_CALIBRATION_ENVELOPE         *Destination,
  const RPM_DEBUG_CALIBRATION_PROTOCOL   *Protocol,
  const RPM_DEBUG_CALIBRATION_ENVELOPE   *Source
  )
{
  RPM_DEBUG_CALIBRATION_ENVELOPE  Temp;
  uint32_t                          Failure;
  uint32_t                          Index;
  uint64_t                          Nonce;
  uint8_t                          *Dst;
  const uint8_t                    *Src;

  if (Destination == NULL) {
    return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_SLOT_INVALID;
  }
  RpmDebugCalibrationZeroBytes ((uint8_t *)Destination, (uint32_t)sizeof (*Destination));
  Nonce = 0u;
  Failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_MISSING;
  if (Protocol != NULL) {
    Nonce = Protocol->BootNonce;
    Failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_BAD;
    if ((Protocol->Signature == RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE) &&
        (Protocol->Version == RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION) &&
        (Protocol->Size == (uint32_t)sizeof (*Source))) {
      Failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_NOT_READY;
      if ((Protocol->State == RPM_DEBUG_CALIBRATION_STATE_PRODUCED) &&
          (Protocol->BootNonce != 0u) &&
          (Source != NULL) &&
          (Protocol->RecordAddress == (uint64_t)(uintptr_t)Source)) {
        Failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_RECORD_BAD;
        if ((Source->Magic == RPM_DEBUG_CALIBRATION_ENVELOPE_MAGIC) &&
            (Source->Version == RPM_DEBUG_CALIBRATION_ENVELOPE_VERSION) &&
            (Source->Size == (uint32_t)sizeof (*Source))) {
          for (Index = 0u; Index < sizeof (*Source); Index++) {
            ((uint8_t *)&Temp)[Index] = ((const uint8_t *)Source)[Index];
          }
          Failure = RpmDebugCalibrationEnvelopeValidate (&Temp, Protocol->BootNonce);
          if ((Failure == RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE) &&
              ((Source->State != RPM_DEBUG_CALIBRATION_STATE_PRODUCED) ||
               (Source->DarwinResult != RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN))) {
            Failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_PROTOCOL_NOT_READY;
          }
          if (Failure == RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE) {
            Src = (const uint8_t *)Source;
            Dst = (uint8_t *)Destination;
            for (Index = 0u; Index < sizeof (*Source); Index++) {
              Dst[Index] = Src[Index];
            }
            Destination->State = RPM_DEBUG_CALIBRATION_STATE_COPIED;
            Destination->DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_COPIED;
            Destination->DarwinFailure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
            (void)RpmDebugCalibrationEnvelopeSeal (Destination);
            return RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
          }
        }
      }
    }
  }

  Destination->Magic = RPM_DEBUG_CALIBRATION_ENVELOPE_MAGIC;
  Destination->Version = RPM_DEBUG_CALIBRATION_ENVELOPE_VERSION;
  Destination->Size = (uint32_t)sizeof (*Destination);
  Destination->BootNonce = Nonce;
  Destination->State = RPM_DEBUG_CALIBRATION_STATE_FAILED;
  Destination->ProducerFailure = (Protocol == NULL) ? Failure
                                  : ((Source == NULL) ? Failure : Source->ProducerFailure);
  Destination->DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_FAILED;
  Destination->DarwinFailure = Failure;
  (void)RpmDebugCalibrationEnvelopeSeal (Destination);
  return Failure;
}

#endif
