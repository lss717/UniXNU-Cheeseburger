/** @file
  Passive pool-allocation lifecycle tracker for the R2.38 DxeCore prototype.

  Pure integer state machine. Storage is caller-provided (a static DxeCore
  instance in the isolated prototype), so recording an allocation or a free
  never calls AllocatePool/FreePool and cannot recurse. No MMIO, no device
  access, no RPM authorization.

  A live entry is identified by address AND by its recorded caller chain,
  pool type, size and generation. A token (generation/sequence) captured
  while the entry was live is invalidated by a free or by address reuse,
  even if the same address and size are allocated again later. Any table
  overflow, duplicate live address or generation exhaustion latches a
  fail-closed state: validation then returns UNKNOWN for every address.
**/
#ifndef DARWINBOOT_RPM_ALLOC_TRACKER_H_
#define DARWINBOOT_RPM_ALLOC_TRACKER_H_

#define RPM_ALLOC_TRACKER_VERSION             2u
#ifndef RPM_ALLOC_TRACKER_CAPACITY
#define RPM_ALLOC_TRACKER_CAPACITY            128u
#endif
#define RPM_ALLOC_TRACKER_CLOSE_NONE          0u
#define RPM_ALLOC_TRACKER_CLOSE_CAPACITY      1u
#define RPM_ALLOC_TRACKER_CLOSE_DUPLICATE     2u
#define RPM_ALLOC_TRACKER_CLOSE_COUNTER       3u
#define RPM_ALLOC_TRACKER_MAX_GENERATION      0xfffffffeu
#define RPM_ALLOC_TRACKER_ANY_GENERATION      0u
#define RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA 4u

#define RPM_ALLOC_STATE_FREE                  0u
#define RPM_ALLOC_STATE_LIVE                  1u
#define RPM_ALLOC_STATE_FREED                 2u

#define RPM_ALLOC_VALIDATE_OK                 0u
#define RPM_ALLOC_VALIDATE_NOT_FOUND          1u
#define RPM_ALLOC_VALIDATE_FREED              2u
#define RPM_ALLOC_VALIDATE_SIZE_MISMATCH      3u
#define RPM_ALLOC_VALIDATE_TYPE_MISMATCH      4u
#define RPM_ALLOC_VALIDATE_OWNER_MISMATCH     5u
#define RPM_ALLOC_VALIDATE_GENERATION_MISMATCH 6u
#define RPM_ALLOC_VALIDATE_FAIL_CLOSED        7u
#define RPM_ALLOC_VALIDATE_NOT_INITIALIZED    8u
#define RPM_ALLOC_VALIDATE_INVALID_ARGUMENT   9u
#define RPM_ALLOC_VALIDATE_DUPLICATE_CONFLICT 10u

typedef unsigned char       RPM_ALLOC_U8;
typedef unsigned int        RPM_ALLOC_U32;
typedef unsigned long long  RPM_ALLOC_U64;

typedef struct {
  RPM_ALLOC_U64  Address;
  RPM_ALLOC_U64  Caller0;
  RPM_ALLOC_U64  Caller1;
  RPM_ALLOC_U64  Caller2;
  RPM_ALLOC_U32  Size;
  RPM_ALLOC_U32  PoolType;
  RPM_ALLOC_U32  Generation;
  RPM_ALLOC_U32  Sequence;
  RPM_ALLOC_U32  State;
  RPM_ALLOC_U32  ReuseCount;
  RPM_ALLOC_U64  AllocTick;
  RPM_ALLOC_U64  FreeTick;
} RPM_ALLOC_ENTRY;

typedef struct {
  RPM_ALLOC_U64  BootNonce;
  RPM_ALLOC_U32  Ready;
  RPM_ALLOC_U32  FailClosed;
  RPM_ALLOC_U32  CloseReason;
  RPM_ALLOC_U32  LiveCount;
  RPM_ALLOC_U32  PeakLive;
  RPM_ALLOC_U32  RecordReject;
  RPM_ALLOC_U32  NextGeneration;
  RPM_ALLOC_U32  NextSequence;
  RPM_ALLOC_U32  AllocSuccess;
  RPM_ALLOC_U32  AllocFailure;
  RPM_ALLOC_U32  FreeSuccess;
  RPM_ALLOC_U32  FreeUnknown;
  RPM_ALLOC_U32  FreeDouble;
  RPM_ALLOC_U32  ReuseDetected;
  RPM_ALLOC_U32  DuplicateLive;
  RPM_ALLOC_U32  EvictedTombstones;
  RPM_ALLOC_U32  InvalidArguments;
  RPM_ALLOC_ENTRY Entries[RPM_ALLOC_TRACKER_CAPACITY];
} RPM_ALLOC_TRACKER;

typedef struct {
  RPM_ALLOC_U32  Valid;
  RPM_ALLOC_U32  Status;
  RPM_ALLOC_U32  Generation;
  RPM_ALLOC_U32  Sequence;
  RPM_ALLOC_U32  Size;
  RPM_ALLOC_U32  PoolType;
  RPM_ALLOC_U32  ReuseCount;
  RPM_ALLOC_U64  Address;
  RPM_ALLOC_U64  Caller0;
  RPM_ALLOC_U64  Caller1;
  RPM_ALLOC_U64  Caller2;
  RPM_ALLOC_U64  AllocTick;
} RPM_ALLOC_VALIDATION;

static inline void
RpmAllocZeroMemory (
  void   *Buffer,
  unsigned long long Size
  )
{
  unsigned char       *Bytes;
  unsigned long long   Index;
  Bytes = (unsigned char *)Buffer;
  for (Index = 0; Index < Size; Index++) {
    Bytes[Index] = 0;
  }
}

static inline void
RpmAllocTrackClose (
  RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U32       Reason
  )
{
  if (Tracker == (RPM_ALLOC_TRACKER *)0) { return; }
  if (Tracker->FailClosed == 0u) {
    Tracker->FailClosed = 1u;
    Tracker->CloseReason = Reason;
  } else if (Tracker->CloseReason == 0u) {
    Tracker->CloseReason = Reason;
  }
}

static inline int
RpmAllocTrackUsable (
  const RPM_ALLOC_TRACKER  *Tracker
  )
{
  if (Tracker == (const RPM_ALLOC_TRACKER *)0) { return 0; }
  if (Tracker->Ready == 0u) { return 0; }
  if (Tracker->FailClosed != 0u) { return 0; }
  if (Tracker->NextGeneration == 0u) { return 0; }
  if (Tracker->NextGeneration > (RPM_ALLOC_TRACKER_MAX_GENERATION + 1u)) { return 0; }
  return 1;
}

static inline void
RpmAllocTrackInit (
  RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U64       BootNonce
  )
{
  if (Tracker == (RPM_ALLOC_TRACKER *)0) { return; }
  RpmAllocZeroMemory (Tracker, sizeof (*Tracker));
  Tracker->BootNonce = BootNonce;
  Tracker->Ready = 1u;
  Tracker->NextGeneration = 1u;
  Tracker->NextSequence = 1u;
}

/**
  Record a successful pool allocation.

  @retval 1  live entry recorded; OutGeneration (when non-NULL) receives its
             generation.
  @retval 0  rejected. Rejection for table/generation/duplicate reasons
             latches FailClosed; argument errors do not.
**/
static inline int
RpmAllocTrackRecordAlloc (
  RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U64       Address,
  RPM_ALLOC_U32       Size,
  RPM_ALLOC_U32       PoolType,
  RPM_ALLOC_U64       Caller0,
  RPM_ALLOC_U64       Caller1,
  RPM_ALLOC_U64       Caller2,
  RPM_ALLOC_U64       Tick,
  RPM_ALLOC_U32      *OutGeneration
  )
{
  RPM_ALLOC_U32  Index;
  RPM_ALLOC_U32  FreeIndex;
  RPM_ALLOC_U32  EvictIndex;
  RPM_ALLOC_U32  EvictSequence;
  RPM_ALLOC_U32  ReuseCount;
  RPM_ALLOC_ENTRY *Entry;

  if (OutGeneration != (RPM_ALLOC_U32 *)0) { *OutGeneration = 0u; }
  if (Tracker == (RPM_ALLOC_TRACKER *)0) { return 0; }
  if (Tracker->Ready == 0u) { return 0; }
  if (Tracker->FailClosed != 0u) {
    Tracker->RecordReject++;
    return 0;
  }
  if ((Address == 0u) || (Size == 0u)) {
    Tracker->InvalidArguments++;
    Tracker->RecordReject++;
    return 0;
  }

  FreeIndex = RPM_ALLOC_TRACKER_CAPACITY;
  EvictIndex = RPM_ALLOC_TRACKER_CAPACITY;
  EvictSequence = 0xffffffffu;
  ReuseCount = 0u;

  for (Index = 0; Index < RPM_ALLOC_TRACKER_CAPACITY; Index++) {
    Entry = &Tracker->Entries[Index];
    if (Entry->State == RPM_ALLOC_STATE_LIVE) {
      if (Entry->Address == Address) {
        Tracker->DuplicateLive++;
        Tracker->RecordReject++;
        RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_DUPLICATE);
        return 0;
      }
    } else if (Entry->State == RPM_ALLOC_STATE_FREED) {
      if (Entry->Address == Address) {
        if (ReuseCount == 0u) {
          FreeIndex = Index;
          ReuseCount = Entry->ReuseCount + 1u;
        }
      } else if (Entry->Sequence < EvictSequence) {
        EvictSequence = Entry->Sequence;
        EvictIndex = Index;
      }
    } else if (FreeIndex == RPM_ALLOC_TRACKER_CAPACITY) {
      FreeIndex = Index;
    }
  }

  if (FreeIndex == RPM_ALLOC_TRACKER_CAPACITY) {
    if (EvictIndex != RPM_ALLOC_TRACKER_CAPACITY) {
      FreeIndex = EvictIndex;
      Tracker->EvictedTombstones++;
    } else {
      Tracker->RecordReject++;
      RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_CAPACITY);
      return 0;
    }
  }

  if (Tracker->NextGeneration == 0u ||
      Tracker->NextGeneration > RPM_ALLOC_TRACKER_MAX_GENERATION) {
    Tracker->RecordReject++;
    RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_COUNTER);
    return 0;
  }
  if (Tracker->NextSequence == 0u) {
    Tracker->RecordReject++;
    RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_COUNTER);
    return 0;
  }

  Entry = &Tracker->Entries[FreeIndex];
  Entry->Address = Address;
  Entry->Caller0 = Caller0;
  Entry->Caller1 = Caller1;
  Entry->Caller2 = Caller2;
  Entry->Size = Size;
  Entry->PoolType = PoolType;
  Entry->Generation = Tracker->NextGeneration;
  Entry->Sequence = Tracker->NextSequence;
  Entry->State = RPM_ALLOC_STATE_LIVE;
  Entry->ReuseCount = ReuseCount;
  Entry->AllocTick = Tick;
  Entry->FreeTick = 0u;

  if (ReuseCount != 0u) { Tracker->ReuseDetected++; }
  if (OutGeneration != (RPM_ALLOC_U32 *)0) {
    *OutGeneration = Entry->Generation;
  }
  Tracker->AllocSuccess++;
  if (Tracker->LiveCount != 0xffffffffu) { Tracker->LiveCount++; }
  if (Tracker->LiveCount > Tracker->PeakLive) {
    Tracker->PeakLive = Tracker->LiveCount;
  }
  Tracker->NextGeneration++;
  Tracker->NextSequence++;
  if (Tracker->NextGeneration > RPM_ALLOC_TRACKER_MAX_GENERATION) {
    Tracker->NextGeneration = RPM_ALLOC_TRACKER_MAX_GENERATION;
    RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_COUNTER);
  }
  if (Tracker->NextSequence == 0xffffffffu) {
    RpmAllocTrackClose (Tracker, RPM_ALLOC_TRACKER_CLOSE_COUNTER);
  }
  return 1;
}

static inline void
RpmAllocTrackRecordFailure (
  RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U32       Size,
  RPM_ALLOC_U32       PoolType
  )
{
  (void)Size;
  (void)PoolType;
  if (Tracker == (RPM_ALLOC_TRACKER *)0) { return; }
  if (Tracker->Ready == 0u) { return; }
  Tracker->AllocFailure++;
}

/**
  Record a pool free. Only a live tracked address is retired; unknown or
  double frees are counted but never fabricate a tombstone.
**/
static inline int
RpmAllocTrackRecordFree (
  RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U64       Address,
  RPM_ALLOC_U64       Caller0,
  RPM_ALLOC_U64       Tick
  )
{
  RPM_ALLOC_U32  Index;
  RPM_ALLOC_ENTRY *Entry;

  (void)Caller0;
  if (Tracker == (RPM_ALLOC_TRACKER *)0) { return 0; }
  if (Tracker->Ready == 0u) { return 0; }
  if (Tracker->FailClosed != 0u) {
    Tracker->FreeUnknown++;
    return 0;
  }
  if (Address == 0u) {
    Tracker->FreeUnknown++;
    return 0;
  }
  for (Index = 0; Index < RPM_ALLOC_TRACKER_CAPACITY; Index++) {
    Entry = &Tracker->Entries[Index];
    if (Entry->Address != Address) { continue; }
    if (Entry->State == RPM_ALLOC_STATE_LIVE) {
      Entry->State = RPM_ALLOC_STATE_FREED;
      Entry->FreeTick = Tick;
      Tracker->FreeSuccess++;
      if (Tracker->LiveCount != 0u) { Tracker->LiveCount--; }
      return 1;
    }
    if (Entry->State == RPM_ALLOC_STATE_FREED) {
      Tracker->FreeDouble++;
      Tracker->FreeUnknown++;
      return 0;
    }
  }
  Tracker->FreeUnknown++;
  return 0;
}

/**
  Validate a live allocation.

  ExpectedCaller1 and ExpectedCaller2 are absolute code addresses for the
  owner chain (for NpaDxe allocations: the 0x1201c wrapper return and the
  specific allocation call site). ExpectedGeneration 0 accepts any live
  generation (used once when a token is first captured); a non-zero value
  requires that exact generation (used when a token is revalidated after
  the EBS callback).
**/
static inline int
RpmAllocTrackValidate (
  const RPM_ALLOC_TRACKER  *Tracker,
  RPM_ALLOC_U64             Address,
  RPM_ALLOC_U32             ExpectedSize,
  RPM_ALLOC_U32             ExpectedPoolType,
  RPM_ALLOC_U64             ExpectedCaller1,
  RPM_ALLOC_U64             ExpectedCaller2,
  RPM_ALLOC_U32             ExpectedGeneration,
  RPM_ALLOC_VALIDATION     *Out
  )
{
  RPM_ALLOC_U32        Index;
  const RPM_ALLOC_ENTRY *Entry;

  if (Out != (RPM_ALLOC_VALIDATION *)0) {
    RpmAllocZeroMemory (Out, sizeof (*Out));
    Out->Status = RPM_ALLOC_VALIDATE_INVALID_ARGUMENT;
  }
  if ((Tracker == (const RPM_ALLOC_TRACKER *)0) ||
      (Out == (RPM_ALLOC_VALIDATION *)0)) {
    return 0;
  }
  if (Tracker->Ready == 0u) {
    Out->Status = RPM_ALLOC_VALIDATE_NOT_INITIALIZED;
    return 0;
  }
  if (Tracker->FailClosed != 0u) {
    Out->Status = RPM_ALLOC_VALIDATE_FAIL_CLOSED;
    return 0;
  }
  if (Address == 0u) { return 0; }

  Entry = (const RPM_ALLOC_ENTRY *)0;
  for (Index = 0; Index < RPM_ALLOC_TRACKER_CAPACITY; Index++) {
    if (Tracker->Entries[Index].Address == Address &&
        Tracker->Entries[Index].State != RPM_ALLOC_STATE_FREE) {
      Entry = &Tracker->Entries[Index];
      break;
    }
  }
  if (Entry == (const RPM_ALLOC_ENTRY *)0) {
    Out->Status = RPM_ALLOC_VALIDATE_NOT_FOUND;
    return 0;
  }
  Out->Address = Entry->Address;
  Out->Caller0 = Entry->Caller0;
  Out->Caller1 = Entry->Caller1;
  Out->Caller2 = Entry->Caller2;
  Out->Generation = Entry->Generation;
  Out->Sequence = Entry->Sequence;
  Out->Size = Entry->Size;
  Out->PoolType = Entry->PoolType;
  Out->ReuseCount = Entry->ReuseCount;
  Out->AllocTick = Entry->AllocTick;
  if (Entry->State == RPM_ALLOC_STATE_FREED) {
    Out->Status = RPM_ALLOC_VALIDATE_FREED;
    return 0;
  }
  if (Entry->Size != ExpectedSize) {
    Out->Status = RPM_ALLOC_VALIDATE_SIZE_MISMATCH;
    return 0;
  }
  if (Entry->PoolType != ExpectedPoolType) {
    Out->Status = RPM_ALLOC_VALIDATE_TYPE_MISMATCH;
    return 0;
  }
  if ((ExpectedCaller1 != Entry->Caller1) ||
      (ExpectedCaller2 != Entry->Caller2)) {
    Out->Status = RPM_ALLOC_VALIDATE_OWNER_MISMATCH;
    return 0;
  }
  if ((ExpectedGeneration != RPM_ALLOC_TRACKER_ANY_GENERATION) &&
      (ExpectedGeneration != Entry->Generation)) {
    Out->Status = RPM_ALLOC_VALIDATE_GENERATION_MISMATCH;
    return 0;
  }
  Out->Valid = 1u;
  Out->Status = RPM_ALLOC_VALIDATE_OK;
  return 1;
}

#endif
