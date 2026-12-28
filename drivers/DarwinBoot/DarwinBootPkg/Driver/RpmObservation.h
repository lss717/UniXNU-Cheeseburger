/** @file
  Same-boot RPM message-RAM memory-map observation wire helper.

  This header contains only bounded integer/string logic.  It writes no MMIO
  and never authorizes an RPM transaction.
**/
#ifndef DARWINBOOT_RPM_OBSERVATION_H_
#define DARWINBOOT_RPM_OBSERVATION_H_

#define RPM_OBSERVATION_PROPERTY         "unixnu,rpm-boot-observation-v1"
#define RPM_OBSERVATION_SIZE             184u
#define RPM_OBSERVATION_VERSION          1u
#define RPM_OBSERVATION_VERSION_CORRELATED 2u
#define RPM_OBSERVATION_CORRELATED_MATCHES 3u
#define RPM_OBSERVATION_STAGE_FDT_PREP   1u
#define RPM_OBSERVATION_TARGET_BASE      0x00778000ULL
#define RPM_OBSERVATION_TARGET_SIZE      0x00007000ULL
#define RPM_OBSERVATION_MAX_MATCHES      4u
#define RPM_OBSERVATION_MATCH_OVERLAP    1u
#define RPM_OBSERVATION_MATCH_COVERS     2u
#define RPM_OBSERVATION_MATCH_EXACT      4u

typedef unsigned char      RPM_OBS_U8;
typedef unsigned int       RPM_OBS_U32;
typedef unsigned long long RPM_OBS_U64;

typedef struct {
  RPM_OBS_U64  Base;
  RPM_OBS_U64  Size;
  RPM_OBS_U64  Attributes;
  RPM_OBS_U32  Type;
  RPM_OBS_U32  Flags;
} RPM_OBSERVATION_MATCH;

typedef struct {
  RPM_OBS_U32            MatchCount;
  RPM_OBS_U32            Overflow;
  RPM_OBSERVATION_MATCH  Matches[RPM_OBSERVATION_MAX_MATCHES];
} RPM_OBSERVATION_BUILDER;

typedef struct {
  RPM_OBS_U32  Year;
  RPM_OBS_U32  Month;
  RPM_OBS_U32  Day;
  RPM_OBS_U32  Hour;
  RPM_OBS_U32  Minute;
  RPM_OBS_U32  Second;
  RPM_OBS_U32  Nanosecond;
  RPM_OBS_U32  TimeZone;
  RPM_OBS_U32  Daylight;
} RPM_OBSERVATION_TIME;

static inline RPM_OBS_U32
RpmObsCrc32 (
  const RPM_OBS_U8  *Data,
  RPM_OBS_U32        Length
  )
{
  RPM_OBS_U32  Crc;
  RPM_OBS_U32  Index;
  RPM_OBS_U32  Bit;

  Crc = 0xffffffffu;
  for (Index = 0; Index < Length; Index++) {
    Crc ^= Data[Index];
    for (Bit = 0; Bit < 8; Bit++) {
      Crc = (Crc >> 1) ^ ((0u - (Crc & 1u)) & 0xedb88320u);
    }
  }
  return Crc ^ 0xffffffffu;
}

static inline void
RpmObsStore16 (
  RPM_OBS_U8   *Dest,
  RPM_OBS_U32   Value
  )
{
  Dest[0] = (RPM_OBS_U8)Value;
  Dest[1] = (RPM_OBS_U8)(Value >> 8);
}

static inline void
RpmObsStore32 (
  RPM_OBS_U8   *Dest,
  RPM_OBS_U32   Value
  )
{
  Dest[0] = (RPM_OBS_U8)Value;
  Dest[1] = (RPM_OBS_U8)(Value >> 8);
  Dest[2] = (RPM_OBS_U8)(Value >> 16);
  Dest[3] = (RPM_OBS_U8)(Value >> 24);
}

static inline void
RpmObsStore64 (
  RPM_OBS_U8   *Dest,
  RPM_OBS_U64   Value
  )
{
  RpmObsStore32 (Dest, (RPM_OBS_U32)Value);
  RpmObsStore32 (Dest + 4, (RPM_OBS_U32)(Value >> 32));
}

static inline RPM_OBS_U32
RpmObsLoad32 (
  const RPM_OBS_U8  *Source
  )
{
  return ((RPM_OBS_U32)Source[0]) |
         ((RPM_OBS_U32)Source[1] << 8) |
         ((RPM_OBS_U32)Source[2] << 16) |
         ((RPM_OBS_U32)Source[3] << 24);
}

static inline RPM_OBS_U64
RpmObsLoad64 (
  const RPM_OBS_U8  *Source
  )
{
  return (RPM_OBS_U64)RpmObsLoad32 (Source) |
         ((RPM_OBS_U64)RpmObsLoad32 (Source + 4) << 32);
}

static inline void
RpmObsHashByte (
  RPM_OBS_U64  *Hash,
  RPM_OBS_U8    Value
  )
{
  *Hash ^= (RPM_OBS_U64)Value;
  *Hash *= 1099511628211ULL;
}

static inline void
RpmObsHash32 (
  RPM_OBS_U64  *Hash,
  RPM_OBS_U32   Value
  )
{
  RpmObsHashByte (Hash, (RPM_OBS_U8)Value);
  RpmObsHashByte (Hash, (RPM_OBS_U8)(Value >> 8));
  RpmObsHashByte (Hash, (RPM_OBS_U8)(Value >> 16));
  RpmObsHashByte (Hash, (RPM_OBS_U8)(Value >> 24));
}

static inline void
RpmObsHash64 (
  RPM_OBS_U64  *Hash,
  RPM_OBS_U64   Value
  )
{
  RpmObsHash32 (Hash, (RPM_OBS_U32)Value);
  RpmObsHash32 (Hash, (RPM_OBS_U32)(Value >> 32));
}

// Per-capture correlation token.  This is not an ownership proof; it exists
// only so the DarwinBoot capture line and the XNU replay line from one boot
// can be matched while stale/cross-boot log lines are rejected.
static inline RPM_OBS_U64
RpmObservationBootTag (
  const RPM_OBSERVATION_TIME  *Time,
  RPM_OBS_U64                  MapKey,
  RPM_OBS_U32                  MapVersion,
  RPM_OBS_U32                  DescriptorSize,
  RPM_OBS_U32                  DescriptorCount,
  RPM_OBS_U64                  ImageBase
  )
{
  RPM_OBS_U64  Hash;
  Hash = 14695981039346656037ULL;
  RpmObsHash32 (&Hash, 0x52504d32u); // "RPM2"
  if (Time != (const RPM_OBSERVATION_TIME *)0) {
    RpmObsHash32 (&Hash, Time->Year);
    RpmObsHash32 (&Hash, Time->Month);
    RpmObsHash32 (&Hash, Time->Day);
    RpmObsHash32 (&Hash, Time->Hour);
    RpmObsHash32 (&Hash, Time->Minute);
    RpmObsHash32 (&Hash, Time->Second);
    RpmObsHash32 (&Hash, Time->Nanosecond);
    RpmObsHash32 (&Hash, Time->TimeZone);
    RpmObsHash32 (&Hash, Time->Daylight);
  }
  RpmObsHash64 (&Hash, MapKey);
  RpmObsHash32 (&Hash, MapVersion);
  RpmObsHash32 (&Hash, DescriptorSize);
  RpmObsHash32 (&Hash, DescriptorCount);
  RpmObsHash64 (&Hash, ImageBase);
  return (Hash == 0u) ? 1u : Hash;
}

static inline void
RpmObservationInit (
  RPM_OBSERVATION_BUILDER  *Builder
  )
{
  RPM_OBS_U32  Index;

  Builder->MatchCount = 0;
  Builder->Overflow   = 0;
  for (Index = 0; Index < RPM_OBSERVATION_MAX_MATCHES; Index++) {
    Builder->Matches[Index].Base       = 0;
    Builder->Matches[Index].Size       = 0;
    Builder->Matches[Index].Attributes = 0;
    Builder->Matches[Index].Type       = 0;
    Builder->Matches[Index].Flags      = 0;
  }
}

static inline RPM_OBS_U32
RpmObservationMatchFlags (
  RPM_OBS_U64  Base,
  RPM_OBS_U64  Size
  )
{
  RPM_OBS_U64  End;
  RPM_OBS_U64  TargetEnd;
  RPM_OBS_U32  Flags;

  if ((Size == 0) || (Base > ~(RPM_OBS_U64)0 - Size)) { return 0; }
  End       = Base + Size;
  TargetEnd = RPM_OBSERVATION_TARGET_BASE + RPM_OBSERVATION_TARGET_SIZE;
  if ((Base >= TargetEnd) || (End <= RPM_OBSERVATION_TARGET_BASE)) { return 0; }
  Flags = RPM_OBSERVATION_MATCH_OVERLAP;
  if ((Base <= RPM_OBSERVATION_TARGET_BASE) && (End >= TargetEnd)) {
    Flags |= RPM_OBSERVATION_MATCH_COVERS;
  }
  if ((Base == RPM_OBSERVATION_TARGET_BASE) && (Size == RPM_OBSERVATION_TARGET_SIZE)) {
    Flags |= RPM_OBSERVATION_MATCH_EXACT;
  }
  return Flags;
}

static inline void
RpmObservationAdd (
  RPM_OBSERVATION_BUILDER  *Builder,
  RPM_OBS_U64               Base,
  RPM_OBS_U64               Size,
  RPM_OBS_U64               Attributes,
  RPM_OBS_U32               Type
  )
{
  RPM_OBS_U32  Flags;

  Flags = RpmObservationMatchFlags (Base, Size);
  if (Flags == 0) { return; }
  if (Builder->MatchCount >= RPM_OBSERVATION_MAX_MATCHES) {
    Builder->Overflow = 1;
    return;
  }
  Builder->Matches[Builder->MatchCount].Base       = Base;
  Builder->Matches[Builder->MatchCount].Size       = Size;
  Builder->Matches[Builder->MatchCount].Attributes = Attributes;
  Builder->Matches[Builder->MatchCount].Type       = Type;
  Builder->Matches[Builder->MatchCount].Flags      = Flags;
  Builder->MatchCount++;
}

static inline RPM_OBS_U32
RpmObservationEncode (
  const RPM_OBSERVATION_BUILDER  *Builder,
  RPM_OBS_U32                     Status,
  RPM_OBS_U32                     CaptureStage,
  RPM_OBS_U32                     MapVersion,
  RPM_OBS_U32                     DescriptorSize,
  RPM_OBS_U32                     DescriptorCount,
  RPM_OBS_U8                     *Out
  )
{
  RPM_OBS_U32  Index;
  RPM_OBS_U8  *Entry;

  if ((Out == (RPM_OBS_U8 *)0) ||
      (Status > 3u) || (Builder->MatchCount > RPM_OBSERVATION_MAX_MATCHES) ||
      (Builder->Overflow > 1u) ||
      ((Status != 0u) && ((Builder->MatchCount != 0u) || (Builder->Overflow != 0u)))) {
    return 0;
  }
  for (Index = 0; Index < RPM_OBSERVATION_SIZE; Index++) { Out[Index] = 0; }
  Out[0] = 'U';
  Out[1] = 'R';
  Out[2] = 'P';
  Out[3] = 'M';
  RpmObsStore16 (Out + 4, RPM_OBSERVATION_VERSION);
  RpmObsStore16 (Out + 6, RPM_OBSERVATION_SIZE);
  RpmObsStore32 (Out + 8, Status);
  RpmObsStore32 (Out + 12, CaptureStage);
  RpmObsStore32 (Out + 16, MapVersion);
  RpmObsStore32 (Out + 20, DescriptorSize);
  RpmObsStore32 (Out + 24, DescriptorCount);
  RpmObsStore32 (Out + 28, Builder->MatchCount);
  RpmObsStore32 (Out + 32, Builder->Overflow);
  RpmObsStore64 (Out + 36, RPM_OBSERVATION_TARGET_BASE);
  RpmObsStore64 (Out + 44, RPM_OBSERVATION_TARGET_SIZE);
  for (Index = 0; Index < Builder->MatchCount; Index++) {
    Entry = Out + 52 + Index * 32;
    RpmObsStore64 (Entry + 0,  Builder->Matches[Index].Base);
    RpmObsStore64 (Entry + 8,  Builder->Matches[Index].Size);
    RpmObsStore64 (Entry + 16, Builder->Matches[Index].Attributes);
    RpmObsStore32 (Entry + 24, Builder->Matches[Index].Type);
    RpmObsStore32 (Entry + 28, Builder->Matches[Index].Flags);
  }
  RpmObsStore32 (Out + 180, RpmObsCrc32 (Out, 180));
  return RPM_OBSERVATION_SIZE;
}

static inline RPM_OBS_U32
RpmObservationEncodeCorrelated (
  const RPM_OBSERVATION_BUILDER  *Builder,
  RPM_OBS_U32                     Status,
  RPM_OBS_U32                     CaptureStage,
  RPM_OBS_U32                     MapVersion,
  RPM_OBS_U32                     DescriptorSize,
  RPM_OBS_U32                     DescriptorCount,
  RPM_OBS_U64                     BootTag,
  RPM_OBS_U32                     TagFlags,
  RPM_OBS_U8                     *Out
  )
{
  RPM_OBS_U32  Index;
  RPM_OBS_U8  *Entry;

  if ((Out == (RPM_OBS_U8 *)0) ||
      (Status > 3u) || (Builder->MatchCount > RPM_OBSERVATION_CORRELATED_MATCHES) ||
      (Builder->Overflow > 1u) || (TagFlags > 1u) ||
      ((Status != 0u) && ((Builder->MatchCount != 0u) || (Builder->Overflow != 0u)))) {
    return 0;
  }
  for (Index = 0; Index < RPM_OBSERVATION_SIZE; Index++) { Out[Index] = 0; }
  Out[0] = 'U';
  Out[1] = 'R';
  Out[2] = 'P';
  Out[3] = 'M';
  RpmObsStore16 (Out + 4, RPM_OBSERVATION_VERSION_CORRELATED);
  RpmObsStore16 (Out + 6, RPM_OBSERVATION_SIZE);
  RpmObsStore32 (Out + 8, Status);
  RpmObsStore32 (Out + 12, CaptureStage);
  RpmObsStore32 (Out + 16, MapVersion);
  RpmObsStore32 (Out + 20, DescriptorSize);
  RpmObsStore32 (Out + 24, DescriptorCount);
  RpmObsStore32 (Out + 28, Builder->MatchCount);
  RpmObsStore32 (Out + 32, Builder->Overflow);
  RpmObsStore64 (Out + 36, RPM_OBSERVATION_TARGET_BASE);
  RpmObsStore64 (Out + 44, RPM_OBSERVATION_TARGET_SIZE);
  for (Index = 0; Index < Builder->MatchCount; Index++) {
    Entry = Out + 52 + Index * 32;
    RpmObsStore64 (Entry + 0,  Builder->Matches[Index].Base);
    RpmObsStore64 (Entry + 8,  Builder->Matches[Index].Size);
    RpmObsStore64 (Entry + 16, Builder->Matches[Index].Attributes);
    RpmObsStore32 (Entry + 24, Builder->Matches[Index].Type);
    RpmObsStore32 (Entry + 28, Builder->Matches[Index].Flags);
  }
  RpmObsStore64 (Out + 148, BootTag);
  RpmObsStore32 (Out + 156, TagFlags);
  RpmObsStore32 (Out + 180, RpmObsCrc32 (Out, 180));
  return RPM_OBSERVATION_SIZE;
}

static inline int
RpmObsTokenEqual (
  const char  *Token,
  unsigned int TokenLength,
  const char  *Expected
  )
{
  unsigned int  Index;

  Index = 0;
  while ((Index < TokenLength) && (Expected[Index] != 0)) {
    if (Token[Index] != Expected[Index]) { return 0; }
    Index++;
  }
  return (Index == TokenLength) && (Expected[Index] == 0);
}

static inline int
RpmObsTokenPrefix (
  const char  *Token,
  unsigned int TokenLength,
  const char  *Prefix
  )
{
  unsigned int  Index;

  Index = 0;
  while (Prefix[Index] != 0) {
    if ((Index >= TokenLength) || (Token[Index] != Prefix[Index])) { return 0; }
    Index++;
  }
  return 1;
}

static inline int
RpmObsArgumentName (
  const char   *Token,
  unsigned int  TokenLength,
  const char   *Name
  )
{
  unsigned int  Index;

  Index = 0;
  while (Name[Index] != 0) {
    if ((Index >= TokenLength) || (Token[Index] != Name[Index])) { return 0; }
    Index++;
  }
  return (Index == TokenLength) ||
         ((Index < TokenLength) && (Token[Index] == '='));
}

static inline int
RpmObservationGateFor (
  const char  *CommandLine,
  const char  *RequestedToken
  )
{
  static const char *const Forbidden[] = {
    "cb-gpu-a1", "cb-gpu-a2a", "cb-gpu-a2a1", "cb-gpu-a2a2",
    "cb-gpu-a2a3", "cb-gpu-a2b", "cb-gpu-a2b3", "cb-gpu-a2b4",
    "cb-gpu-a2b7", "cb-gpu-a2b14", "cb-gpu-a2b24", "cb-gpu-a2b26",
    "cb-gpu-a2b30",
  };
  unsigned int  Requested;
  unsigned int  W1;
  unsigned int  Index;
  unsigned int  ForbiddenIndex;
  unsigned int  Start;
  unsigned int  Length;

  Requested = 0;
  W1 = 0;
  if ((CommandLine == (const char *)0) || (RequestedToken == (const char *)0)) { return 0; }
  Index = 0;
  while (CommandLine[Index] != 0) {
    while ((CommandLine[Index] == ' ') || (CommandLine[Index] == '\t')) { Index++; }
    Start = Index;
    while ((CommandLine[Index] != 0) && (CommandLine[Index] != ' ') &&
           (CommandLine[Index] != '\t')) { Index++; }
    Length = Index - Start;
    if (Length == 0) { break; }
    if (RpmObsTokenEqual (CommandLine + Start, Length, RequestedToken)) {
      Requested++;
      continue;
    }
    if (RpmObsTokenEqual (CommandLine + Start, Length, "w1=0")) {
      W1++;
      continue;
    }
    if (RpmObsArgumentName (CommandLine + Start, Length, "w1") ||
        RpmObsTokenPrefix (CommandLine + Start, Length, "w1=")) {
      return 0;
    }
    for (ForbiddenIndex = 0; ForbiddenIndex < (sizeof (Forbidden) / sizeof (Forbidden[0])); ForbiddenIndex++) {
      if (RpmObsArgumentName (CommandLine + Start, Length, Forbidden[ForbiddenIndex])) {
        return 0;
      }
    }
  }
  return (Requested == 1) && (W1 == 1);
}

static inline int
RpmObservationGate (
  const char  *CommandLine
  )
{
  return RpmObservationGateFor (CommandLine, "cb-gpu-a2b26=1");
}

static inline int
RpmCorrelationGate (
  const char  *CommandLine
  )
{
  return RpmObservationGateFor (CommandLine, "cb-gpu-a2b30=1");
}

#endif
