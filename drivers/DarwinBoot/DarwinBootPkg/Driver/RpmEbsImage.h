/** @file
  R2.41 pure image-identity and immutable-code helpers for the isolated DxeCore
  EBS diagnostic.  File SHA-256 is computed from the loader's original PE
  source buffer; loaded .text SHA-256 is measured separately and compared at
  EBS.  A runtime full-image hash is deliberately not compared to the file
  hash because normal relocation/global initialization changes data sections.
**/
#ifndef DARWINBOOT_RPM_EBS_IMAGE_H_
#define DARWINBOOT_RPM_EBS_IMAGE_H_

#include "RpmEbsCapture.h"
#include "RpmSha256.h"

#define RPM_EBS_IMAGE_KIND_DALSYS                1u
#define RPM_EBS_IMAGE_KIND_NPA                  2u
#define RPM_EBS_IMAGE_KIND_GLINK                3u
#define RPM_EBS_IMAGE_KIND_USBCONFIG            4u

#define RPM_EBS_DALSYS_IMAGE_SIZE               0x0002e000u
#define RPM_EBS_NPA_IMAGE_SIZE                   0x0001b000u
#define RPM_EBS_GLINK_IMAGE_SIZE                 0x0000c000u
#define RPM_EBS_USBCONFIG_IMAGE_SIZE             0x00013000u

/* Confirmed from the final A FV PE images (not from a string search). */
#define RPM_EBS_NPA_ENTRY_WORD                   0xa9bf7bfdu
#define RPM_EBS_GLINK_TRAMPOLINE_WORD            0x14000dedu
#define RPM_EBS_DALSYS_ALLOC_RETURN_RVA          0x000036f0u

/* A-main FV image SHA-256 values are kept inside the accessor so merely
   including this header does not create unused file-scope objects. */
typedef struct {
  RPM_EBS_U32  Kind;
  RPM_EBS_U32  Valid;
  RPM_EBS_U64  Handle;
  RPM_EBS_U64  ImageBase;
  RPM_EBS_U64  ImageSize;
  RPM_EBS_U64  EntryPoint;
  RPM_EBS_U32  LoadSerial;
  RPM_EBS_U32  TextRva;
  RPM_EBS_U32  TextSize;
  RPM_EBS_U32  Reserved;
  RPM_EBS_U8   RawFileSha256[32];
  RPM_EBS_U8   LoadedTextSha256[32];
} RPM_EBS_IMAGE_RECORD;

static inline int
RpmEbsImageMemEqual (
  const RPM_EBS_U8  *A,
  const RPM_EBS_U8  *B,
  RPM_EBS_U32        Length
  )
{
  RPM_EBS_U32  Index;
  if ((A == (const RPM_EBS_U8 *)0) || (B == (const RPM_EBS_U8 *)0)) { return 0; }
  for (Index = 0u; Index < Length; Index++) {
    if (A[Index] != B[Index]) { return 0; }
  }
  return 1;
}

static inline const RPM_EBS_U8 *
RpmEbsImageExpectedFileSha256 (
  RPM_EBS_U32  Kind
  )
{
  static const RPM_EBS_U8  DalsysSha[32] = {
    0xaf,0x43,0xce,0x11,0x90,0xb8,0xc4,0x52,0x0e,0x7f,0x2a,0x6a,0x16,0xf2,0x11,0x9d,
    0x83,0x7d,0x1e,0xae,0xfe,0xad,0xa1,0xdb,0xbd,0x1c,0x0b,0x06,0x6e,0x9c,0x36,0x73
  };
  static const RPM_EBS_U8  NpaSha[32] = {
    0xc5,0xb1,0x54,0x9f,0xc0,0x43,0x06,0x71,0xbe,0xce,0x73,0xc5,0xd4,0xf0,0xf2,0xe0,
    0x61,0xaa,0x60,0x5f,0x7c,0x8b,0x6b,0x51,0xdb,0xdf,0xe4,0x7e,0x94,0xc7,0x3e,0xa5
  };
  static const RPM_EBS_U8  GlinkSha[32] = {
    0x79,0x37,0xa8,0xbb,0xa8,0x72,0x76,0xff,0x7a,0x14,0xef,0x2f,0xaa,0x4f,0x0a,0xc9,
    0x48,0x65,0x52,0xc7,0x08,0xac,0x46,0x39,0xff,0x54,0xe1,0xcf,0xfe,0x8c,0x24,0xba
  };
  static const RPM_EBS_U8  UsbConfigSha[32] = {
    0xc8,0x14,0x50,0xd1,0x39,0xad,0xbb,0x7b,0xc1,0x74,0x4a,0x2d,0xc2,0x13,0x88,0xe3,
    0x5d,0xac,0x78,0x76,0x91,0x32,0x24,0xd0,0x4b,0x1c,0x29,0x8c,0x4f,0x38,0x6d,0x6f
  };
  if (Kind == RPM_EBS_IMAGE_KIND_DALSYS) { return DalsysSha; }
  if (Kind == RPM_EBS_IMAGE_KIND_NPA)    { return NpaSha; }
  if (Kind == RPM_EBS_IMAGE_KIND_GLINK)  { return GlinkSha; }
  if (Kind == RPM_EBS_IMAGE_KIND_USBCONFIG) { return UsbConfigSha; }
  return (const RPM_EBS_U8 *)0;
}

/* FV file-name GUIDs in the byte order stored in an FFS file header and in
   MEDIA_PIWG_FW_FILE_DP.FvFileName.  These distinguish the three target
   modules from other same-sized FV drivers before touching any slot. */
static inline const RPM_EBS_U8 *
RpmEbsImageExpectedFvGuid (
  RPM_EBS_U32  Kind
  )
{
  static const RPM_EBS_U8  DalsysGuid[16] = {
    0x60,0xd1,0x9b,0x8e,0x84,0xb1,0xdf,0x11,0x94,0xe2,0x08,0x00,0x20,0x0c,0x9a,0x66
  };
  static const RPM_EBS_U8  NpaGuid[16] = {
    0xd1,0xf4,0x29,0xcb,0x37,0x7f,0x92,0x46,0xa4,0x16,0x93,0xe8,0x2e,0x21,0x97,0x11
  };
  static const RPM_EBS_U8  GlinkGuid[16] = {
    0xeb,0xa7,0x42,0x79,0xd5,0xb7,0x2e,0x4e,0xb9,0x08,0x83,0x1e,0x4d,0xe5,0x5b,0x58
  };
  static const RPM_EBS_U8  UsbConfigGuid[16] = {
    0x4d,0x3a,0x82,0xcd,0xec,0x7d,0x31,0x45,0xae,0x5d,0x41,0x34,0xfa,0x41,0x27,0xb8
  };
  if (Kind == RPM_EBS_IMAGE_KIND_DALSYS) { return DalsysGuid; }
  if (Kind == RPM_EBS_IMAGE_KIND_NPA)    { return NpaGuid; }
  if (Kind == RPM_EBS_IMAGE_KIND_GLINK)  { return GlinkGuid; }
  if (Kind == RPM_EBS_IMAGE_KIND_USBCONFIG) { return UsbConfigGuid; }
  return (const RPM_EBS_U8 *)0;
}

/* Return a target kind only for an exact FV GUID match; all other same-size
   modules return 0 and must not alter target slots or failure state. */
static inline RPM_EBS_U32
RpmEbsImageKindForFvGuid (
  const RPM_EBS_U8  *Guid
  )
{
  RPM_EBS_U32  Kind;
  for (Kind = RPM_EBS_IMAGE_KIND_DALSYS; Kind <= RPM_EBS_IMAGE_KIND_USBCONFIG; Kind++) {
    if (RpmEbsImageMemEqual (Guid, RpmEbsImageExpectedFvGuid (Kind), 16u)) {
      return Kind;
    }
  }
  return 0u;
}

static inline RPM_EBS_U32
RpmEbsImageExpectedSize (
  RPM_EBS_U32  Kind
  )
{
  if (Kind == RPM_EBS_IMAGE_KIND_DALSYS) { return RPM_EBS_DALSYS_IMAGE_SIZE; }
  if (Kind == RPM_EBS_IMAGE_KIND_NPA)    { return RPM_EBS_NPA_IMAGE_SIZE; }
  if (Kind == RPM_EBS_IMAGE_KIND_GLINK)  { return RPM_EBS_GLINK_IMAGE_SIZE; }
  if (Kind == RPM_EBS_IMAGE_KIND_USBCONFIG) { return RPM_EBS_USBCONFIG_IMAGE_SIZE; }
  return 0u;
}

/* Parse the PE32+ .text section location from an original PE file image. */
static inline int
RpmEbsImageParseTextSection (
  const RPM_EBS_U8  *Image,
  RPM_EBS_U64        Length,
  RPM_EBS_U32       *TextRva,
  RPM_EBS_U32       *TextSize
  )
{
  RPM_EBS_U32  PeOffset;
  RPM_EBS_U32  SectionCount;
  RPM_EBS_U32  OptionalSize;
  RPM_EBS_U32  ImageSize;
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Section;
  RPM_EBS_U64  SectionTable;
  RPM_EBS_U32  VirtualSize;
  RPM_EBS_U32  VirtualAddress;
  RPM_EBS_U32  RawSize;

  if ((Image == (const RPM_EBS_U8 *)0) || (TextRva == (RPM_EBS_U32 *)0) ||
      (TextSize == (RPM_EBS_U32 *)0) || (Length < 0x40u) ||
      (Image[0] != 'M') || (Image[1] != 'Z')) {
    return 0;
  }
  PeOffset = RpmEbsLoad32 (Image + 0x3cu);
  if (((RPM_EBS_U64)PeOffset + 24u > Length) ||
      (Image[PeOffset] != 'P') || (Image[PeOffset + 1u] != 'E') ||
      (Image[PeOffset + 2u] != 0u) || (Image[PeOffset + 3u] != 0u)) {
    return 0;
  }
  if ((RpmEbsLoad16 (Image + PeOffset + 4u) != 0xaa64u) ||
      (RpmEbsLoad16 (Image + PeOffset + 24u) != 0x20bu)) {
    return 0;
  }
  SectionCount = RpmEbsLoad16 (Image + PeOffset + 6u);
  OptionalSize = RpmEbsLoad16 (Image + PeOffset + 20u);
  if (((RPM_EBS_U64)PeOffset + 24u + OptionalSize > Length) || (OptionalSize < 64u)) {
    return 0;
  }
  ImageSize = RpmEbsLoad32 (Image + PeOffset + 24u + 56u);
  SectionTable = (RPM_EBS_U64)PeOffset + 24u + OptionalSize;
  if (SectionCount == 0u || SectionCount > 64u ||
      SectionTable + (RPM_EBS_U64)SectionCount * 40u > Length) {
    return 0;
  }
  for (Index = 0u; Index < SectionCount; Index++) {
    Section = (RPM_EBS_U32)(SectionTable + (RPM_EBS_U64)Index * 40u);
    if ((Image[Section] == '.') && (Image[Section + 1u] == 't') &&
        (Image[Section + 2u] == 'e') && (Image[Section + 3u] == 'x') &&
        (Image[Section + 4u] == 't')) {
      VirtualSize = RpmEbsLoad32 (Image + Section + 8u);
      VirtualAddress = RpmEbsLoad32 (Image + Section + 12u);
      RawSize = RpmEbsLoad32 (Image + Section + 16u);
      if (VirtualSize == 0u) { VirtualSize = RawSize; }
      if ((VirtualSize == 0u) ||
          ((RPM_EBS_U64)VirtualAddress + VirtualSize > ImageSize)) {
        return 0;
      }
      *TextRva = VirtualAddress;
      *TextSize = VirtualSize;
      return 1;
    }
  }
  return 0;
}

/* Build an identity from measured loader inputs and an explicitly supplied
   expected file hash/size.  DxeCore uses RpmEbsImageRecordBuild below; host
   tests use this form to exercise synthetic PE images without weakening the
   production constants. */
static inline int
RpmEbsImageRecordBuildWithIdentity (
  RPM_EBS_IMAGE_RECORD  *Record,
  RPM_EBS_U32            Kind,
  RPM_EBS_U64            Handle,
  const RPM_EBS_U8      *Source,
  RPM_EBS_U64            SourceSize,
  const RPM_EBS_U8      *LoadedImage,
  RPM_EBS_U64            ImageBase,
  RPM_EBS_U64            ImageSize,
  RPM_EBS_U64            EntryPoint,
  RPM_EBS_U32            LoadSerial,
  const RPM_EBS_U8      *ExpectedSha256,
  RPM_EBS_U64            ExpectedSize
  )
{
  RPM_EBS_U8   RawSha[32];
  RPM_EBS_U32  TextRva;
  RPM_EBS_U32  TextSize;
  RPM_EBS_U32  Index;

  if ((Record == (RPM_EBS_IMAGE_RECORD *)0) || (Source == (const RPM_EBS_U8 *)0) ||
      (ExpectedSha256 == (const RPM_EBS_U8 *)0) || (LoadedImage == (const RPM_EBS_U8 *)0) ||
      (SourceSize == 0u) || (ImageSize == 0u)) {
    return 0;
  }
  if ((SourceSize != ExpectedSize) || (ImageSize != ExpectedSize)) { return 0; }
  RpmEbsZero ((RPM_EBS_U8 *)Record, (RPM_EBS_U32)sizeof (*Record));
  RpmSha256 ((const RPM_SHA_U8 *)Source, (RPM_SHA_U64)SourceSize, RawSha);
  if (!RpmEbsImageMemEqual (RawSha, ExpectedSha256, 32u)) { return 0; }
  if (!RpmEbsImageParseTextSection (Source, SourceSize, &TextRva, &TextSize)) {
    return 0;
  }
  if ((RPM_EBS_U64)TextRva + TextSize > ImageSize) { return 0; }
  Record->Kind = Kind;
  Record->Handle = Handle;
  Record->ImageBase = ImageBase;
  Record->ImageSize = ImageSize;
  Record->EntryPoint = EntryPoint;
  Record->LoadSerial = LoadSerial;
  Record->TextRva = TextRva;
  Record->TextSize = TextSize;
  for (Index = 0u; Index < 32u; Index++) {
    Record->RawFileSha256[Index] = RawSha[Index];
  }
  RpmSha256 ((const RPM_SHA_U8 *)(LoadedImage + Record->TextRva),
             (RPM_SHA_U64)Record->TextSize, Record->LoadedTextSha256);
  Record->Valid = 1u;
  return 1;
}

/* Build an identity from measured loader inputs using the fixed A-image
   constants.  The expected file hash is compared against the actual source
   bytes; the loaded .text hash is measured from mapped bytes and is never
   substituted by a file digest. */
static inline int
RpmEbsImageRecordBuild (
  RPM_EBS_IMAGE_RECORD  *Record,
  RPM_EBS_U32            Kind,
  RPM_EBS_U64            Handle,
  const RPM_EBS_U8      *Source,
  RPM_EBS_U64            SourceSize,
  const RPM_EBS_U8      *LoadedImage,
  RPM_EBS_U64            ImageBase,
  RPM_EBS_U64            ImageSize,
  RPM_EBS_U64            EntryPoint,
  RPM_EBS_U32            LoadSerial
  )
{
  const RPM_EBS_U8  *Expected;
  Expected = RpmEbsImageExpectedFileSha256 (Kind);
  if (Expected == (const RPM_EBS_U8 *)0) { return 0; }
  return RpmEbsImageRecordBuildWithIdentity (
           Record, Kind, Handle, Source, SourceSize, LoadedImage, ImageBase,
           ImageSize, EntryPoint, LoadSerial, Expected,
           (RPM_EBS_U64)RpmEbsImageExpectedSize (Kind));
}

static inline int
RpmEbsImageRecordValidate (
  const RPM_EBS_IMAGE_RECORD  *Record,
  RPM_EBS_U64                  Handle,
  RPM_EBS_U64                  ImageBase,
  RPM_EBS_U64                  ImageSize,
  RPM_EBS_U64                  EntryPoint,
  const RPM_EBS_U8            *LoadedImage
  )
{
  RPM_EBS_U8  TextSha[32];

  if ((Record == (const RPM_EBS_IMAGE_RECORD *)0) ||
      (LoadedImage == (const RPM_EBS_U8 *)0) || (Record->Valid == 0u)) {
    return 0;
  }
  if ((Record->Handle != Handle) || (Record->ImageBase != ImageBase) ||
      (Record->ImageSize != ImageSize) || (Record->EntryPoint != EntryPoint) ||
      ((RPM_EBS_U64)Record->TextRva + Record->TextSize > ImageSize) ||
      (Record->TextSize == 0u)) {
    return 0;
  }
  RpmSha256 ((const RPM_SHA_U8 *)(LoadedImage + Record->TextRva),
             (RPM_SHA_U64)Record->TextSize, TextSha);
  return RpmEbsImageMemEqual (TextSha, Record->LoadedTextSha256, 32u);
}

static inline void
RpmEbsImageRecordInvalidate (
  RPM_EBS_IMAGE_RECORD  *Record,
  RPM_EBS_U64            Handle,
  RPM_EBS_U64            ImageBase
  )
{
  if (Record == (RPM_EBS_IMAGE_RECORD *)0) { return; }
  if ((Record->Valid != 0u) &&
      ((Record->Handle == Handle) || (Record->ImageBase == ImageBase))) {
    Record->Valid = 0u;
  }
}

#endif
