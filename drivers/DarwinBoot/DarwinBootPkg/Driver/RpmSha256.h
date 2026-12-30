/** @file
  Minimal allocation-free SHA-256 for the R2.39 same-boot capture prototype.
  Pure integer logic; used to hash the verified NpaDxe/GlinkDxe images in
  DxeCore and to test the handoff offline.
**/
#ifndef DARWINBOOT_RPM_SHA256_H_
#define DARWINBOOT_RPM_SHA256_H_

typedef unsigned char       RPM_SHA_U8;
typedef unsigned int        RPM_SHA_U32;
typedef unsigned long long  RPM_SHA_U64;

typedef struct {
  RPM_SHA_U32  State[8];
  RPM_SHA_U64  BitCount;
  RPM_SHA_U8   Buffer[64];
  RPM_SHA_U32  BufferLength;
} RPM_SHA256_CONTEXT;

static inline RPM_SHA_U32
RpmShaRor (RPM_SHA_U32 Value, RPM_SHA_U32 Bits)
{
  return (Value >> Bits) | (Value << (32u - Bits));
}

static inline RPM_SHA_U32
RpmShaLoadBe32 (const RPM_SHA_U8 *Source)
{
  return ((RPM_SHA_U32)Source[0] << 24) | ((RPM_SHA_U32)Source[1] << 16) |
         ((RPM_SHA_U32)Source[2] << 8) | (RPM_SHA_U32)Source[3];
}

static inline void
RpmShaStoreBe32 (RPM_SHA_U8 *Dest, RPM_SHA_U32 Value)
{
  Dest[0] = (RPM_SHA_U8)(Value >> 24);
  Dest[1] = (RPM_SHA_U8)(Value >> 16);
  Dest[2] = (RPM_SHA_U8)(Value >> 8);
  Dest[3] = (RPM_SHA_U8)Value;
}

static inline void
RpmSha256Transform (
  RPM_SHA256_CONTEXT  *Context,
  const RPM_SHA_U8    *Block
  )
{
  static const RPM_SHA_U32 K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
  };
  RPM_SHA_U32  W[64];
  RPM_SHA_U32  A, B, C, D, E, F, G, H, T1, T2;
  RPM_SHA_U32  Index;

  for (Index = 0; Index < 16u; Index++) {
    W[Index] = RpmShaLoadBe32 (Block + Index * 4u);
  }
  for (Index = 16u; Index < 64u; Index++) {
    RPM_SHA_U32 S0 = RpmShaRor (W[Index - 15u], 7u) ^ RpmShaRor (W[Index - 15u], 18u) ^ (W[Index - 15u] >> 3);
    RPM_SHA_U32 S1 = RpmShaRor (W[Index - 2u], 17u) ^ RpmShaRor (W[Index - 2u], 19u) ^ (W[Index - 2u] >> 10);
    W[Index] = W[Index - 16u] + S0 + W[Index - 7u] + S1;
  }
  A = Context->State[0]; B = Context->State[1]; C = Context->State[2]; D = Context->State[3];
  E = Context->State[4]; F = Context->State[5]; G = Context->State[6]; H = Context->State[7];
  for (Index = 0; Index < 64u; Index++) {
    RPM_SHA_U32 S1 = RpmShaRor (E, 6u) ^ RpmShaRor (E, 11u) ^ RpmShaRor (E, 25u);
    RPM_SHA_U32 Ch = (E & F) ^ ((~E) & G);
    RPM_SHA_U32 S0 = RpmShaRor (A, 2u) ^ RpmShaRor (A, 13u) ^ RpmShaRor (A, 22u);
    RPM_SHA_U32 Maj = (A & B) ^ (A & C) ^ (B & C);
    T1 = H + S1 + Ch + K[Index] + W[Index];
    T2 = S0 + Maj;
    H = G; G = F; F = E; E = D + T1;
    D = C; C = B; B = A; A = T1 + T2;
  }
  Context->State[0] += A; Context->State[1] += B; Context->State[2] += C; Context->State[3] += D;
  Context->State[4] += E; Context->State[5] += F; Context->State[6] += G; Context->State[7] += H;
}

static inline void
RpmSha256Init (
  RPM_SHA256_CONTEXT  *Context
  )
{
  Context->State[0] = 0x6a09e667u; Context->State[1] = 0xbb67ae85u;
  Context->State[2] = 0x3c6ef372u; Context->State[3] = 0xa54ff53au;
  Context->State[4] = 0x510e527fu; Context->State[5] = 0x9b05688cu;
  Context->State[6] = 0x1f83d9abu; Context->State[7] = 0x5be0cd19u;
  Context->BitCount = 0u;
  Context->BufferLength = 0u;
}

static inline void
RpmSha256Update (
  RPM_SHA256_CONTEXT  *Context,
  const RPM_SHA_U8    *Data,
  RPM_SHA_U64          Length
  )
{
  RPM_SHA_U64  Index;
  for (Index = 0u; Index < Length; Index++) {
    Context->Buffer[Context->BufferLength++] = Data[Index];
    if (Context->BufferLength == 64u) {
      RpmSha256Transform (Context, Context->Buffer);
      Context->BitCount += 512u;
      Context->BufferLength = 0u;
    }
  }
}

static inline void
RpmSha256Final (
  RPM_SHA256_CONTEXT  *Context,
  RPM_SHA_U8          Digest[32]
  )
{
  RPM_SHA_U64  BitLength = Context->BitCount + ((RPM_SHA_U64)Context->BufferLength * 8u);
  RPM_SHA_U32  Index;

  Context->Buffer[Context->BufferLength++] = 0x80u;
  if (Context->BufferLength > 56u) {
    while (Context->BufferLength < 64u) { Context->Buffer[Context->BufferLength++] = 0u; }
    RpmSha256Transform (Context, Context->Buffer);
    Context->BufferLength = 0u;
  }
  while (Context->BufferLength < 56u) { Context->Buffer[Context->BufferLength++] = 0u; }
  for (Index = 0u; Index < 8u; Index++) {
    Context->Buffer[56u + Index] = (RPM_SHA_U8)(BitLength >> (56u - Index * 8u));
  }
  RpmSha256Transform (Context, Context->Buffer);
  for (Index = 0u; Index < 8u; Index++) {
    RpmShaStoreBe32 (Digest + Index * 4u, Context->State[Index]);
  }
}

static inline void
RpmSha256 (
  const RPM_SHA_U8  *Data,
  RPM_SHA_U64        Length,
  RPM_SHA_U8         Digest[32]
  )
{
  RPM_SHA256_CONTEXT  Context;
  RpmSha256Init (&Context);
  RpmSha256Update (&Context, Data, Length);
  RpmSha256Final (&Context, Digest);
}

#endif
