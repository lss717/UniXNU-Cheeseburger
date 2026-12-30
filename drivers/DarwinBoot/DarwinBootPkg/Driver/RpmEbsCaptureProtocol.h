/** @file
  DxeCore -> DarwinBoot same-boot protocol for the R2.39 capture record.
  The GUID is private to the diagnostic image. The protocol only exposes a
  preallocated record pointer and its boot nonce; it does not authorize RPM
  transactions or any hardware access.
**/
#ifndef DARWINBOOT_RPM_EBS_CAPTURE_PROTOCOL_H_
#define DARWINBOOT_RPM_EBS_CAPTURE_PROTOCOL_H_

#define RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE   0x53424552u  /* "REBS" LE */
#define RPM_EBS_CAPTURE_PROTOCOL_VERSION     1u

/* {1c8b5f6e-4d2a-4f3b-9e77-3a22c15b6107} */
#define RPM_EBS_CAPTURE_PROTOCOL_GUID_BYTES  0x6e,0x5f,0x8b,0x1c,0x2a,0x4d,0x3b,0x4f, \
                                              0x9e,0x77,0x3a,0x22,0xc1,0x5b,0x61,0x07

typedef unsigned int        RPM_EBS_P_U32;
typedef unsigned long long  RPM_EBS_P_U64;

typedef struct {
  RPM_EBS_P_U32  Signature;
  RPM_EBS_P_U32  Version;
  RPM_EBS_P_U32  Size;
  RPM_EBS_P_U32  Reserved;
  RPM_EBS_P_U64  RecordAddress;
  RPM_EBS_P_U64  BootNonce;
} RPM_EBS_CAPTURE_PROTOCOL;

#endif
