/** @file
  DxeCore -> DarwinBoot same-boot protocol for the R2.40 capture record.
  The GUID is private to the diagnostic image. The protocol exposes the
  preallocated record pointer, boot nonce and staged producer state; it does
  not authorize RPM transactions or any hardware access.
**/
#ifndef DARWINBOOT_RPM_EBS_CAPTURE_PROTOCOL_H_
#define DARWINBOOT_RPM_EBS_CAPTURE_PROTOCOL_H_

#define RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE   0x53424552u  /* "REBS" LE */
#define RPM_EBS_CAPTURE_PROTOCOL_VERSION     2u

#define RPM_EBS_PROTOCOL_STATE_UNINIT        0u
#define RPM_EBS_PROTOCOL_STATE_INSTALLED     1u
#define RPM_EBS_PROTOCOL_STATE_READY         2u
#define RPM_EBS_PROTOCOL_STATE_CAPTURING     3u
#define RPM_EBS_PROTOCOL_STATE_SEALED        4u
#define RPM_EBS_PROTOCOL_STATE_FAILED        5u

#define RPM_EBS_PROTOCOL_CB_NPA_BEFORE       (1u << 0)
#define RPM_EBS_PROTOCOL_CB_NPA_AFTER        (1u << 1)
#define RPM_EBS_PROTOCOL_CB_GLINK_BEFORE     (1u << 2)
#define RPM_EBS_PROTOCOL_CB_GLINK_AFTER      (1u << 3)

/* {1c8b5f6e-4d2a-4f3b-9e77-3a22c15b6107} */
#define RPM_EBS_CAPTURE_PROTOCOL_GUID_BYTES  0x6e,0x5f,0x8b,0x1c,0x2a,0x4d,0x3b,0x4f, \
                                              0x9e,0x77,0x3a,0x22,0xc1,0x5b,0x61,0x07

typedef unsigned int        RPM_EBS_P_U32;
typedef unsigned long long  RPM_EBS_P_U64;

typedef struct {
  RPM_EBS_P_U32  Signature;
  RPM_EBS_P_U32  Version;
  RPM_EBS_P_U32  Size;
  RPM_EBS_P_U32  State;
  RPM_EBS_P_U32  Stage;
  RPM_EBS_P_U32  Failure;       /* latched first failure across the boot */
  RPM_EBS_P_U32  CallbackMask;
  RPM_EBS_P_U32  Events;
  RPM_EBS_P_U32  RecordState;
  RPM_EBS_P_U32  FinalFailure;  /* latest EBS/capture failure, NONE on clean success */
  RPM_EBS_P_U64  RecordAddress;
  RPM_EBS_P_U64  BootNonce;
  RPM_EBS_P_U64  UsbDiagAddress;  /* DxeCore static RpmUsbDiagDxeState, never a service table */
} RPM_EBS_CAPTURE_PROTOCOL;

#endif
