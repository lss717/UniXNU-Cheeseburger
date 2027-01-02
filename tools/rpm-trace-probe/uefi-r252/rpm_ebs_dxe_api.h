#ifndef RPM_EBS_DXE_API_H_
#define RPM_EBS_DXE_API_H_

#include <Uefi.h>

VOID RpmEbsR239EarlyInit (VOID);
VOID RpmEbsR239AllocHook (UINT32 PoolType, UINT32 Size, VOID *Buffer, UINT64 Ra0, UINT64 FrameAddress);
VOID RpmEbsR239FreeHook (VOID *Buffer);
VOID RpmEbsR239BeginEbs (VOID);
VOID RpmEbsR239FinishEbs (VOID);
VOID RpmEbsR239InvokeNotify (EFI_EVENT Event, EFI_EVENT_NOTIFY NotifyFunction, VOID *NotifyContext);
VOID RpmEbsR239ObserveLoadedImage (VOID *Source, UINTN SourceSize, VOID *ImageBase, UINTN ImageSize, UINT64 EntryPoint, EFI_HANDLE Handle, VOID *DevicePath);
VOID RpmEbsR239ObserveUnloadedImage (EFI_HANDLE Handle, UINT64 ImageBase);

#endif
