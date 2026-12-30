#ifndef R244_HOST_HAND_H
#define R244_HOST_HAND_H

#include <stdint.h>
#include <stddef.h>

#define STATIC static
#define CONST const
#define EFIAPI
#define IN
#define OUT
#define OPTIONAL
#define TRUE ((BOOLEAN)1)
#define FALSE ((BOOLEAN)0)

typedef uint8_t   UINT8;
typedef uint16_t  UINT16;
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef int8_t    INT8;
typedef int16_t   INT16;
typedef int32_t   INT32;
typedef int64_t   INT64;
typedef uint64_t  UINTN;
typedef void      VOID;
typedef uint8_t   BOOLEAN;
typedef uint16_t  CHAR16;
typedef uint64_t  EFI_STATUS;
typedef uint64_t  EFI_PHYSICAL_ADDRESS;
typedef void     *EFI_HANDLE;
typedef void     *EFI_EVENT;
typedef void    (*EFI_EVENT_NOTIFY)(void *, void *);

typedef struct {
  UINT32 Data1;
  UINT16 Data2;
  UINT16 Data3;
  UINT8  Data4[8];
} EFI_GUID;

typedef struct {
  UINT8  Type;
  UINT8  SubType;
  UINT8  Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

#define MEDIA_DEVICE_PATH       0x04
#define MEDIA_PIWG_FW_FILE_DP   0x06
#define MEDIA_PIWG_FW_VOL_DP    0x07

typedef struct {
  EFI_DEVICE_PATH_PROTOCOL Header;
  EFI_GUID                 FvFileName;
} MEDIA_FW_VOL_FILEPATH_DEVICE_PATH;

static inline UINT16
R244HostDevicePathNodeLength(const EFI_DEVICE_PATH_PROTOCOL *Node)
{
  return (UINT16)((UINT16)Node->Length[0] | ((UINT16)Node->Length[1] << 8));
}

static inline EFI_DEVICE_PATH_PROTOCOL *
R244HostNextDevicePathNode(EFI_DEVICE_PATH_PROTOCOL *Node)
{
  return (EFI_DEVICE_PATH_PROTOCOL *)((UINT8 *)Node + R244HostDevicePathNodeLength(Node));
}

static inline BOOLEAN
R244HostIsDevicePathEnd(const EFI_DEVICE_PATH_PROTOCOL *Node)
{
  return (BOOLEAN)((Node->Type == 0x7f) && (Node->SubType == 0xff));
}

#define DevicePathNodeLength(Node) R244HostDevicePathNodeLength(Node)
#define NextDevicePathNode(Node) R244HostNextDevicePathNode(Node)
#define IsDevicePathEnd(Node) R244HostIsDevicePathEnd(Node)

#define EFI_ERROR(Status) ((Status) != 0u)
enum { EfiBootServicesData = 4u };

typedef struct {
  EFI_PHYSICAL_ADDRESS ImageBase;
  UINT64               ImageSize;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
  UINT64                      Signature;
  EFI_HANDLE                  Handle;
  UINT64                      Type;
  BOOLEAN                     Started;
  UINT64                      EntryPoint;
  EFI_LOADED_IMAGE_PROTOCOL   Info;
} LOADED_IMAGE_PRIVATE_DATA;

#define LOADED_IMAGE_PRIVATE_DATA_FROM_THIS(Loaded) \
  ((LOADED_IMAGE_PRIVATE_DATA *)((UINT8 *)(Loaded) - offsetof(LOADED_IMAGE_PRIVATE_DATA, Info)))

extern VOID *gDxeCoreImageHandle;
extern VOID *gDxeCoreST;
extern VOID *gDxeCoreRT;
extern EFI_GUID gEfiLoadedImageProtocolGuid;

EFI_STATUS CoreAllocatePool(UINT32 Type, UINTN Size, VOID **Buffer);
EFI_STATUS CoreHandleProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface);
EFI_STATUS CoreInstallMultipleProtocolInterfaces(EFI_HANDLE *Handle, EFI_GUID *Guid, VOID *Interface, ...);

#endif
