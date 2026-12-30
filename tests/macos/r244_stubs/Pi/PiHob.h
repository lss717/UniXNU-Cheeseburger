#ifndef R244_HOST_PI_HOB_H
#define R244_HOST_PI_HOB_H

#include "Hand/Handle.h"

#define EFI_HOB_TYPE_HANDOFF              0x0001u
#define EFI_HOB_TYPE_MEMORY_ALLOCATION    0x0002u
#define EFI_HOB_TYPE_END_OF_HOB_LIST      0xFFFFu

typedef UINT32 EFI_MEMORY_TYPE;

typedef struct {
  UINT16  HobType;
  UINT16  HobLength;
  UINT32  Reserved;
} EFI_HOB_GENERIC_HEADER;

typedef struct {
  EFI_GUID                Name;
  EFI_PHYSICAL_ADDRESS    MemoryBaseAddress;
  UINT64                  MemoryLength;
  EFI_MEMORY_TYPE         MemoryType;
  UINT8                   Reserved[4];
} EFI_HOB_MEMORY_ALLOCATION_HEADER;

typedef struct {
  EFI_HOB_GENERIC_HEADER            Header;
  EFI_HOB_MEMORY_ALLOCATION_HEADER  AllocDescriptor;
} EFI_HOB_MEMORY_ALLOCATION;

#endif
