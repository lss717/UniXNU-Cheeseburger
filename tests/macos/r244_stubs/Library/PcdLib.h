#ifndef R244_HOST_PCD_LIB_H
#define R244_HOST_PCD_LIB_H

#define _PCD_VALUE_PcdCPUCorePrimaryStackSize    0x10000u
#define _PCD_VALUE_PcdCPUCoreSecondaryStackSize  0x1000u
#define _PCD_VALUE_PcdCoreCount                  8u
#define FixedPcdGet32(TokenName)                 _PCD_VALUE_##TokenName

#endif
