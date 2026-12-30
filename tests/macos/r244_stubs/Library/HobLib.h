#ifndef R244_HOST_HOB_LIB_H
#define R244_HOST_HOB_LIB_H

#include <Pi/PiHob.h>

static VOID *mR247HostHobList = NULL;

static inline VOID *
GetHobList (
  VOID
  )
{
  return mR247HostHobList;
}

#endif
