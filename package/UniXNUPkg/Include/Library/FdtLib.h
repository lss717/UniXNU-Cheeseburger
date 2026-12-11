/** @file
  Compatibility names for the libfdt API used by UniXNU.

  Newer EDK II releases provide MdePkg/Include/Library/FdtLib.h with Fdt*
  wrappers. Older MSM8998 EDK II checkouts only provide EmbeddedPkg/libfdt.h
  with the lower-case libfdt API. When the lower-case header is present, map
  the small subset UniXNU uses to that API; otherwise use the next FdtLib.h
  on the include path.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef UNIXNU_FDTLIB_COMPAT_H_
#define UNIXNU_FDTLIB_COMPAT_H_

#include <Uefi/UefiBaseType.h>

#if defined(__has_include)
#if __has_include(<libfdt.h>)
#include <libfdt.h>

typedef struct fdt_header FDT_HEADER;

static inline UINT64
Fdt64ToCpu (
  IN UINT64  Value
  )
{
  return (UINT64)fdt64_to_cpu (Value);
}

static inline UINT32
Fdt32ToCpu (
  IN UINT32  Value
  )
{
  return (UINT32)fdt32_to_cpu (Value);
}

static inline INT32
FdtCheckHeader (
  IN CONST VOID  *Fdt
  )
{
  return fdt_check_header (Fdt);
}

static inline INT32
FdtTotalSize (
  IN CONST VOID  *Fdt
  )
{
  return (INT32)fdt32_to_cpu (((CONST struct fdt_header *)Fdt)->totalsize);
}

static inline INT32
FdtPathOffset (
  IN CONST VOID   *Fdt,
  IN CONST CHAR8  *Path
  )
{
  return fdt_path_offset (Fdt, Path);
}

static inline CONST VOID *
FdtGetProp (
  IN  CONST VOID   *Fdt,
  IN  INT32        NodeOffset,
  IN  CONST CHAR8  *Name,
  OUT INT32        *Length
  )
{
  return fdt_getprop (Fdt, NodeOffset, Name, Length);
}

static inline INT32
FdtSubnodeOffsetNameLen (
  IN CONST VOID   *Fdt,
  IN INT32        Parent,
  IN CONST CHAR8  *Name,
  IN INT32        NameLength
  )
{
  return fdt_subnode_offset_namelen (Fdt, Parent, Name, NameLength);
}

static inline INT32
FdtAddSubnode (
  IN OUT VOID         *Fdt,
  IN     INT32        Parent,
  IN     CONST CHAR8  *Name
  )
{
  return fdt_add_subnode (Fdt, Parent, Name);
}

static inline INT32
FdtSetProp (
  IN OUT VOID         *Fdt,
  IN     INT32        NodeOffset,
  IN     CONST CHAR8  *Name,
  IN     CONST VOID   *Value,
  IN     UINT32       Length
  )
{
  return fdt_setprop (Fdt, NodeOffset, Name, Value, Length);
}

static inline INT32
FdtDelProp (
  IN OUT VOID         *Fdt,
  IN     INT32        NodeOffset,
  IN     CONST CHAR8  *Name
  )
{
  return fdt_delprop (Fdt, NodeOffset, Name);
}

static inline INT32
FdtDelNode (
  IN OUT VOID   *Fdt,
  IN     INT32  NodeOffset
  )
{
  return fdt_del_node (Fdt, NodeOffset);
}

static inline INT32
FdtOverlayApply (
  IN OUT VOID  *Fdt,
  IN     VOID  *Overlay
  )
{
  return fdt_overlay_apply (Fdt, Overlay);
}

static inline CONST CHAR8 *
FdtStrerror (
  IN INT32  Error
  )
{
  return fdt_strerror (Error);
}

static inline INT32
FdtOpenInto (
  IN  CONST VOID  *Fdt,
  OUT VOID        *Buffer,
  IN  INT32       BufferSize
  )
{
  return fdt_open_into (Fdt, Buffer, BufferSize);
}

static inline INT32
FdtPack (
  IN OUT VOID  *Fdt
  )
{
  return fdt_pack (Fdt);
}

#else
#include_next <Library/FdtLib.h>
#endif
#else
#include_next <Library/FdtLib.h>
#endif

#endif
