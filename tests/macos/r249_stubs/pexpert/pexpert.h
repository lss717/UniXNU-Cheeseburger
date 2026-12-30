#pragma once
#include <stddef.h>
inline const char *PE_boot_args() { return ""; }
inline int PE_parse_boot_argn(const char *name, void *value, int size) {
    (void)name; (void)value; (void)size;
    return 0;
}
