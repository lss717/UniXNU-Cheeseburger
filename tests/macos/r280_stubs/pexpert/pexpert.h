#pragma once
#include <cstdint>
#include <cstring>
#include "r280_state.h"

inline const char *PE_boot_args() {
    return r280_host::boot_arg_one() ? "cb-dbgcal=1" : "";
}
inline int PE_parse_boot_argn(const char *name, void *value, int size) {
    if (!r280_host::boot_arg_one() || name == nullptr || value == nullptr ||
        std::strcmp(name, "cb-dbgcal") != 0 || size < int(sizeof(uint32_t))) {
        return 0;
    }
    *reinterpret_cast<uint32_t *>(value) = 1u;
    return 1;
}
