#pragma once
#include <cstdarg>
#include <cstdio>
#include <string>
#include "r280_state.h"

namespace r280_host {
inline void log(const char *format, ...) __attribute__((format(printf, 1, 2)));
inline void log(const char *format, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    logs().emplace_back(buffer);
}
}
inline void IOSleep(unsigned milliseconds) { r280_host::sleep_calls()++; r280_host::sleep_ms() += int(milliseconds); }
#define IOLog(...) r280_host::log(__VA_ARGS__)
