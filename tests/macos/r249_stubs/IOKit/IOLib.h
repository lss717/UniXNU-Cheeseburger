#pragma once
#include <cstdarg>
#include <cstdio>
#include <string>

namespace r249_host {
inline std::string &logText() {
    static std::string text;
    return text;
}
inline void clearLog() { logText().clear(); }
inline void log(const char *format, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    logText().append(buffer);
}
}  // namespace r249_host

inline void IOSleep(unsigned milliseconds) { (void)milliseconds; }
#define IOLog(...) r249_host::log(__VA_ARGS__)
