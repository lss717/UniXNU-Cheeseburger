#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace r280_host {
inline bool &boot_arg_one() { static bool value = false; return value; }
inline int &thread_start_calls() { static int value = 0; return value; }
inline int &thread_terminate_calls() { static int value = 0; return value; }
inline int &sleep_calls() { static int value = 0; return value; }
inline int &sleep_ms() { static int value = 0; return value; }
inline int &offer_calls() { static int value = 0; return value; }
inline uint32_t &offer_present() { static uint32_t value = 0; return value; }
inline unsigned &offer_length() { static unsigned value = 0; return value; }
inline std::vector<uint8_t> &offer_envelope() {
    static std::vector<uint8_t> value;
    return value;
}
inline std::vector<std::string> &logs() {
    static std::vector<std::string> value;
    return value;
}
inline void reset_events() {
    thread_start_calls() = 0;
    thread_terminate_calls() = 0;
    sleep_calls() = 0;
    sleep_ms() = 0;
    offer_calls() = 0;
    offer_present() = 0;
    offer_length() = 0;
    offer_envelope().clear();
    logs().clear();
}
}  // namespace r280_host
