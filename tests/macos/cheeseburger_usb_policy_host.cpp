#include <cstdio>
#include <cstdint>
#include "CheeseburgerUsbPolicy.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

int main()
{
    const uint32_t enabled_debug = 1, enabled_sinks = 2;
    uint8_t debug_bytes[4] = {0, 0, 0, 0};
    uint8_t sink_bytes[4] = {0, 0, 0, 0};
    for (unsigned i = 0; i < 4; ++i) {
        debug_bytes[i] = static_cast<uint8_t>(enabled_debug >> (8 * i));
        sink_bytes[i] = static_cast<uint8_t>(enabled_sinks >> (8 * i));
    }
    auto p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyEnabled);
    CHECK(p.cdc_requested == 1);
    CHECK(p.debug_value == 1 && p.sinks_value == 2);

    p = cheeseburger_usb_parse_log_policy(0, nullptr, 0, nullptr, 0);
    CHECK(p.state == kCheeseburgerUsbLogPolicyAbsent && p.cdc_requested == 0);

    const uint8_t zero[4] = {};
    p = cheeseburger_usb_parse_log_policy(1, zero, 4, sink_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyDisabled && p.cdc_requested == 0);

    const uint8_t bad_debug[4] = {2, 0, 0, 0};
    p = cheeseburger_usb_parse_log_policy(1, bad_debug, 4, sink_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    const uint8_t bad_sinks[4] = {4, 0, 0, 0};
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, bad_sinks, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 3, sink_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);
    p = cheeseburger_usb_parse_log_policy(1, nullptr, 4, sink_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);
    std::printf("PASS: CheeseburgerUsb log policy\n");
    return 0;
}
