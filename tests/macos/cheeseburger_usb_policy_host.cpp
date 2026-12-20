#include <cstdio>
#include <cstdint>
#include "CheeseburgerUsbPolicy.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static void le32(uint8_t out[4], uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) out[i] = static_cast<uint8_t>(value >> (8 * i));
}

int main()
{
    uint8_t debug_bytes[4], sink_bytes[4], serial_bytes[4];
    le32(debug_bytes, 1); le32(sink_bytes, 2); le32(serial_bytes, 1);

    auto p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyEnabled);
    CHECK(p.cdc_requested == 1);
    CHECK(p.debug_value == 1 && p.sinks_value == 2 && p.serial_value == 1);

    p = cheeseburger_usb_parse_log_policy(0, nullptr, 0, nullptr, 0, nullptr, 0);
    CHECK(p.state == kCheeseburgerUsbLogPolicyAbsent && p.cdc_requested == 0);

    uint8_t zero[4] = {};
    p = cheeseburger_usb_parse_log_policy(1, zero, 4, sink_bytes, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyDisabled && p.cdc_requested == 0);

    // debug && serial is required: debug+sinks alone (serial=0) stays Apple-only.
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4, zero, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyDisabled && p.cdc_requested == 0);

    // The old tree (no serial key at all) must never enable CDC.
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4, nullptr, 0);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    const uint8_t bad_debug[4] = {2, 0, 0, 0};
    p = cheeseburger_usb_parse_log_policy(1, bad_debug, 4, sink_bytes, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    const uint8_t bad_sinks[4] = {4, 0, 0, 0};
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, bad_sinks, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    const uint8_t bad_serial[4] = {2, 0, 0, 0};
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4, bad_serial, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);

    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 3, sink_bytes, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);
    p = cheeseburger_usb_parse_log_policy(1, debug_bytes, 4, sink_bytes, 4, serial_bytes, 3);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);
    p = cheeseburger_usb_parse_log_policy(1, nullptr, 4, sink_bytes, 4, serial_bytes, 4);
    CHECK(p.state == kCheeseburgerUsbLogPolicyInvalid && p.cdc_requested == 0);
    std::printf("PASS: CheeseburgerUsb log policy\n");
    return 0;
}
