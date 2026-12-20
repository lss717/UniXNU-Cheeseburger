// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef CHEESEBURGER_USB_POLICY_H
#define CHEESEBURGER_USB_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Device-side interpretation of /chosen/unixnu-log.  Apple USB never depends
 * on this result.  CDC is enabled only by the exact little-endian u32 triple
 * debug=1, sinks=2, serial=1; an absent key (including an old device tree
 * without "serial"), malformed values, or every other combination leave it
 * off and the image stays Apple-USB only. */
enum CheeseburgerUsbLogPolicyState {
    kCheeseburgerUsbLogPolicyAbsent = 0,
    kCheeseburgerUsbLogPolicyDisabled = 1,
    kCheeseburgerUsbLogPolicyEnabled = 2,
    kCheeseburgerUsbLogPolicyInvalid = 3,
};

struct CheeseburgerUsbLogPolicy {
    uint32_t state;
    uint32_t cdc_requested;
    uint32_t debug_value;
    uint32_t sinks_value;
    uint32_t serial_value;
};

static inline uint32_t
cheeseburger_usb_read_le32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

static inline struct CheeseburgerUsbLogPolicy
cheeseburger_usb_parse_log_policy(int node_present,
    const uint8_t *debug_bytes, size_t debug_length,
    const uint8_t *sinks_bytes, size_t sinks_length,
    const uint8_t *serial_bytes, size_t serial_length)
{
    struct CheeseburgerUsbLogPolicy result = {0, 0, 0, 0, 0};

    if (!node_present) {
        result.state = kCheeseburgerUsbLogPolicyAbsent;
        return result;
    }
    if (debug_bytes == NULL || sinks_bytes == NULL || serial_bytes == NULL ||
        debug_length != 4 || sinks_length != 4 || serial_length != 4) {
        result.state = kCheeseburgerUsbLogPolicyInvalid;
        return result;
    }
    result.debug_value = cheeseburger_usb_read_le32(debug_bytes);
    result.sinks_value = cheeseburger_usb_read_le32(sinks_bytes);
    result.serial_value = cheeseburger_usb_read_le32(serial_bytes);
    if ((result.debug_value & ~1U) != 0 || (result.sinks_value & ~2U) != 0 ||
        (result.serial_value & ~1U) != 0) {
        result.state = kCheeseburgerUsbLogPolicyInvalid;
        return result;
    }
    if (result.debug_value == 1U && result.sinks_value == 2U &&
        result.serial_value == 1U) {
        result.state = kCheeseburgerUsbLogPolicyEnabled;
        result.cdc_requested = 1;
    } else {
        result.state = kCheeseburgerUsbLogPolicyDisabled;
    }
    return result;
}

#ifdef __cplusplus
}
#endif

#endif
