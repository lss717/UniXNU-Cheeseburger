// SPDX-License-Identifier: BSD-2-Clause
// Minimal kernel-side producer for the composite CDC console. The console
// transport is the real USB CDC ACM link; this file only supplies bounded
// UXNL1 status frames while DTR is asserted. It never allocates or sleeps.
#include <stdint.h>
#include <stddef.h>
#include <kern/clock.h>
#include "UniXNULogFormat.h"
#include "CheeseburgerUsb.h"

namespace {
volatile bool logEnabled;
uint32_t heartbeat;
uint32_t bootId;

char *appendText(char *out, const char *text) {
    while (*text) *out++ = *text++;
    return out;
}
char *appendU32(char *out, uint32_t value) {
    char digits[10]; unsigned count = 0;
    do { digits[count++] = char('0' + value % 10); value /= 10; } while (value);
    while (count) *out++ = digits[--count];
    return out;
}
char *appendHex32(char *out, uint32_t value) {
    static const char hex[] = "0123456789abcdef";
    for (int shift = 28; shift >= 0; shift -= 4) *out++ = hex[(value >> shift) & 15];
    return out;
}
uint32_t makeBootId() {
    if (!bootId) {
        const uint64_t now = mach_absolute_time();
        bootId = static_cast<uint32_t>(now >> 12) ^ 0x020A8101u;
    }
    return bootId;
}
}

extern "C" void ml_usb_console_set_enabled(bool enabled) {
    __atomic_store_n(&logEnabled, enabled, __ATOMIC_RELEASE);
}

extern "C" unsigned ml_usb_console_read_tx(void *destination, unsigned capacity) {
    if (!destination || capacity < 128 ||
        !__atomic_load_n(&logEnabled, __ATOMIC_ACQUIRE)) return 0;
    // QcomUSBConsole polls at 5 ms. Emit one status frame every ten polls so
    // the CDC bulk endpoint remains cheap even during a long capture.
    static uint32_t pacing;
    if ((++pacing % 10u) != 0u) return 0;
    const uint32_t hb = ++heartbeat;
    char payload[128];
    char *p = payload;
    p = appendText(p, "HB="); p = appendU32(p, hb);
    p = appendText(p, " stage="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_stage, __ATOMIC_ACQUIRE));
    p = appendText(p, " err="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_error, __ATOMIC_ACQUIRE));
    p = appendText(p, " id=0x"); p = appendHex32(p, __atomic_load_n(&cheeseburger_usb_id, __ATOMIC_ACQUIRE));
    p = appendText(p, " role="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_role, __ATOMIC_ACQUIRE));
    p = appendText(p, " link="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_link, __ATOMIC_ACQUIRE));
    p = appendText(p, " vbus="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_vbus, __ATOMIC_ACQUIRE));
    p = appendText(p, " cdc="); p = appendU32(p, __atomic_load_n(&cheeseburger_usb_cdc_requested, __ATOMIC_ACQUIRE));
    p = appendText(p, " cd=");
    for (unsigned i = 0; i < 8; ++i) {
        p = appendHex32(p, __atomic_load_n(&cheeseburger_usb_console_diag[i], __ATOMIC_RELAXED));
    }
    *p++ = '\n';
    const size_t encoded = unixnu_log_encode_usb(static_cast<uint8_t *>(destination), capacity,
        UNIXNU_LOG_USB_TYPE_STATUS, UNIXNU_LOG_FLAG_INCREMENTAL, makeBootId(), hb, 0,
        payload, static_cast<size_t>(p - payload));
    return static_cast<unsigned>(encoded);
}

extern "C" unsigned ml_usb_console_write_rx(const void *, unsigned length) {
    // The debug serial is a log sink; host bytes are accepted and discarded.
    return length;
}
