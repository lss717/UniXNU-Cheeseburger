// SPDX-License-Identifier: BSD-2-Clause
#pragma once

// Exported by the project's ARM serial console patch. These calls never sleep
// or allocate. Capture selection is an early boot argument; transport online
// changes do not discard captured output. The driver consumes TX only with DTR.
enum CheeseburgerUsbSnapshot {
    kUsbSnapMagic = 0, kUsbSnapUpdates, kUsbSnapBootId, kUsbSnapTxSequence,
    kUsbSnapEventSequence, kUsbSnapPortState, kUsbSnapLastSetup,
    kUsbSnapLastControl, kUsbSnapLastOperation, kUsbSnapTxSubmit,
    kUsbSnapTxComplete, kUsbSnapRxSubmit, kUsbSnapRxComplete,
    kUsbSnapLastError, kUsbSnapLastEvent, kUsbSnapLastEventArg
};
extern "C" {
unsigned ml_usb_console_read_tx(void *, unsigned);
unsigned ml_usb_console_write_rx(const void *, unsigned);
void ml_usb_console_set_enabled(bool);
void ml_usb_console_arm(bool);
void ml_usb_console_marker(uint32_t, const char *, unsigned);
void ml_usb_console_note(uint32_t, uint32_t);
void ml_usb_console_debug_cal_offer(uint32_t, const void *, unsigned);
int ml_usb_console_rpm_bundle_offer(uint32_t, const void *, unsigned);
int ml_usb_console_rpm_tail_offer(uint32_t, const void *, unsigned);
uint32_t unixnu_log_boot_id(void);
uint64_t unixnu_log_monotonic_ticks(void);
void ml_usb_console_tx_complete(bool);
extern volatile uint32_t cheeseburger_usb_panic_snapshot[16];
}
