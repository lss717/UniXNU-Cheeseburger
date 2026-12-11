#ifndef UNIXNU_BOOT_LOG_SINK_POLICY_H
#define UNIXNU_BOOT_LOG_SINK_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#define BOOT_LOG_USB_STABLE_MS UINT64_C(2000)
#define BOOT_LOG_USB_STALL_MS UINT64_C(1500)
#define BOOT_LOG_USB_MIN_COMPLETIONS UINT64_C(8)

/* Publish a coherent snapshot from the CDC sender. Count only successful
 * Bulk-IN completions carrying log bytes in the current USB session. Change
 * session on disconnect, reconfiguration, or reopening the host port. */
struct BootLogUsbStatus {
    uint64_t session;
    uint64_t completions;
    uint64_t last_completion_ms;
    bool configured;
    bool host_open;
    bool fault;
};

struct BootLogSinkPolicy {
    uint64_t session;
    uint64_t healthy_since_ms;
    uint64_t baseline_completions;
    bool tracking;
    bool disk_paused;
};

static inline bool
BootLogUsbReceiving(struct BootLogUsbStatus usb, uint64_t now_ms)
{
    return usb.configured && usb.host_open && !usb.fault &&
        usb.completions != 0 && usb.last_completion_ms <= now_ms &&
        now_ms - usb.last_completion_ms < BOOT_LOG_USB_STALL_MS;
}

/* Called by the single disk-log worker before submitting a write. All times
 * use the same monotonic clock. A zero-initialized policy keeps disk enabled.
 * Force disk for the final diagnostic snapshot, subject to writer safety. */
static inline bool
BootLogShouldWriteDisk(struct BootLogSinkPolicy *policy,
                       struct BootLogUsbStatus usb,
                       uint64_t now_ms, bool force_disk)
{
    if (force_disk || !BootLogUsbReceiving(usb, now_ms)) {
        policy->tracking = false;
        policy->disk_paused = false;
        return true;
    }

    if (!policy->tracking || policy->session != usb.session ||
        usb.completions < policy->baseline_completions ||
        now_ms < policy->healthy_since_ms) {
        policy->session = usb.session;
        policy->healthy_since_ms = now_ms;
        policy->baseline_completions = usb.completions;
        policy->tracking = true;
        policy->disk_paused = false;
        return true;
    }

    if (now_ms - policy->healthy_since_ms >= BOOT_LOG_USB_STABLE_MS &&
        usb.completions - policy->baseline_completions >= BOOT_LOG_USB_MIN_COMPLETIONS) {
        policy->disk_paused = true;
    }

    return !policy->disk_paused;
}

#endif
