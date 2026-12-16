#ifndef UNIXNU_LOG_POLICY_H
#define UNIXNU_LOG_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#define BOOT_LOG_USB_STABLE_MS UINT64_C(2000)
#define BOOT_LOG_USB_STALL_MS UINT64_C(1500)
#define BOOT_LOG_USB_MIN_COMPLETIONS UINT64_C(8)

/* Coherent snapshot published by the CDC sender.  Count only successful
 * Bulk-IN completions carrying log bytes in the current USB session. */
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

struct UniXNULogPolicyConfig {
    uint64_t stable_ms;
    uint64_t stall_ms;
    uint64_t minimum_completions;
};

static inline struct UniXNULogPolicyConfig
UniXNULogDefaultPolicyConfig(void)
{
    struct UniXNULogPolicyConfig config = {
        BOOT_LOG_USB_STABLE_MS,
        BOOT_LOG_USB_STALL_MS,
        BOOT_LOG_USB_MIN_COMPLETIONS,
    };
    return config;
}

static inline bool
BootLogUsbReceivingConfigured(struct BootLogUsbStatus usb, uint64_t now_ms,
                              struct UniXNULogPolicyConfig config)
{
    return usb.configured && usb.host_open && !usb.fault &&
        usb.completions != 0 && usb.last_completion_ms <= now_ms &&
        now_ms - usb.last_completion_ms < config.stall_ms;
}

static inline bool
BootLogUsbReceiving(struct BootLogUsbStatus usb, uint64_t now_ms)
{
    return BootLogUsbReceivingConfigured(usb, now_ms, UniXNULogDefaultPolicyConfig());
}

static inline bool
BootLogShouldWriteDiskConfigured(struct BootLogSinkPolicy *policy,
                                 struct BootLogUsbStatus usb, uint64_t now_ms,
                                 bool force_disk, struct UniXNULogPolicyConfig config)
{
    if (force_disk || !BootLogUsbReceivingConfigured(usb, now_ms, config)) {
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
    if (now_ms - policy->healthy_since_ms >= config.stable_ms &&
        usb.completions - policy->baseline_completions >= config.minimum_completions) {
        policy->disk_paused = true;
    }
    return !policy->disk_paused;
}

static inline bool
BootLogShouldWriteDisk(struct BootLogSinkPolicy *policy,
                       struct BootLogUsbStatus usb, uint64_t now_ms,
                       bool force_disk)
{
    return BootLogShouldWriteDiskConfigured(policy, usb, now_ms, force_disk,
                                            UniXNULogDefaultPolicyConfig());
}

#endif