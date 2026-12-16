#ifndef UNIXNU_LOG_SCREEN_STATUS_H
#define UNIXNU_LOG_SCREEN_STATUS_H

#include "UniXNULogPolicy.h"

enum {
    BOOT_LOG_STATUS_OFF = 0x606060,
    BOOT_LOG_STATUS_WAITING = 0xE5AB24,
    BOOT_LOG_STATUS_ACTIVE = 0x2FCB54,
    BOOT_LOG_STATUS_PAUSED = 0x428EFF,
    BOOT_LOG_STATUS_FAULT = 0xEA4545,
    BOOT_LOG_STATUS_MARGIN = 4,
    BOOT_LOG_STATUS_SIZE = 12,
    BOOT_LOG_STATUS_GAP = 4,
};

struct BootLogDiskStatus {
    bool ready;
    bool wrote;
    bool fault;
};

typedef void (*BootLogFillRect)(void *context, uint32_t x, uint32_t y,
                                uint32_t width, uint32_t height, uint32_t rgb);

static inline bool
BootLogDrawStatusConfigured(BootLogFillRect fill, void *context,
                            uint32_t width, uint32_t height,
                            struct BootLogDiskStatus disk,
                            struct BootLogUsbStatus usb,
                            const struct BootLogSinkPolicy *policy,
                            uint64_t now_ms,
                            struct UniXNULogPolicyConfig config)
{
    const uint32_t usb_x = BOOT_LOG_STATUS_MARGIN + BOOT_LOG_STATUS_SIZE + BOOT_LOG_STATUS_GAP;
    if (!fill || width < usb_x + BOOT_LOG_STATUS_SIZE ||
        height < BOOT_LOG_STATUS_MARGIN + BOOT_LOG_STATUS_SIZE) {
        return false;
    }
    uint32_t disk_color = BOOT_LOG_STATUS_OFF;
    if (disk.fault) {
        disk_color = BOOT_LOG_STATUS_FAULT;
    } else if (disk.ready) {
        if (policy->disk_paused) {
            disk_color = BOOT_LOG_STATUS_PAUSED;
        } else {
            disk_color = disk.wrote ? BOOT_LOG_STATUS_ACTIVE : BOOT_LOG_STATUS_WAITING;
        }
    }
    uint32_t usb_color = BOOT_LOG_STATUS_OFF;
    if (usb.fault) {
        usb_color = BOOT_LOG_STATUS_FAULT;
    } else if (usb.configured) {
        usb_color = BootLogUsbReceivingConfigured(usb, now_ms, config)
            ? BOOT_LOG_STATUS_ACTIVE : BOOT_LOG_STATUS_WAITING;
    }
    fill(context, BOOT_LOG_STATUS_MARGIN, BOOT_LOG_STATUS_MARGIN,
         BOOT_LOG_STATUS_SIZE, BOOT_LOG_STATUS_SIZE, disk_color);
    fill(context, usb_x, BOOT_LOG_STATUS_MARGIN,
         BOOT_LOG_STATUS_SIZE, BOOT_LOG_STATUS_SIZE, usb_color);
    return true;
}

static inline bool
BootLogDrawStatus(BootLogFillRect fill, void *context, uint32_t width, uint32_t height,
                  struct BootLogDiskStatus disk, struct BootLogUsbStatus usb,
                  const struct BootLogSinkPolicy *policy, uint64_t now_ms)
{
    return BootLogDrawStatusConfigured(fill, context, width, height, disk, usb,
                                       policy, now_ms, UniXNULogDefaultPolicyConfig());
}

#endif