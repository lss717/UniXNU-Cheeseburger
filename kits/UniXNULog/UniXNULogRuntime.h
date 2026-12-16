#ifndef UNIXNU_LOG_RUNTIME_H
#define UNIXNU_LOG_RUNTIME_H

#include <stdint.h>

struct UniXNULogRuntimeStatus {
    uint32_t debug;
    uint32_t disk_ready;
    uint32_t disk_wrote;
    uint32_t disk_paused;
    uint32_t disk_fault;
    uint32_t usb_configured;
    uint32_t usb_host_open;
    uint32_t usb_fault;
    uint32_t desktop_first_frame;
    uint32_t desktop_without_usb_stop;
    uint64_t usb_session;
    uint64_t usb_completions;
    uint64_t usb_last_completion_ms;
    uint64_t policy_stable_ms;
    uint64_t policy_stall_ms;
    uint64_t policy_min_completions;
    uint64_t disk_writes;
    uint64_t disk_failures;
    uint32_t usb_frames;
};

#if defined(__cplusplus)
extern "C" {
#endif

/* Implemented by the Cheeseburger UFS log worker. */
int unixnu_log_get_status(struct UniXNULogRuntimeStatus *status);
void unixnu_log_note_desktop_first_frame(void);
void unixnu_log_panic_flush(void);
void unixnu_log_usb_publish_status(uint64_t session, uint64_t completions,
    uint64_t last_completion_ms, int configured, int host_open, int fault);
void unixnu_log_usb_note_bulk_in(uint64_t now_ms);

#if defined(__cplusplus)
}
#endif

#endif