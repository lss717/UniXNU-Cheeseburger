#ifndef UNIXNU_LOG_USB_H
#define UNIXNU_LOG_USB_H

#include "UniXNULogFormat.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Transport-independent CDC ACM session bookkeeping.  The DWC3/CDC ACM
 * transport is responsible for writing completed Bulk-IN frames; this layer
 * only tracks the current session, completion count and drop accounting. */
struct UniXNULogUsbSession {
    uint32_t boot_id;
    uint32_t next_sequence;
    uint32_t dropped_bytes;
    uint64_t session;
    uint64_t completions;
    uint64_t last_completion_ms;
    int configured;
    int host_open;
    int fault;
};

static inline void
UniXNULogUsbSessionInit(struct UniXNULogUsbSession *session, uint32_t boot_id)
{
    memset(session, 0, sizeof(*session));
    session->boot_id = boot_id;
    session->next_sequence = 1;
}

static inline void
UniXNULogUsbSessionConfigured(struct UniXNULogUsbSession *session,
                              uint64_t now_ms, uint64_t new_session)
{
    session->configured = 1;
    session->host_open = 0;
    session->fault = 0;
    session->session = new_session;
    session->completions = 0;
    session->last_completion_ms = now_ms;
}

static inline void
UniXNULogUsbSessionHostOpen(struct UniXNULogUsbSession *session, uint64_t now_ms)
{
    session->host_open = 1;
    session->last_completion_ms = now_ms;
}

static inline void
UniXNULogUsbSessionClosed(struct UniXNULogUsbSession *session, uint64_t now_ms)
{
    session->configured = 0;
    session->host_open = 0;
    session->last_completion_ms = now_ms;
}

static inline void
UniXNULogUsbSessionFault(struct UniXNULogUsbSession *session, uint64_t now_ms)
{
    session->fault = 1;
    session->last_completion_ms = now_ms;
}

static inline void
UniXNULogUsbSessionBulkInComplete(struct UniXNULogUsbSession *session,
                                  uint64_t now_ms)
{
    session->completions += 1;
    session->last_completion_ms = now_ms;
    session->fault = 0;
}

static inline void
UniXNULogUsbSessionSequence(struct UniXNULogUsbSession *session,
                            uint32_t dropped_bytes)
{
    session->next_sequence += 1;
    session->dropped_bytes += dropped_bytes;
}

#ifdef __cplusplus
}
#endif

#endif
