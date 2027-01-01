// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.97 one-shot UXNL1 type-5 bundle handoff into the existing bounded ring
// sender.  The logger owns retry through its single in-flight frame, so this
// state machine only accepts one sealed payload and releases it once.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "RpmTraceBundleCore.h"

struct CheeseburgerUsbRpmBundleCore {
    volatile uint32_t state; /* 0 empty, 1 offered, 2 claimed */
    uint8_t payload[RPM_TRACE_BUNDLE_SIZE];
};

static inline void
CheeseburgerUsbRpmBundleReset(struct CheeseburgerUsbRpmBundleCore *core)
{
    if (core == NULL) return;
    memset(core, 0, sizeof(*core));
}

static inline int
CheeseburgerUsbRpmBundleOffer(struct CheeseburgerUsbRpmBundleCore *core,
                              const void *raw, size_t length)
{
    uint32_t expected = 0u;
    if ((core == NULL) || (raw == NULL) ||
        (length != RPM_TRACE_BUNDLE_SIZE) ||
        !RpmTraceBundleBasicValid((const uint8_t *)raw,
                                  (uint32_t)length)) {
        return 0;
    }
    if (!__atomic_compare_exchange_n(&core->state, &expected, 1u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    memcpy(core->payload, raw, RPM_TRACE_BUNDLE_SIZE);
    __atomic_store_n(&core->state, 2u, __ATOMIC_RELEASE);
    return 1;
}

/* Returns 1 exactly once with the sealed 1560-byte payload.  The caller keeps
 * it in its ordinary in-flight UXNL1 frame, so a short/unacknowledged USB
 * transfer replays this same byte string and sequence number. */
static inline int
CheeseburgerUsbRpmBundleBuildNext(struct CheeseburgerUsbRpmBundleCore *core,
                                  uint8_t *out, size_t capacity,
                                  size_t *out_length)
{
    uint32_t expected = 2u;
    if (out_length != NULL) *out_length = 0u;
    if ((core == NULL) || (out == NULL) || (out_length == NULL) ||
        (capacity < RPM_TRACE_BUNDLE_SIZE)) {
        return 0;
    }
    if (!__atomic_compare_exchange_n(&core->state, &expected, 3u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    memcpy(out, core->payload, RPM_TRACE_BUNDLE_SIZE);
    *out_length = RPM_TRACE_BUNDLE_SIZE;
    return 1;
}