// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.98 cached UXNL1 type-5 bundle transport state.
//
// The first emission remains immediate.  After an existing console session is
// confirmed by a completed normal HB frame, the same immutable payload may be
// re-emitted a hard-bounded number of times.  Completion of a USB transfer is
// recorded as transport completion only; it is never treated as proof that a
// host application received the frame.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "RpmTraceBundleCore.h"

#define CHEESEBURGER_RPM_BUNDLE_MAX_SENDS       5u
#define CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES     4u

#define CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED  0u
#define CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED  1u
#define CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING  2u

/* Failure codes shown compactly in subsequent HB lines. */
#define CHEESEBURGER_RPM_BUNDLE_FAIL_NONE        0u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_NOT_PRESENT 0x10u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_NULL        0x11u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_LENGTH      0x12u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_VALIDATION  0x20u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_CONFLICT    0x30u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_CAPACITY    0x40u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE      0x41u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_COMMIT      0x42u
#define CHEESEBURGER_RPM_BUNDLE_FAIL_BUSY        0x43u

struct CheeseburgerUsbRpmBundleCore {
    /* Keep the 64-bit field first so the atomic operations are naturally aligned. */
    volatile uint64_t retry_due_us;
    volatile uint32_t state;              /* 0 empty, 1 accepting, 2 immutable accepted */
    volatile uint32_t session_ready;
    volatile uint32_t session_id;
    volatile uint32_t offer_calls;
    volatile uint32_t accept_calls;
    volatile uint32_t reject_calls;
    volatile uint32_t last_failure;
    volatile uint32_t submitted_total;
    volatile uint32_t retries_submitted;
    volatile uint32_t retry_index;
    volatile uint32_t tx_complete;
    volatile uint32_t tx_fail;
    volatile uint32_t encode_fail;
    volatile uint32_t last_sequence;
    uint8_t payload[RPM_TRACE_BUNDLE_SIZE];
};

struct CheeseburgerUsbRpmBundleDiag {
    uint32_t Accepted;
    uint32_t Failure;
    uint32_t Offers;
    uint32_t Accepts;
    uint32_t Rejects;
    uint32_t Submitted;
    uint32_t Retries;
    uint32_t TxComplete;
    uint32_t TxFail;
    uint32_t EncodeFail;
    uint32_t LastSequence;
    uint32_t SessionReady;
};

static inline void
CheeseburgerUsbRpmBundleReset(struct CheeseburgerUsbRpmBundleCore *core)
{
    if (core == NULL) return;
    memset(core, 0, sizeof(*core));
}

static inline void
CheeseburgerUsbRpmBundleRecordFailure(struct CheeseburgerUsbRpmBundleCore *core,
                                      uint32_t code)
{
    if (core == NULL) return;
    if (code != CHEESEBURGER_RPM_BUNDLE_FAIL_NONE)
        __atomic_store_n(&core->last_failure, code, __ATOMIC_RELEASE);
    if (code == CHEESEBURGER_RPM_BUNDLE_FAIL_CAPACITY ||
        code == CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE ||
        code == CHEESEBURGER_RPM_BUNDLE_FAIL_COMMIT)
        __atomic_add_fetch(&core->encode_fail, 1u, __ATOMIC_RELAXED);
}

static inline uint32_t
CheeseburgerUsbRpmBundleOffer(struct CheeseburgerUsbRpmBundleCore *core,
                              uint32_t present,
                              const void *raw,
                              size_t length)
{
    const uint8_t *bytes = (const uint8_t *)raw;
    uint32_t code = RPM_TRACE_BUNDLE_CHECK_OK;
    uint32_t expected;
    if (core == NULL) return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
    __atomic_add_fetch(&core->offer_calls, 1u, __ATOMIC_RELAXED);
    if (!present) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_NOT_PRESENT;
    } else if (bytes == NULL) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_NULL;
    } else if (length != RPM_TRACE_BUNDLE_SIZE) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_LENGTH;
    } else {
        const uint32_t check = RpmTraceBundleValidationCode(bytes,
                                                            (uint32_t)length);
        if (check != RPM_TRACE_BUNDLE_CHECK_OK)
            code = CHEESEBURGER_RPM_BUNDLE_FAIL_VALIDATION + check;
    }

    expected = 0u;
    if (__atomic_compare_exchange_n(&core->state, &expected, 1u, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (code != 0u) {
            __atomic_store_n(&core->state, 0u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
            __atomic_store_n(&core->last_failure, code, __ATOMIC_RELEASE);
            return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
        }
        memcpy(core->payload, bytes, RPM_TRACE_BUNDLE_SIZE);
        __atomic_store_n(&core->last_failure,
                         CHEESEBURGER_RPM_BUNDLE_FAIL_NONE, __ATOMIC_RELEASE);
        __atomic_add_fetch(&core->accept_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&core->state, 2u, __ATOMIC_RELEASE);
        return CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED;
    }

    if (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) == 2u) {
        if (code == 0u &&
            memcmp(core->payload, bytes, RPM_TRACE_BUNDLE_SIZE) == 0) {
            return CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING;
        }
        __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(
            &core->last_failure,
            code != 0u ? code : CHEESEBURGER_RPM_BUNDLE_FAIL_CONFLICT,
            __ATOMIC_RELEASE);
        return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
    }

    __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&core->last_failure,
                     CHEESEBURGER_RPM_BUNDLE_FAIL_BUSY, __ATOMIC_RELEASE);
    return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
}

static inline uint64_t
CheeseburgerUsbRpmBundleRetryDelayUs(uint32_t retry_index)
{
    static const uint64_t delays[CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES] = {
        1000000ull,   /* +1 s  after session/HB confirmation */
        4000000ull,   /* +5 s */
        10000000ull,  /* +15 s */
        15000000ull   /* +30 s -> total span 30 s after prior completion */
    };
    if (retry_index >= CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES) return 0u;
    return delays[retry_index];
}

/* Non-consuming selection: the caller encodes first and calls Commit only
 * after encoding and capacity checks succeeded.  If encoding fails the same
 * initial/retry remains eligible for a later poll, while normal frames may
 * continue to be built. */
static inline int
CheeseburgerUsbRpmBundleSelect(struct CheeseburgerUsbRpmBundleCore *core,
                               uint64_t now_us,
                               const uint8_t **payload,
                               size_t *length,
                               uint32_t *is_retry)
{
    uint32_t submitted;
    uint32_t retry_index;
    uint64_t due;
    if (payload != NULL) *payload = NULL;
    if (length != NULL) *length = 0u;
    if (is_retry != NULL) *is_retry = 0u;
    if ((core == NULL) || (payload == NULL) || (length == NULL) ||
        (is_retry == NULL) ||
        (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) != 2u))
        return 0;

    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if (submitted >= CHEESEBURGER_RPM_BUNDLE_MAX_SENDS) return 0;
    if (submitted == 0u) {
        *payload = core->payload;
        *length = RPM_TRACE_BUNDLE_SIZE;
        *is_retry = 0u;
        return 1;
    }

    retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
    if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (retry_index >= CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES))
        return 0;
    due = __atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE);
    if ((due == 0u) || (now_us < due)) return 0;
    *payload = core->payload;
    *length = RPM_TRACE_BUNDLE_SIZE;
    *is_retry = 1u;
    return 1;
}

static inline int
CheeseburgerUsbRpmBundleCommit(struct CheeseburgerUsbRpmBundleCore *core,
                               uint32_t sequence,
                               uint64_t now_us,
                               uint32_t is_retry)
{
    uint32_t submitted;
    uint32_t retry_index;
    uint64_t due;
    if ((core == NULL) ||
        (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) != 2u))
        return 0;
    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if (submitted >= CHEESEBURGER_RPM_BUNDLE_MAX_SENDS) return 0;
    if (!is_retry) {
        if (submitted != 0u) return 0;
    } else {
        retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
        due = __atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE);
        if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
            (retry_index >= CHEESEBURGER_RPM_BUNDLE_MAX_RETRIES) ||
            (due == 0u) || (now_us < due))
            return 0;
        if (!__atomic_compare_exchange_n(&core->retry_due_us, &due, 0u, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 0;
        __atomic_add_fetch(&core->retries_submitted, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&core->retry_index, 1u, __ATOMIC_RELEASE);
    }
    __atomic_add_fetch(&core->submitted_total, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&core->last_sequence, sequence, __ATOMIC_RELEASE);
    return 1;
}

static inline void
CheeseburgerUsbRpmBundleMaybeSchedule(struct CheeseburgerUsbRpmBundleCore *core,
                                      uint64_t now_us)
{
    uint32_t retry_index;
    uint32_t submitted;
    uint64_t delay;
    if ((core == NULL) || (now_us == 0u) ||
        (__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u))
        return;
    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if ((submitted == 0u) ||
        (submitted >= CHEESEBURGER_RPM_BUNDLE_MAX_SENDS))
        return;
    retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
    delay = CheeseburgerUsbRpmBundleRetryDelayUs(retry_index);
    if (delay == 0u) return;
    if (__atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE) == 0u) {
        __atomic_store_n(&core->retry_due_us, now_us + delay,
                         __ATOMIC_RELEASE);
    }
}

static inline void
CheeseburgerUsbRpmBundleOnNormalStatusComplete(
    struct CheeseburgerUsbRpmBundleCore *core,
    uint64_t now_us,
    uint32_t session_id)
{
    uint32_t old_session;
    if ((core == NULL) || (session_id == 0u)) return;
    old_session = __atomic_load_n(&core->session_id, __ATOMIC_ACQUIRE);
    if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (old_session != session_id)) {
        __atomic_store_n(&core->session_id, session_id, __ATOMIC_RELEASE);
        __atomic_store_n(&core->session_ready, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&core->retry_due_us, 0u, __ATOMIC_RELEASE);
    }
    CheeseburgerUsbRpmBundleMaybeSchedule(core, now_us);
}

static inline void
CheeseburgerUsbRpmBundleOnTransferComplete(
    struct CheeseburgerUsbRpmBundleCore *core,
    uint64_t now_us,
    uint32_t sent,
    uint32_t session_good,
    uint32_t session_id)
{
    if (core == NULL) return;
    if (!sent) {
        __atomic_add_fetch(&core->tx_fail, 1u, __ATOMIC_RELAXED);
        return;
    }
    __atomic_add_fetch(&core->tx_complete, 1u, __ATOMIC_RELAXED);
    if (!session_good ||
        (__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (__atomic_load_n(&core->session_id, __ATOMIC_ACQUIRE) != session_id))
        return;
    CheeseburgerUsbRpmBundleMaybeSchedule(core, now_us);
}

static inline void
CheeseburgerUsbRpmBundleOnSessionLost(struct CheeseburgerUsbRpmBundleCore *core)
{
    if (core == NULL) return;
    __atomic_store_n(&core->session_ready, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&core->retry_due_us, 0u, __ATOMIC_RELEASE);
}

static inline struct CheeseburgerUsbRpmBundleDiag
CheeseburgerUsbRpmBundleSnapshot(const struct CheeseburgerUsbRpmBundleCore *core)
{
    struct CheeseburgerUsbRpmBundleDiag out = {};
    if (core == NULL) return out;
    out.Accepted = __atomic_load_n(&core->state, __ATOMIC_ACQUIRE) == 2u ? 1u : 0u;
    out.Failure = __atomic_load_n(&core->last_failure, __ATOMIC_ACQUIRE);
    out.Offers = __atomic_load_n(&core->offer_calls, __ATOMIC_RELAXED);
    out.Accepts = __atomic_load_n(&core->accept_calls, __ATOMIC_RELAXED);
    out.Rejects = __atomic_load_n(&core->reject_calls, __ATOMIC_RELAXED);
    out.Submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    out.Retries = __atomic_load_n(&core->retries_submitted, __ATOMIC_ACQUIRE);
    out.TxComplete = __atomic_load_n(&core->tx_complete, __ATOMIC_ACQUIRE);
    out.TxFail = __atomic_load_n(&core->tx_fail, __ATOMIC_ACQUIRE);
    out.EncodeFail = __atomic_load_n(&core->encode_fail, __ATOMIC_ACQUIRE);
    out.LastSequence = __atomic_load_n(&core->last_sequence, __ATOMIC_ACQUIRE);
    out.SessionReady = __atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE);
    return out;
}
/* R2.106 independent UXNL1 type-6 tail-diagnostic transport. It mirrors the
   bounded R2.98 type-5 send/retry policy without changing type-5 or its ABI.
   No completion here is treated as host receipt or as RPM evidence. */
#define CHEESEBURGER_RPM_TAIL_MAX_SENDS          5u
#define CHEESEBURGER_RPM_TAIL_MAX_RETRIES        4u

struct CheeseburgerUsbRpmTailCore {
    volatile uint64_t retry_due_us;
    volatile uint32_t state;              /* 0 empty, 1 accepting, 2 immutable */
    volatile uint32_t session_ready;
    volatile uint32_t session_id;
    volatile uint32_t offer_calls;
    volatile uint32_t accept_calls;
    volatile uint32_t reject_calls;
    volatile uint32_t last_failure;
    volatile uint32_t submitted_total;
    volatile uint32_t retries_submitted;
    volatile uint32_t retry_index;
    volatile uint32_t tx_complete;
    volatile uint32_t tx_fail;
    volatile uint32_t encode_fail;
    volatile uint32_t last_sequence;
    uint8_t payload[RPM_EBS_TAIL_DIAG_RECORD_SIZE];
};

static inline void
CheeseburgerUsbRpmTailReset(struct CheeseburgerUsbRpmTailCore *core)
{
    if (core == NULL) return;
    memset(core, 0, sizeof(*core));
}

static inline void
CheeseburgerUsbRpmTailRecordFailure(struct CheeseburgerUsbRpmTailCore *core,
                                    uint32_t code)
{
    if (core == NULL) return;
    if (code != CHEESEBURGER_RPM_BUNDLE_FAIL_NONE)
        __atomic_store_n(&core->last_failure, code, __ATOMIC_RELEASE);
    if (code == CHEESEBURGER_RPM_BUNDLE_FAIL_CAPACITY ||
        code == CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE ||
        code == CHEESEBURGER_RPM_BUNDLE_FAIL_COMMIT)
        __atomic_add_fetch(&core->encode_fail, 1u, __ATOMIC_RELAXED);
}

static inline uint32_t
CheeseburgerUsbRpmTailOffer(struct CheeseburgerUsbRpmTailCore *core,
                            uint32_t present,
                            const void *raw,
                            size_t length)
{
    const uint8_t *bytes = (const uint8_t *)raw;
    uint32_t code = CHEESEBURGER_RPM_BUNDLE_FAIL_NONE;
    uint32_t expected;
    if (core == NULL) return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
    __atomic_add_fetch(&core->offer_calls, 1u, __ATOMIC_RELAXED);
    if (!present) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_NOT_PRESENT;
    } else if (bytes == NULL) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_NULL;
    } else if (length != RPM_EBS_TAIL_DIAG_RECORD_SIZE) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_LENGTH;
    } else if (!RpmEbsTailDiagRecordBasicValid(
                   (const RPM_EBS_TAIL_DIAG_RECORD *)bytes)) {
        code = CHEESEBURGER_RPM_BUNDLE_FAIL_VALIDATION + 1u;
    }
    expected = 0u;
    if (__atomic_compare_exchange_n(&core->state, &expected, 1u, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (code != 0u) {
            __atomic_store_n(&core->state, 0u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
            __atomic_store_n(&core->last_failure, code, __ATOMIC_RELEASE);
            return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
        }
        memcpy(core->payload, bytes, RPM_EBS_TAIL_DIAG_RECORD_SIZE);
        __atomic_store_n(&core->last_failure,
                         CHEESEBURGER_RPM_BUNDLE_FAIL_NONE, __ATOMIC_RELEASE);
        __atomic_add_fetch(&core->accept_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&core->state, 2u, __ATOMIC_RELEASE);
        return CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED;
    }
    if (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) == 2u) {
        if (code == 0u &&
            memcmp(core->payload, bytes, RPM_EBS_TAIL_DIAG_RECORD_SIZE) == 0)
            return CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING;
        __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&core->last_failure,
                         code != 0u ? code : CHEESEBURGER_RPM_BUNDLE_FAIL_CONFLICT,
                         __ATOMIC_RELEASE);
        return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
    }
    __atomic_add_fetch(&core->reject_calls, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&core->last_failure,
                     CHEESEBURGER_RPM_BUNDLE_FAIL_BUSY, __ATOMIC_RELEASE);
    return CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED;
}

static inline int
CheeseburgerUsbRpmTailSelect(struct CheeseburgerUsbRpmTailCore *core,
                             uint64_t now_us,
                             const uint8_t **payload,
                             size_t *length,
                             uint32_t *is_retry)
{
    uint32_t submitted;
    uint32_t retry_index;
    uint64_t due;
    if (payload != NULL) *payload = NULL;
    if (length != NULL) *length = 0u;
    if (is_retry != NULL) *is_retry = 0u;
    if ((core == NULL) || (payload == NULL) || (length == NULL) ||
        (is_retry == NULL) ||
        (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) != 2u))
        return 0;
    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if (submitted >= CHEESEBURGER_RPM_TAIL_MAX_SENDS) return 0;
    if (submitted == 0u) {
        *payload = core->payload;
        *length = RPM_EBS_TAIL_DIAG_RECORD_SIZE;
        *is_retry = 0u;
        return 1;
    }
    retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
    if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (retry_index >= CHEESEBURGER_RPM_TAIL_MAX_RETRIES))
        return 0;
    due = __atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE);
    if ((due == 0u) || (now_us < due)) return 0;
    *payload = core->payload;
    *length = RPM_EBS_TAIL_DIAG_RECORD_SIZE;
    *is_retry = 1u;
    return 1;
}

static inline int
CheeseburgerUsbRpmTailCommit(struct CheeseburgerUsbRpmTailCore *core,
                             uint32_t sequence,
                             uint64_t now_us,
                             uint32_t is_retry)
{
    uint32_t submitted;
    uint32_t retry_index;
    uint64_t due;
    if ((core == NULL) ||
        (__atomic_load_n(&core->state, __ATOMIC_ACQUIRE) != 2u))
        return 0;
    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if (submitted >= CHEESEBURGER_RPM_TAIL_MAX_SENDS) return 0;
    if (!is_retry) {
        if (submitted != 0u) return 0;
    } else {
        retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
        due = __atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE);
        if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
            (retry_index >= CHEESEBURGER_RPM_TAIL_MAX_RETRIES) ||
            (due == 0u) || (now_us < due))
            return 0;
        if (!__atomic_compare_exchange_n(&core->retry_due_us, &due, 0u, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 0;
        __atomic_add_fetch(&core->retries_submitted, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&core->retry_index, 1u, __ATOMIC_RELEASE);
    }
    __atomic_add_fetch(&core->submitted_total, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&core->last_sequence, sequence, __ATOMIC_RELEASE);
    return 1;
}

static inline void
CheeseburgerUsbRpmTailMaybeSchedule(struct CheeseburgerUsbRpmTailCore *core,
                                    uint64_t now_us)
{
    uint32_t retry_index;
    uint32_t submitted;
    uint64_t delay;
    if ((core == NULL) || (now_us == 0u) ||
        (__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u))
        return;
    submitted = __atomic_load_n(&core->submitted_total, __ATOMIC_ACQUIRE);
    if ((submitted == 0u) || (submitted >= CHEESEBURGER_RPM_TAIL_MAX_SENDS))
        return;
    retry_index = __atomic_load_n(&core->retry_index, __ATOMIC_ACQUIRE);
    delay = CheeseburgerUsbRpmBundleRetryDelayUs(retry_index);
    if (delay == 0u) return;
    if (__atomic_load_n(&core->retry_due_us, __ATOMIC_ACQUIRE) == 0u) {
        __atomic_store_n(&core->retry_due_us, now_us + delay,
                         __ATOMIC_RELEASE);
    }
}

static inline void
CheeseburgerUsbRpmTailOnNormalStatusComplete(
    struct CheeseburgerUsbRpmTailCore *core,
    uint64_t now_us,
    uint32_t session_id)
{
    uint32_t old_session;
    if ((core == NULL) || (session_id == 0u)) return;
    old_session = __atomic_load_n(&core->session_id, __ATOMIC_ACQUIRE);
    if ((__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (old_session != session_id)) {
        __atomic_store_n(&core->session_id, session_id, __ATOMIC_RELEASE);
        __atomic_store_n(&core->session_ready, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&core->retry_due_us, 0u, __ATOMIC_RELEASE);
    }
    CheeseburgerUsbRpmTailMaybeSchedule(core, now_us);
}

static inline void
CheeseburgerUsbRpmTailOnTransferComplete(
    struct CheeseburgerUsbRpmTailCore *core,
    uint64_t now_us,
    uint32_t sent,
    uint32_t session_good,
    uint32_t session_id)
{
    if (core == NULL) return;
    if (!sent) {
        __atomic_add_fetch(&core->tx_fail, 1u, __ATOMIC_RELAXED);
        return;
    }
    __atomic_add_fetch(&core->tx_complete, 1u, __ATOMIC_RELAXED);
    if (!session_good ||
        (__atomic_load_n(&core->session_ready, __ATOMIC_ACQUIRE) == 0u) ||
        (__atomic_load_n(&core->session_id, __ATOMIC_ACQUIRE) != session_id))
        return;
    CheeseburgerUsbRpmTailMaybeSchedule(core, now_us);
}

static inline void
CheeseburgerUsbRpmTailOnSessionLost(struct CheeseburgerUsbRpmTailCore *core)
{
    if (core == NULL) return;
    __atomic_store_n(&core->session_ready, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&core->retry_due_us, 0u, __ATOMIC_RELEASE);
}