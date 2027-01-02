// SPDX-License-Identifier: BSD-2-Clause
// R2.78 compact UXNL1 debug-calibration record and first-frame priority core.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../DarwinBoot/DarwinBootPkg/Driver/RpmDebugCalibrationRecord.h"

#define CHEESEBURGER_USB_DEBUG_CAL_MAGIC "DCAL"
#define CHEESEBURGER_USB_DEBUG_CAL_VERSION 1u
#define CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES 28u
#define CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES 472u
#define CHEESEBURGER_USB_DEBUG_CAL_COMPLETE_BYTES \
    (CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES + CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES)

enum {
    kCheeseburgerUsbDebugCalStatusComplete = 0u,
    kCheeseburgerUsbDebugCalStatusAbsent = 1u,
    kCheeseburgerUsbDebugCalStatusInvalid = 2u,
};

enum {
    kCheeseburgerUsbDebugCalFailNone = 0u,
    kCheeseburgerUsbDebugCalFailLength = 0x8000u,
    kCheeseburgerUsbDebugCalFailCapacity = 0x8001u,
    kCheeseburgerUsbDebugCalFailNotOffered = 0x8002u,
};

struct CheeseburgerUsbDebugCalPrepared {
    uint16_t status;
    uint16_t failure;
    uint16_t envelope_length;
    uint16_t reserved;
    uint64_t nonce;
    uint32_t record_crc;
    uint32_t envelope_crc;
};

struct CheeseburgerUsbDebugCalCore {
    volatile uint32_t required;
    volatile uint32_t state;       // 0 empty, 1 writing, 2 ready, 3 claimed
    volatile uint32_t wait_polls;
    struct CheeseburgerUsbDebugCalPrepared prepared;
    uint8_t envelope[CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES];
};

#if defined(__cplusplus)
static_assert(CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES == 28u,
              "compact calibration header must stay bounded");
static_assert(sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE) ==
              CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES,
              "calibration envelope size must match the R2.76 record");
#endif

static inline void
CheeseburgerUsbDebugCalPut16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void
CheeseburgerUsbDebugCalPut32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void
CheeseburgerUsbDebugCalPut64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0u; i < 8u; ++i) {
        p[i] = (uint8_t)(v >> (i * 8u));
    }
}

static inline void
CheeseburgerUsbDebugCalClassify(
    uint32_t present,
    const void *raw,
    size_t length,
    struct CheeseburgerUsbDebugCalPrepared *out)
{
    RPM_DEBUG_CALIBRATION_ENVELOPE envelope;
    uint32_t failure;

    if (out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->status = kCheeseburgerUsbDebugCalStatusInvalid;
    out->failure = kCheeseburgerUsbDebugCalFailLength;
    if (!present) {
        out->status = kCheeseburgerUsbDebugCalStatusAbsent;
        out->failure = kCheeseburgerUsbDebugCalFailNone;
        return;
    }
    if (raw == NULL || length != sizeof(envelope)) return;

    memcpy(&envelope, raw, sizeof(envelope));
    failure = RpmDebugCalibrationEnvelopeValidate(&envelope, 0u);
    if (failure != RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE) {
        out->failure = (uint16_t)failure;
        return;
    }
    if (envelope.BootNonce == 0u) {
        out->failure = RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONCE;
        return;
    }
    out->status = kCheeseburgerUsbDebugCalStatusComplete;
    out->failure = kCheeseburgerUsbDebugCalFailNone;
    out->envelope_length = (uint16_t)sizeof(envelope);
    out->nonce = envelope.BootNonce;
    out->record_crc = (uint32_t)envelope.RecordCrc32;
    out->envelope_crc = (uint32_t)envelope.EnvelopeCrc32;
}

static inline size_t
CheeseburgerUsbDebugCalBuildPayload(
    uint8_t *out,
    size_t capacity,
    const struct CheeseburgerUsbDebugCalPrepared *prepared,
    const void *envelope,
    size_t envelope_length)
{
    struct CheeseburgerUsbDebugCalPrepared value;
    size_t total;

    if (out == NULL || prepared == NULL ||
        capacity < CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES) {
        return 0u;
    }
    value = *prepared;
    if (value.status == kCheeseburgerUsbDebugCalStatusComplete) {
        if (envelope == NULL || envelope_length != sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE) ||
            value.envelope_length != sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE) ||
            value.nonce == 0u) {
            value.status = kCheeseburgerUsbDebugCalStatusInvalid;
            value.failure = kCheeseburgerUsbDebugCalFailLength;
            value.envelope_length = 0u;
            value.nonce = 0u;
            value.record_crc = 0u;
            value.envelope_crc = 0u;
        }
    }
    total = CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES;
    if (value.status == kCheeseburgerUsbDebugCalStatusComplete) {
        total += CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES;
        if (capacity < total) {
            value.status = kCheeseburgerUsbDebugCalStatusInvalid;
            value.failure = kCheeseburgerUsbDebugCalFailCapacity;
            value.envelope_length = 0u;
            value.record_crc = 0u;
            value.envelope_crc = 0u;
            total = CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES;
        }
    }

    memset(out, 0, CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
    memcpy(out, CHEESEBURGER_USB_DEBUG_CAL_MAGIC, 4u);
    CheeseburgerUsbDebugCalPut16(out + 4u, CHEESEBURGER_USB_DEBUG_CAL_VERSION);
    CheeseburgerUsbDebugCalPut16(out + 6u, value.status);
    CheeseburgerUsbDebugCalPut16(out + 8u, value.envelope_length);
    CheeseburgerUsbDebugCalPut16(out + 10u, value.failure);
    CheeseburgerUsbDebugCalPut64(out + 12u, value.nonce);
    CheeseburgerUsbDebugCalPut32(out + 20u, value.record_crc);
    CheeseburgerUsbDebugCalPut32(out + 24u, value.envelope_crc);
    if (total > CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES) {
        memcpy(out + CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES, envelope,
               CHEESEBURGER_USB_DEBUG_CAL_ENVELOPE_BYTES);
    }
    return total;
}

static inline void
CheeseburgerUsbDebugCalReset(struct CheeseburgerUsbDebugCalCore *core,
                             uint32_t required)
{
    if (core == NULL) return;
    memset(core, 0, sizeof(*core));
    __atomic_store_n(&core->required, required ? 1u : 0u, __ATOMIC_RELEASE);
}

static inline void
CheeseburgerUsbDebugCalSetRequired(struct CheeseburgerUsbDebugCalCore *core,
                                   uint32_t required)
{
    if (core == NULL) return;
    __atomic_store_n(&core->required, required ? 1u : 0u, __ATOMIC_RELEASE);
}

static inline int
CheeseburgerUsbDebugCalOffer(struct CheeseburgerUsbDebugCalCore *core,
                             uint32_t present,
                             const void *raw,
                             size_t length)
{
    struct CheeseburgerUsbDebugCalPrepared prepared;
    uint32_t expected = 0u;

    if (core == NULL) return 0;
    if (!__atomic_compare_exchange_n(&core->state, &expected, 1u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    CheeseburgerUsbDebugCalClassify(present, raw, length, &prepared);
    core->prepared = prepared;
    memset(core->envelope, 0, sizeof(core->envelope));
    if (prepared.status == kCheeseburgerUsbDebugCalStatusComplete) {
        memcpy(core->envelope, raw, sizeof(core->envelope));
    }
    __atomic_store_n(&core->state, 2u, __ATOMIC_RELEASE);
    return 1;
}

/* Returns 1 with a compact payload in out, 0 when calibration no longer owns
 * the first-frame slot, or -1 while a calibration-mode boot waits for the
 * one-shot offer (bounded to two 5 ms USB poll opportunities). */
static inline int
CheeseburgerUsbDebugCalBuildNext(struct CheeseburgerUsbDebugCalCore *core,
                                 uint8_t *out,
                                 size_t capacity,
                                 size_t *out_length)
{
    uint32_t state;
    uint32_t polls;

    if (out_length != NULL) *out_length = 0u;
    if (core == NULL || out == NULL || out_length == NULL) return 0;
    if (__atomic_load_n(&core->required, __ATOMIC_ACQUIRE) == 0u) return 0;

    for (;;) {
        state = __atomic_load_n(&core->state, __ATOMIC_ACQUIRE);
        if ((state == 0u) || (state == 1u)) {
            polls = __atomic_add_fetch(&core->wait_polls, 1u, __ATOMIC_ACQ_REL);
            if (polls < 2u) return -1;
            if (state == 1u) return -1;
            if (__atomic_compare_exchange_n(&core->state, &state, 3u, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                struct CheeseburgerUsbDebugCalPrepared absent;
                memset(&absent, 0, sizeof(absent));
                absent.status = kCheeseburgerUsbDebugCalStatusInvalid;
                absent.failure = kCheeseburgerUsbDebugCalFailNotOffered;
                *out_length = CheeseburgerUsbDebugCalBuildPayload(
                    out, capacity, &absent, NULL, 0u);
                return *out_length == 0u ? 0 : 1;
            }
            continue;
        }
        if (state == 3u) return 0;
        if (state == 2u) {
            if (__atomic_compare_exchange_n(&core->state, &state, 3u, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                *out_length = CheeseburgerUsbDebugCalBuildPayload(
                    out, capacity, &core->prepared,
                    core->envelope, sizeof(core->envelope));
                return *out_length == 0u ? 0 : 1;
            }
        }
    }
}
