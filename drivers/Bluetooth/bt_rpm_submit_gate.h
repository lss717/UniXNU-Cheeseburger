// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Thin BT-to-RPM-owner submission boundary.  BT never maps or writes an RPM
// ring.  The owner backend may privately stage one transaction; only a staged
// transaction that has not been handed to transport may be canceled.  Commit
// and cancel are mutually exclusive, and every transition checks the same
// request_id, session, generation and flush_epoch.
#pragma once

#include <stdint.h>

enum bt_rpm_submit_backend_result {
    BT_RPM_BACKEND_PUBLISHED = 1,
    BT_RPM_BACKEND_BUFFERED_SLEEP = 2,
    BT_RPM_BACKEND_FAILED = 3,
    BT_RPM_BACKEND_UNKNOWN = 4
};

enum bt_rpm_submit_gate_state {
    BT_RPM_GATE_IDLE = 0,
    BT_RPM_GATE_STAGED = 1,
    BT_RPM_GATE_COMMITTING = 2,
    BT_RPM_GATE_PUBLISHED = 3,
    BT_RPM_GATE_BUFFERED_SLEEP = 4,
    BT_RPM_GATE_FAILED = 5,
    BT_RPM_GATE_UNCERTAIN = 6,
    BT_RPM_GATE_CANCELED = 7,
    BT_RPM_GATE_STALE = 8
};

enum bt_rpm_submit_result {
    BT_RPM_SUBMIT_OK = 0,
    BT_RPM_SUBMIT_ERR_ARG = -1,
    BT_RPM_SUBMIT_ERR_IDENTITY = -2,
    BT_RPM_SUBMIT_ERR_REQUEST_ID = -3,
    BT_RPM_SUBMIT_ERR_BUSY = -4,
    BT_RPM_SUBMIT_ERR_NOT_STAGED = -5,
    BT_RPM_SUBMIT_ERR_ALREADY_TERMINAL = -6,
    BT_RPM_SUBMIT_ERR_CANCEL_FAILED = -7
};

struct bt_rpm_submit_request {
    uint64_t request_id;
    uint32_t session;
    uint32_t generation;
    uint32_t flush_epoch;
};

typedef enum bt_rpm_submit_backend_result (*bt_rpm_publish_fn)(
    void *context, const struct bt_rpm_submit_request *request);
typedef int (*bt_rpm_cancel_private_fn)(
    void *context, const struct bt_rpm_submit_request *request);

struct bt_rpm_submit_backend {
    void *context;
    bt_rpm_publish_fn publish;
    bt_rpm_cancel_private_fn cancel_private;
};

struct bt_rpm_submit_gate {
    const struct bt_rpm_submit_backend *backend;
    enum bt_rpm_submit_gate_state state;
    uint64_t last_request_id;
    struct bt_rpm_submit_request staged;

    /* Current owner identity.  A change invalidates a private staged request. */
    uint32_t owner_session;
    uint32_t owner_generation;
    uint32_t owner_flush_epoch;
};

static inline int bt_rpm_identity_equal(uint32_t session,
                                        uint32_t generation,
                                        uint32_t flush_epoch,
                                        const struct bt_rpm_submit_request *req)
{
    return req && session && generation && flush_epoch &&
           req->session == session && req->generation == generation &&
           req->flush_epoch == flush_epoch;
}

static inline int bt_rpm_submit_gate_init(
    struct bt_rpm_submit_gate *gate,
    const struct bt_rpm_submit_backend *backend,
    uint32_t session, uint32_t generation, uint32_t flush_epoch)
{
    if (!gate || !backend || !backend->publish || !session || !generation ||
        !flush_epoch)
        return BT_RPM_SUBMIT_ERR_ARG;
    gate->backend = backend;
    gate->state = BT_RPM_GATE_IDLE;
    gate->last_request_id = 0u;
    gate->staged = (struct bt_rpm_submit_request){0};
    gate->owner_session = session;
    gate->owner_generation = generation;
    gate->owner_flush_epoch = flush_epoch;
    return BT_RPM_SUBMIT_OK;
}

static inline void bt_rpm_gate_mark_stale_if_staged(
    struct bt_rpm_submit_gate *gate)
{
    if (gate->state == BT_RPM_GATE_STAGED)
        gate->state = BT_RPM_GATE_STALE;
}

static inline int bt_rpm_submit_gate_rebind_owner(
    struct bt_rpm_submit_gate *gate,
    uint32_t session, uint32_t generation, uint32_t flush_epoch)
{
    if (!gate || !session || !generation || !flush_epoch)
        return BT_RPM_SUBMIT_ERR_ARG;
    if (gate->state == BT_RPM_GATE_COMMITTING)
        return BT_RPM_SUBMIT_ERR_BUSY;
    if (gate->state == BT_RPM_GATE_STAGED || gate->state == BT_RPM_GATE_STALE)
        gate->state = BT_RPM_GATE_IDLE;
    gate->owner_session = session;
    gate->owner_generation = generation;
    gate->owner_flush_epoch = flush_epoch;
    return BT_RPM_SUBMIT_OK;
}

static inline int bt_rpm_submit_gate_advance_flush_epoch(
    struct bt_rpm_submit_gate *gate, uint32_t new_flush_epoch)
{
    if (!gate || !new_flush_epoch)
        return BT_RPM_SUBMIT_ERR_ARG;
    if (gate->state == BT_RPM_GATE_COMMITTING)
        return BT_RPM_SUBMIT_ERR_BUSY;
    bt_rpm_gate_mark_stale_if_staged(gate);
    gate->owner_flush_epoch = new_flush_epoch;
    if (gate->state != BT_RPM_GATE_STALE)
        gate->state = BT_RPM_GATE_IDLE;
    return BT_RPM_SUBMIT_OK;
}

/* Private staging is allowed only while this gate is not mid-commit.  It does
 * not call the transport backend and therefore is the only cancelable state. */
static inline int bt_rpm_submit_gate_stage(
    struct bt_rpm_submit_gate *gate,
    uint64_t request_id, uint32_t session, uint32_t generation,
    uint32_t flush_epoch)
{
    if (!gate || !gate->backend)
        return BT_RPM_SUBMIT_ERR_ARG;
    if (gate->state == BT_RPM_GATE_STAGED || gate->state == BT_RPM_GATE_COMMITTING)
        return BT_RPM_SUBMIT_ERR_BUSY;
    if (!request_id || request_id <= gate->last_request_id)
        return BT_RPM_SUBMIT_ERR_REQUEST_ID;
    if (session != gate->owner_session || generation != gate->owner_generation ||
        flush_epoch != gate->owner_flush_epoch)
        return BT_RPM_SUBMIT_ERR_IDENTITY;
    gate->staged.request_id = request_id;
    gate->staged.session = session;
    gate->staged.generation = generation;
    gate->staged.flush_epoch = flush_epoch;
    gate->last_request_id = request_id;
    gate->state = BT_RPM_GATE_STAGED;
    return BT_RPM_SUBMIT_OK;
}

static inline int bt_rpm_submit_gate_cancel(
    struct bt_rpm_submit_gate *gate, uint64_t request_id,
    uint32_t session, uint32_t generation, uint32_t flush_epoch)
{
    if (!gate || !gate->backend)
        return BT_RPM_SUBMIT_ERR_ARG;
    if (gate->state == BT_RPM_GATE_COMMITTING)
        return BT_RPM_SUBMIT_ERR_BUSY;
    if (gate->state != BT_RPM_GATE_STAGED)
        return BT_RPM_SUBMIT_ERR_NOT_STAGED;
    if (!bt_rpm_identity_equal(session, generation, flush_epoch, &gate->staged) ||
        session != gate->owner_session || generation != gate->owner_generation ||
        flush_epoch != gate->owner_flush_epoch ||
        request_id != gate->staged.request_id)
        return BT_RPM_SUBMIT_ERR_IDENTITY;
    gate->state = BT_RPM_GATE_COMMITTING;
    if (gate->backend->cancel_private &&
        gate->backend->cancel_private(gate->backend->context, &gate->staged) != 0) {
        gate->state = BT_RPM_GATE_UNCERTAIN;
        return BT_RPM_SUBMIT_ERR_CANCEL_FAILED;
    }
    gate->state = BT_RPM_GATE_CANCELED;
    return BT_RPM_SUBMIT_OK;
}

/* Commit publishes exactly once.  The state advances to COMMITTING before the
 * backend call, so a re-entrant cancel/commit sees BUSY and cannot overtake it.
 * PUBLISHED, BUFFERED_SLEEP, FAILED and UNKNOWN are all non-cancelable. */
static inline int bt_rpm_submit_gate_commit(
    struct bt_rpm_submit_gate *gate, uint64_t request_id,
    uint32_t session, uint32_t generation, uint32_t flush_epoch,
    enum bt_rpm_submit_gate_state *result_state)
{
    if (result_state)
        *result_state = BT_RPM_GATE_IDLE;
    if (!gate || !gate->backend || !gate->backend->publish)
        return BT_RPM_SUBMIT_ERR_ARG;
    if (gate->state == BT_RPM_GATE_COMMITTING)
        return BT_RPM_SUBMIT_ERR_BUSY;
    if (gate->state != BT_RPM_GATE_STAGED)
        return BT_RPM_SUBMIT_ERR_NOT_STAGED;
    if (!bt_rpm_identity_equal(session, generation, flush_epoch, &gate->staged) ||
        session != gate->owner_session || generation != gate->owner_generation ||
        flush_epoch != gate->owner_flush_epoch ||
        request_id != gate->staged.request_id)
        return BT_RPM_SUBMIT_ERR_IDENTITY;

    gate->state = BT_RPM_GATE_COMMITTING;
    enum bt_rpm_submit_backend_result backend_result =
        gate->backend->publish(gate->backend->context, &gate->staged);
    switch (backend_result) {
    case BT_RPM_BACKEND_PUBLISHED:
        gate->state = BT_RPM_GATE_PUBLISHED;
        break;
    case BT_RPM_BACKEND_BUFFERED_SLEEP:
        gate->state = BT_RPM_GATE_BUFFERED_SLEEP;
        break;
    case BT_RPM_BACKEND_FAILED:
        gate->state = BT_RPM_GATE_FAILED;
        break;
    case BT_RPM_BACKEND_UNKNOWN:
    default:
        gate->state = BT_RPM_GATE_UNCERTAIN;
        break;
    }
    if (result_state)
        *result_state = gate->state;
    return BT_RPM_SUBMIT_OK;
}

static inline int bt_rpm_submit_gate_cancelable(
    const struct bt_rpm_submit_gate *gate)
{
    return gate && gate->state == BT_RPM_GATE_STAGED;
}
