/* Host-only B3i thin BT submit boundary.  No RPM, MMIO, ring or device I/O. */
#include "../bt_rpm_submit_gate.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

struct fake_backend {
    struct bt_rpm_submit_gate *gate;
    enum bt_rpm_submit_backend_result result;
    unsigned publish_calls;
    unsigned cancel_calls;
    int cancel_private_fail;
    int reenter_cancel;
    int reentrant_cancel_result;
};

static enum bt_rpm_submit_backend_result fake_publish(
    void *context, const struct bt_rpm_submit_request *request)
{
    struct fake_backend *fake = (struct fake_backend *)context;
    fake->publish_calls++;
    if (fake->reenter_cancel) {
        fake->reentrant_cancel_result = bt_rpm_submit_gate_cancel(
            fake->gate, request->request_id, request->session,
            request->generation, request->flush_epoch);
    }
    return fake->result;
}

static int fake_cancel_private(void *context,
                               const struct bt_rpm_submit_request *request)
{
    struct fake_backend *fake = (struct fake_backend *)context;
    (void)request;
    fake->cancel_calls++;
    return fake->cancel_private_fail ? -1 : 0;
}

static void fake_init(struct fake_backend *fake,
                      struct bt_rpm_submit_backend *backend,
                      struct bt_rpm_submit_gate *gate,
                      enum bt_rpm_submit_backend_result result)
{
    memset(fake, 0, sizeof(*fake));
    fake->gate = gate;
    fake->result = result;
    backend->context = fake;
    backend->publish = fake_publish;
    backend->cancel_private = fake_cancel_private;
}

static int test_private_stage_and_cancel_before_transport(void)
{
    struct bt_rpm_submit_gate gate;
    struct bt_rpm_submit_backend backend;
    struct fake_backend fake;
    fake_init(&fake, &backend, &gate,
              BT_RPM_BACKEND_PUBLISHED);
    CHECK(bt_rpm_submit_gate_init(&gate, &backend, 0x1111u, 7u, 9u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_stage(&gate, 1u, 0x1112u, 7u, 9u) ==
          BT_RPM_SUBMIT_ERR_IDENTITY);
    CHECK(bt_rpm_submit_gate_stage(&gate, 1u, 0x1111u, 7u, 9u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(gate.state == BT_RPM_GATE_STAGED);
    CHECK(bt_rpm_submit_gate_cancelable(&gate));
    CHECK(fake.publish_calls == 0u && fake.cancel_calls == 0u);
    CHECK(bt_rpm_submit_gate_commit(&gate, 1u, 0x1111u, 8u, 9u, NULL) ==
          BT_RPM_SUBMIT_ERR_IDENTITY);
    CHECK(gate.state == BT_RPM_GATE_STAGED);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 1u, 0x1111u, 7u, 9u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(gate.state == BT_RPM_GATE_CANCELED);
    CHECK(fake.publish_calls == 0u && fake.cancel_calls == 1u);
    CHECK(bt_rpm_submit_gate_commit(&gate, 1u, 0x1111u, 7u, 9u, NULL) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(fake.publish_calls == 0u);
    return 0;
}

static int test_commit_wins_reentrant_cancel_and_terminals_do_not_cancel(void)
{
    struct bt_rpm_submit_gate gate;
    struct bt_rpm_submit_backend backend;
    struct fake_backend fake;
    enum bt_rpm_submit_gate_state state = BT_RPM_GATE_IDLE;

    fake_init(&fake, &backend, &gate, BT_RPM_BACKEND_PUBLISHED);
    fake.reenter_cancel = 1;
    CHECK(bt_rpm_submit_gate_init(&gate, &backend, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_stage(&gate, 10u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_commit(&gate, 10u, 0x2222u, 11u, 12u, &state) ==
          BT_RPM_SUBMIT_OK);
    CHECK(state == BT_RPM_GATE_PUBLISHED);
    CHECK(fake.publish_calls == 1u && fake.cancel_calls == 0u);
    CHECK(fake.reentrant_cancel_result == BT_RPM_SUBMIT_ERR_BUSY);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 10u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);

    fake.reenter_cancel = 0;
    fake.result = BT_RPM_BACKEND_BUFFERED_SLEEP;
    CHECK(bt_rpm_submit_gate_stage(&gate, 11u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_commit(&gate, 11u, 0x2222u, 11u, 12u, &state) ==
          BT_RPM_SUBMIT_OK);
    CHECK(state == BT_RPM_GATE_BUFFERED_SLEEP);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 11u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);

    fake.result = BT_RPM_BACKEND_UNKNOWN;
    CHECK(bt_rpm_submit_gate_stage(&gate, 12u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_commit(&gate, 12u, 0x2222u, 11u, 12u, &state) ==
          BT_RPM_SUBMIT_OK);
    CHECK(state == BT_RPM_GATE_UNCERTAIN);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 12u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);

    fake.result = BT_RPM_BACKEND_FAILED;
    CHECK(bt_rpm_submit_gate_stage(&gate, 13u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_commit(&gate, 13u, 0x2222u, 11u, 12u, &state) ==
          BT_RPM_SUBMIT_OK);
    CHECK(state == BT_RPM_GATE_FAILED);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 13u, 0x2222u, 11u, 12u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    return 0;
}

static int test_generation_flush_epoch_and_request_id_are_bound(void)
{
    struct bt_rpm_submit_gate gate;
    struct bt_rpm_submit_backend backend;
    struct fake_backend fake;
    enum bt_rpm_submit_gate_state state = BT_RPM_GATE_IDLE;
    fake_init(&fake, &backend, &gate, BT_RPM_BACKEND_PUBLISHED);
    CHECK(bt_rpm_submit_gate_init(&gate, &backend, 0x3333u, 20u, 30u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_stage(&gate, 20u, 0x3333u, 20u, 30u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_advance_flush_epoch(&gate, 31u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(gate.state == BT_RPM_GATE_STALE);
    CHECK(bt_rpm_submit_gate_commit(&gate, 20u, 0x3333u, 20u, 30u, &state) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 20u, 0x3333u, 20u, 30u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(fake.publish_calls == 0u && fake.cancel_calls == 0u);

    CHECK(bt_rpm_submit_gate_rebind_owner(&gate, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(gate.state == BT_RPM_GATE_IDLE);
    CHECK(bt_rpm_submit_gate_stage(&gate, 21u, 0x3333u, 20u, 30u) ==
          BT_RPM_SUBMIT_ERR_IDENTITY);
    CHECK(bt_rpm_submit_gate_stage(&gate, 21u, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 21u, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_stage(&gate, 21u, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_ERR_REQUEST_ID);
    CHECK(bt_rpm_submit_gate_stage(&gate, 22u, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_rebind_owner(&gate, 0x5555u, 22u, 33u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(gate.state == BT_RPM_GATE_IDLE);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 22u, 0x4444u, 21u, 32u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(fake.publish_calls == 0u && fake.cancel_calls == 1u);
    return 0;
}

static int test_private_cancel_failure_is_uncertain_not_transport(void)
{
    struct bt_rpm_submit_gate gate;
    struct bt_rpm_submit_backend backend;
    struct fake_backend fake;
    fake_init(&fake, &backend, &gate, BT_RPM_BACKEND_PUBLISHED);
    fake.cancel_private_fail = 1;
    CHECK(bt_rpm_submit_gate_init(&gate, &backend, 0x6666u, 40u, 41u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_stage(&gate, 30u, 0x6666u, 40u, 41u) ==
          BT_RPM_SUBMIT_OK);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 30u, 0x6666u, 40u, 41u) ==
          BT_RPM_SUBMIT_ERR_CANCEL_FAILED);
    CHECK(gate.state == BT_RPM_GATE_UNCERTAIN);
    CHECK(fake.publish_calls == 0u && fake.cancel_calls == 1u);
    CHECK(bt_rpm_submit_gate_cancel(&gate, 30u, 0x6666u, 40u, 41u) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(bt_rpm_submit_gate_commit(&gate, 30u, 0x6666u, 40u, 41u, NULL) ==
          BT_RPM_SUBMIT_ERR_NOT_STAGED);
    CHECK(fake.publish_calls == 0u);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_private_stage_and_cancel_before_transport()) != 0)
        return ret;
    if ((ret = test_commit_wins_reentrant_cancel_and_terminals_do_not_cancel()) != 0)
        return ret;
    if ((ret = test_generation_flush_epoch_and_request_id_are_bound()) != 0)
        return ret;
    if ((ret = test_private_cancel_failure_is_uncertain_not_transport()) != 0)
        return ret;
    return 0;
}
